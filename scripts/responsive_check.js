// Gate responsive: desbordamiento horizontal a un ancho dado (390 px es el
// objetivo del Paso 5 y de T-F5-03).
//
// Uso:
//   node scripts/responsive_check.js http://127.0.0.1:8123/evaluacion 390
//
// Requiere un Chrome/Chromium con DevTools Protocol (M5W_CDP, por defecto
// http://127.0.0.1:9222). Criterio: scrollWidth <= ancho y 0 elementos cuyo
// borde derecho sobresalga del viewport sin estar dentro de un contenedor con
// scroll horizontal.
// Codigos de salida: 0 si cumple, 1 si hay desbordamiento, 2 si no se pudo
// ejecutar la comprobacion.

const CDP = process.env.M5W_CDP || "http://127.0.0.1:9222";
const url = process.argv[2] || "http://127.0.0.1:8000/evaluacion";
const width = Number(process.argv[3] || 390);

function send(ws, id, method, params = {}) {
  ws.send(JSON.stringify({ id, method, params }));
}

function wait(ws, id, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.removeEventListener("message", handler);
      reject(new Error(`CDP timeout para id ${id}`));
    }, timeoutMs);
    function handler(event) {
      const message = JSON.parse(String(event.data));
      if (message.id === id) {
        clearTimeout(timer);
        ws.removeEventListener("message", handler);
        resolve(message);
      }
    }
    ws.addEventListener("message", handler);
  });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function valueOf(result) {
  return result && result.result && result.result.result ? result.result.result.value : null;
}

async function main() {
  const origin = new URL("/", url).href;
  const created = await fetch(`${CDP}/json/new?url=${encodeURIComponent("about:blank")}`, { method: "PUT" })
    .then((response) => response.json());
  if (!created || !created.webSocketDebuggerUrl) {
    throw new Error("No se pudo abrir una pagina en Chrome (arranca chrome --headless=new --remote-debugging-port=9222)");
  }

  const ws = new WebSocket(created.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve);
    ws.addEventListener("error", reject);
  });

  send(ws, 1, "Page.enable");
  await wait(ws, 1);

  // Visitar la raiz primero siembra la cookie m5w_ui; sin ella /evaluacion
  // no carga las sesiones y la comprobacion seria un falso positivo.
  send(ws, 2, "Page.navigate", { url: origin });
  await wait(ws, 2);
  await sleep(1500);

  send(ws, 3, "Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
  await wait(ws, 3);

  send(ws, 4, "Page.navigate", { url });
  await wait(ws, 4);
  await sleep(2000);
  // Re-aplicar el override tras navegar: algunas versiones de Chrome lo
  // ignoran si se fija antes de cargar la pagina.
  send(ws, 5, "Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
  await wait(ws, 5);

  // Seleccionar una sesion cerrada y esperar a que el JS renderice los hallazgos:
  // medir la plantilla vacia daría un falso positivo de responsive.
  send(ws, 6, "Runtime.evaluate", {
    expression: "(() => {" +
      "  const select = document.getElementById('session-select');" +
      "  if (!select) return JSON.stringify({hallazgos: 0, esperado: false});" +
      "  const closed = [...select.options].map((o) => o.value).filter((v) => v && !v.endsWith('-viva'));" +
      "  if (closed.length && select.value !== closed[0]) {" +
      "    select.value = closed[0];" +
      "    select.dispatchEvent(new Event('change'));" +
      "  }" +
      "  return JSON.stringify({hallazgos: document.querySelectorAll('.finding').length, esperado: true});" +
      "})()",
  });
  let render = JSON.parse(valueOf(await wait(ws, 6, 10000)) || "{}");
  for (let attempt = 0; render.esperado && (render.hallazgos || 0) === 0 && attempt < 8; attempt += 1) {
    await sleep(700);
    send(ws, 6, "Runtime.evaluate", {
      expression: "JSON.stringify({hallazgos: document.querySelectorAll('.finding').length, esperado: true})",
    });
    render = JSON.parse(valueOf(await wait(ws, 6, 10000)) || "{}");
  }
  const hallazgos = render.hallazgos || 0;
  // Medir la plantilla vacia es un falso positivo: si la consola tiene sesion
  // y no pinta hallazgos, el JS esta roto y el gate debe fallar.
  const renderizado = !render.esperado || hallazgos > 0;
  await sleep(500);

  send(ws, 7, "Runtime.evaluate", {
    expression: "(() => {" +
      "  const insideScroller = (el) => {" +
      "    let node = el;" +
      "    while (node && node !== document.body) {" +
      "      const style = getComputedStyle(node);" +
      "      if (style.overflowX === 'auto' || style.overflowX === 'scroll') return true;" +
      "      node = node.parentElement;" +
      "    }" +
      "    return false;" +
      "  };" +
      "  const overflow = [];" +
      "  document.querySelectorAll('*').forEach((el) => {" +
      "    const rect = el.getBoundingClientRect();" +
      "    if (rect.right > " + width + " + 1 && !insideScroller(el)) {" +
      "      overflow.push(el.tagName + '.' + (el.className || '') + ' right=' + Math.round(rect.right));" +
      "    }" +
      "  });" +
      "  return JSON.stringify({" +
      "    viewport: window.innerWidth," +
      "    scrollWidth: document.documentElement.scrollWidth," +
      "    overflowCount: overflow.length," +
      "    sample: overflow.slice(0, 8)," +
      "  });" +
      "})()",
  });
  const data = JSON.parse(valueOf(await wait(ws, 7, 30000)) || "{}");
  const ok = data.scrollWidth <= width && data.overflowCount === 0 && renderizado;

  console.log(
    JSON.stringify({
      url,
      ancho_objetivo: width,
      viewport: data.viewport,
      scrollWidth: data.scrollWidth,
      hallazgos_renderizados: hallazgos,
      elementos_desbordados: data.overflowCount,
      muestra: data.sample,
      renderizado,
      ok,
    })
  );

  // Cerrar la pagina creada: si se acumulan targets, Chrome se vuelve lento
  // y el gate puede colgarse en la siguiente comprobacion.
  try {
    send(ws, 8, "Target.closeTarget", { targetId: created.id });
    await wait(ws, 8, 10000);
  } catch (error) {
    console.log("aviso: no se pudo cerrar la pagina:", error.message);
  }
  ws.close();
  process.exitCode = ok ? 0 : 1;
}

main().catch((error) => {
  console.error("responsive_check fallo:", error.message);
  process.exitCode = 2;
});
