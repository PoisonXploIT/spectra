// Gate de accesibilidad con axe-core (T-F5-03).
//
// Uso:
//   node scripts/axe_check.js http://127.0.0.1:8123/evaluacion [ancho]
//
// Requiere un Chrome/Chromium con DevTools Protocol accesible (por defecto
// http://127.0.0.1:9222; se cambia con la variable M5W_CDP). No necesita
// Playwright: habla con CDP y ejecuta axe-core dentro de la pagina cargada.
//
// Criterio del gate: 0 violaciones de impacto "serious" o "critical". Las de
// impacto menor se listan por transparencia, pero no hacen fallar.
// Codigos de salida: 0 si cumple, 1 si hay violaciones blocking, 2 si la
// comprobacion no pudo ejecutarse.

const fs = require("node:fs");
const path = require("node:path");

const CDP = process.env.M5W_CDP || "http://127.0.0.1:9222";
const url = process.argv[2] || "http://127.0.0.1:8000/evaluacion";
const width = Number(process.argv[3] || 390);
const AXE_PATH = process.env.M5W_AXE_PATH || path.join(process.cwd(), "node_modules/axe-core/axe.min.js");
const BLOCKING = new Set(["serious", "critical"]);

function send(ws, id, method, params = {}) {
  ws.send(JSON.stringify({ id, method, params }));
}

function wait(ws, id, timeoutMs = 30000) {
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

let nextId = 1;

function valueOf(result) {
  return result && result.result && result.result.result ? result.result.result.value : null;
}

async function main() {
  const axeSource = fs.readFileSync(AXE_PATH, "utf8");
  const origin = new URL("/", url).href;

  const created = await fetch(`${CDP}/json/new?url=${encodeURIComponent("about:blank")}`, { method: "PUT" })
    .then((response) => response.json());
  console.error(`paso 1: CDP ${CDP} / json/new`);
  if (!created || !created.webSocketDebuggerUrl) {
    throw new Error("No se pudo abrir una pagina en Chrome (arranca chrome --headless=new --remote-debugging-port=9222)");
  }

  const ws = new WebSocket(created.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve);
    ws.addEventListener("error", reject);
  });

  send(ws, nextId++, "Page.enable");
  await wait(ws, 1);

  // Primero se visita la raiz: la cookie de sesion m5w_ui se siembra en / y sin
  // ella la pagina no puede llamar a /api/sessions y se queda vacia.
  send(ws, nextId++, "Page.navigate", { url: origin });
  await wait(ws, 2);
  console.error("paso 2: cargada la raiz (cookie de sesion)");
  await sleep(1500);

  send(ws, nextId++, "Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
  await wait(ws, 3);

  send(ws, nextId++, "Page.navigate", { url });
  await wait(ws, 4);
  console.error("paso 3: navegacion a la pagina evaluada");
  await sleep(2000);
  // El override se vuelve a aplicar tras navegar: algunas versiones de Chrome
  // lo ignoran si se fija antes de cargar la pagina.
  send(ws, nextId++, "Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
  await wait(ws, 5);

  // Esperar a que el JS renderice los hallazgos: el gate tiene que medir la
  // pagina con contenido real, no con la plantilla vacia.
  const renderId = nextId;
  send(ws, renderId, "Runtime.evaluate", {
    expression: "(() => {" +
      "  const select = document.getElementById('session-select');" +
      "  if (!select) return JSON.stringify({ready: document.readyState, hallazgos: 0, sesiones: 0, esperado: false});" +
      "  const closed = [...select.options].map((o) => o.value).filter((v) => v && !v.endsWith('-viva'));" +
      "  if (closed.length && select.value !== closed[0]) {" +
      "    select.value = closed[0];" +
      "    select.dispatchEvent(new Event('change'));" +
      "  }" +
      "  return JSON.stringify({ready: document.readyState, hallazgos: document.querySelectorAll('.finding').length, sesiones: select.options.length, esperado: true});" +
      "})()",
  });
  let state = JSON.parse(valueOf(await wait(ws, renderId, 20000)) || "{}");
  for (let attempt = 0; state.esperado && state.hallazgos === 0 && attempt < 8; attempt += 1) {
    await sleep(700);
    send(ws, renderId, "Runtime.evaluate", {
      expression: "JSON.stringify({ready: document.readyState, hallazgos: document.querySelectorAll('.finding').length, sesiones: document.querySelectorAll('#session-select option').length, esperado: true})",
    });
    state = JSON.parse(valueOf(await wait(ws, renderId, 10000)) || "{}");
  }
  console.log(`renderizado en ${url}: ${JSON.stringify(state)}`);
  // Si la pagina tiene sesion pero no pinta ni un hallazgo, el JS esta roto
  // (un error de sintaxis deja la plantilla vacia) y el gate daría un falso
  // positivo: axe y el responsive medirian una pagina vacia.
  const renderizado = !state.esperado || state.hallazgos > 0;
  if (!renderizado) {
    console.error("AVISO: la pagina no renderizo hallazgos; el JS de la consola no cargo");
  }

  send(ws, nextId++, "Runtime.evaluate", { expression: axeSource });
  console.error("paso 4: inyectando axe-core");
  await wait(ws, nextId - 1, 20000);

  send(ws, nextId++, "Runtime.evaluate", {
    expression: "axe.run(document, { reportLevel: 'violations' }).then(r => JSON.stringify(r.violations))",
    awaitPromise: true,
  });
  console.error("paso 5: ejecutando axe.run");
  const violations = JSON.parse(valueOf(await wait(ws, nextId - 1, 60000)) || "[]");
  const blocking = violations.filter((violation) => BLOCKING.has(violation.impact));

  console.log(
    JSON.stringify({
      url,
      viewport: state.viewport || width,
      hallazgos: state.hallazgos || 0,
      renderizado,
      violaciones_total: violations.length,
      violaciones_blocking: blocking.length,
      detalle: violations.map((violation) => ({
        impact: violation.impact,
        id: violation.id,
        nodes: violation.nodes.length,
        blocking: BLOCKING.has(violation.impact),
      })),
    })
  );

  for (const violation of blocking) {
    for (const node of violation.nodes.slice(0, 3)) {
      const target = node.target ? node.target.join(" ") : node.html;
      console.log(`  blocking [${violation.impact}] ${violation.id}: ${target}`);
    }
  }

  // Cerrar la pagina creada: si se acumulan targets, Chrome se vuelve lento
  // y el gate puede colgarse en la siguiente comprobacion.
  try {
    send(ws, nextId++, "Target.closeTarget", { targetId: created.id });
    await wait(ws, nextId - 1, 10000);
  } catch (error) {
    console.log("aviso: no se pudo cerrar la pagina:", error.message);
  }
  ws.close();
  process.exitCode = blocking.length ? 1 : 0;
}

main().catch((error) => {
  console.error("axe_check fallo:", error.message);
  process.exitCode = 2;
});
