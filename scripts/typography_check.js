// Medicion de la jerarquia tipografica renderada, por CDP (Chrome DevTools Protocol).
// Verifica lo que el navegador computa de verdad, no lo que dice el CSS:
// wordmark (.topbar h1) 24px, h2 de panel 17px, cuerpo 14px, logo 24px y
// degradado espectral aplicado al wordmark.
// Uso:
//   node scripts/typography_check.js http://127.0.0.1:8091
//   node scripts/typography_check.js http://127.0.0.1:8091 1440,390
// Sale con exit 1 si el wordmark no es 24px, el h2 no es 17px, el cuerpo no es
// 14px o a 390px el scrollWidth supera el ancho del viewport (desborde).

const CDP = process.env.M5W_CDP || "http://127.0.0.1:9222";
const BASE = (process.argv[2] || "http://127.0.0.1:8013").replace(/\/$/, "");
const WIDTHS = (process.argv[3] || "1440,390")
  .split(",")
  .map((value) => Number(value.trim()))
  .filter((value) => Number.isFinite(value) && value > 0);
const PATHS = ["/", "/evaluacion"];

const EXPECTED = {
  wordmark: 24,
  panelH2: 17,
  body: 14,
  brandMark: 24,
};

function send(ws, id, method, params = {}) {
  ws.send(JSON.stringify({ id, method, params }));
}

function wait(ws, id, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`CDP timeout ${id}`)), timeoutMs);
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

const EXPRESSION = `(() => {
  const computed = (selector, props) => {
    const el = document.querySelector(selector);
    if (!el) return null;
    const style = getComputedStyle(el);
    const out = {};
    props.forEach((prop) => { out[prop] = style[prop]; });
    return out;
  };
  const number = (value) => {
    const parsed = parseFloat(String(value || '').replace(/px$/, ''));
    return Number.isFinite(parsed) ? parsed : null;
  };
  const h1 = computed('.topbar h1', ['font-size', 'font-weight', 'letter-spacing', 'background-image', 'color']);
  const h2 = computed('.panel h2', ['font-size', 'font-weight']);
  const body = computed('body', ['font-size']);
  const brand = computed('.brand-mark', ['width', 'height']);
  const stat = computed('.stat-value', ['font-size', 'font-weight', 'background-image', 'color']);
  return JSON.stringify({
    viewport: window.innerWidth,
    wordmarkSize: number(h1 && h1['font-size']),
    wordmarkWeight: h1 ? h1['font-weight'] : null,
    wordmarkLetterSpacing: h1 ? h1['letter-spacing'] : null,
    wordmarkBackgroundImage: h1 ? h1['background-image'] : null,
    wordmarkColor: h1 ? h1['color'] : null,
    panelH2Size: number(h2 && h2['font-size']),
    panelH2Weight: h2 ? h2['font-weight'] : null,
    bodySize: number(body && body['font-size']),
    brandMarkWidth: number(brand && brand.width),
    brandMarkHeight: number(brand && brand.height),
    statValueSize: number(stat && stat['font-size']),
    statValueBackgroundImage: stat ? stat['background-image'] : null,
    scrollWidth: document.documentElement.scrollWidth,
    bodyScrollWidth: document.body.scrollWidth,
  });
})()`;

async function measure(url, width) {
  const created = await fetch(`${CDP}/json/new?url=${encodeURIComponent(url)}`, { method: "PUT" })
    .then((response) => response.json());
  const ws = new WebSocket(created.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve);
    ws.addEventListener("error", reject);
  });

  send(ws, 1, "Page.enable");
  await wait(ws, 1);
  send(ws, 2, "Emulation.setDeviceMetricsOverride", {
    width,
    height: 900,
    deviceScaleFactor: 1,
    mobile: width < 500,
  });
  await wait(ws, 2);
  send(ws, 3, "Page.navigate", { url });
  await wait(ws, 3);
  await new Promise((resolve) => setTimeout(resolve, 2000));
  // El override se re-aplica tras la navegacion: algunas versiones de Chrome
  // lo ignoran si se fija antes de cargar la pagina.
  send(ws, 4, "Emulation.setDeviceMetricsOverride", {
    width,
    height: 900,
    deviceScaleFactor: 1,
    mobile: width < 500,
  });
  await wait(ws, 4);
  await new Promise((resolve) => setTimeout(resolve, 1200));

  send(ws, 5, "Runtime.evaluate", { expression: EXPRESSION });
  const result = await wait(ws, 5, 30000);
  const value = result.result && result.result.result ? result.result.result.value : "{}";
  ws.close();
  return JSON.parse(value);
}

async function main() {
  const pages = [];
  const failures = [];

  for (const path of PATHS) {
    for (const width of WIDTHS) {
      const url = `${BASE}${path}`;
      const data = await measure(url, width);
      const record = { url, viewport: width, ...data };
      pages.push(record);

      if (record.wordmarkSize !== EXPECTED.wordmark) {
        failures.push(`${url} @ ${width}px: wordmark ${record.wordmarkSize}px (esperado ${EXPECTED.wordmark})`);
      }
      if (record.panelH2Size !== EXPECTED.panelH2) {
        failures.push(`${url} @ ${width}px: .panel h2 ${record.panelH2Size}px (esperado ${EXPECTED.panelH2})`);
      }
      if (record.bodySize !== EXPECTED.body) {
        failures.push(`${url} @ ${width}px: body ${record.bodySize}px (esperado ${EXPECTED.body})`);
      }
      if (record.brandMarkWidth !== EXPECTED.brandMark || record.brandMarkHeight !== EXPECTED.brandMark) {
        failures.push(`${url} @ ${width}px: .brand-mark ${record.brandMarkWidth}x${record.brandMarkHeight} (esperado 24x24)`);
      }
      if (!record.wordmarkBackgroundImage || !record.wordmarkBackgroundImage.includes("linear-gradient")) {
        failures.push(`${url} @ ${width}px: el wordmark no tiene linear-gradient aplicado`);
      }
      if (width === 390 && record.scrollWidth > width) {
        failures.push(`${url} @ 390px: scrollWidth ${record.scrollWidth} > viewport 390 (desborde)`);
      }
    }
  }

  for (const page of pages) {
    console.log(JSON.stringify(page));
  }
  console.log(
    JSON.stringify({
      expected: EXPECTED,
      pages: pages.length,
      failures: failures,
      status: failures.length ? "FAIL" : "OK",
    })
  );

  if (failures.length) {
    console.log("tipografia: " + failures.length + " desviaciones");
    failures.forEach((failure) => console.log("  - " + failure));
    process.exitCode = 1;
  } else {
    console.log("tipografia: OK (wordmark 24px, h2 17px, cuerpo 14px, logo 24px, degradado aplicado)");
  }
}

main().catch((error) => {
  console.error("typography_check fallo:", error.message);
  process.exitCode = 2;
});
