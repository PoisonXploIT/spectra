/* Spectra - consola de evaluacion (Paso 5).
   Vanilla JS, sin frameworks. Habla con /api/sessions, /api/findings,
   /api/sessions/{id}/close, /api/sessions/{id}/report y /api/sessions/{id}/evidence.
   La autenticacion va por la cookie `m5w_ui` que siembra el servidor en /evaluacion. */

"use strict";

const SEVERITY_ORDER = ["critica", "alta", "media", "baja", "info"];
const TRIAGE_STATES = ["abierto", "aceptado", "falso_positivo", "corregido"];

const state = {
  sessionId: null,
  session: null,
  findings: [],
  catalogVersion: 0,
  integrity: null,
  closedSessions: [],
  severidadCounts: {},
  tab: "evaluacion",
};

const $ = (id) => document.getElementById(id);

function toast(message, kind = "info") {
  const host = $("toasts");
  if (!host) return;
  const item = document.createElement("div");
  item.className = `toast toast-${kind}`;
  item.textContent = message;
  host.appendChild(item);
  setTimeout(() => item.remove(), 4000);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      if (body && body.detail) detail = String(body.detail);
    } catch (error) {
      /* respuesta no JSON */
    }
    throw new Error(detail);
  }
  return res.json();
}

function escapeText(value) {
  return String(value === null || value === undefined ? "" : value);
}

function formatDateTime(value) {
  if (!value) return "-";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString("es", { dateStyle: "medium", timeStyle: "short" });
}

/* ---------- sesion ---------- */

function renderSession(session) {
  state.session = session;
  state.sessionId = session ? session.id : null;
  const status = $("session-status");
  const meta = $("session-meta");
  if (!session) {
    status.textContent = "sesion: sin crear";
    status.className = "status status-offline";
    meta.textContent = "sin sesion";
    $("session-close").disabled = true;
    return;
  }
  status.textContent = `sesion: ${session.id} (${session.estado})`;
  status.className = session.estado === "cerrada" ? "status status-online" : "status status-warn";
  meta.textContent = [
    session.nombre,
    session.cliente || "sin cliente",
    session.operador || "sin operador",
    session.lugar || "sin lugar",
    session.dispositivo || "sin dispositivo",
    session.active_scan_authorized || session.active_scan_auth_id
      ? `pruebas activas autorizadas: ${session.active_scan_auth_id || "sin referencia"}`
      : "pruebas activas: sin autorizacion declarada",
    session.source,
    `inicio ${formatDateTime(session.inicio)}`,
    session.fin ? `fin ${formatDateTime(session.fin)}` : "en curso",
  ].join(" - ");
  $("session-close").disabled = session.estado === "cerrada";
  $("report-md").href = `/api/sessions/${session.id}/report?fmt=md`;
  $("report-html").href = `/api/sessions/${session.id}/report?fmt=html`;
  const select = $("session-select");
  if (select) select.value = session.id;
  updatePcapButton();
}

function populateSessionSelect(sessions) {
  const select = $("session-select");
  select.textContent = "";
  const option = document.createElement("option");
  option.value = "";
  option.textContent = "ninguna";
  select.appendChild(option);
  sessions.forEach((session) => {
    const item = document.createElement("option");
    item.value = session.id;
    item.textContent = `${session.id} - ${session.nombre} (${session.estado})`;
    select.appendChild(item);
  });
}

async function loadSessions() {
  const data = await api("/api/sessions");
  populateSessionSelect(data.sessions);
  renderSession(data.live || data.sessions[0] || null);
}

async function createSession(event) {
  event.preventDefault();
  const payload = {
    nombre: $("session-nombre").value.trim(),
    cliente: $("session-cliente").value.trim(),
    operador: $("session-operador").value.trim(),
    lugar: $("session-lugar").value.trim(),
    alcance: $("session-alcance").value.trim(),
    dispositivo: $("session-dispositivo").value.trim(),
    active_scan_authorized: $("session-active-scan").checked,
    active_scan_auth_id: $("session-active-scan-id").value.trim(),
    source: $("session-source").value,
  };
  if (!payload.nombre) {
    toast("El nombre de la sesion es obligatorio", "warn");
    return;
  }
  const missing = ["operador", "lugar", "alcance", "dispositivo"].filter((key) => !payload[key]);
  if (missing.length) {
    toast(
      `Metadatos sin declarar (${missing.join(", ")}): el informe los reflejará como "no declarado" y pierde defendibilidad`,
      "warn",
    );
  }
  if (payload.active_scan_auth_id && !payload.active_scan_authorized) {
    toast(
      "ID de autorizacion sin marcar la casilla: se registra la referencia, pero el informe " +
      "no puede dar por autorizadas las pruebas activas sin la casilla marcada",
      "warn",
    );
  }
  try {
    const session = await api("/api/sessions", { method: "POST", body: JSON.stringify(payload) });
    renderSession(session);
    toast(`Sesion creada: ${session.id}`, "ok");
    await refreshFindings();
  } catch (error) {
    toast(`No se pudo crear la sesion: ${error.message}`, "warn");
  }
}

async function closeSession() {
  if (!state.sessionId) return;
  try {
    const session = await api(`/api/sessions/${state.sessionId}/close`, { method: "POST" });
    renderSession(session);
    toast("Sesion cerrada: reglas evaluadas e informe generado", "ok");
    await refreshFindings();
    await refreshEvidence();
  } catch (error) {
    toast(`No se pudo cerrar la sesion: ${error.message}`, "warn");
  }
}

async function selectSession(sessionId) {
  if (!sessionId) {
    state.session = null;
    state.sessionId = null;
    renderSession(null);
    await refreshFindings();
    return;
  }
  try {
    const session = await api(`/api/sessions/${sessionId}`);
    renderSession(session);
    await refreshFindings();
    await refreshEvidence();
  } catch (error) {
    toast(`No se pudo cargar la sesion: ${error.message}`, "warn");
  }
}

/* ---------- importar pcap (G3.1) ---------- */

function updatePcapButton() {
  const button = $("pcap-import");
  if (!button) return;
  const input = $("pcap-file");
  const hasFile = Boolean(input && input.files && input.files.length > 0);
  button.disabled = !(hasFile && state.sessionId);
}

async function importPcap(event) {
  event.preventDefault();
  if (!state.sessionId) {
    toast("Primero crea o selecciona una sesion", "warn");
    return;
  }
  const input = $("pcap-file");
  const file = input && input.files ? input.files[0] : null;
  if (!file) {
    toast("Selecciona un fichero .pcap", "warn");
    return;
  }
  const button = $("pcap-import");
  button.disabled = true;
  button.textContent = "Importando...";
  try {
    /* Subida raw (no multipart): el pcap va como cuerpo octet-stream y el
       nombre en el query, porque el proyecto no depende de python-multipart. */
    const data = await api(
      `/api/sessions/${state.sessionId}/import/pcap?filename=${encodeURIComponent(file.name)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: file,
      },
    );
    $("pcap-result").textContent = [
      data.artifact,
      `${data.events} eventos`,
      `${data.networks} redes`,
      `${data.clients} clientes`,
      `${data.findings.length} hallazgos`,
    ].join(" - ");
    toast(`pcap importado: ${data.artifact} (${data.events} eventos)`, "ok");
    await refreshFindings();
    await refreshEvidence();
  } catch (error) {
    toast(`No se pudo importar el pcap: ${error.message}`, "warn");
    $("pcap-result").textContent = "importacion fallida";
  } finally {
    button.textContent = "Importar pcap";
    updatePcapButton();
  }
}

/* ---------- historial y diff (G2.3) ---------- */

function setTab(tab) {
  state.tab = tab;
  const active = tab === "historial";
  const evaluacion = $("tab-evaluacion");
  const historial = $("tab-historial");
  evaluacion.classList.toggle("is-active", !active);
  historial.classList.toggle("is-active", active);
  evaluacion.setAttribute("aria-selected", String(!active));
  historial.setAttribute("aria-selected", String(active));
  evaluacion.setAttribute("tabindex", active ? "-1" : "0");
  historial.setAttribute("tabindex", active ? "0" : "-1");
  $("panel-evaluacion").hidden = active;
  $("panel-historial").hidden = !active;
  if (active) loadHistory();
}

function seedHistoryFilters() {
  const session = state.session;
  const alcance = $("history-alcance");
  const cliente = $("history-cliente");
  if (session && session.alcance && !alcance.value) alcance.value = session.alcance;
  if (session && session.cliente && !cliente.value) cliente.value = session.cliente;
}

async function loadHistory() {
  seedHistoryFilters();
  const alcance = $("history-alcance").value.trim();
  const cliente = $("history-cliente").value.trim();
  const query = new URLSearchParams({ estado: "cerrada" });
  if (alcance) query.set("alcance", alcance);
  if (cliente) query.set("cliente", cliente);
  try {
    const data = await api(`/api/sessions?${query.toString()}`);
    state.closedSessions = data.sessions || [];
    state.severidadCounts = data.severidad_counts || {};
    renderHistory(alcance, cliente);
    populateDiffSelects(state.closedSessions);
  } catch (error) {
    toast(`No se pudo leer el historial: ${error.message}`, "warn");
  }
}

function renderHistory(alcance, cliente) {
  const body = $("closed-sessions-body");
  body.textContent = "";
  $("history-scope").textContent = alcance || cliente
    ? [alcance ? `alcance: ${alcance}` : "", cliente ? `cliente: ${cliente}` : ""]
        .filter(Boolean)
        .join(" - ")
    : "historial completo (sin filtro de alcance ni cliente)";
  state.closedSessions.forEach((session) => {
    const counts = state.severidadCounts[session.id] || {};
    const total = Object.values(counts).reduce((sum, value) => sum + value, 0);
    const row = document.createElement("tr");
    const idCell = document.createElement("td");
    const open = document.createElement("button");
    open.type = "button";
    open.className = "btn btn-sm";
    open.textContent = session.id;
    open.setAttribute("aria-label", `Abrir la sesion ${session.id} en la evaluacion`);
    open.addEventListener("click", () => selectSession(session.id).then(() => setTab("evaluacion")));
    idCell.appendChild(open);
    row.appendChild(idCell);
    [session.cliente || "sin cliente", session.alcance || "sin alcance", formatDateTime(session.fin)].forEach((value) => {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.appendChild(cell);
    });
    SEVERITY_ORDER.forEach((severity) => {
      const cell = document.createElement("td");
      cell.className = `num sev-${severity}`;
      cell.textContent = String(counts[severity] || 0);
      row.appendChild(cell);
    });
    const totalCell = document.createElement("td");
    totalCell.className = "num";
    totalCell.textContent = String(total);
    row.appendChild(totalCell);
    body.appendChild(row);
  });
  $("history-empty").hidden = state.closedSessions.length > 0;
}

function populateDiffSelects(sessions) {
  ["diff-a", "diff-b"].forEach((id) => {
    const select = $(id);
    select.textContent = "";
    const none = document.createElement("option");
    none.value = "";
    none.textContent = "ninguna";
    select.appendChild(none);
    sessions.forEach((session) => {
      const option = document.createElement("option");
      option.value = session.id;
      option.textContent = `${session.id} (${session.alcance || "sin alcance"})`;
      select.appendChild(option);
    });
  });
  const ids = sessions.map((session) => session.id);
  if (ids.length >= 2) {
    $("diff-a").value = ids[ids.length - 1];
    $("diff-b").value = ids[0];
  }
}

function diffRows(diff) {
  const rows = [];
  const describe = (network) =>
    `canal ${network.channel ?? "-"} - ${network.security || "sin dato"} - ${network.n_clients} clientes`;
  (diff.new_networks || []).forEach((network) =>
    rows.push({
      change: "red nueva",
      red: network.ssid || "(sin SSID)",
      bssid: network.bssid,
      before: "-",
      after: describe(network),
    })
  );
  (diff.removed_networks || []).forEach((network) =>
    rows.push({
      change: "red desaparecida",
      red: network.ssid || "(sin SSID)",
      bssid: network.bssid,
      before: describe(network),
      after: "-",
    })
  );
  (diff.security_changes || []).forEach((change) =>
    rows.push({
      change: "seguridad",
      red: change.ssid || "(sin SSID)",
      bssid: change.bssid,
      before: change.before,
      after: change.after,
    })
  );
  (diff.channel_changes || []).forEach((change) =>
    rows.push({
      change: "canal",
      red: change.ssid || "(sin SSID)",
      bssid: change.bssid,
      before: String(change.before),
      after: String(change.after),
    })
  );
  (diff.client_changes || []).forEach((change) =>
    rows.push({
      change: `clientes (${change.delta > 0 ? "+" : ""}${change.delta})`,
      red: change.ssid || "(sin SSID)",
      bssid: change.bssid,
      before: String(change.before),
      after: String(change.after),
    })
  );
  (diff.ssid_changes || []).forEach((change) =>
    rows.push({
      change: "SSID",
      red: change.after || "(sin SSID)",
      bssid: change.bssid,
      before: change.before,
      after: change.after,
    })
  );
  return rows;
}

function renderDiff(diff) {
  const body = $("diff-body");
  body.textContent = "";
  const rows = diffRows(diff);
  rows.forEach((row) => {
    const tr = document.createElement("tr");
    const change = document.createElement("td");
    change.className = "diff-change";
    change.textContent = row.change;
    tr.appendChild(change);
    [row.red, row.bssid, row.before, row.after].forEach((value) => {
      const cell = document.createElement("td");
      cell.textContent = value === null || value === undefined ? "-" : String(value);
      tr.appendChild(cell);
    });
    body.appendChild(tr);
  });
  const summary = [
    diff.command || `diff ${diff.session_a} - ${diff.session_b}`,
    `${diff.total_changes} cambios`,
    `nuevas ${diff.new_networks.length}`,
    `desaparecidas ${diff.removed_networks.length}`,
    `seguridad ${diff.security_changes.length}`,
    `canal ${diff.channel_changes.length}`,
    `clientes ${diff.client_changes.length}`,
  ];
  if (!diff.same_scope) summary.push("aviso: alcances distintos");
  $("diff-summary").textContent = summary.join(" - ");
  $("diff-empty").hidden = rows.length > 0;
}

async function runDiff() {
  const a = $("diff-a").value;
  const b = $("diff-b").value;
  if (!a || !b) {
    toast("Selecciona las dos sesiones a comparar", "warn");
    return;
  }
  if (a === b) {
    toast("Las dos sesiones son la misma", "warn");
    return;
  }
  try {
    const diff = await api(`/api/sessions/diff?session_a=${encodeURIComponent(a)}&session_b=${encodeURIComponent(b)}`);
    renderDiff(diff);
    toast(`Comparacion ${a} - ${b}: ${diff.total_changes} cambios`, diff.total_changes ? "ok" : "info");
  } catch (error) {
    toast(`No se pudo comparar las sesiones: ${error.message}`, "warn");
  }
}

/* ---------- hallazgos ---------- */

function activeLabel(activo) {
  if (!activo) return "";
  const parts = [];
  if (activo.bssid) parts.push(`BSSID ${activo.bssid}`);
  if (activo.ssid) parts.push(`SSID ${activo.ssid}`);
  if (activo.client_mac) parts.push(`cliente ${activo.client_mac}`);
  if (activo.channel) parts.push(`canal ${activo.channel}`);
  return parts.join(" - ");
}

function findingItem(finding) {
  const li = document.createElement("li");
  li.className = `finding finding-${finding.severidad} estado-${finding.estado}`;

  const head = document.createElement("div");
  head.className = "finding-head";
  const sev = document.createElement("span");
  sev.className = `sev sev-${finding.severidad}`;
  sev.textContent = finding.severidad;
  const title = document.createElement("h3");
  title.textContent = finding.titulo;
  head.appendChild(sev);
  head.appendChild(title);
  li.appendChild(head);

  const meta = document.createElement("p");
  meta.className = "finding-meta mono";
  meta.textContent = `${finding.rule_id} v${finding.rule_version} - ${activeLabel(finding.activo)}`;
  li.appendChild(meta);

  const evidence = document.createElement("p");
  evidence.className = "finding-evidence";
  const entries = Object.entries(finding.evidencia || {});
  evidence.textContent = entries
    .map(([key, value]) => `${key}: ${typeof value === "object" ? JSON.stringify(value) : value}`)
    .join(" | ");
  li.appendChild(evidence);

  const rec = document.createElement("p");
  rec.className = "finding-rec";
  rec.textContent = `Recomendacion: ${finding.recomendacion}`;
  li.appendChild(rec);

  const group = document.createElement("div");
  group.className = "triage";
  group.setAttribute("role", "group");
  group.setAttribute("aria-label", `Triaje del hallazgo ${finding.rule_id}`);
  TRIAGE_STATES.forEach((estado) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-sm" + (finding.estado === estado ? " is-on" : "");
    button.setAttribute("aria-pressed", finding.estado === estado ? "true" : "false");
    button.textContent = estado.replace("_", " ");
    button.addEventListener("click", () => triage(finding.id, estado));
    group.appendChild(button);
  });
  li.appendChild(group);
  return li;
}

async function refreshFindings() {
  const severidad = $("filter-severidad").value;
  const estado = $("filter-estado").value;
  const query = new URLSearchParams();
  if (severidad) query.set("severidad", severidad);
  if (estado) query.set("estado", estado);
  const url = state.sessionId
    ? `/api/sessions/${state.sessionId}/findings?${query.toString()}`
    : `/api/findings?${query.toString()}`;
  const data = await api(url);
  state.findings = data.findings;
  state.catalogVersion = data.catalog_version;
  renderCounters(data.findings);
  const list = $("findings-list");
  list.textContent = "";
  data.findings.forEach((finding) => list.appendChild(findingItem(finding)));
  $("findings-empty").hidden = data.total > 0;
}

function renderCounters(findings) {
  const bySeverity = { alta: 0, media: 0, baja: 0, info: 0 };
  findings.forEach((finding) => {
    if (bySeverity[finding.severidad] !== undefined) bySeverity[finding.severidad] += 1;
  });
  $("count-total").textContent = String(findings.length);
  SEVERITY_ORDER.forEach((severity) => {
    const node = $(`count-${severity}`);
    if (node) node.textContent = String(bySeverity[severity] || 0);
  });
  $("count-open").textContent = String(findings.filter((f) => f.estado === "abierto").length);
}

async function triage(findingId, estado) {
  try {
    const updated = await api(`/api/findings/${findingId}`, {
      method: "PATCH",
      body: JSON.stringify({ estado }),
    });
    state.findings = state.findings.map((f) => (f.id === updated.id ? updated : f));
    toast(`Hallazgo ${updated.rule_id} marcado como ${estado.replace("_", " ")}`, "ok");
    renderCounters(state.findings);
    const list = $("findings-list");
    list.textContent = "";
    state.findings.forEach((finding) => list.appendChild(findingItem(finding)));
  } catch (error) {
    toast(`No se pudo triar el hallazgo: ${error.message}`, "warn");
  }
}

/* ---------- informe y evidencia ---------- */

async function generateReport() {
  if (!state.sessionId) {
    toast("Primero crea una sesion", "warn");
    return;
  }
  try {
    const data = await api(`/api/sessions/${state.sessionId}/report?fmt=md,html`, { method: "POST" });
    state.integrity = data.integrity;
    renderIntegrity(data.integrity);
    toast(`Informe generado (${data.formats.join(", ")})`, "ok");
    await refreshEvidence();
  } catch (error) {
    toast(`No se pudo generar el informe: ${error.message}`, "warn");
  }
}

function renderIntegrity(integrity) {
  const node = $("integrity");
  if (!integrity) {
    node.textContent = "Integridad: sin verificar";
    node.className = "integrity";
    return;
  }
  node.textContent = integrity.ok
    ? "Integridad: verificada (hashes de evidencia coinciden)"
    : `Integridad: problemas (${(integrity.problems || []).length})`;
  node.className = integrity.ok ? "integrity integrity-ok" : "integrity integrity-bad";
}

async function refreshEvidence() {
  if (!state.sessionId) return;
  try {
    const evidence = await api(`/api/sessions/${state.sessionId}/evidence`);
    const body = $("evidence-body");
    body.textContent = "";
    (evidence.hashes || []).forEach((artifact) => {
      const row = document.createElement("tr");
      const name = document.createElement("td");
      name.textContent = artifact.nombre;
      const hash = document.createElement("td");
      hash.className = "mono";
      hash.textContent = artifact.sha256;
      const size = document.createElement("td");
      size.className = "num";
      size.textContent = String(artifact.bytes);
      const status = document.createElement("td");
      status.textContent = artifact.ok === false ? "hash no coincide" : "verificado";
      row.appendChild(name);
      row.appendChild(hash);
      row.appendChild(size);
      row.appendChild(status);
      body.appendChild(row);
    });
    renderIntegrity(evidence.integrity || null);
  } catch (error) {
    toast(`No se pudo leer la evidencia: ${error.message}`, "warn");
  }
}

/* ---------- arranque ---------- */

$("session-form").addEventListener("submit", createSession);
$("session-close").addEventListener("click", closeSession);
$("session-select").addEventListener("change", (event) => selectSession(event.target.value));
$("report-generate").addEventListener("click", generateReport);
$("filter-severidad").addEventListener("change", refreshFindings);
$("filter-estado").addEventListener("change", refreshFindings);
$("tab-evaluacion").addEventListener("click", () => setTab("evaluacion"));
$("tab-historial").addEventListener("click", () => setTab("historial"));
$("history-refresh").addEventListener("click", loadHistory);
$("history-alcance").addEventListener("change", loadHistory);
$("history-cliente").addEventListener("change", loadHistory);
$("diff-run").addEventListener("click", runDiff);
$("pcap-form").addEventListener("submit", importPcap);
$("pcap-file").addEventListener("change", updatePcapButton);

loadSessions()
  .then(refreshFindings)
  .catch((error) => toast(`No se pudo cargar la evaluacion: ${error.message}`, "warn"));
