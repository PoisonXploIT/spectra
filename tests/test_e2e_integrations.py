"""Tests e2e de integraciones (G5.2).

Encadena el flujo real de extremo a extremo sin hardware, sin red externa y sin
dependencias nuevas:

    captura pcap-live simulada -> sesion en SQLite -> import de pcap por la UI
    -> hallazgos -> export JSON (API y CLI) -> webhook CEF a un listener local
    -> cierre con informe y evidencia -> diff de dos sesiones (CLI y API)
    -> servidor MCP por stdio sobre esa misma base de datos.

Las dos pasadas de wardriving (A y B) usan bases de datos separadas, como dos
días de campo reales: cada pasada tiene su store y su evidencia, y el diff se
apoya en los `evidence.json` que deja cada cierre.

No se toca la red: el webhook CEF va a un `HTTPServer` levantado en
127.0.0.1 dentro del propio proceso de test.
"""

from __future__ import annotations

import asyncio
import importlib
import io
import json
import subprocess
import sys
import threading
import types
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest
from test_pcap_live_source import MockPacket, beacon_frame, probe_response_frame
from test_web_import_pcap import _open_pcap
from web_auth import TEST_TOKEN, auth_client

from m5wireless import cli
from m5wireless.export import FINDING_KEYS
from m5wireless.exporter.cefformatter import CEF_SEVERITY, parse_cef
from m5wireless.exporter.webhook import detect_kind, resolve_webhook_config
from m5wireless.mcp import server as mcp_server
from m5wireless.mcp.tools import SpectraTools
from m5wireless.models import Client, ClientAssociated
from m5wireless.parser.pcap import PcapParser
from m5wireless.parser.registry import get_parser
from m5wireless.report import verify_evidence
from m5wireless.session import create_session
from m5wireless.source.pcap_live_source import PcapLiveSource
from m5wireless.store import SQLiteStore
from m5wireless.worker.collector import Collector

REPO = Path(__file__).resolve().parent.parent

# BSSID de las tres redes de la pasada A y de la nueva red de la pasada B.
AP_OFFICE = "12:34:56:78:9a:bc"
AP_NEIGHBOUR = "aa:bb:cc:dd:ee:01"
AP_NEW = "11:22:33:44:55:66"
# AP del pcap sintético que se sube por la UI (G3.1).
PCAP_AP = "be:ef:ca:c0:11:22"
PCAP_CLIENT = "0a:5e:1d:a6:e0:51"
NOW = datetime(2026, 11, 6, 12, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# Listener CEF local (el "SIEM" del test)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def cef_listener() -> Any:
    """HTTPServer en 127.0.0.1 que acumula el cuerpo de cada POST."""

    class Handler(BaseHTTPRequestHandler):
        received: ClassVar[list[str]] = []
        content_types: ClassVar[list[str]] = []
        paths: ClassVar[list[str]] = []

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8")
            Handler.received.append(body)
            Handler.content_types.append(self.headers.get("Content-Type", ""))
            Handler.paths.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield Handler, server
    finally:
        server.shutdown()
        thread.join(timeout=5)


def _run_live_capture(
    store: SQLiteStore, root: Path, packets: list[MockPacket], artifact: Path
) -> dict[str, int]:
    """Alimentar el store con la fuente pcap-live mock y devolver las estadisticas."""
    source = PcapLiveSource(
        interface="Wi-Fi USB",
        sniffer=lambda *args: packets,
        max_frames=len(packets),
        pcap_artifact=artifact,
        clock=lambda: NOW,
    )
    collector = Collector(source, get_parser("pcap_live"), store, source_type="pcap-live")
    asyncio.run(collector.run())
    return collector.stats()


# ---------------------------------------------------------------------------
# Pipeline e2e
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def pipeline(tmp_path_factory: pytest.TempPathFactory, cef_listener: Any) -> dict[str, Any]:
    """Dos pasadas cerradas con informe, evidencia, JSON export y webhook CEF enviado."""
    tmp = tmp_path_factory.mktemp("e2e")
    root = tmp / "sessions"
    db = tmp / "pipeline.db"
    _, server = cef_listener
    webhook_url = f"http://127.0.0.1:{server.server_port}/siem/cef"

    # Una sola BD, como la del operador: el store persiste entre las dos pasadas
    # de campo, y por eso la segunda puede comparar con la primera (G2.2).
    store_a = SQLiteStore(db)
    session_a = create_session(
        store_a,
        "E2E oficina norte",
        root=root,
        cliente="Cliente E2E",
        operador="Sammi",
        lugar="Oficina",
        alcance="Oficina norte",
        dispositivo="M5StickC Plus2",
        source="pcap-live",
    )
    stats_a = _run_live_capture(
        store_a,
        root,
        [
            MockPacket(beacon_frame("Oficina-Corp", 6, AP_OFFICE)),
            MockPacket(
                beacon_frame("Vecino-Open", 11, AP_NEIGHBOUR, rsn=False, privacy=False)
            ),
            MockPacket(probe_response_frame("Oficina-Corp", AP_OFFICE)),
        ],
        root / session_a.id / "artifacts" / "live-capture.pcap",
    )

    # Importacion de pcap por la UI (G3.1): el mismo pcap sintético de los tests
    # de importacion, subido a la sesion abierta a traves del endpoint real.
    app = create_app_for(store_a, tmp)
    client = auth_client(app)
    upload = client.post(
        f"/api/sessions/{session_a.id}/import/pcap",
        params={"filename": "oficina-norte.pcap"},
        content=_open_pcap(),
    )
    upload_status = upload.status_code
    upload_body = upload.json()

    close_a = cli.main(
        [
            "close",
            "--session",
            session_a.id,
            "--db",
            str(db),
            "--root",
            str(root),
            "--webhook",
            webhook_url,
            "--webhook-kind",
            "cef",
        ]
    )

    # Segunda pasada: la misma oficina, con la red corporativa ahora abierta
    # (cambio de seguridad) y una red nueva.
    session_b = create_session(
        store_a,
        "E2E oficina norte (segunda pasada)",
        root=root,
        cliente="Cliente E2E",
        operador="Sammi",
        lugar="Oficina",
        alcance="Oficina norte",
        dispositivo="ESP32 con Bruce",
        source="pcap-live",
    )
    stats_b = _run_live_capture(
        store_a,
        root,
        [
            MockPacket(beacon_frame("Oficina-Corp", 6, AP_OFFICE, rsn=False, privacy=False)),
            MockPacket(beacon_frame("Nueva-Red", 12, AP_NEW)),
        ],
        root / session_b.id / "artifacts" / "live-capture-2.pcap",
    )
    store_a.apply(
        ClientAssociated(
            timestamp=NOW,
            firmware="pcap_live",
            source="pcap-live",
            raw_line="cliente asociado a Oficina-Corp",
            client=Client(mac="ff:ee:dd:cc:bb:aa", bssid=AP_OFFICE),
        )
    )
    close_b = cli.main(
        ["close", "--session", session_b.id, "--db", str(db), "--root", str(root)]
    )
    store_a.close()

    return {
        "tmp": tmp,
        "root": root,
        "db": db,
        "session_a": session_a.id,
        "session_b": session_b.id,
        "webhook_url": webhook_url,
        "upload_status": upload_status,
        "upload_body": upload_body,
        "close_a": close_a,
        "close_b": close_b,
        "stats_a": stats_a,
        "stats_b": stats_b,
    }


def create_app_for(store: SQLiteStore, data_dir: Path) -> Any:
    """App web sobre el store de la pasada, con la raiz de sesiones habitual."""
    pytest.importorskip("fastapi")
    from m5wireless.web import create_app

    return create_app(store, session_token=TEST_TOKEN, data_dir=data_dir)


# ---------------------------------------------------------------------------
# 1. Captura en vivo + import de pcap por la UI
# ---------------------------------------------------------------------------


def test_live_capture_and_pcap_import_fill_the_session(pipeline: dict[str, Any]) -> None:
    """La fuente pcap-live y la subida por la UI alimentan el mismo store."""
    store = SQLiteStore(pipeline["db"])
    try:
        bssids = {network.bssid for network in store.get_networks()}
    finally:
        store.close()

    assert pipeline["upload_status"] == 200
    assert pipeline["stats_a"]["events"] == 3
    assert pipeline["stats_a"]["errors"] == 0
    assert {AP_OFFICE, AP_NEIGHBOUR, PCAP_AP} <= bssids

    body = pipeline["upload_body"]
    assert body["session_id"] == pipeline["session_a"]
    assert body["events"] >= 1
    assert body["networks"] >= 1


def test_imported_pcap_is_evidence_and_round_trips(pipeline: dict[str, Any]) -> None:
    """El pcap subido queda en `artifacts/`, hashado y es releible por PcapParser."""
    directory = pipeline["root"] / pipeline["session_a"]
    artifact = directory / "artifacts" / pipeline["upload_body"]["artifact"]
    assert artifact.is_file()

    hashes_path = directory / "hashes.json"
    recorded = json.loads(hashes_path.read_text(encoding="utf-8"))
    rutas = {entry["ruta"] for entry in recorded["artifacts"]}
    assert f"artifacts/{pipeline['upload_body']['artifact']}" in rutas

    # La captura en vivo (pcap acumulado) y la subida por la UI son pcap reales.
    live = directory / "artifacts" / "live-capture.pcap"
    assert live.is_file()
    events = PcapParser().parse(live.read_bytes(), source="pcap-live")
    assert events, "el pcap acumulado por la fuente en vivo no se puede relectar"


def test_closed_session_rejects_new_pcap_upload(pipeline: dict[str, Any]) -> None:
    """Una sesion cerrada no admite evidencia nueva (409), y el e2e lo verifica."""
    app = create_app_for(SQLiteStore(pipeline["db"]), pipeline["tmp"])
    client = auth_client(app)
    response = client.post(
        f"/api/sessions/{pipeline['session_a']}/import/pcap",
        params={"filename": "tarde.pcap"},
        content=_open_pcap(),
    )
    assert response.status_code == 409


# ---------------------------------------------------------------------------
# 2. Hallazgos e informe
# ---------------------------------------------------------------------------


def test_findings_are_generated_on_close(pipeline: dict[str, Any]) -> None:
    """El cierre evalua el catalogo: hay al menos un WIFI-OPEN por la red abierta."""
    store = SQLiteStore(pipeline["db"])
    try:
        findings = store.list_findings(session_id=pipeline["session_a"])
    finally:
        store.close()
    rules = {finding.rule_id for finding in findings}
    assert "WIFI-OPEN" in rules
    assert any(finding.severidad in {"alta", "media"} for finding in findings)


def test_report_md_html_and_evidence_are_written(pipeline: dict[str, Any]) -> None:
    """Cerrar la sesion deja informe md/html, evidencia y hashes verificables."""
    directory = pipeline["root"] / pipeline["session_a"]
    for name in ("report.md", "report.html", "evidence.json", "hashes.json"):
        assert (directory / name).is_file(), f"falta {name} en {directory}"

    check = verify_evidence(directory)
    assert check["ok"], f"integridad de la evidencia: {check}"
    assert check["comprobados"] >= 2

    evidence = json.loads((directory / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["schema"] == "m5wireless/evidence/1"
    bssids = {network["bssid"] for network in evidence["networks"]}
    assert AP_OFFICE in bssids


def test_second_session_detects_config_drift(pipeline: dict[str, Any]) -> None:
    """La segunda pasada compara con la anterior del mismo alcance (G2.2)."""
    store = SQLiteStore(pipeline["db"])
    try:
        rules = {
            finding.rule_id for finding in store.list_findings(session_id=pipeline["session_b"])
        }
    finally:
        store.close()
    assert "WIFI-CONFIG-DRIFT" in rules


# ---------------------------------------------------------------------------
# 3. Export JSON: API, CLI y MCP coinciden
# ---------------------------------------------------------------------------


def test_json_export_matches_between_api_cli_and_mcp(pipeline: dict[str, Any]) -> None:
    """El contrato JSON es el mismo salga por la API, por la CLI o por MCP."""
    session = pipeline["session_a"]
    out_file = pipeline["tmp"] / "findings.json"
    assert (
        cli.main(
            [
                "findings",
                "--session",
                session,
                "--fmt",
                "json",
                "--output",
                str(out_file),
                "--db",
                str(pipeline["db"]),
            ]
        )
        == 0
    )
    from_cli = json.loads(out_file.read_text(encoding="utf-8"))

    app = create_app_for(SQLiteStore(pipeline["db"]), pipeline["tmp"])
    client = auth_client(app)
    response = client.get(f"/api/sessions/{session}/findings.json")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    from_api = response.json()

    ids_cli = {finding["id"] for finding in from_cli}
    ids_api = {finding["id"] for finding in from_api}
    assert ids_cli == ids_api
    for finding in from_cli:
        assert set(finding) == set(FINDING_KEYS)

    from_mcp = _mcp_findings(pipeline, session)
    assert {finding["id"] for finding in from_mcp["findings"]} == ids_cli


# ---------------------------------------------------------------------------
# 4. Webhook CEF al listener local
# ---------------------------------------------------------------------------


def test_cef_webhook_reaches_the_local_siem(
    pipeline: dict[str, Any], cef_listener: Any
) -> None:
    """El cierre envia una linea CEF por hallazgo y el listener la parsea."""
    handler, _ = cef_listener
    assert pipeline["close_a"] == 0
    assert handler.received, "el webhook CEF no ha llegado al listener"
    body = handler.received[-1]
    assert handler.content_types[-1].startswith("text/plain")
    assert "/siem/cef" in handler.paths[-1]
    assert detect_kind(pipeline["webhook_url"]) == "cef"
    config = resolve_webhook_config(url=pipeline["webhook_url"])
    assert config is not None and config.kind == "cef"

    store = SQLiteStore(pipeline["db"])
    try:
        findings = store.list_findings(session_id=pipeline["session_a"])
    finally:
        store.close()

    lines = [line for line in body.splitlines() if line.strip()]
    assert len(lines) == len(findings)
    parsed = [parse_cef(line) for line in lines]
    assert {event["signatureId"] for event in parsed} == {finding.rule_id for finding in findings}
    for event, line in zip(parsed, lines):
        assert event["severity"] == CEF_SEVERITY[line_severity(line)]
        assert event["deviceVendor"] == "Spectra"
        assert event["deviceProduct"] == "wifi-assessment"
        assert event["extension"]["event"] == "session.closed"


def line_severity(line: str) -> str:
    """Extraer la etiqueta de severidad de la extension CEF."""
    for token in line.split():
        if token.startswith("severity_label="):
            return token[len("severity_label=") :]
    raise AssertionError("la linea CEF no trae severity_label")


def test_cef_order_is_by_severity(pipeline: dict[str, Any], cef_listener: Any) -> None:
    """Las lineas llegan ordenadas de mayor a menor severidad CEF."""
    handler, _ = cef_listener
    body = handler.received[-1]
    severities = [parse_cef(line)["severity"] for line in body.splitlines() if line.strip()]
    assert severities == sorted(severities, reverse=True)


# ---------------------------------------------------------------------------
# 5. Diff de dos sesiones: CLI y API
# ---------------------------------------------------------------------------


def test_diff_two_sessions_through_cli_json(pipeline: dict[str, Any]) -> None:
    """El diff real entre dos cierres: red nueva, desaparecida, seguridad y clientes."""
    diff_file = pipeline["tmp"] / "diff.json"
    code = cli.main(
        [
            "diff",
            "--session-a",
            pipeline["session_a"],
            "--session-b",
            pipeline["session_b"],
            "--root",
            str(pipeline["root"]),
            "--fmt",
            "json",
            "--output",
            str(diff_file),
        ]
    )
    assert code == 0
    diff = json.loads(diff_file.read_text(encoding="utf-8"))

    new_bssids = {network["bssid"] for network in diff["new_networks"]}
    assert AP_NEW in new_bssids
    # El store acumula las redes vistas: nada desaparece entre dos pasadas del
    # mismo sitio, y el diff no debe inventar desapariciones.
    assert not diff["removed_networks"]
    assert AP_NEIGHBOUR in {network["bssid"] for network in diff["unchanged"]}

    security = {
        change["bssid"]: (change["before"], change["after"]) for change in diff["security_changes"]
    }
    assert security.get(AP_OFFICE) == ("wpa2", "open")

    clients = {change["bssid"]: change["delta"] for change in diff["client_changes"]}
    assert clients.get(AP_OFFICE) == 1
    assert diff["same_scope"] is True
    assert diff["total_changes"] > 0


def test_diff_two_sessions_through_api(pipeline: dict[str, Any]) -> None:
    """El endpoint /api/sessions/diff devuelve exactamente el mismo diff."""
    app = create_app_for(SQLiteStore(pipeline["db"]), pipeline["tmp"])
    client = auth_client(app)
    response = client.get(
        "/api/sessions/diff",
        params={"session_a": pipeline["session_a"], "session_b": pipeline["session_b"]},
    )
    assert response.status_code == 200
    payload = response.json()
    assert pipeline["session_a"] in payload["command"]
    assert any(change["bssid"] == AP_OFFICE for change in payload["security_changes"])
    assert any(network["bssid"] == AP_NEW for network in payload["new_networks"])


def test_diff_markdown_and_html_are_readable(pipeline: dict[str, Any]) -> None:
    """El diff también se entrega en Markdown y HTML con las tablas del diff."""
    from m5wireless.comparison import compare_sessions, diff_to_markdown
    from m5wireless.report.diff_html import diff_to_html

    diff = compare_sessions(pipeline["root"], pipeline["session_a"], pipeline["session_b"])
    markdown = diff_to_markdown(diff)
    html = diff_to_html(diff)
    assert AP_OFFICE in markdown
    assert AP_OFFICE in html
    assert "<table" in html


# ---------------------------------------------------------------------------
# 6. MCP stdio sobre la base de datos del e2e
# ---------------------------------------------------------------------------


def _mcp_stdio(pipeline: dict[str, Any], messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Hablar con el servidor MCP real (subprocess) y devolver las respuestas."""
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "m5wireless.mcp.server",
            "--db",
            str(pipeline["db"]),
            "--root",
            str(pipeline["root"]),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        cwd=str(REPO),
    )
    responses: list[dict[str, Any]] = []
    try:
        for message in messages:
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
            # Las notificaciones no tienen respuesta: leer aqui bloquearia.
            if str(message.get("method", "")).startswith("notifications/"):
                continue
            line = proc.stdout.readline()
            if not line:
                raise RuntimeError(f"el servidor MCP no respondio a {message['method']}")
            responses.append(json.loads(line))
    finally:
        proc.stdin.close()
        proc.wait(timeout=15)
    assert proc.returncode == 0
    return responses


def _mcp_findings(pipeline: dict[str, Any], session_id: str) -> dict[str, Any]:
    responses = _mcp_stdio(
        pipeline,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "spectra_findings", "arguments": {"session_id": session_id}},
            },
        ],
    )
    return responses[-1]["result"]["structuredContent"]


def test_mcp_stdio_over_the_pipeline_database(pipeline: dict[str, Any]) -> None:
    """El MCP expone las sesiones, los hallazgos y el informe de la pipeline e2e."""
    responses = _mcp_stdio(
        pipeline,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "prompts/list"},
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "prompts/get",
                "params": {
                    "name": "spectra_triage",
                    "arguments": {"session_id": pipeline["session_a"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "spectra_sessions", "arguments": {"estado": "cerrada"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "spectra_report",
                    "arguments": {"session_id": pipeline["session_a"]},
                },
            },
        ],
    )
    init = responses[0]["result"]
    assert init["serverInfo"]["name"] == "spectra-mcp"
    assert responses[1]["result"] == {}, "ping debe responder con un resultado vacio"
    assert {tool["name"] for tool in responses[2]["result"]["tools"]} == {
        "spectra_sessions",
        "spectra_findings",
        "spectra_report",
        "spectra_close_session",
    }
    assert responses[3]["result"]["prompts"][0]["name"] == "spectra_triage"
    assert "spectra_findings" in responses[4]["result"]["messages"][0]["content"]["text"]
    assert responses[5]["result"]["structuredContent"]["total"] >= 2, "el e2e deja dos sesiones"
    report = responses[6]["result"]["structuredContent"]["reports"]
    assert Path(report["md"]).is_file()
    assert Path(report["html"]).is_file()


def test_mcp_bad_json_is_a_protocol_error_not_a_crash(pipeline: dict[str, Any]) -> None:
    """El bucle stdio responde -32700 a una linea que no es JSON."""
    tools = SpectraTools(SQLiteStore(pipeline["db"]), pipeline["root"])

    class In:
        def __iter__(self) -> Any:
            return iter([b"no es json\n", b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n', b"[1,2]\n"])

    out = io.BytesIO()
    assert mcp_server.run_stdio(tools, In(), out) == 0
    responses = [json.loads(line) for line in out.getvalue().decode("utf-8").splitlines()]
    assert responses[0]["error"]["code"] == -32700
    assert responses[1]["result"] == {}
    assert responses[2]["error"]["code"] == -32600


def test_mcp_main_runs_in_process_with_manual_stdio(pipeline: dict[str, Any], monkeypatch) -> None:
    """`main()` resuelve el store, elige la via manual y responde por stdio."""
    payload = (
        b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'
        b'{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
        b'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":'
        b'{"name":"spectra_sessions","arguments":{"estado":"cerrada"}}}\n'
    )
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8"))
    stdout = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(stdout, encoding="utf-8"))

    assert mcp_server.main(
        ["--db", str(pipeline["db"]), "--root", str(pipeline["root"]), "--manual"]
    ) == 0
    responses = [json.loads(line) for line in stdout.getvalue().decode("utf-8").splitlines()]
    assert responses[0]["result"]["serverInfo"]["name"] == "spectra-mcp"
    assert len(responses[1]["result"]["tools"]) == 4
    assert responses[2]["result"]["structuredContent"]["total"] >= 1


def test_mcp_make_store_accepts_memory_and_sqlite(pipeline: dict[str, Any]) -> None:
    """La fabrica de stores del MCP cubre memoria, entorno y SQLite."""
    from m5wireless.store import MemoryStore

    assert isinstance(mcp_server.make_store(":memory:"), MemoryStore)
    assert isinstance(mcp_server.make_store(str(pipeline["db"])), SQLiteStore)
    assert isinstance(mcp_server.make_store(None), SQLiteStore)


def test_mcp_sdk_wiring_registers_tools_and_prompt(monkeypatch, pipeline: dict[str, Any]) -> None:
    """Si el SDK `mcp` esta disponible, la via FastMCP registra las cuatro herramientas.

    El SDK no es dependencia del proyecto, asi que se inyecta un FastMCP de
    prueba: lo que se comprueba es el cableado (herramientas, prompt y `run()`),
    no el SDK de terceros.
    """
    registered_tools: list[str] = []
    registered_prompts: list[str] = []

    class StubFastMCP:
        def __init__(self, name: str) -> None:
            self.name = name

        def add_tool(self, func: Any, description: str | None = None) -> None:
            registered_tools.append(func.__name__)

        def add_prompt(self, name: str, description: str, handler: Any) -> None:
            registered_prompts.append(name)

        def run(self) -> None:
            pass

    stub = types.ModuleType("mcp.server.fastmcp")
    stub.FastMCP = StubFastMCP
    original = importlib.import_module

    def fake_import_module(name: str) -> Any:
        if name == "mcp.server.fastmcp":
            return stub
        return original(name)

    monkeypatch.setattr(importlib, "import_module", fake_import_module)
    assert mcp_server.main(["--db", str(pipeline["db"]), "--root", str(pipeline["root"])]) == 0
    assert sorted(registered_tools) == [
        "spectra_close_session",
        "spectra_findings",
        "spectra_report",
        "spectra_sessions",
    ]
    assert registered_prompts == ["spectra_triage"]
