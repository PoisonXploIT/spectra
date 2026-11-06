"""Tests de los webhooks de evaluacion (Paso 6).

No se toca la red: el `httpx.Client` se sustituye por un stub que registra los
envios. Las pruebas de seguridad (esquema, loopback, allowlist) son las que
importan.
"""

from __future__ import annotations

from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import Any

import httpx
import pytest

from m5wireless.exporter.cefformatter import (
    CEF_SEVERITY,
    build_cef_events,
    escape_cef,
    finding_to_cef,
    parse_cef,
    severity_to_cef,
)
from m5wireless.exporter.webhook import (
    WebhookConfig,
    WebhookConfigError,
    WebhookNotifier,
    build_discord_payload,
    build_generic_payload,
    detect_kind,
    finding_payload,
    resolve_webhook_config,
    validate_url,
)
from m5wireless.models import Active, Finding, Session
from m5wireless.report.findings_csv import CSV_COLUMNS, findings_csv

T0 = datetime(2026, 10, 24, 9, 0, 0, tzinfo=UTC)
# Identificador sintetico del fixture: no depende del dia de ejecucion.
DEMO_SESSION = "20261024-demo"


class StubClient:
    """Cliente HTTP falso que guarda lo enviado."""

    def __init__(self, status: int = 200, text: str = "ok") -> None:
        self.status = status
        self.text = text
        self.calls: list[dict[str, Any]] = []

    def post(
        self,
        url: str,
        json: dict[str, Any] | None = None,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        self.calls.append(
            {"url": url, "json": json, "content": content, "headers": headers or {}}
        )

        class Response:
            def __init__(self, status: int, text: str) -> None:
                self.status_code = status
                self.text = text

        return Response(self.status, self.text)

    def close(self) -> None:
        pass


def _session() -> Session:
    return Session(
        id=DEMO_SESSION,
        nombre="Auditoria WiFi",
        cliente="Acme",
        operador="Sammi",
        inicio=T0,
        fin=T0,
        estado="cerrada",
    )


def _finding(rule_id: str, severidad: str, bssid: str) -> Finding:
    return Finding(
        id=f"{rule_id}-abc",
        session_id=DEMO_SESSION,
        rule_id=rule_id,
        rule_version=1,
        severidad=severidad,
        titulo=f"Hallazgo {rule_id}",
        activo=Active(bssid=bssid, ssid="Oficina-A"),
        evidencia={"canal": 6, "rssi": -60},
        recomendacion="Activar WPA3",
        estado="abierto",
        creado=T0,
    )


# ---- seguridad de la URL ----


def test_http_webhook_only_loopback() -> None:
    validate_url("http://127.0.0.1:8080/hook")
    validate_url("http://localhost:8080/hook")
    with pytest.raises(WebhookConfigError):
        validate_url("http://evil.example.com/hook")


def test_https_webhook_needs_allowlist_when_declared() -> None:
    validate_url("https://hooks.example.com/x")
    validate_url("https://discord.com/api/webhooks/1/2", allowed_hosts=frozenset({"discord.com"}))
    with pytest.raises(WebhookConfigError):
        validate_url("https://evil.example.com/x", allowed_hosts=frozenset({"discord.com"}))


def test_empty_url_rejected() -> None:
    with pytest.raises(WebhookConfigError):
        validate_url("")
    with pytest.raises(WebhookConfigError):
        validate_url("ftp://host/hook")


def test_detect_kind_discord() -> None:
    assert detect_kind("https://discord.com/api/webhooks/123/abc") == "discord"
    assert detect_kind("https://hooks.slack.com/services/x") == "generic"


def test_resolve_config_from_env(monkeypatch) -> None:
    monkeypatch.setenv("M5W_WEBHOOK_URL", "http://127.0.0.1:9000/hook")
    config = resolve_webhook_config()
    assert config is not None
    assert config.kind == "generic"
    # M5W_WEBHOOK_URL tiene prioridad; sin ella se usa el webhook de Discord.
    monkeypatch.delenv("M5W_WEBHOOK_URL")
    monkeypatch.setenv("M5W_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1/2")
    discord = resolve_webhook_config()
    assert discord is not None and discord.kind == "discord"
    monkeypatch.delenv("M5W_DISCORD_WEBHOOK")
    assert resolve_webhook_config() is None


def test_resolve_config_prefers_explicit_url(monkeypatch) -> None:
    monkeypatch.setenv("M5W_DISCORD_WEBHOOK", "https://discord.com/api/webhooks/1/2")
    config = resolve_webhook_config(url="http://127.0.0.1:9000/hook")
    assert config is not None and config.url == "http://127.0.0.1:9000/hook"


# ---- payloads ----


def test_generic_payload_has_counts() -> None:
    findings = [
        _finding("WIFI-OPEN", "alta", "aa:bb:cc:dd:ee:01"),
        _finding("WIFI-TRANSIENT", "info", "11:22:33:44:55:01"),
    ]
    payload = build_generic_payload("session.closed", _session(), findings, catalog_version=1)
    assert payload["event"] == "session.closed"
    assert payload["session"]["id"] == DEMO_SESSION
    assert payload["counts"]["total"] == 2
    assert payload["counts"]["alta"] == 1
    assert payload["findings"][0]["rule_id"] == "WIFI-OPEN"
    assert payload["findings"][0]["activo"] == {"bssid": "aa:bb:cc:dd:ee:01", "ssid": "Oficina-A"}


def test_discord_payload_orders_by_severity_and_caps_embeds() -> None:
    findings = [_finding(f"WIFI-{i}", "info", f"aa:bb:cc:dd:ee:{i:02d}") for i in range(30)]
    findings.insert(0, _finding("WIFI-OPEN", "alta", "aa:bb:cc:dd:ee:99"))
    payload = build_discord_payload("session.closed", _session(), findings)
    assert len(payload["embeds"]) == 25
    assert payload["embeds"][0]["color"] == 0xE5534B
    assert len(payload["content"]) <= 2000
    assert all(len(embed["description"]) <= 4000 for embed in payload["embeds"])
    assert all(
        len(field["value"]) <= 1000 for embed in payload["embeds"] for field in embed["fields"]
    )


def test_finding_payload_is_serializable() -> None:
    import json

    json.dumps(
        finding_payload(_finding("WIFI-OPEN", "alta", "aa:bb:cc:dd:ee:01")), ensure_ascii=False
    )


# ---- envio ----


def test_notifier_sends_and_records_result() -> None:
    client = StubClient(status=200)
    notifier = WebhookNotifier(
        WebhookConfig(url="https://discord.com/api/webhooks/1/2", kind="discord"), client=client
    )
    result = notifier.notify_session_closed(
        _session(), [_finding("WIFI-OPEN", "alta", "aa:bb:cc:dd:ee:01")]
    )
    assert result["ok"] is True
    assert len(client.calls) == 1
    assert client.calls[0]["url"].startswith("https://discord.com")
    assert notifier.sent[0]["event"] == "session.closed"


def test_notifier_respects_event_filter() -> None:
    client = StubClient()
    config = WebhookConfig(url="https://hooks.example.com/x", events=("finding.created",))
    notifier = WebhookNotifier(config, client=client)
    result = notifier.send("session.closed", _session(), [])
    assert result["ok"] is False
    assert client.calls == []


def test_notifier_reports_failure_without_raising() -> None:
    class FailingClient:
        def post(self, url: str, **kwargs: Any) -> Any:
            raise httpx.HTTPError("conexión rechazada")

        def close(self) -> None:
            pass

    notifier = WebhookNotifier(
        WebhookConfig(url="https://hooks.example.com/x", retries=0), client=FailingClient()
    )
    result = notifier.notify_session_closed(_session(), [])
    assert result["ok"] is False
    assert "conexión rechazada" in result["detail"]


# ---- CSV de hallazgos ----


def test_findings_csv_columns_and_rows() -> None:
    csv_text = findings_csv([_finding("WIFI-OPEN", "alta", "aa:bb:cc:dd:ee:01")])
    lines = csv_text.splitlines()
    assert lines[0] == ",".join(CSV_COLUMNS)
    assert len(lines) == 2
    assert "WIFI-OPEN" in lines[1]
    assert '""canal"":6' in lines[1]  # la evidencia JSON va entre comillas escapadas


def test_findings_csv_escapes_commas_in_evidence() -> None:
    finding = Finding(
        id="WIFI-OPEN-x",
        session_id="s",
        rule_id="WIFI-OPEN",
        rule_version=1,
        severidad="alta",
        titulo="Red abierta, SSID con coma",
        activo=Active(bssid="aa:bb:cc:dd:ee:01"),
        evidencia={"nota": "uno, dos", "canal": 6},
        recomendacion="Segmentar",
        estado="abierto",
        creado=T0,
    )
    row = findings_csv([finding]).splitlines()[1]
    assert '"uno, dos"' in row


# ---- CEF (G1.2) ----


def test_severity_maps_to_cef_scale_0_10() -> None:
    assert severity_to_cef("info") == 1
    assert severity_to_cef("baja") == 4
    assert severity_to_cef("media") == 6
    assert severity_to_cef("alta") == 8
    assert severity_to_cef("critica") == 10
    assert severity_to_cef("desconocida") == 0
    assert all(0 <= value <= 10 for value in CEF_SEVERITY.values())


def test_cef_line_has_required_header_fields() -> None:
    line = finding_to_cef(
        _finding("WIFI-OPEN", "alta", "aa:bb:cc:dd:ee:01"),
        _session(),
        event="session.closed",
        version="4.0.0",
    )
    parsed = parse_cef(line)
    assert parsed["deviceVendor"] == "Spectra"
    assert parsed["deviceProduct"] == "wifi-assessment"
    assert parsed["deviceVersion"] == "4.0.0"
    assert parsed["signatureId"] == "WIFI-OPEN"
    assert parsed["name"] == "Hallazgo WIFI-OPEN"
    assert parsed["severity"] == 8
    assert parsed["deviceExternalId"] == "aa:bb:cc:dd:ee:01"
    assert parsed["extension"]["message"] == "Activar WPA3"
    assert parsed["extension"]["ssid"] == "Oficina-A"
    assert parsed["extension"]["evidence"] == '{"canal": 6, "rssi": -60}'


def test_cef_escapes_and_round_trips_values_with_spaces_and_equals() -> None:
    finding = Finding(
        id="WIFI-OPEN-x",
        session_id=DEMO_SESSION,
        rule_id="WIFI-OPEN",
        rule_version=1,
        severidad="media",
        titulo="Red abierta | SSID con barra",
        activo=Active(bssid="aa:bb:cc:dd:ee:01", ssid="Oficina, piso 2"),
        evidencia={"nota": "uno, dos"},
        recomendacion="Activar WPA3 = on (canal 6)",
        estado="abierto",
        creado=T0,
    )
    line = finding_to_cef(finding, _session(), version="4.0.0")
    assert "|" not in line.split("|", 7)[5]  # el titulo no rompe el encabezado
    parsed = parse_cef(line)
    assert parsed["name"] == "Red abierta SSID con barra"
    assert parsed["severity"] == 6
    assert parsed["extension"]["message"] == "Activar WPA3 = on (canal 6)"
    assert parsed["extension"]["ssid"] == "Oficina, piso 2"
    assert parsed["extension"]["evidence"] == escape_cef('{"nota": "uno, dos"}')


def test_cef_events_ordered_by_severity_and_one_per_finding() -> None:
    findings = [
        _finding("WIFI-TRANSIENT", "info", "11:22:33:44:55:01"),
        _finding("WIFI-OPEN", "alta", "aa:bb:cc:dd:ee:01"),
        _finding("WIFI-WPS", "media", "aa:bb:cc:dd:ee:02"),
    ]
    events = build_cef_events("session.closed", _session(), findings, catalog_version=1)
    assert len(events) == 3
    severities = [parse_cef(event)["severity"] for event in events]
    assert severities == [8, 6, 1]
    # Sin BSSID, el deviceExternalId cae a la sesion.
    no_bssid = Finding(
        id="CLIENT-x",
        session_id=DEMO_SESSION,
        rule_id="CLIENT-OPEN",
        rule_version=1,
        severidad="baja",
        titulo="Cliente sin WPA3",
        activo=Active(client_mac="11:22:33:44:55:66"),
        evidencia={},
        recomendacion="",
        estado="abierto",
        creado=T0,
    )
    line = finding_to_cef(no_bssid, _session())
    parsed = parse_cef(line)
    assert parsed["deviceExternalId"] == DEMO_SESSION
    assert parsed["severity"] == 4
    assert "message" not in parsed["extension"]


def test_cef_notifier_posts_plain_text_to_loopback_listener() -> None:
    received: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            received.append(self.rfile.read(length).decode("utf-8"))
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        notifier = WebhookNotifier(
            WebhookConfig(url=f"http://127.0.0.1:{port}/siem/cef", kind="cef", retries=0),
        )
        try:
            result = notifier.notify_session_closed(
                _session(),
                [
                    _finding("WIFI-OPEN", "alta", "aa:bb:cc:dd:ee:01"),
                    _finding("WIFI-TRANSIENT", "info", "11:22:33:44:55:01"),
                ],
            )
        finally:
            notifier.close()
        server.shutdown()
        thread.join(timeout=5)
    finally:
        server.server_close()
    assert result["ok"] is True and result["status"] == 200
    assert len(received) == 1
    lines = [line for line in received[0].splitlines() if line.strip()]
    assert len(lines) == 2
    parsed = [parse_cef(line) for line in lines]
    assert [event["severity"] for event in parsed] == [8, 1]
    assert parsed[0]["deviceVendor"] == "Spectra"
    assert parsed[0]["deviceProduct"] == "wifi-assessment"
    assert parsed[0]["signatureId"] == "WIFI-OPEN"
    assert parsed[0]["deviceExternalId"] == "aa:bb:cc:dd:ee:01"
    assert parsed[0]["extension"]["message"] == "Activar WPA3"
    assert all(event["deviceVersion"] for event in parsed)


def test_detect_kind_recognizes_cef() -> None:
    assert detect_kind("http://127.0.0.1:8080/siem/cef") == "cef"
    assert detect_kind("https://siem.example.com/ingest?kind=cef") == "cef"
    assert detect_kind("https://siem.example.com/ingest?format=cef") == "cef"
    assert detect_kind("http://127.0.0.1:8080/ingest") == "generic"


def test_cef_kind_accepted_by_cli() -> None:
    from m5wireless.cli import build_parser

    args = build_parser().parse_args(
        ["demo", "--webhook", "http://127.0.0.1:8080/cef", "--webhook-kind", "cef"]
    )
    assert args.webhook_kind == "cef"
    with pytest.raises(SystemExit):
        build_parser().parse_args(["close", "--session", "x", "--webhook-kind", "cef2"])


def test_cef_resolver_keeps_explicit_kind_over_detection() -> None:
    config = resolve_webhook_config(
        url="http://127.0.0.1:8080/ingest", kind="cef"
    )
    assert config is not None and config.kind == "cef"
    auto = resolve_webhook_config(url="http://127.0.0.1:8080/cef")
    assert auto is not None and auto.kind == "cef"
