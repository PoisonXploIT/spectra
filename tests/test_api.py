"""Tests de la API REST con TestClient + MemoryStore (Fase 3)."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from web_auth import LOCAL_BASE_URL, TEST_TOKEN, auth_client

from m5wireless.parser.registry import get_parser
from m5wireless.source.file_source import FileSource
from m5wireless.store import MemoryStore
from m5wireless.web import create_app
from m5wireless.web.api import get_store
from m5wireless.worker.collector import Collector

# Mismo instante de referencia que tests/conftest.py (determinista).
NOW = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)


def _ts(value: str) -> datetime:
    """Parsea un timestamp de la respuesta (pydantic emite UTC con sufijo Z)."""
    return datetime.fromisoformat(value)  # Python >=3.11 entiende el sufijo Z.


@pytest.fixture
def client(seeded_store: MemoryStore) -> TestClient:
    """App con el store inyectado por dependencia (override, sin estado global)."""
    app = create_app(seeded_store, session_token=TEST_TOKEN)
    app.dependency_overrides[get_store] = lambda: seeded_store
    with auth_client(app) as test_client:
        yield test_client


# ---- status ----


def test_status_without_collector(client: TestClient) -> None:
    res = client.get("/api/status")
    assert res.status_code == 200
    body = res.json()
    assert body == {
        "source": None,
        "state": None,
        "port": None,
        "baudrate": None,
        "path": None,
        "display": None,
        "firmware": None,
    }


def test_status_with_file_collector(seeded_store: MemoryStore, marauder_log_path) -> None:
    source = FileSource(marauder_log_path)
    collector = Collector(source, get_parser("marauder"), seeded_store, source_type="file")
    app = create_app(seeded_store, collector=collector, session_token=TEST_TOKEN)
    with auth_client(app) as test_client:
        res = test_client.get("/api/status")
    assert res.status_code == 200
    body = res.json()
    assert body["source"] == "file"
    assert body["state"] in ("esperando", "reproduciendo")
    # P0.3: la API no filtra la ruta absoluta del operador, solo el nombre.
    assert body["path"] == marauder_log_path.name
    assert body["display"] == f"file:{marauder_log_path.name}"
    assert body["firmware"] == "marauder"
    assert "\\" not in json.dumps(body) and "C:\\" not in json.dumps(body)


def test_status_no_filtra_la_ruta_absoluta_del_log(
    seeded_store: MemoryStore, tmp_path: Path
) -> None:
    """Aunque el operador pase una ruta absoluta, la respuesta va sin ruta.

    Es el caso de la demo: `--source file --log-path data/demo_scan.log`.
    """
    log = tmp_path / "demo_scan.log"
    log.write_text("2026-10-24T10:00:00Z,AP,Test,aa:bb:cc:dd:ee:ff,-50\n", encoding="utf-8")
    collector = Collector(FileSource(log), get_parser("auto"), seeded_store, source_type="file")
    app = create_app(seeded_store, collector=collector, session_token=TEST_TOKEN)
    with auth_client(app) as test_client:
        body = test_client.get("/api/status").json()
    text = json.dumps(body)
    assert body["display"] == "file:demo_scan.log"
    assert str(log) not in text and str(tmp_path) not in text


# ---- / ----


def test_root(client: TestClient) -> None:
    # Fase 4: `/` sirve el dashboard HTML (antes era un JSON placeholder).
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert 'id="networks-table"' in res.text
    assert 'id="conn-status"' in res.text


def test_network_page(client: TestClient) -> None:
    # Vista de detalle: misma pagina para cualquier bssid (el JS lo lee del
    # query string y consulta /api/networks/{bssid}).
    res = client.get("/network", params={"bssid": "aa:bb:cc:dd:ee:01"})
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    assert 'id="history-body"' in res.text
    assert 'id="rssi-chart"' in res.text
    assert 'src="/static/js/network.js"' in res.text


# ---- health ----


def test_health(client: TestClient) -> None:
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["store"] == "MemoryStore"
    assert body["source"] is None
    assert body["collector"] is None
    assert body["networks"] == 3
    assert body["clients"] == 2


# ---- networks ----


def test_list_networks(client: TestClient) -> None:
    res = client.get("/api/networks")
    assert res.status_code == 200
    body = res.json()
    bssids = {n["bssid"] for n in body["networks"]}
    assert bssids == {"aa:bb:cc:dd:ee:01", "11:22:33:44:55:66", "de:ad:be:ef:00:99"}

    aa = next(n for n in body["networks"] if n["bssid"] == "aa:bb:cc:dd:ee:01")
    assert aa["rssi"] == -70  # ultimo valor, no el primero.
    assert aa["n_clients"] == 1
    assert aa["client_macs"] == ["ff:ee:dd:cc:bb:aa"]
    assert _ts(aa["first_seen"]) == NOW - timedelta(hours=2)
    assert _ts(aa["last_seen"]) == NOW


def test_list_networks_filters(client: TestClient) -> None:
    # min_rssi excluye a 11..66 (-80).
    res = client.get("/api/networks", params={"min_rssi": -75})
    assert {n["bssid"] for n in res.json()["networks"]} == {
        "aa:bb:cc:dd:ee:01",
        "de:ad:be:ef:00:99",
    }

    # channel exacto.
    res = client.get("/api/networks", params={"channel": 6})
    assert [n["bssid"] for n in res.json()["networks"]] == ["aa:bb:cc:dd:ee:01"]

    # ssid exacto.
    res = client.get("/api/networks", params={"ssid": "CafeWiFi"})
    assert [n["bssid"] for n in res.json()["networks"]] == ["de:ad:be:ef:00:99"]

    # since sobre last_seen: 11..66 (last_seen = NOW-1h) queda fuera.
    since = (NOW - timedelta(minutes=30)).isoformat()
    res = client.get("/api/networks", params={"since": since})
    assert {n["bssid"] for n in res.json()["networks"]} == {
        "aa:bb:cc:dd:ee:01",
        "de:ad:be:ef:00:99",
    }

    # firmware: solo redes observadas por ese firmware en el historico.
    res = client.get("/api/networks", params={"firmware": "evil_m5project"})
    assert [n["bssid"] for n in res.json()["networks"]] == ["de:ad:be:ef:00:99"]


def test_get_network_detail(client: TestClient) -> None:
    res = client.get("/api/networks/aa:bb:cc:dd:ee:01")
    assert res.status_code == 200
    body = res.json()
    assert body["bssid"] == "aa:bb:cc:dd:ee:01"
    assert body["ssid"] == "Movistar_1A2B"
    assert body["channel"] == 6
    assert body["rssi"] == -70
    assert body["n_clients"] == 1
    assert [c["mac"] for c in body["clients"]] == ["ff:ee:dd:cc:bb:aa"]
    # Historico: 2 lineas de red + 1 linea de cliente asociado.
    assert len(body["history"]) == 3
    event_types = {h["event_type"] for h in body["history"]}
    assert event_types == {"network_seen", "client_associated"}


def test_get_network_normalizes_bssid(client: TestClient) -> None:
    res = client.get("/api/networks/AA-BB-CC-DD-EE-01")
    assert res.status_code == 200
    assert res.json()["bssid"] == "aa:bb:cc:dd:ee:01"


def test_get_network_unknown_404(client: TestClient) -> None:
    res = client.get("/api/networks/de:ad:be:ef:ca:fe")
    assert res.status_code == 404


def test_get_network_invalid_bssid_422(client: TestClient) -> None:
    res = client.get("/api/networks/no-una-bssid")
    assert res.status_code == 422


# ---- clients ----


def test_list_clients(client: TestClient) -> None:
    res = client.get("/api/clients")
    assert res.status_code == 200
    body = res.json()
    assert {c["mac"] for c in body} == {"ff:ee:dd:cc:bb:aa", "00:11:22:33:44:55"}

    # Filtro por red.
    res = client.get("/api/clients", params={"bssid": "de:ad:be:ef:00:99"})
    assert [c["mac"] for c in res.json()] == ["00:11:22:33:44:55"]


def test_get_client_detail(client: TestClient) -> None:
    res = client.get("/api/clients/ff:ee:dd:cc:bb:aa")
    assert res.status_code == 200
    body = res.json()
    assert body["mac"] == "ff:ee:dd:cc:bb:aa"
    assert body["bssid"] == "aa:bb:cc:dd:ee:01"
    assert _ts(body["first_seen"]) == NOW - timedelta(hours=2)
    assert _ts(body["last_seen"]) == NOW - timedelta(hours=2)


def test_get_client_unknown_404(client: TestClient) -> None:
    res = client.get("/api/clients/de:ad:be:ef:ca:fe")
    assert res.status_code == 404


def test_get_client_invalid_mac_422(client: TestClient) -> None:
    res = client.get("/api/clients/no-una-mac")
    assert res.status_code == 422


# ---- export ----


def _csv_rows(text: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(text)))


def test_export_csv(client: TestClient) -> None:
    res = client.get("/api/export/csv")
    assert res.status_code == 200
    assert res.headers["content-type"].startswith("text/csv")
    rows = _csv_rows(res.text)
    header, *data = rows
    assert header == [
        "timestamp",
        "firmware",
        "source",
        "event_type",
        "bssid",
        "rssi",
        "client_mac",
        "raw_line",
    ]
    # 6 observaciones en la semilla.
    assert len(data) == 6
    event_types = {row[3] for row in data}
    assert event_types == {"network_seen", "client_associated"}


def test_export_csv_since_filter(client: TestClient) -> None:
    since = (NOW - timedelta(minutes=30)).isoformat()
    res = client.get("/api/export/csv", params={"since": since})
    rows = _csv_rows(res.text)
    # Solo observaciones con timestamp >= NOW-30m: 2 lineas de red + 1 cliente.
    assert len(rows) == 4


def test_export_json(client: TestClient) -> None:
    res = client.get("/api/export/json")
    assert res.status_code == 200
    body = res.json()
    assert isinstance(body, list)
    assert len(body) == 6
    first = body[0]
    assert _ts(first["timestamp"]) == NOW - timedelta(hours=2)
    assert first["firmware"] == "marauder"
    assert first["event_type"] == "network_seen"


# ---- stats ----


def test_channel_distribution(client: TestClient) -> None:
    res = client.get("/api/stats/channels")
    assert res.status_code == 200
    # Claves de objeto JSON son strings.
    assert res.json() == {"channels": {"1": 1, "6": 1, "11": 1}}


# ---- consola serial interactiva (T-F6-01, S2.2) ----


class _FakeSerialSource:
    """Fuente serial falsa que registra lo que se escribe (CRLF incluido)."""

    def __init__(self, fail: bool = False) -> None:
        self.written: list[bytes] = []
        self._fail = fail

    def send_line(self, text: str) -> None:
        if self._fail:
            raise RuntimeError("no hay conexion serial")
        self.written.append(text.encode("utf-8") + b"\r\n")

    def status(self) -> dict[str, object]:
        return {"state": "conectado", "port": "COM9", "baudrate": 115200}


def _serial_client(fail: bool = False) -> tuple[TestClient, _FakeSerialSource]:
    source = _FakeSerialSource(fail=fail)
    app = create_app(MemoryStore(), session_token=TEST_TOKEN)
    app.state.collector = Collector(source, get_parser("auto"), MemoryStore(), source_type="serial")
    return auth_client(app), source


def test_serial_send_echoes_command_with_crlf() -> None:
    """200 con fuente serial: el eco coincide con el comando y se escribe CRLF."""
    client, source = _serial_client()
    res = client.post("/api/serial/send", json={"text": "scanap"})
    assert res.status_code == 200
    assert res.json() == {"ok": True, "echo": "scanap"}
    assert source.written == [b"scanap\r\n"]


def test_serial_send_409_with_file_source(client: TestClient) -> None:
    """El collector del fixture usa fuente `file`: la consola no esta disponible."""
    res = client.post("/api/serial/send", json={"text": "scanap"})
    assert res.status_code == 409
    assert "fuente serial" in res.json()["detail"]


def test_serial_send_503_when_port_is_down() -> None:
    """Fuente serial declarada pero sin conexion: 503, no 409."""
    client, _source = _serial_client(fail=True)
    res = client.post("/api/serial/send", json={"text": "scanap"})
    assert res.status_code == 503
    assert "no esta conectada" in res.json()["detail"]


def test_serial_send_400_when_command_sanitizes_to_empty() -> None:
    """Un comando de solo caracteres de control queda vacio tras el saneado."""
    client, source = _serial_client()
    res = client.post("/api/serial/send", json={"text": "\x00\x01\x02"})
    assert res.status_code == 400
    assert source.written == []


def test_serial_send_sanitizes_control_chars_and_truncates() -> None:
    """Se conservan \r y \n, se eliminan los demas controles y se limita a 200."""
    client, source = _serial_client()
    res = client.post("/api/serial/send", json={"text": "  scan\x07ap  "})
    assert res.status_code == 200
    assert res.json()["echo"] == "scanap"
    assert source.written == [b"scanap\r\n"]
    long = "a" * 300
    res2 = client.post("/api/serial/send", json={"text": long})
    assert res2.status_code == 422  # el schema pone el limite duro (max_length 200)
    exact = "a" * 200
    res3 = client.post("/api/serial/send", json={"text": exact})
    assert res3.status_code == 200
    assert len(res3.json()["echo"]) == 200


def test_serial_send_requires_session_and_loopback_host() -> None:
    """401 sin sesion y 403 con Host ajeno: los da el middleware existente."""
    app = create_app(MemoryStore(), session_token=TEST_TOKEN)
    unauthenticated = TestClient(app, base_url=LOCAL_BASE_URL)
    res = unauthenticated.post("/api/serial/send", json={"text": "scanap"})
    assert res.status_code == 401
    foreign = TestClient(app, base_url=LOCAL_BASE_URL, headers={"Host": "evil.example"})
    assert foreign.post("/api/serial/send", json={"text": "scanap"}).status_code == 403


def test_serial_send_is_not_async_def() -> None:
    """La escritura serial es bloqueante: el endpoint es sincrono (threadpool)."""
    import inspect

    from m5wireless.web.api import serial_send

    assert not inspect.iscoroutinefunction(serial_send)
