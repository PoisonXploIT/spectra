"""Tests de la importacion de pcap a una sesion (G3.1).

El pcap es sintetico: los bytes se construyen aqui, frame a frame, con la
misma estructura que una captura real de Bruce (magic little-endian,
linktype 105 = IEEE 802.11, beacon con SSID y frame de datos con LLC/SNAP +
ethertype EAPOL). No hace falta hardware ni ficheros externos.

Cubre el contrato del endpoint:

- sesion abierta  -> 200, el pcap acaba en `artifacts/`, el store gana redes
  y clientes y el catalogo se reevalua (WIFI-OPEN sobre una red abierta);
- sesion cerrada  -> 409 (la evidencia ya firmada no admite nada nuevo);
- pcap inviable   -> 422 y el artefacto NO se escribe;
- cuerpo vacio    -> 400;Extension no pcap -> 422; tamano -> 413.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi import FastAPI
from fastapi.testclient import TestClient
from web_auth import TEST_TOKEN, auth_client

from m5wireless.store import MemoryStore
from m5wireless.web import api as api_module
from m5wireless.web import create_app
from m5wireless.web.api import get_store

# BSSID propio del pcap sintetic: distinct from the seeded ones (aa:bb:cc:dd:ee:01,
# 11:22:33:44:55:66, de:ad:be:ef:00:99) so importing adds a NEW network.
AP_MAC = "be:ef:ca:c0:11:22"
CLIENT_MAC = "0a:5e:1d:a6:e0:51"
# Epoca plausible (2023): el parser la conserva tal cual.
TS = (1_700_000_000, 0)
TEMPLATE = Path(__file__).resolve().parents[1] / "src/m5wireless/web/templates/assessment.html"
ASSESSMENT_JS = Path(__file__).resolve().parents[1] / "src/m5wireless/web/static/js/assessment.js"


# ---------------------------------------------------------------------------
# Builder de pcap sintetic
# ---------------------------------------------------------------------------


def _record(payload: bytes) -> bytes:
    """Registro pcap: ts_sec, ts_usec, incl_len, orig_len + frame."""
    return struct.pack("<IIII", TS[0], TS[1], len(payload), len(payload)) + payload


def _mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))


def _beacon(ssid: str | None, *, capabilities: int = 0, bssid: str = AP_MAC) -> bytes:
    """Beacon con el artefacto Bruce: TA broadcast-ish y SCA = BSSID real.

    `capabilities = 0` significa "sin bit Privacy": la red es abierta, que es
    lo que hace disparar WIFI-OPEN.
    """
    frame_control = 8 << 4  # gestion (beacon), sin QoS
    header = (
        struct.pack("<HH", frame_control, 0)
        + _mac_bytes(CLIENT_MAC)  # RA
        + _mac_bytes("ff:ff:ff:ff:e0:51")  # TA (artefacto de captura)
        + _mac_bytes(bssid)  # SCA = BSSID
        + struct.pack("<H", 0)
    )
    body = struct.pack("<HH", capabilities, 100)
    if ssid is not None:
        body += b"\x00" + bytes([len(ssid)]) + ssid.encode("utf-8")
    return _record(header + body)


def _eapol() -> bytes:
    """Frame de datos con LLC/SNAP + ethertype 0x888E (handshake WPA)."""
    header = (
        struct.pack("<HH", 3, 0)
        + _mac_bytes(CLIENT_MAC)  # RA
        + _mac_bytes(AP_MAC)  # TA
        + _mac_bytes(CLIENT_MAC)  # SCA
        + struct.pack("<H", 0)
    )
    body = b"\xaa\xaa\x03\x00\x00\x00\xff" + b"\x88\x8e" + b"\x02\x03" + b"\x00" * 16
    return _record(header + body)


def _wrap_pcap(frames: list[bytes]) -> bytes:
    out = bytearray(b"\xd4\xc3\xb2\xa1")
    out += struct.pack("<HHiiII", 2, 4, 0, 0, 2500, 105)
    for frame in frames:
        out += frame
    return bytes(out)


def _open_pcap(ssid: str = "RED_ABIERTA_G31") -> bytes:
    """Una red abierta (1 NetworkSeen) + un cliente asociado (1 ClientAssociated)."""
    return _wrap_pcap([_beacon(ssid), _eapol()])


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sessions_root(tmp_path: Path) -> Path:
    return tmp_path / "data" / "sessions"


@pytest.fixture
def app(seeded_store: MemoryStore, tmp_path: Path) -> FastAPI:
    """App con store en memoria y `data_dir` en la carpeta temporal del test."""
    app = create_app(seeded_store, session_token=TEST_TOKEN, data_dir=tmp_path / "data")
    app.dependency_overrides[get_store] = lambda: seeded_store
    return app


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return auth_client(app)


@pytest.fixture
def session_id(client: TestClient) -> str:
    """Sesion abierta creada por la propia API."""
    return client.post("/api/sessions", json={"nombre": "Evaluacion G3.1"}).json()["id"]


# ---------------------------------------------------------------------------
# Importacion
# ---------------------------------------------------------------------------


def test_import_pcap_adds_network_and_client(client: TestClient, session_id: str) -> None:
    before = len(client.get("/api/networks").json()["networks"])
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "captura.pcap"},
        content=_open_pcap(),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["session_id"] == session_id
    assert body["events"] == 2  # 1 NetworkSeen + 1 ClientAssociated
    assert body["bytes"] == len(_open_pcap())
    assert len(body["sha256"]) == 64
    assert body["observations"] >= 8  # 6 de la semilla + 2 nuevos
    assert len(client.get("/api/networks").json()["networks"]) == before + 1
    imported = client.get("/api/networks").json()["networks"]
    assert any(n["ssid"] == "RED_ABIERTA_G31" for n in imported)
    assert any(c["mac"] == CLIENT_MAC for c in client.get("/api/clients").json())


def test_import_pcap_triggers_wifi_open(client: TestClient, session_id: str) -> None:
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "red.pcap"},
        content=_open_pcap(),
    )
    assert res.status_code == 200
    rules = {finding["rule_id"] for finding in res.json()["findings"]}
    assert "WIFI-OPEN" in rules, rules
    findings = client.get(f"/api/sessions/{session_id}/findings").json()["findings"]
    open_findings = [f for f in findings if f["rule_id"] == "WIFI-OPEN"]
    assert open_findings
    assert open_findings[0]["severidad"] == "alta"
    assert open_findings[0]["activo"]["bssid"] == AP_MAC


def test_import_pcap_regenerates_the_report(
    client: TestClient, session_id: str, sessions_root: Path
) -> None:
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "audit.pcap"},
        content=_open_pcap(),
    )
    assert res.status_code == 200
    written = res.json()["report"]
    assert "report.md" in [Path(item).name for item in written]
    report = (sessions_root / session_id / "report.md").read_text(encoding="utf-8")
    # El markdown escapa los underscores (`RED\_ABIERTA\_G31`), por eso se busca
    # el token sin guiones bajos.
    assert "ABIERTA_G31" in report.replace("\\_", "_")
    assert "WIFI-OPEN" in report
    # El pcap queda como artefacto de la sesion y aparece en la evidencia.
    evidence = client.get(f"/api/sessions/{session_id}/evidence").json()
    assert any(item["nombre"] == "audit.pcap" for item in evidence["hashes"])


def test_artifact_is_written_under_artifacts(
    client: TestClient, session_id: str, sessions_root: Path
) -> None:
    payload = _open_pcap()
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "C:\\Users\\operador\\Downloads\\captura.pcap"},
        content=payload,
    )
    assert res.status_code == 200
    # Solo el basename: la ruta del operador no acaba en la evidencia.
    assert res.json()["artifact"] == "captura.pcap"
    artifact = sessions_root / session_id / "artifacts" / "captura.pcap"
    assert artifact.is_file()
    assert artifact.read_bytes() == payload


def test_reimport_same_name_does_not_overwrite(
    client: TestClient, session_id: str, sessions_root: Path
) -> None:
    for expected in ("cap.pcap", "cap-2.pcap"):
        res = client.post(
            f"/api/sessions/{session_id}/import/pcap",
            params={"filename": "cap.pcap"},
            content=_open_pcap(),
        )
        assert res.status_code == 200
        assert res.json()["artifact"] == expected
    names = {p.name for p in (sessions_root / session_id / "artifacts").iterdir()}
    assert names == {"cap.pcap", "cap-2.pcap"}


def test_closed_session_rejects_the_import(
    client: TestClient, session_id: str, sessions_root: Path
) -> None:
    client.post(f"/api/sessions/{session_id}/close")
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "no.pcap"},
        content=_open_pcap(),
    )
    assert res.status_code == 409
    assert "cerrada" in res.json()["detail"]
    assert not (sessions_root / session_id / "artifacts").exists() or not any(
        (sessions_root / session_id / "artifacts").iterdir()
    )


def test_unknown_session_returns_404(client: TestClient) -> None:
    res = client.post(
        "/api/sessions/no-existe/import/pcap",
        params={"filename": "x.pcap"},
        content=_open_pcap(),
    )
    assert res.status_code == 404


def test_empty_upload_returns_400(client: TestClient, session_id: str) -> None:
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "vacio.pcap"},
        content=b"",
    )
    assert res.status_code == 400


def test_invalid_pcap_is_rejected_and_not_stored(
    client: TestClient, session_id: str, sessions_root: Path
) -> None:
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "roto.pcap"},
        content=b"esto no es un pcap",
    )
    assert res.status_code == 422
    assert "pcap" in res.json()["detail"]
    assert not list((sessions_root / session_id / "artifacts").iterdir())
    # Nada ha entrado en el store: las redes siguen siendo las de la semilla.
    assert len(client.get("/api/networks").json()["networks"]) == 3


def test_wrong_extension_is_rejected(client: TestClient, session_id: str) -> None:
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "notas.txt"},
        content=_open_pcap(),
    )
    assert res.status_code == 422
    assert "extension" in res.json()["detail"]


def test_oversized_upload_returns_413(
    client: TestClient, session_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api_module, "_UPLOAD_MAX_PCAP_BYTES", 32)
    res = client.post(
        f"/api/sessions/{session_id}/import/pcap",
        params={"filename": "grande.pcap"},
        content=b"a" * 64,
    )
    assert res.status_code == 413
    assert "demasiado grande" in res.json()["detail"]


# ---------------------------------------------------------------------------
# UI
# ---------------------------------------------------------------------------


def test_assessment_page_has_the_pcap_input_and_button() -> None:
    text = TEMPLATE.read_text(encoding="utf-8")
    assert 'type="file"' in text
    assert 'accept=".pcap' in text
    assert "Importar pcap" in text
    assert 'id="pcap-file"' in text
    assert 'id="pcap-import"' in text


def test_assessment_js_posts_to_the_import_endpoint() -> None:
    js = ASSESSMENT_JS.read_text(encoding="utf-8")
    assert "/import/pcap" in js
    assert "application/octet-stream" in js
    assert "innerHTML" not in js
