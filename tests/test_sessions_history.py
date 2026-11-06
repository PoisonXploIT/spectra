"""Tests del panel Historial y del endpoint de comparacion (G2.3).

La consola de evaluacion necesita listar sesiones cerradas del mismo alcance o
cliente, con conteos por severidad, y lanzar la comparacion que hace la CLI
`m5wireless diff --session-a ... --session-b ...` sin abrir un subprocess desde
la web: el endpoint reusa `compare_sessions` de G2.1.
"""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from web_auth import TEST_TOKEN, auth_client

from m5wireless.models import Client, Network, NetworkSeen
from m5wireless.store import MemoryStore
from m5wireless.web import create_app

DIFF_FIXTURES = Path(__file__).parent / "fixtures" / "diff"
TEMPLATE = Path(__file__).resolve().parents[1] / "src/m5wireless/web/templates/assessment.html"
ASSESSMENT_JS = Path(__file__).resolve().parents[1] / "src/m5wireless/web/static/js/assessment.js"
STYLE_CSS = Path(__file__).resolve().parents[1] / "src/m5wireless/web/static/css/style.css"


def _seeded_store() -> MemoryStore:
    """Una red con clientes: al cerrar la sesion el catalogo produce hallazgos."""
    store = MemoryStore()
    moment = datetime(2026, 11, 6, 9, 0, 0, tzinfo=UTC)
    now = NetworkSeen(
        timestamp=moment,
        firmware="marauder",
        source="file",
        raw_line="Found A",
        network=Network(bssid="aa:bb:cc:dd:ee:01", ssid="Oficina-A", channel=6, rssi=-60),
    )
    store.apply(now)
    store.upsert_client(Client(mac="aa:aa:aa:aa:aa:01", bssid="aa:bb:cc:dd:ee:01"), at=moment)
    return store


@pytest.fixture
def client(tmp_path) -> TestClient:
    app = create_app(_seeded_store(), session_token=TEST_TOKEN, data_dir=tmp_path / "data")
    with auth_client(app) as test_client:
        yield test_client


def _close(client: TestClient, session_id: str) -> None:
    res = client.post(f"/api/sessions/{session_id}/close")
    assert res.status_code == 200


def test_history_filters_closed_sessions_by_scope_and_client(client: TestClient) -> None:
    """El historial solo trae sesiones cerradas del alcance o cliente pedido."""
    base = client.post(
        "/api/sessions",
        json={"nombre": "Base", "alcance": "oficina-norte", "cliente": "Acme"},
    ).json()
    second = client.post(
        "/api/sessions",
        json={"nombre": "Revalidacion", "alcance": "Oficina-Norte", "cliente": "Acme"},
    ).json()
    other = client.post(
        "/api/sessions",
        json={"nombre": "Otro sitio", "alcance": "poligono-sur", "cliente": "Beta"},
    ).json()
    for session in (base, second, other):
        _close(client, session["id"])

    res = client.get("/api/sessions", params={"estado": "cerrada", "alcance": "oficina-norte"})
    assert res.status_code == 200
    ids = {session["id"] for session in res.json()["sessions"]}
    assert {base["id"], second["id"]} <= ids
    assert other["id"] not in ids

    res_client = client.get("/api/sessions", params={"estado": "cerrada", "cliente": "ACME"})
    assert {base["id"], second["id"]} <= {s["id"] for s in res_client.json()["sessions"]}
    assert other["id"] not in {s["id"] for s in res_client.json()["sessions"]}


def test_history_response_includes_severity_counts_per_session(client: TestClient) -> None:
    base = client.post("/api/sessions", json={"nombre": "Base", "alcance": "oficina-norte"}).json()
    _close(client, base["id"])
    counts = client.get("/api/sessions", params={"estado": "cerrada"}).json()["severidad_counts"]
    assert base["id"] in counts
    assert sum(counts[base["id"]].values()) > 0
    assert all(value >= 0 for value in counts[base["id"]].values())


def test_diff_endpoint_matches_the_cli_diff(client: TestClient, tmp_path: Path) -> None:
    root = tmp_path / "data" / "sessions"
    shutil.copytree(DIFF_FIXTURES, root)
    res = client.get("/api/sessions/diff", params={"session_a": "demo1", "session_b": "demo2"})
    assert res.status_code == 200
    data = res.json()
    assert data["total_changes"] == 5
    assert data["same_scope"] is True
    assert data["command"] == "m5wireless diff --session-a demo1 --session-b demo2"
    assert data["security_changes"][0]["before"] == "wpa2"
    assert data["security_changes"][0]["after"] == "open"
    assert len(data["new_networks"]) == 1
    assert len(data["removed_networks"]) == 1


def test_diff_endpoint_404_without_evidence(client: TestClient) -> None:
    res = client.get(
        "/api/sessions/diff", params={"session_a": "inexistente", "session_b": "tampoco"}
    )
    assert res.status_code == 404
    assert "no existe la carpeta de la sesion" in res.json()["detail"]


def test_assessment_page_has_history_tab_and_tables() -> None:
    """La pestana Historial existe, es accesible y tiene sus tablas."""
    html = TEMPLATE.read_text(encoding="utf-8")
    assert 'role="tablist"' in html
    assert 'id="tab-historial"' in html
    assert 'id="panel-historial"' in html
    assert 'id="closed-sessions-table"' in html
    assert 'id="diff-table"' in html
    assert 'aria-controls="panel-historial"' in html
    for element_id in ("tab-evaluacion", "tab-historial", "panel-evaluacion", "panel-historial"):
        assert f'id="{element_id}"' in html
        assert html.count(f'id="{element_id}"') == 1


def test_history_js_wires_the_tab_and_the_diff_button() -> None:
    js = ASSESSMENT_JS.read_text(encoding="utf-8")
    assert "function setTab(" in js
    assert "async function loadHistory(" in js
    assert "async function runDiff(" in js
    assert '"/api/sessions/diff?' in js or "/api/sessions/diff?" in js
    assert '$("diff-run").addEventListener("click", runDiff);' in js


def test_history_css_styles_the_new_tables() -> None:
    css = STYLE_CSS.read_text(encoding="utf-8")
    assert ".tab.is-active" in css
    assert "#closed-sessions-table" in css
    assert "#diff-table" in css
