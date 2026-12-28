"""Tests de la exportacion JSON de hallazgos (G1.1).

Cubre las tres superficies del contrato:
1. la funcion puro-exportadora (`finding_to_dict` / `findings_json`);
2. el endpoint `GET /api/sessions/{id}/findings.json`;
3. el CLI `m5wireless findings --session <id> --fmt json`.

Ningun test toca la red: el JSON se valida contra las claves fijas del contrato
y contra lo que realmente guarda `Finding`.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from web_auth import TEST_TOKEN, auth_client

from m5wireless.cli import main
from m5wireless.export import FINDING_KEYS, SCHEMA_VERSION, finding_to_dict, findings_json
from m5wireless.findings.base import RuleContext
from m5wireless.findings.engine import context_from_fixture, evaluate_session
from m5wireless.models import Active, Finding, Session, make_session_id
from m5wireless.store import MemoryStore
from m5wireless.store.sqlite_store import SQLiteStore
from m5wireless.web import create_app
from m5wireless.web.api import get_store

NOW = datetime(2026, 11, 6, 9, 0, 0, tzinfo=UTC)
ASSESSMENT_FIXTURE = Path(__file__).parent / "fixtures" / "assessment" / "redes.json"
# `context_from_fixture` asigna la sesion "fixture": es el id que usan estos tests.
ASSESSMENT_SESSION_ID = "fixture"


@pytest.fixture
def simple_findings() -> list[Finding]:
    """Tres hallazgos de juguete: red abierta, WEP y cliente en red abierta."""
    return [
        Finding(
            id="WIFI-OPEN-aaaa00000001",
            session_id="20261106-demo",
            rule_id="WIFI-OPEN",
            rule_version=1,
            severidad="alta",
            titulo="Red abierta: Oficina-A",
            activo=Active(bssid="a8:bb:cc:dd:ee:01", ssid="Oficina-A"),
            evidencia={"canal": 1, "seguridad": "open", "rssi": -55},
            recomendacion="Activar WPA2/WPA3 en la red.",
            estado="abierto",
            creado=NOW,
        ),
        Finding(
            id="WIFI-WEP-bbbb00000002",
            session_id="20261106-demo",
            rule_id="WIFI-WEP",
            rule_version=1,
            severidad="alta",
            titulo="Red con WEP: Guest-Cafe",
            activo=Active(bssid="11:22:33:44:55:02", ssid="Guest-Cafe", canal="6"),
            evidencia={"seguridad": "wep"},
            recomendacion="Jubilarse el WEP: usar WPA2 o WPA3.",
            estado="corregido",
            creado=NOW,
        ),
        Finding(
            id="WIFI-CLIENT-OPEN-cccc00000003",
            session_id="20261106-demo",
            rule_id="WIFI-CLIENT-OPEN",
            rule_version=1,
            severidad="alta",
            titulo="Cliente aa:aa:aa:aa:aa:01 asociado a una red abierta",
            activo=Active(bssid="a8:bb:cc:dd:ee:01", client_mac="aa:aa:aa:aa:aa:01"),
            evidencia={},
            recomendacion="Localizar el dispositivo y conectarlo a una red cifrada.",
            estado="abierto",
            creado=NOW,
        ),
    ]


def test_finding_to_dict_tiene_las_claves_del_contrato(simple_findings: list[Finding]) -> None:
    """La proyeccion no puede inventar claves ni perder las del contrato."""
    for finding in simple_findings:
        item = finding_to_dict(finding)
        assert tuple(item.keys()) == FINDING_KEYS
        assert item["id"] == finding.id
        assert item["rule_id"] == finding.rule_id
        assert item["rule_name"] == finding.rule_id  # Finding no tiene nombre de regla
        assert item["severity"] == finding.severidad
        assert item["title"] == finding.titulo
        assert item["state"] == finding.estado
        assert item["recommendation"] == finding.recomendacion
        assert item["opened_at"] == finding.creado.isoformat()
        assert item["closed_at"] is None  # Finding no guarda fecha de cierre
        assert item["session_id"] == finding.session_id


def test_active_solo_contiene_lo_que_aplica(simple_findings: list[Finding]) -> None:
    """`active` proyecta bssid/ssid/client_mac/canal y omite los que no aplican."""
    open_finding = finding_to_dict(simple_findings[0])
    assert open_finding["active"] == {"bssid": "a8:bb:cc:dd:ee:01", "ssid": "Oficina-A"}
    client_finding = finding_to_dict(simple_findings[2])
    assert client_finding["active"] == {
        "bssid": "a8:bb:cc:dd:ee:01",
        "client_mac": "aa:aa:aa:aa:aa:01",
    }
    assert "ssid" not in client_finding["active"]
    for key in client_finding["active"]:
        assert key in {"bssid", "ssid", "client_mac", "canal"}


def test_findings_json_es_parseable_y_ordenado(simple_findings: list[Finding]) -> None:
    payload = findings_json(simple_findings)
    data = json.loads(payload)
    assert isinstance(data, list)
    assert len(data) == len(simple_findings)
    assert all(set(item) == set(FINDING_KEYS) for item in data)
    # Orden determinista: severidad, rule_id, id (dos exportaciones iguales).
    assert payload == findings_json(reversed(simple_findings))
    assert [item["rule_id"] for item in data] == [
        "WIFI-CLIENT-OPEN",
        "WIFI-OPEN",
        "WIFI-WEP",
    ]
    # La evidencia viaja como objeto, no como string.
    assert data[1]["evidence"] == {"canal": 1, "seguridad": "open", "rssi": -55}
    assert SCHEMA_VERSION == "1.0"


def test_export_json_from_el_fixture_de_evaluacion(tmp_path: Path) -> None:
    """El fixture de evaluacion da 5 hallazgos reales: el contrato aguanta."""
    store = MemoryStore()
    ctx = context_from_fixture(ASSESSMENT_FIXTURE)
    created = evaluate_session(store, ctx)
    assert len(created) >= 5

    out = tmp_path / "findings.json"
    from m5wireless.export import write_findings_json

    write_findings_json(out, store.list_findings(session_id=ctx.session_id))
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data) >= 5
    for item in data:
        assert tuple(item.keys()) == FINDING_KEYS
        assert item["severity"] in {"critica", "alta", "media", "baja", "info"}
        assert item["state"] in {"abierto", "aceptado", "falso_positivo", "corregido"}
        assert datetime.fromisoformat(item["opened_at"]).tzinfo is not None
        assert isinstance(item["evidence"], dict)


def _db_with_findings(db: Path) -> str:
    """Crear una sesion con sus hallazgos en una BD SQLite de paso."""
    store = SQLiteStore(db)
    try:
        session_id = make_session_id("demo-json", inicio=NOW)
        store.save_session(Session(id=session_id, nombre="demo-json", source="file"))
        ctx = context_from_fixture(ASSESSMENT_FIXTURE)
        own_ctx = RuleContext(
            session_id=session_id,
            networks=ctx.networks,
            clients=ctx.clients,
            observations=ctx.observations,
        )
        evaluate_session(store, own_ctx)
    finally:
        store.close()
    return session_id


def test_cli_findings_json_imprime_a_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`m5wireless findings --session <id> --fmt json` sin --output vuelca el array."""
    session_id = _db_with_findings(tmp_path / "export.db")
    code = main(
        ["findings", "--session", session_id, "--fmt", "json", "--db", str(tmp_path / "export.db")]
    )
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data, list)
    assert len(data) >= 5
    assert all(tuple(item.keys()) == FINDING_KEYS for item in data)


def test_cli_findings_json_escribe_a_fichero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Con --output el JSON se guarda en el fichero pedido y se puede cargar."""
    db = tmp_path / "export.db"
    session_id = _db_with_findings(db)
    out = tmp_path / "hallazgos.json"
    code = main(
        [
            "findings",
            "--session",
            session_id,
            "--fmt",
            "json",
            "--output",
            str(out),
            "--db",
            str(db),
        ]
    )
    assert code == 0
    assert capsys.readouterr().out.strip()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data) >= 5
    assert all(tuple(item.keys()) == FINDING_KEYS for item in data)


def test_cli_csv_sigue_funcionando(tmp_path: Path) -> None:
    """El comportamiento previo (CSV con --output) no se rompe."""
    db = tmp_path / "export.csv.db"
    session_id = _db_with_findings(db)
    out = tmp_path / "hallazgos.csv"
    code = main(["findings", "--session", session_id, "--output", str(out), "--db", str(db)])
    assert code == 0
    text = out.read_text(encoding="utf-8")
    assert text.splitlines()[0].startswith("session_id,rule_id")


def test_cli_csv_sin_output_es_un_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Sin --output y sin --fmt json no hay destino: sale con codigo 2 y aviso claro."""
    db = tmp_path / "export.db"
    session_id = _db_with_findings(db)
    code = main(["findings", "--session", session_id, "--db", str(db)])
    assert code == 2
    assert "--output" in capsys.readouterr().err


@pytest.fixture
def api_client() -> TestClient:
    """App con un MemoryStore que tiene sesion y hallazgos del fixture."""
    store = MemoryStore()
    ctx = context_from_fixture(ASSESSMENT_FIXTURE)
    store.save_session(Session(id=ctx.session_id, nombre="sesion de prueba", source="file"))
    evaluate_session(store, ctx)
    app = create_app(store, session_token=TEST_TOKEN)
    app.dependency_overrides[get_store] = lambda: store
    return auth_client(app)


def test_api_findings_json_devuelve_200_y_json(api_client: TestClient) -> None:
    resp = api_client.get(f"/api/sessions/{ASSESSMENT_SESSION_ID}/findings.json")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")
    data = resp.json()
    assert isinstance(data, list)
    assert len(data) >= 5
    for item in data:
        assert tuple(item.keys()) == FINDING_KEYS
        assert item["session_id"] == ASSESSMENT_SESSION_ID
        assert item["rule_name"] == item["rule_id"]
        assert item["closed_at"] is None


def test_api_findings_json_filtra_por_estado_y_severidad(api_client: TestClient) -> None:
    resp = api_client.get(
        f"/api/sessions/{ASSESSMENT_SESSION_ID}/findings.json", params={"severidad": "alta"}
    )
    assert resp.status_code == 200
    items = resp.json()
    assert items and all(item["severity"] == "alta" for item in items)
    resp_404 = api_client.get("/api/sessions/no-existe/findings.json")
    assert resp_404.status_code == 404
