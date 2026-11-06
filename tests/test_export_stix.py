"""Tests del export STIX 2.1 (G1.3).

Cubre las tres superficies del contrato:
1. la generacion del bundle (`build_bundle` / `stix_bundle`), que no necesita
   la libreria `stix2`;
2. la validacion: estructural (siempre) y con `stix2` si esta instalada;
3. el CLI `m5wireless export --session <id> --fmt stix` y el endpoint
   `GET /api/sessions/{id}/stix`.

Ningun test toca la red.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from m5wireless.cli import main
from m5wireless.export.stix import (
    EXTENSION_NAME,
    build_bundle,
    stix_bundle,
    validate_bundle,
    validate_with_stix2,
    write_stix_bundle,
)
from m5wireless.findings.base import RuleContext
from m5wireless.findings.engine import context_from_fixture, evaluate_session
from m5wireless.models import Active, Finding, Session
from m5wireless.store import MemoryStore
from m5wireless.store.sqlite_store import SQLiteStore

NOW = datetime(2026, 11, 6, 9, 0, 0, tzinfo=UTC)
ASSESSMENT_FIXTURE = Path(__file__).parent / "fixtures" / "assessment" / "redes.json"
DEMO_SESSION = "20261106-demo"


@pytest.fixture
def demo_session() -> Session:
    return Session(
        id=DEMO_SESSION,
        nombre="demo-stix",
        cliente="Cliente demo",
        inicio=NOW,
        fin=datetime(2026, 11, 6, 9, 30, 0, tzinfo=UTC),
        estado="cerrada",
        source="file",
    )


@pytest.fixture
def demo_findings(demo_session: Session) -> list[Finding]:
    return [
        Finding(
            id="WIFI-OPEN-aaaa00000001",
            session_id=demo_session.id,
            rule_id="WIFI-OPEN",
            rule_version=1,
            severidad="alta",
            titulo="Red abierta: Oficina-A",
            activo=Active(bssid="a8:bb:cc:dd:ee:01", ssid="Oficina-A", canal="1"),
            evidencia={"seguridad": "open", "rssi": -55},
            recomendacion="Activar WPA2/WPA3 en la red.",
            creado=NOW,
        ),
        Finding(
            id="WIFI-CLIENT-OPEN-bbbb00000002",
            session_id=demo_session.id,
            rule_id="WIFI-CLIENT-OPEN",
            rule_version=1,
            severidad="alta",
            titulo="Cliente aa:aa:aa:aa:aa:01 asociado a una red abierta",
            activo=Active(bssid="a8:bb:cc:dd:ee:01", client_mac="aa:aa:aa:aa:aa:01"),
            creado=NOW,
        ),
        Finding(
            id="WIFI-HIDDEN-cccc00000003",
            session_id=demo_session.id,
            rule_id="WIFI-HIDDEN",
            rule_version=1,
            severidad="media",
            titulo="SSID no declarado",
            activo=Active(ssid="Red-Sin-Nombre"),
            recomendacion="Confirmar si el SSID oculto es necesario.",
            creado=NOW,
        ),
    ]


def _objects(bundle: dict) -> list[dict]:
    return bundle["objects"]


def _by_type(bundle: dict, object_type: str) -> list[dict]:
    return [obj for obj in _objects(bundle) if obj.get("type") == object_type]


def test_bundle_valida_la_estructura_base(demo_session: Session, demo_findings: list[Finding]) -> None:
    bundle = build_bundle(demo_session, demo_findings)
    assert validate_bundle(bundle) == []
    assert bundle["type"] == "bundle"
    assert bundle["version"] == "2.1"
    assert {obj["type"] for obj in _objects(bundle)} >= {
        "identity",
        "observed-data",
        "indicator",
        "course-of-action",
        "relationship",
        "mac-addr",
    }


def test_identity_de_spectra_y_observables_de_la_sesion(
    demo_session: Session, demo_findings: list[Finding]
) -> None:
    bundle = build_bundle(demo_session, demo_findings)
    identity = _by_type(bundle, "identity")[0]
    assert identity["name"] == "Spectra"
    assert identity["identity_class"] == "organization"

    observables = _by_type(bundle, "mac-addr")
    values = {obs["value"] for obs in observables}
    assert values == {"a8:bb:cc:dd:ee:01", "aa:aa:aa:aa:aa:01"}
    bssid = next(obs for obs in observables if obs["value"] == "a8:bb:cc:dd:ee:01")
    assert bssid["extensions"][EXTENSION_NAME]["role"] == "access-point"
    assert bssid["extensions"][EXTENSION_NAME]["ssid"] == "Oficina-A"
    assert bssid["extensions"][EXTENSION_NAME]["channel"] == 1

    observed = _by_type(bundle, "observed-data")[0]
    assert observed["object_refs"] == [obs["id"] for obs in observables]
    assert observed["first_observed"] == "2026-11-06T09:00:00Z"
    assert observed["last_observed"] == "2026-11-06T09:30:00Z"
    assert observed["number_observed"] == 1


def test_un_indicator_por_hallazgo_con_patron_valido(
    demo_session: Session, demo_findings: list[Finding]
) -> None:
    bundle = build_bundle(demo_session, demo_findings)
    indicators = _by_type(bundle, "indicator")
    assert len(indicators) == len(demo_findings)
    by_name = {ind["name"]: ind for ind in indicators}
    assert by_name["Red abierta: Oficina-A"]["pattern"] == "[mac-addr:value = 'a8:bb:cc:dd:ee:01']"
    client_pattern = by_name[
        "Cliente aa:aa:aa:aa:aa:01 asociado a una red abierta"
    ]["pattern"]
    assert "aa:aa:aa:aa:aa:01" in client_pattern and "a8:bb:cc:dd:ee:01" in client_pattern
    # STIX 2.1 no tiene observable de SSID: se expresa via extension propia.
    hidden = by_name["SSID no declarado"]["pattern"]
    assert hidden.startswith(f"[observed-data:extensions.'{EXTENSION_NAME}'.ssid = ")
    for indicator in indicators:
        assert indicator["pattern_type"] == "stix"
        assert indicator["labels"][0] in {"critica", "alta", "media", "baja", "info"}


def test_course_of_action_por_recomendacion_y_relaciones(
    demo_session: Session, demo_findings: list[Finding]
) -> None:
    bundle = build_bundle(demo_session, demo_findings)
    coas = _by_type(bundle, "course-of-action")
    # El hallazgo sin recomendacion no genera accion: no se inventa texto.
    assert len(coas) == sum(1 for finding in demo_findings if finding.recomendacion)
    assert any("WPA2/WPA3" in coa["description"] for coa in coas)
    relationships = _by_type(bundle, "relationship")
    assert len(relationships) == len(coas) + len(demo_findings)
    assert all(rel["relationship_type"] == "based-on" for rel in relationships)


def test_bundle_es_determinista(demo_session: Session, demo_findings: list[Finding]) -> None:
    first = stix_bundle(demo_session, demo_findings)
    second = stix_bundle(demo_session, list(reversed(demo_findings)))
    assert first == second


def test_write_stix_bundle_escribe_el_fichero(
    tmp_path: Path, demo_session: Session, demo_findings: list[Finding]
) -> None:
    target = write_stix_bundle(tmp_path / "salida" / "bundle.json", demo_session, demo_findings)
    assert target.exists()
    data = json.loads(target.read_text(encoding="utf-8"))
    assert validate_bundle(data) == []


def test_validate_bundle_detecta_una_referencia_rota(
    demo_session: Session, demo_findings: list[Finding]
) -> None:
    bundle = build_bundle(demo_session, demo_findings)
    bundle["objects"][1]["id"] = "mac-addr--11111111-1111-5111-8111-111111111111"
    problems = validate_bundle(bundle)
    assert problems
    assert any("inexistente" in problem for problem in problems)


def test_bundle_del_fixture_de_evaluacion(demo_session: Session) -> None:
    """Hallazgos reales del catalogo: el bundle aguanta la variedad de activos."""
    store = MemoryStore()
    ctx = context_from_fixture(ASSESSMENT_FIXTURE)
    evaluate_session(store, ctx)
    findings = store.list_findings(session_id=ctx.session_id)
    assert len(findings) >= 5
    bundle = build_bundle(
        demo_session,
        findings,
        networks=ctx.networks,
        clients=ctx.clients,
    )
    assert validate_bundle(bundle) == []
    assert len(_by_type(bundle, "indicator")) == len(findings)
    for indicator in _by_type(bundle, "indicator"):
        pattern = indicator["pattern"]
        assert pattern.startswith("[") and pattern.endswith("]")


def test_validate_with_stix2_si_la_libreria_esta_instalada(
    demo_session: Session, demo_findings: list[Finding]
) -> None:
    pytest.importorskip("stix2")
    bundle = build_bundle(demo_session, demo_findings)
    ok, detail = validate_with_stix2(bundle)
    assert ok, detail
    parsed = __import__("stix2").parse(json.dumps(bundle), allow_custom=True)
    assert parsed.type == "bundle"
    assert len(parsed.objects) == len(bundle["objects"])

def test_validacion_estructural_alternativa_a_stix2() -> None:
    """Sin `stix2` (o con ella) la validacion estructural detecta bundles vacios."""
    fake = {"type": "bundle", "id": "bundle--11111111-1111-5111-8111-111111111111", "objects": []}
    ok, detail = validate_with_stix2(fake)
    assert not ok
    assert detail


def _db_with_findings(db: Path) -> str:
    store = SQLiteStore(db)
    try:
        ctx = context_from_fixture(ASSESSMENT_FIXTURE)
        session_id = ctx.session_id
        store.save_session(
            Session(id=session_id, nombre="demo-stix", source="file", inicio=NOW)
        )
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


def test_cli_export_stix_imprime_el_bundle(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "stix.db"
    session_id = _db_with_findings(db)
    code = main(["export", "--session", session_id, "--fmt", "stix", "--db", str(db)])
    assert code == 0
    out = capsys.readouterr().out
    bundle = json.loads(out)
    assert validate_bundle(bundle) == []
    assert any(obj["type"] == "indicator" for obj in bundle["objects"])


def test_cli_export_stix_escribe_a_fichero(tmp_path: Path) -> None:
    db = tmp_path / "stix.db"
    session_id = _db_with_findings(db)
    out = tmp_path / "bundle-stix.json"
    code = main(
        ["export", "--session", session_id, "--fmt", "stix", "--output", str(out), "--db", str(db)]
    )
    assert code == 0
    bundle = json.loads(out.read_text(encoding="utf-8"))
    assert validate_bundle(bundle) == []


def test_cli_export_stix_con_sesion_inexistente_sale_two(tmp_path: Path) -> None:
    db = tmp_path / "stix.db"
    _db_with_findings(db)
    code = main(["export", "--session", "no-existe", "--fmt", "stix", "--db", str(db)])
    assert code == 2


def test_cli_export_csv_sigue_funcionando(tmp_path: Path) -> None:
    """El uso previo de `export csv` no se rompe al anadir el export STIX."""
    from m5wireless.cli import _demo_log_path

    log = tmp_path / "scan.log"
    log.write_text(_demo_log_path().read_text(encoding="utf-8"), encoding="utf-8")
    out = tmp_path / "eventos.csv"
    code = main(["export", "csv", "--input", str(log), "--output", str(out)])
    assert code == 0
    assert out.read_text(encoding="utf-8").splitlines()[0].startswith("timestamp")


def test_endpoint_stix(tmp_path: Path) -> None:
    pytest.importorskip("fastapi")
    from web_auth import TEST_TOKEN, auth_client

    from m5wireless.web import create_app
    from m5wireless.web.api import get_store

    store = MemoryStore()
    session_id = "fixture"
    store.save_session(Session(id=session_id, nombre="sesion de prueba", source="file", inicio=NOW))
    ctx = context_from_fixture(ASSESSMENT_FIXTURE)
    evaluate_session(store, ctx)
    app = create_app(store, session_token=TEST_TOKEN)
    app.dependency_overrides[get_store] = lambda: store
    client = auth_client(app)

    resp = client.get(f"/api/sessions/{session_id}/stix")
    assert resp.status_code == 200
    bundle = resp.json()
    assert validate_bundle(bundle) == []
    assert bundle["type"] == "bundle"
    assert len(_by_type(bundle, "indicator")) == len(store.list_findings(session_id=session_id))
    assert client.get("/api/sessions/no-existe/stix").status_code == 404
