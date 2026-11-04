"""e2e del flujo de evaluacion (Paso 7, criterio 1 y 5 del MVP; ampliado en T-F5-01).

Recorre el camino real, sin atajos y sin tocar la UI: fixture sintetico ->
observaciones en el store -> sesion creada por la API -> cierre (evalua el
catalogo) -> triaje -> informe Markdown/HTML/PDF -> evidencia verificada ->
CSV -> `verify` de la cadena de custodia -> `deliver` al cliente.

Determinismo: cada test usa su propio SQLite y su propio `data_dir` dentro de
`tmp_path`. Nunca se escribe en `data/` del repo ni en `m5wireless.db`.

Paso de PDF: se imprime con el navegador del sistema (chromium headless). Si no
hay Chrome/Edge, el test se SALTA con `pytest.skip` y no falla. Para ejecutarlo
con chromium instalado:

    C:\\Users\\usuario\\m5stick-wireless-viewer\\.venv\\Scripts\\python.exe -m pytest tests/test_e2e_assessment.py -q -rs

Con navegador instalado el PDF se genera solo; si esta en una ruta no habitual,
se le dice donde está:

    set M5W_CHROMIUM_PATH=C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe

Sin navegador, el resto del e2e (md, html, evidencia, CSV, verify, deliver)
sigue ejecutandose: el skip solo afecta al paso de PDF.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from web_auth import TEST_TOKEN, auth_client

from m5wireless import cli
from m5wireless.findings.engine import context_from_fixture, evaluate_session
from m5wireless.models import Client, ClientAssociated, Network, NetworkSeen
from m5wireless.report import pdf
from m5wireless.report.evidence import verify_evidence
from m5wireless.store import SQLiteStore
from m5wireless.web import create_app
from m5wireless.web.api import get_store

FIXTURE = Path(__file__).resolve().parents[1] / "src/m5wireless/data/assessment_demo.json"
EXPECTED_RULES = {
    "WIFI-OPEN",
    "WIFI-WEP",
    "WIFI-EVILTWIN",
    "WIFI-CLIENT-OPEN",
    "WIFI-TRANSIENT",
}
# Identificador sintetico de la sesion sin datos de seguridad: no es una fecha real.
NO_SEC_SESSION = "20261024-sin-seguridad"


def _parse(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=None)


def _load_fixture() -> list:
    """Convertir el fixture en eventos aplicables al store (como haria el colector)."""
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    networks = {
        item["bssid"]: Network(
            bssid=item["bssid"],
            ssid=item.get("ssid"),
            channel=item.get("channel"),
            rssi=item.get("rssi"),
        )
        for item in data["networks"]
    }
    events: list = []
    for row in data["observations"]:
        bssid = row.get("bssid")
        if row["event_type"] == "network_seen":
            network = networks.get(bssid) or Network(
                bssid=bssid, ssid=None, channel=row.get("rssi") and None, rssi=row.get("rssi")
            )
            events.append(
                NetworkSeen(
                    timestamp=_parse(row["timestamp"]),
                    firmware=row.get("firmware", "marauder"),
                    source=row.get("source", "file"),
                    raw_line=row.get("raw_line", ""),
                    network=network,
                )
            )
        elif row["event_type"] == "client_associated":
            events.append(
                ClientAssociated(
                    timestamp=_parse(row["timestamp"]),
                    firmware=row.get("firmware", "marauder"),
                    source=row.get("source", "file"),
                    raw_line=row.get("raw_line", ""),
                    client=Client(mac=row["client_mac"], bssid=bssid),
                )
            )
    return events


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    """SQLite privado de cada test: nunca el `m5wireless.db` del repo."""
    return tmp_path / "e2e.db"


@pytest.fixture
def sessions_root(tmp_path: Path) -> Path:
    """Carpeta de sesiones del test, dentro de tmp_path."""
    root = tmp_path / "data" / "sessions"
    root.mkdir(parents=True, exist_ok=True)
    return root


@pytest.fixture
def store(db_path: Path) -> SQLiteStore:
    store = SQLiteStore(db_path)
    for event in _load_fixture():
        store.apply(event)
    yield store
    store.close()


@pytest.fixture
def client(store: SQLiteStore, tmp_path: Path) -> TestClient:
    app = create_app(store, session_token=TEST_TOKEN, data_dir=tmp_path / "data")
    app.dependency_overrides[get_store] = lambda: store
    return auth_client(app)


def _chromium_or_skip() -> str:
    """Ruta del navegador para imprimir el PDF, o skip documentado si no lo hay.

    El skip no oculta el requisito: dice exactamente como ejecutar el paso con
    chromium instalado (instalar Chrome/Edge o fijar `M5W_CHROMIUM_PATH`).
    """
    binary = pdf.find_chromium()
    if binary is None:
        pytest.skip(
            "no hay chromium/chrome/edge instalado; para ejecutar el paso de PDF "
            "instala Google Chrome o Microsoft Edge, o fija M5W_CHROMIUM_PATH a la "
            "ruta del navegador, y repite: python -m pytest tests/test_e2e_assessment.py -q -rs"
        )
    return binary


def _open_and_close_session(client: TestClient, store: SQLiteStore) -> str:
    """Crear la sesion, evaluar el catalogo y cerrarla: el camino de siempre."""
    created = client.post(
        "/api/sessions",
        json={
            "nombre": "Auditoria WiFi e2e",
            "cliente": "Acme",
            "operador": "Sammi",
            "lugar": "Oficina central",
            "alcance": "2.4 y 5 GHz",
            "source": "file",
        },
    )
    assert created.status_code == 201
    session_id = created.json()["id"]
    evaluate_session(store, replace(context_from_fixture(FIXTURE), session_id=session_id))
    closed = client.post(f"/api/sessions/{session_id}/close")
    assert closed.status_code == 200 and closed.json()["estado"] == "cerrada"
    return session_id


def test_e2e_fixture_to_report(client: TestClient, store: SQLiteStore, tmp_path: Path) -> None:
    # 1. Crear la sesion (lo que hace el usuario en /evaluacion).
    created = client.post(
        "/api/sessions",
        json={
            "nombre": "Auditoria WiFi e2e",
            "cliente": "Acme",
            "operador": "Sammi",
            "lugar": "Oficina central",
            "alcance": "2.4 y 5 GHz",
            "source": "file",
        },
    )
    assert created.status_code == 201
    session_id = created.json()["id"]

    # 2. Evaluar el catalogo sobre el fixture (lo mismo que hace `m5wireless demo`
    # o la importacion de una captura con metadatos de seguridad).
    evaluate_session(store, replace(context_from_fixture(FIXTURE), session_id=session_id))

    # 3. Cerrar: escribe informe y evidencia.
    closed = client.post(f"/api/sessions/{session_id}/close")
    assert closed.status_code == 200
    assert closed.json()["estado"] == "cerrada"

    # 3. Los 5 hallazgos del fixture, sin duplicados.
    findings = client.get(f"/api/sessions/{session_id}/findings").json()
    assert findings["total"] == 5
    assert {f["rule_id"] for f in findings["findings"]} == EXPECTED_RULES
    assert findings["catalog_version"] == 1
    assert all(f["evidencia"] for f in findings["findings"])
    assert all(f["recomendacion"] for f in findings["findings"])

    # 4. Reevaluar no duplica hallazgos.
    client.post(f"/api/sessions/{session_id}/close")
    again = client.get(f"/api/sessions/{session_id}/findings").json()
    assert again["total"] == 5

    # 5. Triaje: marcar un hallazgo como falso positivo.
    target = next(f for f in findings["findings"] if f["rule_id"] == "WIFI-TRANSIENT")
    triaged = client.patch(f"/api/findings/{target['id']}", json={"estado": "falso_positivo"})
    assert triaged.status_code == 200
    assert triaged.json()["estado"] == "falso_positivo"
    assert (
        client.get(f"/api/sessions/{session_id}/findings?estado=falso_positivo").json()["total"]
        == 1
    )

    # 6. Informe generado sin edicion manual.
    report = client.post(f"/api/sessions/{session_id}/report?fmt=md,html")
    assert report.status_code == 200
    body = report.json()
    assert body["integrity"]["ok"] is True
    assert len(body["written"]) == 3

    markdown = client.get(f"/api/sessions/{session_id}/report?fmt=md").text
    assert "# Informe de evaluacion WiFi: Auditoria WiFi e2e" in markdown
    assert "WIFI-EVILTWIN" in markdown
    assert "falso positivo" in markdown.lower() or "falso_positivo" in markdown.lower()

    html = client.get(f"/api/sessions/{session_id}/report?fmt=html").text
    assert "<script" not in html
    assert "http://" not in html and "https://" not in html

    # 7. Evidencia: hashes de los informes y verificacion independiente.
    evidence = client.get(f"/api/sessions/{session_id}/evidence").json()
    assert evidence["schema"] == "m5wireless/evidence/1"
    assert len(evidence["findings"]) == 5
    assert verify_evidence(tmp_path / "data" / "sessions" / session_id)["ok"] is True

    # 8. CSV para Splunk/Excel.
    csv_res = client.get(f"/api/sessions/{session_id}/findings.csv")
    lines = csv_res.text.splitlines()
    assert len(lines) == 6  # cabecera + 5 hallazgos
    assert lines[0].startswith("session_id,rule_id,rule_version,severidad")

    # 9. Los ficheros existen en la carpeta de la sesion (entregable al cliente).
    directory = tmp_path / "data" / "sessions" / session_id
    assert (directory / "session.json").is_file()
    assert (directory / "report.md").is_file()
    assert (directory / "report.html").is_file()
    assert (directory / "evidence.json").is_file()
    assert (directory / "hashes.json").is_file()


def test_e2e_config_drift_needs_history(client: TestClient, tmp_path: Path) -> None:
    """Sin sesiones previas, `WIFI-CONFIG-DRIFT` no dispara: no se inventa historia."""
    created = client.post("/api/sessions", json={"nombre": "Segunda sesion"}).json()
    client.post(f"/api/sessions/{created['id']}/close")
    rules = {f["rule_id"] for f in client.get("/api/findings").json()["findings"]}
    assert "WIFI-CONFIG-DRIFT" not in rules


def test_e2e_rules_sin_seguridad_no_inventan(store: SQLiteStore) -> None:
    """Honestidad del pipeline: si el store no tiene datos de seguridad, las
    reglas que dependen de ella no disparan, aunque el fixture las contenga."""
    from dataclasses import replace

    from m5wireless.findings.engine import context_from_store, evaluate_session
    from m5wireless.findings.registry import RULES

    ctx = context_from_store(store, NO_SEC_SESSION)
    assert all(network.security is None for network in ctx.networks)
    fired = {rule.rule_id for rule in RULES for rule in rule.evaluate(ctx)}
    assert {"WIFI-OPEN", "WIFI-WEP", "WIFI-CLIENT-OPEN", "WIFI-WPS"} & fired == set()
    assert "WIFI-EVILTWIN" in fired  # esta no necesita seguridad
    evaluate_session(store, replace(ctx, session_id=NO_SEC_SESSION))
    assert {f.rule_id for f in store.list_findings(session_id=NO_SEC_SESSION)} == fired


# --- T-F5-01: el e2e cierra el ciclo: PDF, verify y deliver ---


def test_e2e_pdf_delivered_with_the_report(
    client: TestClient, store: SQLiteStore, tmp_path: Path
) -> None:
    """El informe se genera en md, html y pdf, y el PDF entra en la cadena de custodia."""
    _chromium_or_skip()
    session_id = _open_and_close_session(client, store)
    directory = tmp_path / "data" / "sessions" / session_id

    report = client.post(f"/api/sessions/{session_id}/report?fmt=md,html,pdf")
    assert report.status_code == 200
    body = report.json()
    assert body["formats"] == ["md", "html", "pdf"]
    # md + html + pdf + evidence.json
    assert len(body["written"]) == 4
    assert body["integrity"]["ok"] is True

    pdf_path = directory / "report.pdf"
    assert pdf_path.is_file()
    data = pdf_path.read_bytes()
    assert data[:4] == b"%PDF", "el PDF no es un PDF real"
    assert len(data) > 1000, "el PDF esta vacio o truncado"

    hashes = json.loads((directory / "hashes.json").read_text(encoding="utf-8"))
    recorded = {entry["ruta"]: entry for entry in hashes["artifacts"]}
    assert "report.pdf" in recorded
    entry = recorded["report.pdf"]
    assert entry["bytes"] == pdf_path.stat().st_size
    assert len(str(entry["sha256"])) == 64

    # Regenerar el PDF no rompe la integridad: el hash se actualiza, no se duplica.
    client.post(f"/api/sessions/{session_id}/report?fmt=pdf")
    after = json.loads((directory / "hashes.json").read_text(encoding="utf-8"))["artifacts"]
    assert sum(1 for item in after if item["ruta"] == "report.pdf") == 1
    assert verify_evidence(directory)["ok"] is True


def test_e2e_pdf_sin_chromium_se_salta_y_no_deja_un_pdf_roto(
    client: TestClient, store: SQLiteStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sin navegador el paso de PDF se salta, y el error que devuelve la API es claro.

    Dos cosas quedan probadas aqui: (1) `_chromium_or_skip()` salta en lugar de
    fallar, que es lo que hace el e2e en una maquina sin chromium; (2) la API no
    deja un PDF a medias ni rompe el md/html ya escritos.
    """
    monkeypatch.delenv("M5W_CHROMIUM_PATH", raising=False)
    monkeypatch.setattr(pdf, "find_chromium", lambda: None)

    with pytest.raises(pytest.skip.Exception) as excinfo:
        _chromium_or_skip()
    assert "M5W_CHROMIUM_PATH" in str(excinfo.value)

    session_id = _open_and_close_session(client, store)
    directory = tmp_path / "data" / "sessions" / session_id

    response = client.post(f"/api/sessions/{session_id}/report?fmt=md,html,pdf")
    assert response.status_code == 500
    detail = str(response.json()["detail"])
    assert "chromium" in detail.lower()
    assert "M5W_CHROMIUM_PATH" in detail

    assert (directory / "report.md").is_file()
    assert (directory / "report.html").is_file()
    assert not (directory / "report.pdf").exists()
    # El PDF falla antes de cerrar la cadena de custodia: no se registra el hash
    # ni se escribe evidence.json. Con md y html solos, la integridad vuelve a cerrar.
    assert verify_evidence(directory)["ok"] is False
    client.post(f"/api/sessions/{session_id}/report?fmt=md,html")
    assert verify_evidence(directory)["ok"] is True


def test_e2e_verify_cli_ok(
    client: TestClient, store: SQLiteStore, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`m5wireless verify <carpeta> --json` cierra la cadena de custodia del informe."""
    session_id = _open_and_close_session(client, store)
    directory = tmp_path / "data" / "sessions" / session_id
    rc = cli.main(["verify", str(directory), "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["comprobados"] >= 2  # report.md y report.html
    assert payload["faltan"] == [] and payload["diferentes"] == []
    assert payload["evidence_issues"] == []


def test_e2e_verify_cli_detecta_manipulacion(
    client: TestClient,
    store: SQLiteStore,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Si alguien toca el informe entregado, `verify` lo dice y devuelve 1."""
    session_id = _open_and_close_session(client, store)
    directory = tmp_path / "data" / "sessions" / session_id
    report = directory / "report.md"
    report.write_text(report.read_text(encoding="utf-8") + "\nEdited a mano.\n", encoding="utf-8")

    rc = cli.main(["verify", str(directory), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["ok"] is False
    assert "report.md" in payload["diferentes"]


def test_e2e_deliver_copia_el_entregable_verificado(
    client: TestClient,
    store: SQLiteStore,
    db_path: Path,
    sessions_root: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`deliver` copia el paquete de la sesion cerrada a la carpeta del cliente."""
    session_id = _open_and_close_session(client, store)
    dest = tmp_path / "entregables"

    rc = cli.main(
        [
            "deliver",
            "--session",
            session_id,
            "--root",
            str(sessions_root),
            "--db",
            str(db_path),
            "--dest",
            str(dest),
            "--cliente",
            "Acme",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "entregable:" in out
    assert "integridad: verificada" in out

    target = next(iter(p for p in (dest / "Acme").iterdir() if p.is_dir()))
    for name in ("session.json", "report.md", "report.html", "evidence.json", "hashes.json"):
        assert (target / name).is_file(), f"el entregable no incluye {name}"
    # La copia conserva la cadena de custodia: los hashes relativos siguen cuadrando.
    assert verify_evidence(target)["ok"] is True
    if (sessions_root / session_id / "report.pdf").is_file():
        assert (target / "report.pdf").read_bytes()[:4] == b"%PDF"

    # Sin `--force` no sobrescribe: es una proteccion, no un error del flujo.
    rc_again = cli.main(
        [
            "deliver",
            "--session",
            session_id,
            "--root",
            str(sessions_root),
            "--db",
            str(db_path),
            "--dest",
            str(dest),
            "--cliente",
            "Acme",
        ]
    )
    err = capsys.readouterr().err
    assert rc_again == 1
    assert "ya existe" in err
    assert (
        cli.main(
            [
                "deliver",
                "--session",
                session_id,
                "--root",
                str(sessions_root),
                "--db",
                str(db_path),
                "--dest",
                str(dest),
                "--cliente",
                "Acme",
                "--force",
            ]
        )
        == 0
    )


def test_e2e_deliver_no_entrega_sesion_abierta(
    client: TestClient,
    store: SQLiteStore,
    db_path: Path,
    sessions_root: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Una sesion abierta no se entrega: primero hay que cerrarla."""
    created = client.post("/api/sessions", json={"nombre": "Sesion sin cerrar"}).json()
    rc = cli.main(
        [
            "deliver",
            "--session",
            created["id"],
            "--root",
            str(sessions_root),
            "--db",
            str(db_path),
            "--dest",
            str(tmp_path / "entregables"),
        ]
    )
    assert rc == 1
    assert "no esta cerrada" in capsys.readouterr().err


def test_e2e_deliver_no_entrega_evidencia_rota(
    client: TestClient,
    store: SQLiteStore,
    db_path: Path,
    sessions_root: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Si el informe se manipula, `deliver` se niega a entregarlo."""
    session_id = _open_and_close_session(client, store)
    directory = sessions_root / session_id
    report = directory / "report.md"
    report.write_text(report.read_text(encoding="utf-8") + "\nEdited a mano.\n", encoding="utf-8")

    rc = cli.main(
        [
            "deliver",
            "--session",
            session_id,
            "--root",
            str(sessions_root),
            "--db",
            str(db_path),
            "--dest",
            str(tmp_path / "entregables"),
        ]
    )
    assert rc == 1
    assert "evidencia no verifica" in capsys.readouterr().err
    assert not (tmp_path / "entregables").exists()
