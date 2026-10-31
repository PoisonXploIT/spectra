"""Tests del informe y la evidencia (paso 3).

Criterios de aceptacion: informe listo sin edicion manual con 0, 1 y N
hallazgos; SSID malicioso escapado; HTML autocontenido; hashes estables y
verificables.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from m5wireless.brand import DEFAULT_BRAND_TAGLINE
from m5wireless.findings.base import ClientFact, NetworkFact
from m5wireless.findings.engine import context_from_fixture, evaluate_session
from m5wireless.models import Active, Artifact, Finding, Session
from m5wireless.report import (
    build_context,
    build_evidence,
    evidence_sha256,
    render_html,
    render_markdown,
    verify_evidence,
    write_report,
)
from m5wireless.report.context import ReportContext
from m5wireless.report.pdf import ChromiumNotFoundError, find_chromium, render_pdf
from m5wireless.session import close_session, create_session

GENERATED = datetime(2026, 10, 24, 10, 0, 0, tzinfo=UTC)
T0 = datetime(2026, 10, 24, 9, 0, 0, tzinfo=UTC)
# Identificadores sinteticos del fixture: no dependen del dia de ejecucion.
DEMO_SESSION = "20261024-demo"
INTEGRITY_SESSION = "20261024-integridad"


def _session(**overrides) -> Session:
    base = {
        "id": DEMO_SESSION,
        "nombre": "Auditoria WiFi demo",
        "cliente": "Acme",
        "operador": "Sammi",
        "lugar": "Oficina",
        "alcance": "Redes autorizadas del laboratorio",
        "dispositivo": "marauder-m5stick-1",
        "source": "file",
        "inicio": T0,
        "fin": T0,
        "estado": "cerrada",
        "version_app": "3.5.0",
    }
    base.update(overrides)
    return Session(**base)


def _finding(
    rule_id: str,
    severidad: str,
    titulo: str,
    bssid: str,
    session_id: str = DEMO_SESSION,
    client_mac: str | None = None,
) -> Finding:
    from m5wireless.models import make_finding_id

    activo = Active(bssid=bssid, client_mac=client_mac)
    return Finding(
        id=make_finding_id(rule_id, activo),
        session_id=session_id,
        rule_id=rule_id,
        rule_version=1,
        severidad=severidad,
        titulo=titulo,
        activo=activo,
        evidencia={"canal": 6},
        recomendacion="Revisar el AP.",
    )


def _context(findings: tuple[Finding, ...], session: Session | None = None) -> ReportContext:
    return ReportContext(
        session=session or _session(),
        findings=findings,
        networks=(
            NetworkFact(
                bssid="aa:bb:cc:dd:ee:01", ssid="Oficina-A", channel=6, rssi=-60, security="wpa2"
            ),
        ),
        clients=(ClientFact(mac="aa:aa:aa:aa:aa:01", bssid="aa:bb:cc:dd:ee:01"),),
        observations=(),
        catalog_version=1,
        generated_at=GENERATED,
    )


def test_report_with_zero_findings() -> None:
    ctx = _context(())
    md = render_markdown(ctx)
    html = render_html(ctx)
    assert "No se han detectado hallazgos" in md
    assert "No se han detectado hallazgos" in html
    assert "| # | Severidad" not in md
    assert "Resumen ejecutivo" in md and "Limitaciones" in md


def test_report_with_one_finding() -> None:
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    md = render_markdown(ctx)
    assert "1 hallazgo" in md
    assert "WIFI-OPEN" in md
    assert "Alta" in md


def test_narrative_agrees_in_number_with_the_counts() -> None:
    """Coherencia gramatical (T-F5-04): con 1 hallazgo se dice '1 sigue abierto'.

    La captura real de Bruce deja una sesion con un solo hallazgo abierto y una
    sola comprobacion no evaluada; el resumen decía '1 sigue abiertos' y '1
    comprobacion no se han podido evaluar'.
    """
    ctx = replace(
        _context((_finding("WIFI-WPS", "media", "Red con WPS activado", "aa:bb:cc:dd:ee:01"),)),
        gaps=({"rule_id": "WIFI-CONFIG-DRIFT", "motivo": "no hay sesiones previas"},),
    )
    md = render_markdown(ctx)
    html = render_html(ctx)
    assert "1 sigue abierto." in md
    assert "sigue abiertos" not in md
    assert "1 comprobacion no se ha podido evaluar" in md
    assert "1 sigue abierto." in html
    assert "1 comprobacion no se ha podido evaluar" in html


def _summary_paragraphs(md: str) -> list[str]:
    """Lineas narrativas del Resumen ejecutivo, sin el titulo, la tabla ni las viñetas.

    T-F6-01 S3.3 anade al resumen una viñeta por severidad presente ("critica: ...");
    la narrativa original sigue siendo de dos parrafos, y esa es la cifra que se
    comprueba aqui.
    """
    resumen = md.split("## Resumen ejecutivo", 1)[1].split("## Alcance y metodo", 1)[0]
    return [
        line
        for line in resumen.splitlines()
        if line.strip() and not line.startswith("|") and not line.startswith("-")
    ]


def test_executive_summary_has_two_narrative_paragraphs_before_the_table() -> None:
    """D6: el resumen ejecutivo narra el contexto y los riesgos antes de la tabla."""
    ctx = _context(
        (
            _finding("WIFI-OPEN", "critica", "Red abierta sin autenticacion", "aa:bb:cc:dd:ee:01"),
            _finding("WIFI-WEP", "alta", "Red con WEP", "aa:bb:cc:dd:ee:01"),
            _finding("WIFI-TRANSIENT", "info", "Red efimera", "22:33:44:55:66:77"),
        )
    )
    md = render_markdown(ctx)
    parrafos = _summary_paragraphs(md)
    assert len(parrafos) == 2
    # La narrativa va antes de la tabla por severidad.
    assert md.index(parrafos[0]) < md.index("| Severidad | Hallazgos |")
    assert md.index(parrafos[1]) < md.index("| Severidad | Hallazgos |")
    # Parrafo 1: contexto. Parrafo 2: riesgos y conclusion.
    assert "Oficina" in parrafos[0] and "Oficina-A" in parrafos[0]
    assert "2026-10-24" in parrafos[0]
    assert "WIFI-OPEN" in parrafos[1] and "Conclusion accionable" in parrafos[1]
    # T-F6-01 S3.3: una linea por severidad presente, sin inventar severidades vacias.
    assert "- critica: compromiso activo confirmado" in md
    assert "- alta: riesgo inmediato" in md
    assert "- info: contexto relevante" in md
    assert "- media: requiere" not in md  # no hay hallazgos de severidad media
    assert "Los graficos (barras por severidad y histograma de canales) estan en la" in md
    html = render_html(ctx)
    # La portada va antes del resumen: se cuentan solo los parrafos del resumen.
    resumen_html = html.split("<h2>Resumen ejecutivo</h2>", 1)[1].split(
        "<h2>Alcance y metodo</h2>", 1
    )[0]
    assert resumen_html.count("<p>") == 2
    assert "<table>" in resumen_html


def test_narrative_does_not_invent_data() -> None:
    """Todo lo que dice la narrativa existe en el contexto: SSID, severidades y huecos."""
    ctx = _context(
        (
            _finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),
            _finding("WIFI-WPS", "media", "WPS activado", "aa:bb:cc:dd:ee:01"),
        )
    )
    parrafos = _summary_paragraphs(render_markdown(ctx))
    ssids = {net.ssid for net in ctx.networks}
    assert "Oficina-A" in parrafos[0] and "Oficina-A" in ssids
    assert "2 hallazgos" in parrafos[1]
    assert "alta" in parrafos[1] and "media" in parrafos[1]
    # Sin hallazgos, la narrativa lo dice y no afirma que el entorno sea seguro.
    sin_hallazgos = _summary_paragraphs(render_markdown(_context(())))
    assert len(sin_hallazgos) == 2
    assert "No se han detectado hallazgos" in sin_hallazgos[1]


def test_narrative_escapes_malicious_ssid() -> None:
    ctx = ReportContext(
        session=_session(),
        findings=(),
        networks=(
            NetworkFact(
                bssid="aa:bb:cc:dd:ee:10",
                ssid="<script>alert(1)</script>",
                channel=1,
                rssi=-50,
                security="open",
            ),
        ),
        clients=(),
        observations=(),
        catalog_version=1,
        generated_at=GENERATED,
    )
    md = render_markdown(ctx)
    html = render_html(ctx)
    assert "<script>alert(1)</script>" not in md
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in md and "&lt;script&gt;" in html


def test_report_with_many_findings_is_ordered_by_severity() -> None:
    findings = (
        _finding("WIFI-TRANSIENT", "info", "Red efimera", "22:33:44:55:66:77"),
        _finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),
        _finding("WIFI-WEP", "alta", "Red WEP", "11:22:33:44:55:02"),
    )
    ctx = _context(tuple(sorted(findings, key=lambda f: f.id)))
    md = render_markdown(ctx)
    positions = [md.index(name) for name in ("Red abierta", "Red WEP", "Red efimera")]
    assert positions == sorted(positions)


def test_malicious_ssid_is_escaped_in_html() -> None:
    ctx = ReportContext(
        session=_session(),
        findings=(),
        networks=(
            NetworkFact(
                bssid="aa:bb:cc:dd:ee:09",
                ssid="<img onerror=alert(1)>",
                channel=1,
                rssi=-50,
                security="open",
            ),
        ),
        clients=(),
        observations=(),
        catalog_version=1,
        generated_at=GENERATED,
    )
    html = render_html(ctx)
    assert "<img onerror" not in html
    assert "&lt;img onerror=alert(1)&gt;" in html
    md = render_markdown(ctx)
    assert "<img onerror" not in md
    assert "&lt;img onerror=alert(1)&gt;" in md


def test_html_is_self_contained() -> None:
    html = render_html(
        _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    )
    assert "<script" not in html
    assert "http://" not in html and "https://" not in html
    assert "<style>" in html
    assert html.startswith("<!DOCTYPE html>")


def test_evidence_hashes_are_stable() -> None:
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    first = json.dumps(build_evidence(ctx), sort_keys=True)
    second = json.dumps(build_evidence(ctx), sort_keys=True)
    assert first == second
    evidence = json.loads(first)
    assert evidence["schema"] == "m5wireless/evidence/1"
    assert len(evidence["findings"]) == 1


def test_write_report_and_verify_evidence(tmp_path: Path) -> None:
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True)
    (artifacts / "captura.log").write_bytes(b"Found network: Ch: 6\n")
    digest = __import__("hashlib").sha256(b"Found network: Ch: 6\n").hexdigest()
    session = _session(artifacts=(Artifact("captura.log", "artifacts/captura.log", digest, 20),))
    (tmp_path / "hashes.json").write_text(
        json.dumps(
            {
                "generated": GENERATED.isoformat(),
                "algorithm": "sha256",
                "artifacts": [
                    {
                        "nombre": "captura.log",
                        "ruta": "artifacts/captura.log",
                        "sha256": digest,
                        "bytes": 20,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),), session)
    written = write_report(tmp_path, ctx)
    names = {p.name for p in written}
    assert {"report.md", "report.html", "evidence.json"} <= names
    check = verify_evidence(tmp_path)
    assert check["ok"] is True
    # 1 artefacto + los dos informes generados (report.md, report.html).
    assert check["comprobados"] == 3

    # Manipular el artefacto rompe la verificacion.
    (artifacts / "captura.log").write_bytes(b"Found network: Ch: 6 (alterado)\n")
    broken = verify_evidence(tmp_path)
    assert broken["ok"] is False
    assert broken["diferentes"] == ["artifacts/captura.log"]


def test_verify_evidence_detects_missing_and_unregistered_files(tmp_path: Path) -> None:
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir(parents=True)
    (artifacts / "a.log").write_bytes(b"a")
    (artifacts / "b.log").write_bytes(b"b")
    import hashlib

    (tmp_path / "hashes.json").write_text(
        json.dumps(
            {
                "generated": GENERATED.isoformat(),
                "algorithm": "sha256",
                "artifacts": [
                    {
                        "nombre": "a.log",
                        "ruta": "artifacts/a.log",
                        "sha256": hashlib.sha256(b"a").hexdigest(),
                        "bytes": 1,
                    },
                    {
                        "nombre": "c.log",
                        "ruta": "artifacts/c.log",
                        "sha256": hashlib.sha256(b"c").hexdigest(),
                        "bytes": 1,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    result = verify_evidence(tmp_path)
    assert result["ok"] is False
    assert result["faltan"] == ["artifacts/c.log"]
    assert result["sin_hash"] == ["artifacts/b.log"]


def test_undeclared_metadata_is_a_gap_not_a_hole(tmp_path: Path) -> None:
    """T-F1-03: si un metadato no se declara, el informe lo dice y avisa."""
    from m5wireless.store import SQLiteStore

    root = tmp_path / "sessions"
    store = SQLiteStore(tmp_path / "meta.db")
    create_session(store, "Sin metadatos", root=root, inicio=T0)
    ctx = build_context(store, "20261024-sin-metadatos")
    store.close()
    assert len(ctx.metadata_gaps) == 4
    md = render_markdown(ctx)
    html = render_html(ctx)
    assert "Metadatos sin declarar" in md
    assert "defendibilidad" in md
    assert "Operador: no declarado" in md
    assert "Metadatos sin declarar" in html
    assert "defendibilidad" in html


def test_declared_metadata_leaves_no_gap_section(tmp_path: Path) -> None:
    """T-F1-03: con los cuatro campos declarados no hay aviso en el informe."""
    from m5wireless.store import SQLiteStore

    root = tmp_path / "sessions"
    store = SQLiteStore(tmp_path / "meta2.db")
    session = create_session(
        store,
        "Con metadatos",
        root=root,
        inicio=T0,
        operador="Sammi",
        lugar="Oficina",
        alcance="Redes autorizadas",
        dispositivo="M5StickC Plus2",
    )
    ctx = build_context(store, session.id)
    store.close()
    assert ctx.metadata_gaps == ()
    md = render_markdown(ctx)
    assert "Metadatos sin declarar" not in md
    assert "Dispositivo: M5StickC Plus2" in md


def test_report_cli_writes_files_for_the_demo_session(tmp_path: Path) -> None:
    from dataclasses import replace

    from m5wireless.cli import main
    from m5wireless.findings.engine import context_from_fixture, evaluate_session
    from m5wireless.session import close_session, create_session
    from m5wireless.store import SQLiteStore

    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    store = SQLiteStore(db)
    fixture = Path(__file__).parent / "fixtures" / "assessment" / "redes.json"
    ctx = replace(context_from_fixture(fixture), session_id=DEMO_SESSION)
    session = create_session(
        store, "Auditoria WiFi demo", root=root, inicio=T0, session_id=DEMO_SESSION
    )
    evaluate_session(store, ctx)
    close_session(store, session.id, root=root, closed_at=T0)
    store.close()

    code = main(["report", "--session", DEMO_SESSION, "--db", str(db), "--root", str(root)])
    assert code == 0
    assert (root / DEMO_SESSION / "report.md").is_file()
    assert (root / DEMO_SESSION / "report.html").is_file()
    assert (root / DEMO_SESSION / "evidence.json").is_file()


@pytest.mark.parametrize("fmt", ["md", "html"])
def test_single_format_works(fmt: str) -> None:
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    text = render_markdown(ctx) if fmt == "md" else render_html(ctx)
    assert "WIFI-OPEN" in text


def test_report_files_are_part_of_the_integrity_check(tmp_path: Path) -> None:
    """El propio informe queda registrado en `hashes.json`: si alguien lo
    manipula tras generarlo, `verify_evidence` lo detecta."""
    from dataclasses import replace

    from m5wireless.findings.engine import context_from_fixture, evaluate_session
    from m5wireless.report.context import build_context
    from m5wireless.report.evidence import verify_evidence
    from m5wireless.report.writer import write_report
    from m5wireless.session import close_session, create_session
    from m5wireless.store import SQLiteStore

    root = tmp_path / "sessions"
    store = SQLiteStore(tmp_path / "integrity.db")
    fixture = Path(__file__).parent / "fixtures" / "assessment" / "redes.json"
    ctx = replace(context_from_fixture(fixture), session_id=INTEGRITY_SESSION)
    session = create_session(
        store, "Integridad", root=root, inicio=T0, session_id=INTEGRITY_SESSION
    )
    evaluate_session(store, ctx)
    close_session(store, session.id, root=root, closed_at=T0)
    directory = root / session.id
    write_report(directory, build_context(store, session.id))

    hashes = json.loads((directory / "hashes.json").read_text(encoding="utf-8"))
    rutas = {entry["ruta"] for entry in hashes["artifacts"]}
    assert {"report.md", "report.html"} <= rutas
    assert verify_evidence(directory)["ok"] is True

    (directory / "report.md").write_text("informe manipulado", encoding="utf-8")
    result = verify_evidence(directory)
    assert result["ok"] is False
    assert result["diferentes"] == ["report.md"]
    store.close()


def test_report_declares_checks_that_could_not_be_evaluated() -> None:
    """El informe dice al cliente que la ausencia de hallazgos no es un aprobado."""
    ctx = ReportContext(
        session=_session(),
        findings=(),
        networks=(NetworkFact(bssid="11:22:33:44:55:01", ssid="Red", channel=6, rssi=-50),),
        clients=(),
        observations=(),
        catalog_version=1,
        generated_at=GENERATED,
        previous_sessions=0,
        gaps=(
            {"rule_id": "WIFI-OPEN", "motivo": "la fuente no aporta el campo de seguridad"},
            {"rule_id": "WIFI-WPS", "motivo": "ningun parser entrega el flag WPS"},
        ),
    )
    markdown = render_markdown(ctx)
    html = render_html(ctx)
    assert "Comprobaciones no evaluadas" in markdown
    assert "No significa que la red cumpla" in markdown
    assert "WIFI-OPEN" in markdown and "WIFI-WPS" in markdown
    assert "Comprobaciones no evaluadas" in html
    assert "gap-note" in html


def test_build_context_computes_the_gaps_from_the_store(tmp_path: Path) -> None:
    """Sin datos de seguridad y sin sesiones previas, las reglas dependientes se listan."""
    from m5wireless.store import SQLiteStore

    store = SQLiteStore(tmp_path / "g.db")
    root = tmp_path / "sessions"
    session = create_session(store, "Sin seguridad", root=root, cliente="Acme", inicio=T0)
    close_session(store, session.id, root=root, closed_at=T0)
    ctx = build_context(store, session.id)
    rule_ids = {gap["rule_id"] for gap in ctx.gaps}
    assert {
        "WIFI-OPEN",
        "WIFI-WEP",
        "WIFI-CLIENT-OPEN",
        "WIFI-WPS",
        "WIFI-CONFIG-DRIFT",
    } <= rule_ids
    assert ctx.previous_sessions == 0
    store.close()


def test_build_context_lists_the_client_gap_when_no_clients_are_seen(tmp_path: Path) -> None:
    """T-F5-04: sin clientes en la captura, WIFI-CLIENT-OPEN no se pudo evaluar.

    La seguridad si esta aportada (wpa2), asi que WIFI-OPEN no es un hueco: el
    informe no puede dar por buena la regla de cliente abierto con un cero de
    clientes, y lo dice.
    """
    from m5wireless.models import Network, NetworkSeen
    from m5wireless.store import SQLiteStore

    store = SQLiteStore(tmp_path / "g3.db")
    root = tmp_path / "sessions"
    session = create_session(store, "Sin clientes", root=root, inicio=T0)
    store.apply(
        NetworkSeen(
            timestamp=T0,
            firmware="bruce",
            source="sdcard",
            raw_line="mgmt aa:bb:cc:dd:ee:02 security=wpa2 wps=False",
            network=Network(
                bssid="aa:bb:cc:dd:ee:02",
                ssid="Red",
                channel=None,
                rssi=None,
                security="wpa2",
                wps=False,
            ),
        )
    )
    close_session(store, session.id, root=root, closed_at=T0)
    ctx = build_context(store, session.id)
    rule_ids = {gap["rule_id"] for gap in ctx.gaps}
    assert "WIFI-CLIENT-OPEN" in rule_ids
    assert "WIFI-OPEN" not in rule_ids
    markdown = render_markdown(ctx)
    assert "WIFI-CLIENT-OPEN" in markdown
    store.close()


def _annex_rows(markdown: str, section: str) -> list[str]:
    """Filas de la tabla del anexo tecnico de una seccion ('Redes observadas')."""
    block = markdown.split(f"### {section}", 1)[1]
    block = block.split("\n### ", 1)[0].split("\n## ", 1)[0]
    return [line for line in block.splitlines() if line.startswith("| `")]


def _finding_table_rows(markdown: str) -> list[str]:
    """Filas de la tabla de hallazgos del resumen (las que empiezan por el indice)."""
    block = markdown.split("## Hallazgos", 1)[1].split("## Detalle", 1)[0]
    return [
        line for line in block.splitlines() if line.startswith("| ") and not line.startswith("| # ")
    ]


def test_report_annex_lists_the_fixture_networks_and_clients(tmp_path: Path) -> None:
    """T-F1-06 (a): con el fixture, el anexo tecnico muestra 5 redes y 2 clientes, no 0.

    Cierra la contradiccion D3: el informe ya no puede decir 'Redes observadas: 0'
    mientras lista hallazgos que citan esas redes.
    """
    from m5wireless.cli import _persist_fixture
    from m5wireless.findings.engine import context_from_store
    from m5wireless.store import SQLiteStore

    store = SQLiteStore(tmp_path / "anexo.db")
    root = tmp_path / "sessions"
    fixture = Path(__file__).parent / "fixtures" / "assessment" / "redes.json"
    session = create_session(store, "Anexo del fixture", root=root, inicio=T0)
    fixture_ctx = replace(context_from_fixture(fixture), session_id=session.id)
    _persist_fixture(store, fixture_ctx)
    evaluate_session(store, context_from_store(store, session.id))
    close_session(store, session.id, root=root, closed_at=T0)
    ctx = build_context(store, session.id)
    store.close()

    assert len(ctx.networks) == 5
    assert len(ctx.clients) == 2
    markdown = render_markdown(ctx)
    html = render_html(ctx)
    assert "Redes observadas: 5" in markdown
    assert "clientes observados: 2" in markdown
    assert len(_annex_rows(markdown, "Redes observadas")) == 5
    assert len(_annex_rows(markdown, "Clientes observados")) == 2
    assert "Sin redes registradas" not in markdown
    assert "Sin clientes registrados" not in markdown
    assert "Sin datos observados" not in markdown
    assert "Sin redes registradas" not in html
    assert "Sin clientes registrados" not in html
    for bssid in sorted(net.bssid for net in ctx.networks):
        assert bssid in markdown and bssid in html


def test_report_says_sin_datos_observados_when_the_store_is_empty(tmp_path: Path) -> None:
    """T-F1-06 (b): store vacio + hallazgos que citan activos = 'sin datos observados'.

    El informe nunca afirma '0 redes' cuando a la vez detalla hallazgos con BSSID:
    eso es una contradiccion, no un dato. Si no hay hallazgos, el 0 si es honesto.
    """
    from m5wireless.store import SQLiteStore

    store = SQLiteStore(tmp_path / "vacio.db")
    root = tmp_path / "sessions"
    session = create_session(store, "Store vacio", root=root, inicio=T0)
    store.save_finding(
        _finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01", session_id=session.id)
    )
    store.save_finding(
        _finding(
            "WIFI-CLIENT-OPEN",
            "media",
            "Cliente asociado a una red abierta",
            "aa:bb:cc:dd:ee:01",
            session_id=session.id,
            client_mac="aa:aa:aa:aa:aa:01",
        )
    )
    close_session(store, session.id, root=root, closed_at=T0)
    ctx = build_context(store, session.id)
    store.close()

    assert ctx.networks == ()
    assert ctx.clients == ()
    markdown = render_markdown(ctx)
    html = render_html(ctx)
    assert "Redes observadas: sin datos observados" in markdown
    assert "clientes observados: sin datos observados" in markdown
    assert "Redes observadas: 0" not in markdown
    assert "Clientes observados: 0" not in markdown
    assert "Redes observadas: 0." not in html
    assert "Clientes observados: 0." not in html
    assert "Sin datos observados" in markdown and "aa:bb:cc:dd:ee:01" in markdown
    assert "Sin datos observados" in html and "aa:bb:cc:dd:ee:01" in html
    assert "sin datos observados" in markdown.split("## Alcance y metodo")[0]


def test_report_with_empty_store_and_no_findings_reports_zero(tmp_path: Path) -> None:
    """Sin hallazgos y sin redes, el 0 es correcto: no hay contradiccion que matizar."""
    from m5wireless.store import SQLiteStore

    store = SQLiteStore(tmp_path / "vacio2.db")
    root = tmp_path / "sessions"
    session = create_session(store, "Sin nada", root=root, inicio=T0)
    close_session(store, session.id, root=root, closed_at=T0)
    ctx = build_context(store, session.id)
    store.close()
    markdown = render_markdown(ctx)
    assert "Redes observadas: 0" in markdown
    assert "Sin redes registradas" in markdown
    assert "Sin datos observados" not in markdown


def test_report_version_app_matches_the_package_version(tmp_path: Path) -> None:
    """T-F1-06 (c): la version anotada en la sesion es la real del paquete."""
    from m5wireless import __version__
    from m5wireless.store import SQLiteStore

    store = SQLiteStore(tmp_path / "version.db")
    root = tmp_path / "sessions"
    session = create_session(store, "Version real", root=root, inicio=T0)
    close_session(store, session.id, root=root, closed_at=T0)
    ctx = build_context(store, session.id)
    store.close()

    assert ctx.session.version_app == __version__
    markdown = render_markdown(ctx)
    html = render_html(ctx)
    assert f"Spectra {__version__}" in markdown
    assert f"Spectra {__version__}" in html
    assert "sin version" not in markdown
    assert "sin version" not in html


def test_build_context_no_gap_when_rules_fire(tmp_path: Path) -> None:
    """Si la fuente aporta seguridad, las reglas disparan y no se listan como gap."""
    from m5wireless.store import SQLiteStore

    store = SQLiteStore(tmp_path / "g2.db")
    root = tmp_path / "sessions"
    fixture = Path(__file__).parent / "fixtures" / "assessment" / "redes.json"
    session = create_session(store, "Con seguridad", root=root, inicio=T0)
    evaluate_session(store, replace(context_from_fixture(fixture), session_id=session.id))
    close_session(store, session.id, root=root, closed_at=T0)
    ctx = build_context(store, session.id)
    fired = {finding.rule_id for finding in ctx.findings}
    assert "WIFI-OPEN" in fired
    assert all(gap["rule_id"] not in fired for gap in ctx.gaps)
    store.close()


# --- T-F2-01: PDF por chromium headless (misma plantilla HTML, sin WeasyPrint) ---


def test_find_chromium_sin_navegador_devuelve_none(monkeypatch) -> None:
    """Sin M5W_CHROMIUM_PATH y sin rutas candidatas, no hay navegador."""
    monkeypatch.delenv("M5W_CHROMIUM_PATH", raising=False)
    monkeypatch.setattr("m5wireless.report.pdf._candidate_paths", list)
    assert find_chromium() is None


def test_render_pdf_sin_chromium_da_error_claro(tmp_path: Path, monkeypatch) -> None:
    """El mensaje dice que no se encontro chromium y como fijar la variable."""
    monkeypatch.delenv("M5W_CHROMIUM_PATH", raising=False)
    monkeypatch.setattr("m5wireless.report.pdf._candidate_paths", list)
    with pytest.raises(ChromiumNotFoundError) as excinfo:
        render_pdf("<html><body>x</body></html>", tmp_path / "report.pdf")
    message = str(excinfo.value)
    assert "no se encontro chromium" in message
    assert "M5W_CHROMIUM_PATH" in message
    assert not (tmp_path / "report.pdf").exists()


def test_render_pdf_con_M5W_CHROMIUM_PATH_inexistente_lo_dice(tmp_path: Path, monkeypatch) -> None:
    """Una variable mal fijada se reporta como error de configuracion, no como ausencia."""
    monkeypatch.setenv("M5W_CHROMIUM_PATH", str(tmp_path / "no-existe.exe"))
    with pytest.raises(ChromiumNotFoundError) as excinfo:
        render_pdf("<html><body>x</body></html>", tmp_path / "report.pdf")
    assert "no existe" in str(excinfo.value)


def test_write_report_pdf_sin_navegador_no_deja_un_pdf_a_medias(
    tmp_path: Path, monkeypatch
) -> None:
    """El md y el html se escriben; el pdf falla con mensaje claro y sin fichero roto."""
    monkeypatch.delenv("M5W_CHROMIUM_PATH", raising=False)
    monkeypatch.setattr("m5wireless.report.pdf._candidate_paths", list)
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    with pytest.raises(ChromiumNotFoundError):
        write_report(tmp_path, ctx, ("md", "html", "pdf"))
    assert (tmp_path / "report.md").is_file() and (tmp_path / "report.html").is_file()
    assert not (tmp_path / "report.pdf").exists()


def test_write_report_rechaza_formatos_desconocidos(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        write_report(tmp_path, _context(()), ("docx",))


def test_report_pdf_se_genera_con_chromium_headless(tmp_path: Path) -> None:
    """T-F2-01: el mismo contexto del HTML produce un PDF real (cabecera %PDF)."""
    binary = find_chromium()
    if binary is None:
        pytest.skip(
            "no hay chromium/edge en el sistema: instala Google Chrome o fija "
            "M5W_CHROMIUM_PATH para generar el PDF"
        )
    ctx = _context(
        (
            _finding("WIFI-OPEN", "critica", "Red abierta sin autenticacion", "aa:bb:cc:dd:ee:01"),
            _finding("WIFI-WEP", "alta", "Red con WEP", "aa:bb:cc:dd:ee:01"),
        )
    )
    written = write_report(tmp_path, ctx, ("md", "html", "pdf"))
    pdf = tmp_path / "report.pdf"
    assert pdf in written and pdf.is_file()
    data = pdf.read_bytes()
    assert data[:4] == b"%PDF"
    assert len(data) > 1000, "el PDF esta vacio o truncado"
    hashes = json.loads((tmp_path / "hashes.json").read_text(encoding="utf-8"))
    recorded = {entry["ruta"] for entry in hashes["artifacts"]}
    assert "report.pdf" in recorded


# --- T-F2-04: el PDF entra en la cadena de custodia (hashes.json con SHA-256 y bytes) ---


def _chromium_or_skip() -> None:
    """Saltar los tests de PDF si no hay navegador, sin ocultar el requisito."""
    if find_chromium() is None:
        pytest.skip(
            "no hay chromium/edge en el sistema: instala Google Chrome o fija "
            "M5W_CHROMIUM_PATH para generar el PDF"
        )


def test_pdf_registered_with_real_hash_and_bytes(tmp_path: Path) -> None:
    """T-F2-04: `report.pdf` queda en `hashes.json` con su SHA-256 y sus bytes reales."""
    _chromium_or_skip()
    ctx = _context(
        (
            _finding("WIFI-OPEN", "critica", "Red abierta sin autenticacion", "aa:bb:cc:dd:ee:01"),
            _finding("WIFI-WEP", "alta", "Red con WEP", "aa:bb:cc:dd:ee:01"),
        )
    )
    write_report(tmp_path, ctx, ("md", "html", "pdf"))
    hashes = json.loads((tmp_path / "hashes.json").read_text(encoding="utf-8"))
    entries = {entry["ruta"]: entry for entry in hashes["artifacts"]}
    assert "report.pdf" in entries
    entry = entries["report.pdf"]
    pdf = tmp_path / "report.pdf"
    data = pdf.read_bytes()
    assert entry["nombre"] == "report.pdf"
    assert entry["sha256"] == hashlib.sha256(data).hexdigest()
    assert entry["bytes"] == len(data) == pdf.stat().st_size
    check = verify_evidence(tmp_path)
    assert check["ok"] is True
    assert check["comprobados"] == 3  # report.md, report.html, report.pdf


def test_pdf_paths_are_relative_posix_and_self_hash_is_absent(tmp_path: Path) -> None:
    """Las rutas registradas son relativas a la sesion en POSIX y `hashes.json` no se hashea."""
    _chromium_or_skip()
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    write_report(tmp_path, ctx, ("html", "pdf"))
    hashes = json.loads((tmp_path / "hashes.json").read_text(encoding="utf-8"))
    rutas = [entry["ruta"] for entry in hashes["artifacts"]]
    assert rutas == ["report.html", "report.pdf"]
    for ruta in rutas:
        assert not Path(ruta).is_absolute()
        assert "\\" not in ruta
        assert not ruta.startswith(str(tmp_path))
    assert "hashes.json" not in rutas  # referencia circular: no se hashea a si mismo


def test_pdf_regenerated_updates_the_hash_and_verify_stays_coherent(tmp_path: Path) -> None:
    """Regenerar el PDF actualiza el hash; manipularlo después lo detecta `verify_evidence`."""
    _chromium_or_skip()
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    write_report(tmp_path, ctx, ("pdf",))
    first = json.loads((tmp_path / "hashes.json").read_text(encoding="utf-8"))["artifacts"][0]
    assert first["ruta"] == "report.pdf"
    assert verify_evidence(tmp_path)["ok"] is True
    # Solo se pide el PDF: las entradas ya registradas no se pierden.
    write_report(tmp_path, ctx, ("pdf",))
    hashes = json.loads((tmp_path / "hashes.json").read_text(encoding="utf-8"))
    assert len(hashes["artifacts"]) == 1
    assert verify_evidence(tmp_path)["ok"] is True
    (tmp_path / "report.pdf").write_bytes(b"%PDF\nmanipulado\n")
    broken = verify_evidence(tmp_path)
    assert broken["ok"] is False
    assert broken["diferentes"] == ["report.pdf"]


# --- T-F2-02: portada y branding configurable (M5W_BRAND_NAME / M5W_BRAND_LOGO) ---


def test_cover_shows_brand_operator_client_date_version_and_hashes() -> None:
    """La portada del HTML lleva marca, operador, cliente, fecha, version e integridad."""
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    html = render_html(ctx)
    assert "class='cover'" in html
    assert "Operador" in html and "Sammi" in html
    assert "Cliente" in html and "Acme" in html
    assert "2026-10-24T10:00:00" in html  # fecha de generacion del contexto
    assert "Spectra 3.5.0" in html  # marca visible + version de la aplicacion
    assert "Catalogo de reglas" in html and "v1" in html
    assert evidence_sha256(ctx) in html
    assert len(evidence_sha256(ctx)) == 64


def test_cover_integrity_hash_is_recalculated_and_stable() -> None:
    """El hash de la portada se calcula sobre la evidencia, no se inventa."""
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    first = render_html(ctx)
    second = render_html(ctx)
    digest = hashlib.sha256(
        json.dumps(build_evidence(ctx), sort_keys=True, ensure_ascii=False, default=str).encode(
            "utf-8"
        )
    ).hexdigest()
    assert digest == evidence_sha256(ctx)
    assert digest in first and digest in second
    # Un hallazgo mas cambia la evidencia y, por tanto, el hash de la portada.
    with_more = _context(
        (
            _finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),
            _finding("WIFI-WEP", "media", "Red con WEP", "aa:bb:cc:dd:ee:01"),
        )
    )
    assert digest not in render_html(with_more)


def test_cover_lists_artifact_hashes_from_the_session() -> None:
    """Los hashes de la portada son los artefactos reales de la sesion."""
    digest = hashlib.sha256(b"Found network: Ch: 6\n").hexdigest()
    session = _session(artifacts=(Artifact("captura.log", "artifacts/captura.log", digest, 20),))
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),), session)
    html = render_html(ctx)
    assert "captura.log (20 bytes)" in html
    assert digest in html
    # Sin artefactos, la portada lo dice: no hay hashes que mostrar.
    assert "no hay hashes que mostrar" in render_html(_context(()))


def test_artifact_table_lists_relative_path_bytes_and_sha256() -> None:
    """T-F3-04: la tabla de artefactos lista ruta relativa, bytes y SHA-256 en md y html."""
    digest = hashlib.sha256(b"Found network: Ch: 6\n").hexdigest()
    session = _session(artifacts=(Artifact("captura.log", "artifacts/captura.log", digest, 20),))
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),), session)
    markdown = render_markdown(ctx)
    html = render_html(ctx)
    assert "| Artefacto | Ruta relativa | Bytes | SHA-256 |" in markdown
    assert "| captura.log | `artifacts/captura.log` | 20 |" in markdown
    assert f"`{digest}`" in markdown
    assert "<th>Artefacto</th><th>Ruta relativa</th><th>Bytes</th><th>SHA-256</th>" in html
    assert "<td><code>artifacts/captura.log</code></td><td>20</td>" in html
    assert digest in html
    # La portada del HTML (la misma plantilla que se imprime al PDF) tambien cita la ruta.
    assert "en <code>artifacts/captura.log</code>" in html
    # Sin artefactos no se inventa la tabla: se dice expresamente que no hay.
    assert "Sin artefactos asociados a la sesion." in render_markdown(_context(()))
    assert "Sin artefactos asociados a la sesion." in render_html(_context(()))


def test_pdf_prints_the_artifact_table_from_the_same_html(tmp_path: Path) -> None:
    """T-F3-04: el PDF se imprime del HTML con la tabla de artefactos (ruta, bytes, hash)."""
    binary = find_chromium()
    if binary is None:
        pytest.skip("no hay chromium/edge: no se puede comprobar el PDF")
    digest = hashlib.sha256(b"Found network: Ch: 6\n").hexdigest()
    session = _session(artifacts=(Artifact("captura.log", "artifacts/captura.log", digest, 20),))
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),), session)
    write_report(tmp_path, ctx, ("html", "pdf"))
    html_text = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "<th>Ruta relativa</th>" in html_text
    assert "artifacts/captura.log" in html_text
    assert digest in html_text
    data = (tmp_path / "report.pdf").read_bytes()
    assert data[:4] == b"%PDF" and len(data) > 1000, "el PDF esta vacio o truncado"
    hashes = json.loads((tmp_path / "hashes.json").read_text(encoding="utf-8"))
    assert "report.pdf" in {entry["ruta"] for entry in hashes["artifacts"]}


def test_brand_name_env_changes_the_cover_without_touching_code(monkeypatch) -> None:
    """Cambiar M5W_BRAND_NAME cambia la portada del HTML y del Markdown."""
    monkeypatch.setenv("M5W_BRAND_NAME", "Acme Security Labs")
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    html = render_html(ctx)
    markdown = render_markdown(ctx)
    assert "<h1>Acme Security Labs</h1>" in html
    assert "- Marca: Acme Security Labs" in markdown
    assert "<h1>m5wireless</h1>" not in html


def test_default_visible_brand_is_spectra(monkeypatch) -> None:
    """T-F2-03: la marca visible por defecto es Spectra, no el nombre tecnico."""
    monkeypatch.delenv("M5W_BRAND_NAME", raising=False)
    monkeypatch.delenv("M5W_BRAND_TAGLINE", raising=False)
    html = render_html(_context(()))
    markdown = render_markdown(_context(()))
    assert "<h1>Spectra</h1>" in html
    assert "- Marca: Spectra" in markdown
    assert "Spectra convierte una captura WiFi" in html
    assert "Spectra convierte una captura WiFi" in markdown
    # El nombre tecnico del modulo no se usa como marca en la portada.
    assert "m5wireless" not in html
    assert "m5wireless" not in markdown


def test_canonical_tagline_is_the_single_registered_phrase() -> None:
    """T-F4-01: la frase canonica de posicionamiento es una sola, literal.

    El defecto de `brand_tagline()` debe coincidir character a character con la
    frase registrada en SEGUIMIENTO.md (seccion 'Frase canonica de posicionamiento'),
    sin variantes de puntuacion ni de palabras.
    """
    canonical = (
        "Spectra convierte una captura WiFi en un informe defendible con hallazgos, "
        "evidencia y cadena de custodia."
    )
    assert DEFAULT_BRAND_TAGLINE == canonical


def test_brand_tagline_env_overrides_the_default_tagline(monkeypatch) -> None:
    """M5W_BRAND_TAGLINE cambia la frase de marca sin tocar codigo."""
    monkeypatch.setenv("M5W_BRAND_TAGLINE", "Marca propia de Acme")
    html = render_html(_context(()))
    markdown = render_markdown(_context(()))
    assert "Marca propia de Acme" in html
    assert "Marca propia de Acme" in markdown
    assert "Spectra convierte" not in html


def test_brand_name_is_escaped_in_the_cover(monkeypatch) -> None:
    """Una marca con angulares no se convierte en HTML ejecutable."""
    monkeypatch.setenv("M5W_BRAND_NAME", "Acme <script>alert(1)</script>")
    html = render_html(_context(()))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_brand_logo_env_embeds_the_image_as_data_uri(tmp_path: Path, monkeypatch) -> None:
    """M5W_BRAND_LOGO con un fichero real se incrusta como data URI (autocontenido)."""
    logo = tmp_path / "logo.png"
    logo.write_bytes(b"\x89PNG\r\n\x1a\n" + b"datos")
    monkeypatch.setenv("M5W_BRAND_LOGO", str(logo))
    html = render_html(_context(()))
    assert 'class="brand-logo"' in html
    assert "data:image/png;base64," in html
    # Sin logo configurado, se usa el emblema SVG embebido.
    monkeypatch.delenv("M5W_BRAND_LOGO")
    assert "brand-logo" not in render_html(_context(()))
    assert 'class="brand-mark"' in render_html(_context(()))


def test_brand_logo_env_ignores_a_missing_file(tmp_path: Path, monkeypatch) -> None:
    """Un logo que no existe no rompe el informe: cae al emblema por defecto."""
    monkeypatch.setenv("M5W_BRAND_LOGO", str(tmp_path / "no-existe.png"))
    html = render_html(_context(()))
    assert 'class="brand-mark"' in html
    assert "brand-logo" not in html


def test_pdf_cover_is_the_same_html(tmp_path: Path, monkeypatch) -> None:
    """El PDF se imprime del mismo HTML: la portada con la marca esta en el PDF."""
    binary = find_chromium()
    if binary is None:
        pytest.skip("no hay chromium/edge: no se puede comprobar el PDF")
    monkeypatch.setenv("M5W_BRAND_NAME", "Acme Security Labs")
    ctx = _context((_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),))
    write_report(tmp_path, ctx, ("html", "pdf"))
    html_text = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "Acme Security Labs" in html_text
    data = (tmp_path / "report.pdf").read_bytes()
    assert data[:4] == b"%PDF"
    assert len(data) > 1000, "el PDF esta vacio o truncado"
    # El PDF se imprime del HTML anterior: la portada con la marca es la misma
    # plantilla (el texto del PDF esta comprimido, no literal).
    assert b"Title (Informe de evaluacion WiFi" in data
    assert "class='cover'" in html_text and evidence_sha256(ctx) in html_text


# ---- impacto por hallazgo (T-F6-01, S3.3) ----


def test_every_registered_rule_has_an_impact_phrase() -> None:
    """Cobertura del mapa: si se anade una regla sin frase, este test falla.

    `RULE_IMPACT` debe tener entrada para cada `rule_id` de `findings/registry.py`.
    """
    from m5wireless.findings.registry import RULE_IDS
    from m5wireless.report.impact import RULE_IMPACT, SEVERITY_IMPACT, SEVERITY_MEANING

    missing = [rule_id for rule_id in RULE_IDS if rule_id not in RULE_IMPACT]
    assert not missing, f"reglas sin impacto redactado: {missing}"
    assert set(RULE_IMPACT) == set(RULE_IDS), "RULE_IMPACT tiene reglas que ya no existen"
    from m5wireless.models import SEVERITIES

    assert set(SEVERITY_MEANING) == set(SEVERITIES)
    assert set(SEVERITY_IMPACT) == set(SEVERITIES)


def test_each_finding_detail_shows_an_impact_line() -> None:
    """Cada hallazgo del informe lleva su linea de impacto, en HTML y Markdown."""
    ctx = _context(
        (
            _finding("WIFI-OPEN", "critica", "Red abierta", "aa:bb:cc:dd:ee:01"),
            _finding("WIFI-WEP", "alta", "Red con WEP", "aa:bb:cc:dd:ee:02"),
        )
    )
    html_text = render_html(ctx)
    markdown = render_markdown(ctx)
    assert html_text.count("<strong>Impacto:</strong>") == 2
    assert markdown.count("- Impacto:") == 2
    assert "compromiso activo confirmado" in html_text
    assert "WEP se rompe en minutos" in markdown


def test_impact_falls_back_for_unknown_rule() -> None:
    """Un `rule_id` no registrado usa el fallback, no una frase inventada."""
    from m5wireless.report.impact import GENERIC_IMPACT, impact_for

    finding = _finding("WIFI-NO-EXISTE", "baja", "Regla nueva", "aa:bb:cc:dd:ee:03")
    text = impact_for(finding)
    assert GENERIC_IMPACT in text
    assert "baja: higiene de configuracion" in text


def test_impact_text_is_escaped_in_html() -> None:
    """Un SSID con angulares no rompe el HTML de la linea de impacto."""
    ctx = _context(
        (_finding("WIFI-OPEN", "media", "Red <script>alert(1)</script>", "aa:bb:cc:dd:ee:04"),)
    )
    html_text = render_html(ctx)
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;" in html_text
    assert "Impacto:" in html_text


def test_markdown_has_equivalent_tables_and_no_svg() -> None:
    """S3.2: Markdown no puede llevar SVG; trae las tablas equivalentes."""
    ctx = _context(
        (_finding("WIFI-OPEN", "alta", "Red abierta", "aa:bb:cc:dd:ee:01"),),
    )
    markdown = render_markdown(ctx)
    html_text = render_html(ctx)
    assert "<svg" not in markdown
    assert html_text.count("<svg") >= 2, "el HTML debe traer al menos dos graficos"
    assert "| Severidad | Hallazgos |" in markdown
    assert "### Redes por canal" in markdown
    assert "| Canal | Redes |" in markdown
    assert "Los graficos (barras por severidad y histograma de canales) estan en la" in markdown
