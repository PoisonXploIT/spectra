"""Tests del consentimiento de pruebas activas (G4.1).

Cubre: los dos campos nuevos de `Session`, su propagacion por create/close/sesion
viva, la persistencia en SQLite (incluida una BD antigua sin las columnas), el
echo en el informe Markdown/HTML y los flags de la CLI. Ninguna prueba activa se
ejecuta aqui: solo se registra la declaracion y se comprueba que el informe la
dice.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from m5wireless import cli
from m5wireless.models import Session
from m5wireless.report import build_context, render_html, render_markdown
from m5wireless.session import close_session, create_session, get_live_session
from m5wireless.store import AbstractStore, MemoryStore, SQLiteStore

T0 = datetime(2026, 11, 6, 9, 0, 0, tzinfo=UTC)


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path) -> AbstractStore:
    result: AbstractStore = (
        MemoryStore() if request.param == "memory" else SQLiteStore(tmp_path / "auth.db")
    )
    yield result
    result.close()


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return tmp_path / "sessions"


def test_defaults_no_consent_is_no_declared() -> None:
    """Sin declaracion, el estado es 'No declarada': no se asume autorizacion."""
    session = Session(id="20261106-sin-consentimiento", nombre="Sin consentimiento")
    assert session.active_scan_authorized is False
    assert session.active_scan_auth_id == ""
    assert session.active_scan_status() == "No declarada"


def test_status_with_reference_shows_the_id() -> None:
    """Con referencia documental, el estado es el propio ID (p. ej. Aut-123)."""
    session = Session(
        id="20261106-aut-123",
        nombre="Con autorizacion",
        active_scan_authorized=True,
        active_scan_auth_id="Aut-123",
    )
    assert session.active_scan_status() == "Aut-123"


def test_status_authorized_without_reference_is_said_loudly() -> None:
    """Autorizar sin ID se registra, pero el informe avisa que no hay referencia."""
    session = Session(
        id="20261106-sin-ref",
        nombre="Autorizada sin referencia",
        active_scan_authorized=True,
    )
    assert session.active_scan_status() == "Autorizada sin referencia documental"


def test_wrong_types_are_rejected() -> None:
    """Un 'si' suelto o un ID numerico no pueden colarse en la sesion."""
    with pytest.raises(TypeError, match="active_scan_authorized"):
        Session(id="20261106-mala", nombre="Mal tipo", active_scan_authorized="si")
    with pytest.raises(TypeError, match="active_scan_auth_id"):
        Session(id="20261106-mala2", nombre="Mal tipo", active_scan_auth_id=123)


def test_create_session_persists_consent(store: AbstractStore, root: Path) -> None:
    """Los campos llegan al store y a `session.json` (evidencia portable)."""
    session = create_session(
        store,
        "Auditoria con consentimiento",
        root=root,
        inicio=T0,
        active_scan_authorized=True,
        active_scan_auth_id="Aut-123",
    )
    assert session.active_scan_authorized is True
    assert session.active_scan_auth_id == "Aut-123"

    reloaded = store.get_session(session.id)
    assert reloaded is not None
    assert reloaded.active_scan_authorized is True
    assert reloaded.active_scan_auth_id == "Aut-123"

    payload = json.loads((root / session.id / "session.json").read_text(encoding="utf-8"))
    assert payload["active_scan_authorized"] is True
    assert payload["active_scan_auth_id"] == "Aut-123"


def test_close_session_keeps_consent(store: AbstractStore, root: Path) -> None:
    """El cierre no puede perder la autorizacion declarada al abrir la sesion."""
    session = create_session(
        store,
        "Cierre con consentimiento",
        root=root,
        inicio=T0,
        active_scan_authorized=True,
        active_scan_auth_id="Aut-77",
    )
    closed = close_session(store, session.id, root=root)
    assert closed.estado == "cerrada"
    assert closed.active_scan_authorized is True
    assert closed.active_scan_auth_id == "Aut-77"
    assert closed.active_scan_status() == "Aut-77"


def test_live_session_records_consent(store: AbstractStore, root: Path) -> None:
    """La sesion viva implicita acepta los flags y no borra una referencia previa."""
    live = get_live_session(
        store, root=root, active_scan_authorized=True, active_scan_auth_id="Aut-9"
    )
    assert live.active_scan_status() == "Aut-9"

    # Reinvocar sin flags no borra lo ya declarado.
    again = get_live_session(store, root=root)
    assert again.id == live.id
    assert again.active_scan_auth_id == "Aut-9"

    # Una referencia nueva sustituye a la anterior (no se duplica la sesion).
    updated = get_live_session(
        store, root=root, active_scan_authorized=True, active_scan_auth_id="Aut-10"
    )
    assert updated.id == live.id
    assert updated.active_scan_auth_id == "Aut-10"


def test_old_sqlite_database_gets_the_columns(tmp_path: Path) -> None:
    """Una BD previa a G4.1 se migra con ALTER sin perder sus filas."""
    db = tmp_path / "antigua.db"
    conn = sqlite3.connect(db)
    conn.execute(
        """
        CREATE TABLE sessions (
            id TEXT PRIMARY KEY,
            nombre TEXT NOT NULL,
            cliente TEXT NOT NULL DEFAULT '',
            operador TEXT NOT NULL DEFAULT '',
            lugar TEXT NOT NULL DEFAULT '',
            alcance TEXT NOT NULL DEFAULT '',
            dispositivo TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT 'file',
            inicio TIMESTAMP NOT NULL,
            fin TIMESTAMP,
            estado TEXT NOT NULL DEFAULT 'abierta',
            version_app TEXT NOT NULL DEFAULT '',
            artifacts TEXT NOT NULL DEFAULT '[]'
        )
        """
    )
    conn.execute(
        "INSERT INTO sessions (id, nombre, inicio) VALUES (?, ?, ?)",
        ("20261024-antigua", "Sesion antigua", T0.isoformat()),
    )
    conn.commit()
    conn.close()

    store = SQLiteStore(db)
    try:
        old = store.get_session("20261024-antigua")
        assert old is not None
        assert old.active_scan_authorized is False
        assert old.active_scan_auth_id == ""
        assert old.active_scan_status() == "No declarada"
        migrated = create_session(
            store,
            "Sesion nueva",
            root=tmp_path / "sessions",
            inicio=T0,
            active_scan_authorized=True,
            active_scan_auth_id="Aut-1",
        )
        assert store.get_session(migrated.id).active_scan_auth_id == "Aut-1"
    finally:
        store.close()


def _report_text(ctx) -> tuple[str, str]:
    return render_markdown(ctx), render_html(ctx)


def test_report_shows_declared_authorization(store: AbstractStore, root: Path) -> None:
    session = create_session(
        store,
        "Informe con autorizacion",
        root=root,
        inicio=T0,
        alcance="Redes de la oficina",
        active_scan_authorized=True,
        active_scan_auth_id="Aut-123",
    )
    ctx = build_context(store, session.id)
    md, html = _report_text(ctx)
    assert "Autorizacion para pruebas activas: Aut-123" in md
    assert "Autorizacion para pruebas activas: Aut-123" in html
    # La limitacion ya no dice simplemente "no se realizan": remite a la autorizacion.
    assert "autorizacion para hacerlas esta registrada" in md
    assert "autorizacion para hacerlas esta registrada" in html


def test_report_says_no_declared_without_flag(store: AbstractStore, root: Path) -> None:
    session = create_session(store, "Informe sin autorizacion", root=root, inicio=T0)
    ctx = build_context(store, session.id)
    md, html = _report_text(ctx)
    assert "Autorizacion para pruebas activas: No declarada" in md
    assert "Autorizacion para pruebas activas: No declarada" in html
    assert "No hay autorizacion escrita declarada" in md
    assert "No hay autorizacion escrita declarada" in html


def test_cli_demo_flag_writes_the_authorization_in_the_report(tmp_path: Path) -> None:
    """Criterio de aceptacion: `demo --active-scan-auth-id Aut-123` lo refleja."""
    db = tmp_path / "demo.db"
    sessions_root = tmp_path / "sessions"
    rc = cli.main(
        [
            "demo",
            "--db",
            str(db),
            "--root",
            str(sessions_root),
            "--active-scan-auth-id",
            "Aut-123",
        ]
    )
    assert rc == 0
    session_dirs = [d for d in sessions_root.iterdir() if d.is_dir()]
    assert len(session_dirs) == 1
    report = (session_dirs[0] / "report.md").read_text(encoding="utf-8")
    html = (session_dirs[0] / "report.html").read_text(encoding="utf-8")
    assert "Autorizacion para pruebas activas: Aut-123" in report
    assert "Autorizacion para pruebas activas: Aut-123" in html

    # Sin el flag, el mismo informe dice 'No declarada'.
    db2 = tmp_path / "demo2.db"
    root2 = tmp_path / "sessions2"
    assert cli.main(["demo", "--db", str(db2), "--root", str(root2)]) == 0
    report2 = next(d for d in root2.iterdir() if d.is_dir())
    text = (report2 / "report.md").read_text(encoding="utf-8")
    assert "Autorizacion para pruebas activas: No declarada" in text


def test_cli_session_flag_declares_authorization(tmp_path: Path) -> None:
    """`session --active-scan-authorized` sin ID: se registra pero se avisa."""
    db = tmp_path / "ses.db"
    rc = cli.main(
        [
            "session",
            "--nombre",
            "Con casilla marcada",
            "--db",
            str(db),
            "--root",
            str(tmp_path / "sessions"),
            "--active-scan-authorized",
        ]
    )
    assert rc == 0
    store = SQLiteStore(db)
    try:
        sessions = store.list_sessions()
        assert sessions
        assert sessions[0].active_scan_authorized is True
        assert sessions[0].active_scan_status() == "Autorizada sin referencia documental"
    finally:
        store.close()
