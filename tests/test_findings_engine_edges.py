"""Tests de borde del motor de hallazgos (G5.2, refuerzo de cobertura).

Cubren los huecos que dejan los tests funcionales de `findings/engine.py`:
deduplicacion de borradores iguales, timestamps ausentes o sin zona en el
fixture, sesion anterior inexistente, evidencia previa que no existe y
`session_context` sin `root`. Son unitarios: no levantan la UI ni la CLI.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from m5wireless.findings.base import Rule, RuleContext, draft
from m5wireless.findings.engine import (
    context_from_fixture,
    evaluate_session,
    previous_closed_session,
    previous_network_facts,
    session_context,
)
from m5wireless.models import Session
from m5wireless.session import session_dir
from m5wireless.store import MemoryStore

T0 = datetime(2026, 10, 24, 9, 0, 0, tzinfo=UTC)


def _session(
    session_id: str, *, estado: str, inicio: datetime, alcance: str = "Oficina"
) -> Session:
    fin = inicio if estado == "cerrada" else None
    return Session(
        id=session_id,
        nombre=session_id,
        alcance=alcance,
        inicio=inicio,
        fin=fin,
        estado=estado,
    )


def test_duplicate_drafts_are_deduplicated_once(monkeypatch) -> None:
    """Dos borradores identical de una regla dan un unico hallazgo (id determinista)."""
    same_draft = draft(
        "DUP-RULE",
        1,
        "media",
        "Red duplicada",
        {"bssid": "aa:bb:cc:dd:ee:01"},
        {"canal": 6},
        "Revisar",
    )
    fake_rule = Rule(
        rule_id="DUP-RULE", rule_version=1, evaluate=lambda ctx: [same_draft, same_draft]
    )
    monkeypatch.setattr("m5wireless.findings.engine.RULES", [fake_rule])

    store = MemoryStore()
    store.save_session(_session("dup-sesion", estado="abierta", inicio=T0))
    created = evaluate_session(store, RuleContext(session_id="dup-sesion"))
    assert len(created) == 1
    assert store.list_findings(session_id="dup-sesion")
    assert created[0].rule_id == "DUP-RULE"


def test_fixture_without_timestamps_and_naive_dates(tmp_path: Path) -> None:
    """Un fixture con `first_seen` nulo y fecha sin zona se normaliza a UTC."""
    path = tmp_path / "redes-sin-timestamp.json"
    path.write_text(
        json.dumps(
            {
                "session_id": "fixture-sin-fechas",
                "networks": [
                    {
                        "bssid": "aa:bb:cc:dd:ee:01",
                        "ssid": "SinFecha",
                        "channel": 1,
                        "security": "open",
                    },
                    {
                        "bssid": "11:22:33:44:55:66",
                        "ssid": "FechaIngenua",
                        "channel": 3,
                        "first_seen": "2026-10-24T09:00:00",
                        "last_seen": "2026-10-24T09:30:00",
                    },
                ],
                "clients": [{"mac": "ff:ee:dd:cc:bb:aa", "bssid": "aa:bb:cc:dd:ee:01"}],
                "observations": [
                    {
                        "timestamp": "2026-10-24T09:00:00Z",
                        "event_type": "network_seen",
                        "bssid": "aa:bb:cc:dd:ee:01",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ctx = context_from_fixture(path)
    by_ssid = {network.ssid: network for network in ctx.networks}
    assert by_ssid["SinFecha"].first_seen is None
    assert by_ssid["FechaIngenua"].first_seen.tzinfo is not None
    assert ctx.observations[0].timestamp.tzinfo is not None


def test_previous_closed_session_requires_current_session() -> None:
    """Si la sesion actual no existe, no hay historial que comparar."""
    store = MemoryStore()
    store.save_session(_session("cerrada", estado="cerrada", inicio=T0))
    assert previous_closed_session(store, "no-existe") is None


def test_previous_closed_session_skips_newer_and_self() -> None:
    """La sesion anterior es la cerrada mas reciente anterior a la actual, mismo alcance."""
    store = MemoryStore()
    store.save_session(
        _session("actual", estado="abierta", inicio=datetime(2026, 11, 1, tzinfo=UTC))
    )
    store.save_session(
        _session("anterior", estado="cerrada", inicio=datetime(2026, 10, 20, tzinfo=UTC))
    )
    store.save_session(
        _session("mas-nueva", estado="cerrada", inicio=datetime(2026, 11, 5, tzinfo=UTC))
    )
    store.save_session(
        _session(
            "otro-alcance",
            estado="cerrada",
            inicio=datetime(2026, 10, 25, tzinfo=UTC),
            alcance="Planta",
        )
    )
    previous = previous_closed_session(store, "actual")
    assert previous is not None and previous.id == "anterior"


def test_previous_closed_session_accepts_undeclared_scope() -> None:
    """Un alcance no declarado no se puede filtrar: la comparacion se apoya en el BSSID."""
    store = MemoryStore()
    store.save_session(
        _session("actual", estado="abierta", inicio=datetime(2026, 11, 1, tzinfo=UTC), alcance="")
    )
    store.save_session(
        _session(
            "anterior",
            estado="cerrada",
            inicio=datetime(2026, 10, 20, tzinfo=UTC),
            alcance="Oficina",
        )
    )
    previous = previous_closed_session(store, "actual")
    assert previous is not None and previous.id == "anterior"


def test_previous_network_facts_without_evidence(tmp_path: Path) -> None:
    """Una sesion anterior sin `evidence.json` no aporta redes (no se inventan)."""
    root = tmp_path / "sessions"
    store = MemoryStore()
    store.save_session(
        _session("actual", estado="abierta", inicio=datetime(2026, 11, 1, tzinfo=UTC))
    )
    store.save_session(
        _session("anterior", estado="cerrada", inicio=datetime(2026, 10, 20, tzinfo=UTC))
    )
    session_dir(root, "anterior")  # carpeta creada, pero sin evidencia
    assert previous_network_facts(store, "actual", root) == ()
    assert previous_network_facts(store, "actual", root, previous_session_id="inexistente") == ()


def test_session_context_without_root_has_no_history() -> None:
    """Sin `root` el contexto se construye solo del store, como antes de la G2.2."""
    store = MemoryStore()
    store.save_session(
        _session("actual", estado="abierta", inicio=datetime(2026, 11, 1, tzinfo=UTC))
    )
    ctx = session_context(store, "actual")
    assert ctx.previous_session_id is None
    assert ctx.previous_networks == ()


def test_session_context_with_root_uses_the_previous_snapshot(tmp_path: Path) -> None:
    """Con `root` y evidencia previa, el contexto trae las redes anteriores."""
    root = tmp_path / "sessions"
    store = MemoryStore()
    store.save_session(
        _session("actual", estado="abierta", inicio=datetime(2026, 11, 1, tzinfo=UTC))
    )
    store.save_session(
        _session("anterior", estado="cerrada", inicio=datetime(2026, 10, 20, tzinfo=UTC))
    )
    directory = session_dir(root, "anterior")
    (directory / "evidence.json").write_text(
        json.dumps(
            {
                "session": {"id": "anterior", "nombre": "anterior", "alcance": "Oficina"},
                "generated": "2026-10-20T10:00:00+00:00",
                "networks": [
                    {
                        "bssid": "AA:BB:CC:DD:EE:01",
                        "ssid": "Oficina",
                        "channel": 6,
                        "security": "wpa2",
                    }
                ],
                "clients": [],
            }
        ),
        encoding="utf-8",
    )
    ctx = session_context(store, "actual", root=root)
    assert ctx.previous_session_id == "anterior"
    assert ctx.previous_networks[0].bssid == "aa:bb:cc:dd:ee:01"
    assert ctx.previous_networks[0].security == "wpa2"


def test_unknown_rule_id_still_evaluates_the_catalogue() -> None:
    """El catalogo completo se recorre aunque la sesion no tenga redes."""
    store = MemoryStore()
    store.save_session(_session("vacia", estado="abierta", inicio=T0))
    assert evaluate_session(store, RuleContext(session_id="vacia")) == []
