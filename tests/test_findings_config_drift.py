"""WIFI-CONFIG-DRIFT (G2.2): mismo BSSID, seguridad o canal distintos entre sesiones.

Dos niveles de prueba:
- puro: la regla recibe un contexto con `previous_networks` y decide;
- integración: dos sesiones consecutivas del mismo alcance en un store, con la
  evidencia de la primera en disco, y el hallazgo queda guardado y severidad alta.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from m5wireless.findings.base import NetworkFact, RuleContext
from m5wireless.findings.engine import (
    evaluate_session,
    previous_closed_session,
    previous_network_facts,
    session_context,
)
from m5wireless.findings.rules import config_drift
from m5wireless.models import Network
from m5wireless.session import close_session, create_session
from m5wireless.store import MemoryStore

T0 = datetime(2026, 10, 24, 9, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 10, 25, 9, 0, 0, tzinfo=UTC)

BSSID = "11:22:33:44:55:01"


def _net(bssid: str, ssid: str, security: str | None, channel: int, when: datetime) -> NetworkFact:
    return NetworkFact(
        bssid=bssid,
        ssid=ssid,
        channel=channel,
        rssi=-60,
        security=security,
        first_seen=when,
        last_seen=when,
    )


# ---------------------------------------------------------------------------
# Regla pura
# ---------------------------------------------------------------------------


def test_drift_fires_when_security_downgrades() -> None:
    ctx = RuleContext(
        session_id="s2",
        networks=(_net(BSSID, "Oficina-A", "open", 6, T1),),
        previous_networks=(_net(BSSID, "Oficina-A", "wpa2", 6, T0),),
        previous_session_id="s1",
    )
    hits = config_drift.evaluate(ctx)
    assert len(hits) == 1
    assert hits[0].rule_id == "WIFI-CONFIG-DRIFT"
    assert hits[0].rule_version == 2
    assert hits[0].severidad == "alta"
    assert hits[0].evidencia["cambios"]["seguridad"] == {"antes": "wpa2", "ahora": "open"}
    assert hits[0].evidencia["sesion_anterior"] == "s1"
    assert hits[0].activo["bssid"] == BSSID
    assert hits[0].activo["ssid"] == "Oficina-A"
    assert "canal" not in hits[0].evidencia["cambios"]


def test_drift_fires_on_channel_change() -> None:
    ctx = RuleContext(
        session_id="s2",
        networks=(_net(BSSID, "Oficina-A", "wpa2", 1, T1),),
        previous_networks=(_net(BSSID, "Oficina-A", "wpa2", 6, T0),),
        previous_session_id="s1",
    )
    hits = config_drift.evaluate(ctx)
    assert len(hits) == 1
    assert hits[0].severidad == "alta"
    assert hits[0].evidencia["cambios"]["canal"] == {"antes": 6, "ahora": 1}


def test_drift_fires_on_both_security_and_channel() -> None:
    ctx = RuleContext(
        session_id="s2",
        networks=(_net(BSSID, "Oficina-A", "open", 12, T1),),
        previous_networks=(_net(BSSID, "Oficina-A", "wpa2", 6, T0),),
        previous_session_id="s1",
    )
    hits = config_drift.evaluate(ctx)
    assert len(hits) == 1
    assert hits[0].titulo == "Deriva de configuracion en Oficina-A (11:22:33:44:55:01)"
    assert hits[0].evidencia["cambios"] == {
        "seguridad": {"antes": "wpa2", "ahora": "open"},
        "canal": {"antes": 6, "ahora": 12},
    }


def test_drift_negative_no_change_and_no_history() -> None:
    ctx = RuleContext(
        session_id="s2",
        networks=(_net(BSSID, "Oficina-A", "wpa2", 6, T1),),
        previous_networks=(_net(BSSID, "Oficina-A", "wpa2", 6, T0),),
        previous_session_id="s1",
    )
    assert config_drift.evaluate(ctx) == []
    # Sin sesion anterior no se puede afirmar nada.
    assert config_drift.evaluate(RuleContext(session_id="s1", networks=ctx.networks)) == []
    # Una red nueva, sin historial, tampoco genera deriva.
    other = RuleContext(
        session_id="s2",
        networks=(_net("aa:bb:cc:dd:ee:99", "Red-Nueva", "open", 3, T1),),
        previous_networks=(_net(BSSID, "Oficina-A", "wpa2", 6, T0),),
        previous_session_id="s1",
    )
    assert config_drift.evaluate(other) == []


def test_drift_registered_in_catalog() -> None:
    from m5wireless.findings.registry import RULE_IDS

    assert "WIFI-CONFIG-DRIFT" in RULE_IDS


# ---------------------------------------------------------------------------
# Dos sesiones consecutivas (integracion con store + evidencia)
# ---------------------------------------------------------------------------


def _write_evidence(root: Path, session_id: str, networks: list[dict[str, object]]) -> None:
    """Dejar la instantanea de la sesion cerrada, como hace el cierre real."""
    directory = root / session_id
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "m5wireless/evidence/1",
        "generated": T0.isoformat(),
        "session": {"id": session_id, "alcance": "oficina-norte"},
        "networks": networks,
        "clients": [],
    }
    (directory / "evidence.json").write_text(json.dumps(payload), encoding="utf-8")


def _upsert(store: MemoryStore, security: str | None, channel: int, when: datetime) -> None:
    store.upsert_network(
        Network(
            bssid=BSSID,
            ssid="Oficina-A",
            channel=channel,
            rssi=-60,
            security=security,
            first_seen=when,
            last_seen=when,
        ),
        at=when,
    )


def test_two_consecutive_sessions_emit_drift(tmp_path: Path) -> None:
    store = MemoryStore()
    root = tmp_path / "sessions"

    # Sesion 1: la red esta con WPA2 y canal 6.
    first = create_session(
        store, "Sesion 1", root=root, alcance="oficina-norte", inicio=T0, session_id="ses-1"
    )
    _upsert(store, "wpa2", 6, T0)
    _write_evidence(
        root, first.id, [{"bssid": BSSID, "ssid": "Oficina-A", "channel": 6, "security": "WPA2"}]
    )
    close_session(store, first.id, root=root, closed_at=T0 + timedelta(hours=1))

    # Sesion 2: misma red, seguridad degradada a open.
    second = create_session(
        store, "Sesion 2", root=root, alcance="oficina-norte", inicio=T1, session_id="ses-2"
    )
    _upsert(store, "open", 6, T1)

    previous = previous_closed_session(store, second.id)
    assert previous is not None and previous.id == "ses-1"
    facts = previous_network_facts(store, second.id, root)
    assert facts[0].security == "wpa2"

    created = evaluate_session(store, session_context(store, second.id, root=root))
    drift = [finding for finding in created if finding.rule_id == "WIFI-CONFIG-DRIFT"]
    assert len(drift) == 1
    assert drift[0].severidad == "alta"
    assert drift[0].session_id == "ses-2"
    assert drift[0].evidencia["sesion_anterior"] == "ses-1"
    assert drift[0].evidencia["cambios"]["seguridad"] == {"antes": "wpa2", "ahora": "open"}
    # El hallazgo queda persistido y se ve al listar los de la sesión.
    assert store.get_finding(drift[0].id) is not None


def test_first_session_has_no_previous_and_emits_nothing(tmp_path: Path) -> None:
    store = MemoryStore()
    root = tmp_path / "sessions"
    session = create_session(store, "Sesion unica", root=root, alcance="oficina-norte", inicio=T0)
    _upsert(store, "wpa2", 6, T0)
    ctx = session_context(store, session.id, root=root)
    assert ctx.previous_networks == ()
    assert ctx.previous_session_id is None
    assert config_drift.evaluate(ctx) == []


def test_previous_session_of_other_scope_is_not_used(tmp_path: Path) -> None:
    store = MemoryStore()
    root = tmp_path / "sessions"
    other = create_session(
        store, "Sesion de otro sitio", root=root, alcance="planta-baja", inicio=T0
    )
    _upsert(store, "wpa2", 6, T0)
    _write_evidence(
        root, other.id, [{"bssid": BSSID, "ssid": "Oficina-A", "channel": 6, "security": "WPA2"}]
    )
    close_session(store, other.id, root=root, closed_at=T0 + timedelta(hours=1))

    current = create_session(store, "Sesion actual", root=root, alcance="oficina-norte", inicio=T1)
    _upsert(store, "open", 6, T1)
    created = evaluate_session(store, session_context(store, current.id, root=root))
    assert [f for f in created if f.rule_id == "WIFI-CONFIG-DRIFT"] == []


def test_drift_is_stable_on_reevaluation(tmp_path: Path) -> None:
    """Reevaluar la misma sesion no duplica el hallazgo (dedupe por activo)."""
    store = MemoryStore()
    root = tmp_path / "sessions"
    create_session(store, "A", root=root, alcance="oficina-norte", inicio=T0, session_id="a")
    _upsert(store, "wpa2", 6, T0)
    _write_evidence(
        root, "a", [{"bssid": BSSID, "ssid": "Oficina-A", "channel": 6, "security": "wpa2"}]
    )
    close_session(store, "a", root=root, closed_at=T0 + timedelta(hours=1))
    create_session(store, "B", root=root, alcance="oficina-norte", inicio=T1, session_id="b")
    _upsert(store, "open", 6, T1)
    for _ in range(2):
        evaluate_session(store, session_context(store, "b", root=root))
    findings = [f for f in store.list_findings(session_id="b") if f.rule_id == "WIFI-CONFIG-DRIFT"]
    assert len(findings) == 1
