"""Comparacion entre dos sesiones del mismo alcance (G2.1).

La logica es **pura**: `compare_snapshots` solo recibe dos instantaneas de red y
devuelve un `DiffResult`. No toca el disco, la BD ni la red, de modo que se puede
testar con fixtures sinteticos y reutilizar desde la CLI, la web o una regla
(`WIFI-CONFIG-DRIFT`, G2.2).

De donde sale la instantanea: cada sesion cerrada escribe
`<root>/<id>/evidence.json` con las claves `session`, `networks` y `clients`
(esquema `m5wireless/evidence/1`). `load_session_snapshot` lee ese fichero; si no
existe, acepta un `networks.json` (lista de redes) como fallback.

Un detalle honesto: el store no sabe de seguridad (los logs de firmware no la
aportan), asi que `security` puede ser `None` en una o ambas sesiones. Un
`None` frente a un valor si se reporta como cambio, porque eso es exactamente lo
que quiere ver un operador: antes la red decia `wpa2`, ahora no hay dato.

Los BSSID se normalizan con `normalize_mac` (minúsculas, separador ':'), de modo
que `AA:BB:CC:DD:EE:01` y `aa-bb-cc-dd-ee-01` son la misma red.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import normalize_mac

SCHEMA_VERSION = "1.0"

# Sinonimos de "sin cifrado" que aparecen en las fuentes de datos.
_OPEN_SECURITY: frozenset[str] = frozenset({"open", "none", "no", "unencrypted", "sin seguridad"})
_UNKNOWN_SECURITY: frozenset[str] = frozenset({"", "unknown", "desconocida", "n/a"})

NETWORK_COLUMNS: tuple[str, ...] = ("BSSID", "SSID", "Canal", "Seguridad", "Clientes")


# ---------------------------------------------------------------------------
# Instantaneas
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NetworkSnapshot:
    """Una red, tal y como la vio una sesion (lo mínimo que necesita el diff)."""

    bssid: str
    ssid: str | None = None
    channel: int | None = None
    security: str | None = None
    n_clients: int = 0

    def label(self) -> str:
        """Nombre para las tablas: el SSID, o un marcador si no se conoce."""
        return self.ssid or "(sin SSID)"


@dataclass(frozen=True)
class SessionSnapshot:
    """Instantanea de una sesion: metadatos + redes, ordenadas por BSSID."""

    session_id: str
    nombre: str = ""
    alcance: str = ""
    captured_at: datetime | None = None
    networks: tuple[NetworkSnapshot, ...] = ()


# ---------------------------------------------------------------------------
# Cambios
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SecurityChange:
    """Una red presente en ambas sesiones cuya seguridad ha cambiado."""

    bssid: str
    ssid: str
    before: str
    after: str


@dataclass(frozen=True)
class ChannelChange:
    """Una red presente en ambas sesiones cuyo canal ha cambiado."""

    bssid: str
    ssid: str
    before: str
    after: str


@dataclass(frozen=True)
class ClientChange:
    """Una red presente en ambas sesiones con distinto numero de clientes."""

    bssid: str
    ssid: str
    before: int
    after: int
    delta: int


@dataclass(frozen=True)
class SsidChange:
    """Una red (mismo BSSID) cuyo SSID ha cambiado."""

    bssid: str
    before: str
    after: str


@dataclass(frozen=True)
class DiffResult:
    """Resultado completo del diff A -> B. Las listas estan ordenadas por BSSID."""

    session_a: str
    session_b: str
    alcance_a: str
    alcance_b: str
    same_scope: bool
    new_networks: tuple[NetworkSnapshot, ...] = ()
    removed_networks: tuple[NetworkSnapshot, ...] = ()
    security_changes: tuple[SecurityChange, ...] = ()
    channel_changes: tuple[ChannelChange, ...] = ()
    client_changes: tuple[ClientChange, ...] = ()
    ssid_changes: tuple[SsidChange, ...] = ()
    unchanged: tuple[NetworkSnapshot, ...] = ()

    def total_changes(self) -> int:
        return (
            len(self.new_networks)
            + len(self.removed_networks)
            + len(self.security_changes)
            + len(self.channel_changes)
            + len(self.client_changes)
            + len(self.ssid_changes)
        )

    def has_changes(self) -> bool:
        return self.total_changes() > 0


# ---------------------------------------------------------------------------
# Normalizadores (puros)
# ---------------------------------------------------------------------------


def normalize_security(value: Any) -> str | None:
    """Dejar la seguridad comparable: minusculas, 'open' unificado, None si no hay dato."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in _UNKNOWN_SECURITY:
        return None
    if text in _OPEN_SECURITY:
        return "open"
    return text


def normalize_channel(value: Any) -> int | None:
    """Canal como entero, o None si la fuente no lo aporta."""
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _display(value: Any) -> str:
    """Texto para las tablas: None se muestra como 'sin dato', no como vacio."""
    if value is None:
        return "sin dato"
    return str(value)


# ---------------------------------------------------------------------------
# Construcción de instantaneas (puro, a partir de un payload ya cargado)
# ---------------------------------------------------------------------------


def _safe_bssid(value: Any) -> str | None:
    try:
        return normalize_mac(str(value))
    except (ValueError, TypeError):
        return None


def _client_counts(payload: dict[str, Any]) -> dict[str, int]:
    """Clientes distintos por BSSID, a partir de la lista `clients` de la evidencia."""
    counts: dict[str, set[str]] = {}
    for client in payload.get("clients") or []:
        if not isinstance(client, dict):
            continue
        bssid = _safe_bssid(client.get("bssid"))
        mac = _safe_bssid(client.get("mac"))
        if bssid is None or mac is None:
            continue
        counts.setdefault(bssid, set()).add(mac)
    return {bssid: len(macs) for bssid, macs in counts.items()}


def _network_snapshots(raw: Iterable[Any], counts: dict[str, int]) -> tuple[NetworkSnapshot, ...]:
    """Deduplicar por BSSID y ordenar: la ultima aparicion de un BSSID gana."""
    seen: dict[str, NetworkSnapshot] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        bssid = _safe_bssid(item.get("bssid"))
        if bssid is None:
            continue
        ssid = item.get("ssid")
        ssid = str(ssid) if ssid not in (None, "") else None
        declared = item.get("n_clients")
        n_clients = counts[bssid] if bssid in counts else int(declared or 0)
        seen[bssid] = NetworkSnapshot(
            bssid=bssid,
            ssid=ssid,
            channel=normalize_channel(item.get("channel")),
            security=normalize_security(item.get("security")),
            n_clients=n_clients,
        )
    return tuple(sorted(seen.values(), key=lambda network: network.bssid))


def _parse_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def snapshot_from_payload(session_id: str, payload: Any) -> SessionSnapshot:
    """Instantanea a partir del JSON de evidencia de una sesion.

    Acepta tanto el dict completo (`{"session": ..., "networks": [...], "clients": [...]}`)
    como una lista de redes, que es lo que guarda un `networks.json` suelto.
    """
    if isinstance(payload, list):
        return SessionSnapshot(session_id=session_id, networks=_network_snapshots(payload, {}))
    if not isinstance(payload, dict):
        raise TypeError(
            f"payload de sesion no valido para {session_id!r}: {type(payload).__name__}"
        )

    session = payload.get("session") or {}
    networks = payload.get("networks") or []
    captured = _parse_datetime(payload.get("generated")) or _parse_datetime(session.get("inicio"))
    return SessionSnapshot(
        session_id=session_id,
        nombre=str(session.get("nombre", "")),
        alcance=str(session.get("alcance", "")),
        captured_at=captured,
        networks=_network_snapshots(networks, _client_counts(payload)),
    )


def load_session_snapshot(root: Path | str, session_id: str) -> SessionSnapshot:
    """Cargar la instantanea de una sesion desde su carpeta de evidencia.

    Orden de lectura: `evidence.json` (el fichero canonico de la sesion) y, si no
    existe, `networks.json`. Lanza FileNotFoundError con una pista util si no hay
    nada que comparar: el usuario suele haber usado el id equivocado o no haber
    cerrado la sesion.
    """
    directory = Path(root) / session_id
    if not directory.is_dir():
        raise FileNotFoundError(
            f"no existe la carpeta de la sesion {session_id!r} en {Path(root)!r}; "
            "creala con 'm5wireless session --nombre ...' o revisa el id"
        )
    evidence = directory / "evidence.json"
    if evidence.is_file():
        with evidence.open("r", encoding="utf-8") as handle:
            return snapshot_from_payload(session_id, json.load(handle))
    networks = directory / "networks.json"
    if networks.is_file():
        with networks.open("r", encoding="utf-8") as handle:
            return snapshot_from_payload(session_id, json.load(handle))
    raise FileNotFoundError(
        f"la sesion {session_id!r} no tiene evidence.json ni networks.json en {directory!r}; "
        "cierra la sesion con 'm5wireless close --session {id}' para generar la evidencia"
    )


# ---------------------------------------------------------------------------
# Comparacion (pura)
# ---------------------------------------------------------------------------


def compare_snapshots(a: SessionSnapshot, b: SessionSnapshot) -> DiffResult:
    """Diff A -> B: redes nuevas, desaparecidas y cambios de los atributos comunes.

    Una misma red puede aparecer en varias secciones (p. ej. cambió de canal y de
    seguridad a la vez). Eso es intencional: cada sección responde a una pregunta.
    """
    by_bssid_a = {network.bssid: network for network in a.networks}
    by_bssid_b = {network.bssid: network for network in b.networks}

    new_networks = tuple(by_bssid_b[bssid] for bssid in sorted(set(by_bssid_b) - set(by_bssid_a)))
    removed_networks = tuple(
        by_bssid_a[bssid] for bssid in sorted(set(by_bssid_a) - set(by_bssid_b))
    )

    security: list[SecurityChange] = []
    channel: list[ChannelChange] = []
    clients: list[ClientChange] = []
    ssid: list[SsidChange] = []
    unchanged: list[NetworkSnapshot] = []

    for bssid in sorted(set(by_bssid_a) & set(by_bssid_b)):
        before = by_bssid_a[bssid]
        after = by_bssid_b[bssid]
        changed = False
        if before.security != after.security:
            security.append(
                SecurityChange(
                    bssid=bssid,
                    ssid=after.label(),
                    before=_display(before.security),
                    after=_display(after.security),
                )
            )
            changed = True
        if before.channel != after.channel:
            channel.append(
                ChannelChange(
                    bssid=bssid,
                    ssid=after.label(),
                    before=_display(before.channel),
                    after=_display(after.channel),
                )
            )
            changed = True
        if before.n_clients != after.n_clients:
            clients.append(
                ClientChange(
                    bssid=bssid,
                    ssid=after.label(),
                    before=before.n_clients,
                    after=after.n_clients,
                    delta=after.n_clients - before.n_clients,
                )
            )
            changed = True
        if (before.ssid or "") != (after.ssid or ""):
            ssid.append(
                SsidChange(
                    bssid=bssid,
                    before=_display(before.ssid),
                    after=_display(after.ssid),
                )
            )
            changed = True
        if not changed:
            unchanged.append(before)

    return DiffResult(
        session_a=a.session_id,
        session_b=b.session_id,
        alcance_a=a.alcance,
        alcance_b=b.alcance,
        same_scope=a.alcance.strip().lower() == b.alcance.strip().lower(),
        new_networks=new_networks,
        removed_networks=removed_networks,
        security_changes=tuple(security),
        channel_changes=tuple(channel),
        client_changes=tuple(clients),
        ssid_changes=tuple(ssid),
        unchanged=tuple(unchanged),
    )


def compare_sessions(root: Path | str, session_a: str, session_b: str) -> DiffResult:
    """Cargar dos sesiones y compararlas. Atajo para CLI y tests."""
    return compare_snapshots(
        load_session_snapshot(root, session_a),
        load_session_snapshot(root, session_b),
    )


# ---------------------------------------------------------------------------
# Renderizadores (puros)
# ---------------------------------------------------------------------------


def diff_to_dict(diff: DiffResult) -> dict[str, Any]:
    """El diff como dict JSON-serializable (para SIEM, TIP o la API)."""
    return {
        "schema": f"m5wireless/diff/{SCHEMA_VERSION}",
        "session_a": diff.session_a,
        "session_b": diff.session_b,
        "alcance_a": diff.alcance_a,
        "alcance_b": diff.alcance_b,
        "same_scope": diff.same_scope,
        "total_changes": diff.total_changes(),
        "new_networks": [asdict(network) for network in diff.new_networks],
        "removed_networks": [asdict(network) for network in diff.removed_networks],
        "security_changes": [asdict(change) for change in diff.security_changes],
        "channel_changes": [asdict(change) for change in diff.channel_changes],
        "client_changes": [asdict(change) for change in diff.client_changes],
        "ssid_changes": [asdict(change) for change in diff.ssid_changes],
        "unchanged": [asdict(network) for network in diff.unchanged],
    }


def _table(headers: tuple[str, ...], rows: list[list[str]]) -> str:
    if not rows:
        return "Sin cambios detectados.\n"
    lines = ["| " + " | ".join(headers) + " |"]
    lines.append("| " + " | ".join("---" for _ in headers) + " |")
    for row in rows:
        lines.append("| " + " | ".join(cell for cell in row) + " |")
    return "\n".join(lines) + "\n"


def _section(title: str, headers: tuple[str, ...], rows: list[list[str]]) -> str:
    return f"## {title}\n\n{_table(headers, rows)}"


def diff_to_markdown(diff: DiffResult) -> str:
    """Markdown con una seccion por tipo de cambio, siempre presente."""
    out: list[str] = [
        "# Diff entre sesiones\n",
        f"Sesion A: `{diff.session_a}`  |  Sesion B: `{diff.session_b}`\n",
        (
            f"Alcance A: {_display(diff.alcance_a) or 'no declarado'}  |  "
            f"Alcance B: {_display(diff.alcance_b) or 'no declarado'}\n"
        ),
    ]
    if not diff.same_scope:
        out.append(
            "Aviso: las dos sesiones declaran alcances distintos; el diff puede "
            "comparar sitios diferentes y no un antes/ya después del mismo.\n"
        )
    out.append(
        f"Cambios totales: {diff.total_changes()} "
        f"(nuevas {len(diff.new_networks)}, desaparecidas {len(diff.removed_networks)}, "
        f"seguridad {len(diff.security_changes)}, canal {len(diff.channel_changes)}, "
        f"clientes {len(diff.client_changes)}, SSID {len(diff.ssid_changes)}; "
        f"sin cambios {len(diff.unchanged)})\n"
    )

    out.append(
        _section(
            "BSSIDs nuevos",
            NETWORK_COLUMNS,
            [
                [n.bssid, n.label(), _display(n.channel), _display(n.security), str(n.n_clients)]
                for n in diff.new_networks
            ],
        )
    )
    out.append(
        _section(
            "BSSIDs desaparecidos",
            NETWORK_COLUMNS,
            [
                [n.bssid, n.label(), _display(n.channel), _display(n.security), str(n.n_clients)]
                for n in diff.removed_networks
            ],
        )
    )
    out.append(
        _section(
            "Cambio de seguridad",
            ("BSSID", "SSID", "Antes", "Después"),
            [[c.bssid, c.ssid, c.before, c.after] for c in diff.security_changes],
        )
    )
    out.append(
        _section(
            "Cambio de canal",
            ("BSSID", "SSID", "Canal antes", "Canal después"),
            [[c.bssid, c.ssid, c.before, c.after] for c in diff.channel_changes],
        )
    )
    out.append(
        _section(
            "Cambio en numero de clientes",
            ("BSSID", "SSID", "Clientes antes", "Clientes después", "Delta"),
            [
                [c.bssid, c.ssid, str(c.before), str(c.after), f"{c.delta:+d}"]
                for c in diff.client_changes
            ],
        )
    )
    out.append(
        _section(
            "Cambio de SSID",
            ("BSSID", "SSID antes", "SSID después"),
            [[c.bssid, c.before, c.after] for c in diff.ssid_changes],
        )
    )
    return "\n".join(out)
