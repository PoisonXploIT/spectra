"""Contexto del informe: sesion + hallazgos + anexo tecnico, ya ordenado.

El orden de los hallazgos es determinista (severidad, luego rule_id, luego id),
de modo que dos ejecuciones sobre los mismos datos producen el mismo informe.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from ..findings.base import ClientFact, NetworkFact
from ..findings.engine import network_facts
from ..models import Finding, Session, utc_now
from ..store import AbstractStore
from ..store.base import ObservationRow

SEVERITY_ORDER: tuple[str, ...] = ("critica", "alta", "media", "baja", "info")
SEVERITY_LABEL: dict[str, str] = {
    "critica": "Critica",
    "alta": "Alta",
    "media": "Media",
    "baja": "Baja",
    "info": "Informativo",
}


def _severity_key(finding: Finding) -> tuple[int, str, str]:
    return (SEVERITY_ORDER.index(finding.severidad), finding.rule_id, finding.id)


@dataclass(frozen=True)
class ReportContext:
    session: Session
    findings: tuple[Finding, ...]
    networks: tuple[NetworkFact, ...]
    clients: tuple[ClientFact, ...]
    observations: tuple[ObservationRow, ...]
    catalog_version: int
    generated_at: datetime
    previous_sessions: int = 0
    gaps: tuple[dict[str, str], ...] = ()
    metadata_gaps: tuple[dict[str, str], ...] = ()

    def ordered_findings(self) -> tuple[Finding, ...]:
        """Hallazgos en orden determinista, independientemente del orden de entrada."""
        return tuple(sorted(self.findings, key=_severity_key))

    def by_severity(self) -> dict[str, list[Finding]]:
        grouped: dict[str, list[Finding]] = {sev: [] for sev in SEVERITY_ORDER}
        for finding in self.ordered_findings():
            grouped[finding.severidad].append(finding)
        return grouped

    def open_findings(self) -> list[Finding]:
        return [f for f in self.ordered_findings() if f.estado == "abierto"]


HIGH_SEVERITIES: tuple[str, ...] = ("critica", "alta")
NO_DATA = "sin datos observados"


def cited_assets(ctx: ReportContext) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """BSSID de redes y MAC de clientes citados por los hallazgos de la sesion.

    Sirve para detectar la contradiccion: un informe puede tener el anexo vacio y a
    la vez hallazgos que citan activos. Ese contraste hay que decirlo, no callarlo.
    """
    bssids = sorted({f.activo.bssid for f in ctx.ordered_findings() if f.activo.bssid})
    client_macs = sorted(
        {f.activo.client_mac for f in ctx.ordered_findings() if f.activo.client_mac}
    )
    return tuple(bssids), tuple(client_macs)


def observed_counts(ctx: ReportContext) -> tuple[str, str]:
    """Contadores honestos del anexo tecnico (redes, clientes).

    Un '0' solo es defendible si no hay hallazgos que citen activos. Si el store esta
    vacio pero los hallazgos citan BSSID o MAC, se escribe 'sin datos observados':
    el informe no puede afirmar que no habia redes cuando a la vez las menciona.
    """
    bssids, client_macs = cited_assets(ctx)
    if ctx.networks:
        redes = str(len(ctx.networks))
    else:
        redes = NO_DATA if bssids else "0"
    if ctx.clients:
        clientes = str(len(ctx.clients))
    else:
        clientes = NO_DATA if client_macs else "0"
    return redes, clientes


def _plural(count: int, singular: str, plural: str) -> str:
    return singular if count == 1 else plural


def _network_label(network: NetworkFact) -> str:
    ssid = (network.ssid or "").strip()
    return ssid or f"oculta ({network.bssid})"


def executive_narrative(ctx: ReportContext) -> tuple[str, str]:
    """Dos parrafos del resumen ejecutivo, generados solo con datos de la sesion.

    Parrafo 1: contexto (que sesion, donde, cuando, con que dispositivo y que se ha
    observado). Parrafo 2: riesgos por severidad y conclusion accionable.
    Determinista y sin invencion: cada frase sale de ReportContext. Si un dato no
    existe, se dice que no esta declarado; nunca se rellena con suposiciones.
    """
    session = ctx.session
    ordered = ctx.ordered_findings()
    grouped = ctx.by_severity()
    open_findings = ctx.open_findings()

    lugar = (session.lugar or "").strip() or "un entorno no declarado"
    dispositivo = (session.dispositivo or "").strip() or "un dispositivo no declarado"
    cliente = (session.cliente or "").strip() or "interno"
    inicio = session.inicio.isoformat() if session.inicio else "sin fecha de inicio"
    fin = session.fin.isoformat() if session.fin else "en curso"

    redes = sorted(ctx.networks, key=lambda net: (-net.seen_count, net.bssid))
    # Un mismo SSID puede tener varios BSSID (dos AP o un gemelo): la narrativa
    # lo menciona una sola vez, pero el conteo de redes sigue siendo el real.
    nombres_distintos = list(dict.fromkeys(_network_label(net) for net in redes))
    nombres = nombres_distintos[:3]
    resto = len(nombres_distintos) - len(nombres)
    detalle_redes = ", ".join(nombres) + (f" y {resto} mas" if resto > 0 else "")

    contexto = (
        f"La sesion '{session.nombre}' ({session.id}), para el cliente {cliente}, se ha "
        f"evaluado en {lugar} con {dispositivo} entre {inicio} y {fin}; la fuente de datos "
        f"es '{session.source}' y la sesion esta {session.estado}."
    )
    if redes or ctx.clients:
        contexto += (
            f" En la captura se han observado {len(redes)} "
            f"{_plural(len(redes), 'red', 'redes')} ({detalle_redes}) y {len(ctx.clients)} "
            f"{_plural(len(ctx.clients), 'cliente', 'clientes')}, que se detallan en el "
            "anexo tecnico."
        )
    else:
        bssids, client_macs = cited_assets(ctx)
        if bssids or client_macs:
            contexto += (
                f" El store de la sesion no tiene redes ni clientes registrados: {NO_DATA}, "
                "aunque los hallazgos citan activos que se detallan en el anexo tecnico."
            )
        else:
            contexto += " No se ha registrado ninguna red ni cliente en esta sesion."

    if not ordered:
        riesgos = (
            f"No se han detectado hallazgos: el catalogo determinista (v{ctx.catalog_version}) "
            "no ha arrojado ninguno en esta sesion."
        )
        if ctx.gaps:
            riesgos += (
                f" Ello no equivale a un entorno seguro: {len(ctx.gaps)} "
                f"{_plural(len(ctx.gaps), 'comprobacion', 'comprobaciones')} del catalogo no "
                "se han podido evaluar por falta de dato y se listan en el anexo."
            )
        else:
            riesgos += " No hay acciones pendientes derivadas de esta sesion."
        return contexto, riesgos

    severidades = ", ".join(
        f"{len(grouped[sev])} {SEVERITY_LABEL[sev].lower()}"
        for sev in SEVERITY_ORDER
        if grouped[sev]
    )
    top = [f for f in ordered if f.severidad in HIGH_SEVERITIES][:3] or ordered[:3]
    lista = "; ".join(
        f"{finding.rule_id}: {finding.titulo} ({SEVERITY_LABEL[finding.severidad].lower()})"
        for finding in top
    )
    prioridad = top[0]
    recomendacion = (prioridad.recomendacion or "").strip().rstrip(
        "."
    ) or "definir la actuacion en el triaje"
    riesgos = (
        f"El catalogo determinista (v{ctx.catalog_version}) ha arrojado {len(ordered)} "
        f"{_plural(len(ordered), 'hallazgo', 'hallazgos')} ({severidades}), de los cuales "
        f"{len(open_findings)} {_plural(len(open_findings), 'sigue', 'siguen')} "
        f"{_plural(len(open_findings), 'abierto', 'abiertos')}. "
        f"Los de mayor gravedad son: {lista}."
    )
    riesgos += (
        f" Conclusion accionable: la prioridad es {prioridad.rule_id} ({prioridad.titulo}), "
        f"severidad {SEVERITY_LABEL[prioridad.severidad].lower()}: {recomendacion}."
    )
    if ctx.gaps:
        riesgos += (
            f" Ademas, {len(ctx.gaps)} {_plural(len(ctx.gaps), 'comprobacion', 'comprobaciones')} "
            f"{_plural(len(ctx.gaps), 'no se ha podido evaluar', 'no se han podido evaluar')} "
            "por falta de dato: no deben leerse como un cumplimiento."
        )
    return contexto, riesgos


def _metadata_gaps(session: Session) -> tuple[dict[str, str], ...]:
    """Metadatos de defendibilidad que la sesion no declara.

    Un informe sin operador, lugar, alcance o dispositivo no se puede sostener
    ante el cliente: quien, donde, con que hardware y sobre que alcance se ha
    evaluado. La ausencia se escribe, no se calla.
    """
    motivo = {
        "operador": "no se indica quien ha realizado la evaluacion: el informe no se puede atribuir",
        "lugar": "no se indica donde se ha evaluado: no se puede reproducir ni acotar el entorno",
        "alcance": "no se declara el alcance: el cliente no sabe que se ha evaluado y que no",
        "dispositivo": "no se indica con que dispositivo se ha capturado: la evidencia no es verificable",
    }
    gaps: list[dict[str, str]] = []
    for field in ("operador", "lugar", "alcance", "dispositivo"):
        if not getattr(session, field, "").strip():
            gaps.append(
                {
                    "rule_id": f"META-{field.upper()}",
                    "motivo": f"campo '{field}' no declarado: {motivo[field]}",
                }
            )
    return tuple(gaps)


def _data_gaps(
    networks: tuple[NetworkFact, ...],
    clients: tuple[ClientFact, ...],
    fired_rule_ids: set[str],
    previous_sessions: int,
) -> tuple[dict[str, str], ...]:
    """Reglas del catalogo que NO se pudieron evaluar por falta de dato.

    El informe debe decirlo: la ausencia de un hallazgo no es un aprobado. Solo
    se listan las reglas que no dispararon y cuya entrada no existia en la sesion.
    Un cero en el anexo no se presenta como cumplimiento: si la regla necesita
    clientes o seguridad y la captura no los aporta, se lista aqui.
    """
    gaps: list[dict[str, str]] = []
    if not clients and "WIFI-CLIENT-OPEN" not in fired_rule_ids:
        gaps.append(
            {
                "rule_id": "WIFI-CLIENT-OPEN",
                "motivo": "la captura no registra clientes asociados: no se puede comprobar "
                "si un cliente se conecta a una red abierta",
            }
        )
    if not any(net.security for net in networks):
        for rule_id in ("WIFI-OPEN", "WIFI-WEP", "WIFI-CLIENT-OPEN"):
            if rule_id not in fired_rule_ids:
                gaps.append(
                    {
                        "rule_id": rule_id,
                        "motivo": "la fuente de datos no aporta el campo de seguridad de la red",
                    }
                )
    if "WIFI-WPS" not in fired_rule_ids and not any(net.wps for net in networks):
        gaps.append(
            {
                "rule_id": "WIFI-WPS",
                "motivo": "ningun parser de firmware entrega el flag WPS; no se puede afirmar "
                "que no exista",
            }
        )
    if "WIFI-CONFIG-DRIFT" not in fired_rule_ids and previous_sessions == 0:
        gaps.append(
            {
                "rule_id": "WIFI-CONFIG-DRIFT",
                "motivo": "no hay sesiones cerradas anteriores con las que comparar",
            }
        )
    return tuple(gaps)


def build_context(
    store: AbstractStore,
    session_id: str,
    *,
    generated_at: datetime | None = None,
) -> ReportContext:
    """Cargar sesion, hallazgos y anexo tecnico desde el store."""
    session = store.get_session(session_id)
    if session is None:
        raise KeyError(f"sesion no encontrada: {session_id}")
    findings = tuple(sorted(store.list_findings(session_id=session_id), key=_severity_key))
    networks = network_facts(store)
    clients = tuple(
        ClientFact(mac=c.mac, bssid=c.bssid, first_seen=c.first_seen, last_seen=c.last_seen)
        for c in store.get_clients()
    )
    from ..findings.registry import CATALOG_VERSION

    previous_sessions = sum(
        1 for other in store.list_sessions() if other.id != session_id and other.estado == "cerrada"
    )
    return ReportContext(
        session=session,
        findings=findings,
        networks=networks,
        clients=clients,
        observations=tuple(store.iter_observations()),
        catalog_version=CATALOG_VERSION,
        generated_at=generated_at or utc_now(),
        previous_sessions=previous_sessions,
        gaps=_data_gaps(networks, clients, {f.rule_id for f in findings}, previous_sessions),
        metadata_gaps=_metadata_gaps(session),
    )
