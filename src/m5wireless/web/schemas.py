"""Esquemas Pydantic de la API web (Fase 3).

Todos los `datetime` son timezone-aware (UTC) en origen y se serializan en
ISO-8601. Los builders (`network_read`, `client_read`, ...) convierten los
dataclasses del dominio a los modelos de respuesta, de modo que las rutas no
construyen dicts a mano.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from ..models import (
    Client,
    ClientAssociated,
    Finding,
    FindingStatus,
    Network,
    NetworkSeen,
    ObservationEvent,
    Session,
    SessionSource,
    StatusEvent,
)
from ..store.base import ObservationRow


class NetworkRead(BaseModel):
    """Red actual (estado, deduplicada por BSSID)."""

    bssid: str
    ssid: str | None
    channel: int | None
    rssi: int | None
    security: str | None = None
    n_clients: int
    client_macs: list[str]
    first_seen: datetime
    last_seen: datetime
    # G4.3 wardriving: donde se vio la red. None = sin GPS en este escaneo.
    lat: float | None = None
    lon: float | None = None
    gps_source: str = ""


class ClientRead(BaseModel):
    """Cliente actual (estado, deduplicado por MAC)."""

    mac: str
    bssid: str | None
    first_seen: datetime
    last_seen: datetime


class HistoryRow(BaseModel):
    """Fila del historico append-only (tabla `observations`)."""

    timestamp: datetime
    firmware: str
    source: str
    event_type: str
    bssid: str | None
    rssi: int | None
    client_mac: str | None


class NetworkDetail(NetworkRead):
    """Detalle de una red: estado + clientes asociados + historico."""

    clients: list[ClientRead]
    history: list[HistoryRow]


class NetworkListResponse(BaseModel):
    networks: list[NetworkRead]


class CollectorStats(BaseModel):
    lines: int
    events: int
    errors: int


class HealthResponse(BaseModel):
    status: str
    store: str
    source: str | None
    collector: CollectorStats | None
    networks: int
    clients: int


class StatusResponse(BaseModel):
    """Estado de conexion de la fuente para el widget del dashboard.

    - `state`: conectado / reconectando / esperando / reproduciendo (file).
    - `port`/`baudrate`: solo con fuente serial; `path`: solo con file.
    - `firmware`: el parser configurado (auto = composite).
    - `display`: etiqueta corta para la barra superior, `file:demo_scan.log`.
      `path` es el nombre del fichero, no su ruta: nunca una ruta absoluta.
    """

    source: str | None
    state: str | None
    port: str | None
    baudrate: int | None
    path: str | None
    display: str | None
    firmware: str | None


class ChannelDistributionResponse(BaseModel):
    channels: dict[int, int]


# ---- sesiones y hallazgos (Fase A, paso 4) ----


class ArtifactRead(BaseModel):
    nombre: str
    ruta: str
    sha256: str
    bytes: int


class SessionRead(BaseModel):
    id: str
    nombre: str
    cliente: str
    operador: str
    lugar: str
    alcance: str
    dispositivo: str
    source: str
    inicio: datetime
    fin: datetime | None
    estado: str
    version_app: str
    artifacts: list[ArtifactRead]
    active_scan_authorized: bool = False
    active_scan_auth_id: str = ""
    # G4.2: posicion opcional de la evaluacion. `None` significa "no medida",
    # nunca 0,0: un export sin coordenadas es legitimo y debe decirlo.
    lat: float | None = None
    lon: float | None = None
    gps_source: str = ""


class SessionCreate(BaseModel):
    """Alta de una sesion. `nombre` es obligatorio; el resto, opcional."""

    nombre: str
    cliente: str = ""
    operador: str = ""
    lugar: str = ""
    alcance: str = ""
    dispositivo: str = ""
    source: SessionSource = "file"
    # G4.1: registro de la autorizacion escrita para pruebas activas. No se
    # ejecuta ninguna prueba; solo se declara y se refleja en el informe.
    active_scan_authorized: bool = False
    active_scan_auth_id: str = ""
    lat: float | None = None
    lon: float | None = None
    gps_source: str = ""

    def model_post_init(self, _context: object) -> None:
        from ..models import validate_coordinates

        validate_coordinates(self.lat, self.lon)


class SessionUpdate(BaseModel):
    """Edicion de metadatos: solo los campos enviados se cambian."""

    nombre: str | None = None
    cliente: str | None = None
    operador: str | None = None
    lugar: str | None = None
    alcance: str | None = None
    dispositivo: str | None = None
    active_scan_authorized: bool | None = None
    active_scan_auth_id: str | None = None
    lat: float | None = None
    lon: float | None = None
    gps_source: str | None = None


class SessionListResponse(BaseModel):
    sessions: list[SessionRead]
    live: SessionRead | None = None
    severidad_counts: dict[str, dict[str, int]] = Field(default_factory=dict)


class FindingRead(BaseModel):
    id: str
    session_id: str
    rule_id: str
    rule_version: int
    severidad: str
    titulo: str
    activo: dict[str, str]
    evidencia: dict[str, object]
    recomendacion: str
    estado: str
    creado: datetime


class FindingUpdate(BaseModel):
    estado: FindingStatus


class FindingListResponse(BaseModel):
    findings: list[FindingRead]
    total: int
    catalog_version: int


class ReportResponse(BaseModel):
    session_id: str
    formats: list[str]
    written: list[str]
    integrity: dict[str, object]


def session_read(session: Session) -> SessionRead:
    return SessionRead(
        id=session.id,
        nombre=session.nombre,
        cliente=session.cliente,
        operador=session.operador,
        lugar=session.lugar,
        alcance=session.alcance,
        dispositivo=session.dispositivo,
        source=session.source,
        inicio=session.inicio,
        fin=session.fin,
        estado=session.estado,
        version_app=session.version_app,
        artifacts=[
            ArtifactRead(nombre=a.nombre, ruta=a.ruta, sha256=a.sha256, bytes=a.bytes)
            for a in session.artifacts
        ],
        active_scan_authorized=session.active_scan_authorized,
        active_scan_auth_id=session.active_scan_auth_id,
        lat=session.lat,
        lon=session.lon,
        gps_source=session.gps_source,
    )


def finding_read(finding: Finding) -> FindingRead:
    from dataclasses import asdict

    return FindingRead(
        id=finding.id,
        session_id=finding.session_id,
        rule_id=finding.rule_id,
        rule_version=finding.rule_version,
        severidad=finding.severidad,
        titulo=finding.titulo,
        activo={k: v for k, v in asdict(finding.activo).items() if v is not None},
        evidencia=dict(finding.evidencia),
        recomendacion=finding.recomendacion,
        estado=finding.estado,
        creado=finding.creado,
    )


# ---- importador de capturas (pcaps grabados / SD montada) ----


class FsEntry(BaseModel):
    """Entrada del navegador de ficheros del importador."""

    name: str
    path: str
    kind: str  # "dir" | "file"
    size: int | None = None  # solo ficheros


class FsBrowseResponse(BaseModel):
    """Listado de un directorio; `path=None` = raiz (unidades de disco)."""

    path: str | None
    parent: str | None
    entries: list[FsEntry]


class ImportRequest(BaseModel):
    path: str
    stream: bool = False
    """True: responde NDJSON con una linea por fichero (progreso). False: el
    resumen JSON de siempre. La UI usa `stream: true` para pintar la barra."""


class ImportFileResult(BaseModel):
    """Resultado de un fichero concreto del import (X1: resumen por archivo)."""

    name: str
    ok: bool
    events: int
    error: str | None = None


class ImportResponse(BaseModel):
    files: int
    events: int
    errors: int
    messages: list[str]  # detalle por fichero fallido (tope interno)
    results: list[ImportFileResult] = []
    cancelled: bool = False
    skipped: int = 0  # ficheros no llegados por cancelacion


class ImportCancelResponse(BaseModel):
    active: bool
    requested: bool


class PcapImportResponse(BaseModel):
    """Resumen de la importacion de un pcap a una sesion (G3.1).

    `observations` es el total del historico tras la importacion: permite ver en
    la UI que la captura ha alimentado el pipeline sin tener que abrir el CSV.
    """

    session_id: str
    artifact: str
    ruta: str
    sha256: str
    bytes: int
    events: int
    networks: int
    clients: int
    observations: int
    findings: list[FindingRead]
    catalog_version: int
    report: list[str]


class ExportCountResponse(BaseModel):
    """Cuanto se exportaria con el alcance elegido (para el dialogo)."""

    observations: int
    networks: int
    scope: str


class SplunkStatusResponse(BaseModel):
    configured: bool
    url: str | None = None
    sourcetype: str | None = None
    verify: bool | None = None
    queued: int = 0


class SplunkTestResponse(BaseModel):
    ok: bool
    message: str
    status_code: int | None = None
    url: str


class SplunkSendRequest(BaseModel):
    format: str = "json"  # "json" | "csv"
    scope: str = "all"  # "all" | "filtered"
    since: datetime | None = None
    until: datetime | None = None
    ssid: str | None = None
    channel: int | None = None
    min_rssi: int | None = None
    firmware: str | None = None


class SplunkSendResponse(BaseModel):
    ok: bool
    sent: int
    failed: int
    total: int
    message: str


class ConsoleLine(BaseModel):
    """Linea del historico para la consola (incluye `raw_line`)."""

    timestamp: datetime
    firmware: str
    source: str
    event_type: str
    bssid: str | None
    rssi: int | None
    client_mac: str | None
    raw_line: str


class ConsoleResponse(BaseModel):
    lines: list[ConsoleLine]


class SerialSendRequest(BaseModel):
    """Comando para la consola serial (T-F6-01, S2.2). 200 caracteres max."""

    text: str = Field(min_length=1, max_length=200)


class SerialSendResponse(BaseModel):
    ok: bool
    echo: str


# ---- builders dominio -> esquema ----


def network_read(net: Network) -> NetworkRead:
    return NetworkRead(
        bssid=net.bssid,
        ssid=net.ssid,
        channel=net.channel,
        rssi=net.rssi,
        security=net.security,
        n_clients=net.n_clients,
        client_macs=sorted(net.clients),
        first_seen=net.first_seen,
        last_seen=net.last_seen,
        lat=net.lat,
        lon=net.lon,
        gps_source=net.gps_source,
    )


def client_read(client: Client) -> ClientRead:
    return ClientRead(
        mac=client.mac,
        bssid=client.bssid,
        first_seen=client.first_seen,
        last_seen=client.last_seen,
    )


def history_row(row: ObservationRow) -> HistoryRow:
    return HistoryRow(
        timestamp=row.timestamp,
        firmware=row.firmware,
        source=row.source,
        event_type=row.event_type,
        bssid=row.bssid,
        rssi=row.rssi,
        client_mac=row.client_mac,
    )


def network_detail(
    net: Network, clients: list[Client], history: list[ObservationRow]
) -> NetworkDetail:
    base = network_read(net)
    return NetworkDetail(
        **base.model_dump(),
        clients=[client_read(c) for c in clients],
        history=[history_row(r) for r in history],
    )


def console_line(row: ObservationRow) -> ConsoleLine:
    return ConsoleLine(
        timestamp=row.timestamp,
        firmware=row.firmware,
        source=row.source,
        event_type=row.event_type,
        bssid=row.bssid,
        rssi=row.rssi,
        client_mac=row.client_mac,
        raw_line=row.raw_line,
    )


def event_to_json(event: ObservationEvent) -> dict[str, object]:
    """Serializa un `ObservationEvent` como dict plano para SSE.

    Union discriminada por el campo `event`:
    - 'network_seen'       -> datos de la red
    - 'client_associated' -> datos del cliente
    - 'status'             -> ciclo de vida del firmware (p. ej. consola Bruce)
    """
    if isinstance(event, NetworkSeen):
        return {
            "event": "network_seen",
            "timestamp": event.timestamp.isoformat(),
            "firmware": event.firmware,
            "source": event.source,
            "bssid": event.network.bssid,
            "ssid": event.network.ssid,
            "channel": event.network.channel,
            "rssi": event.network.rssi,
            "security": event.network.security,
            "lat": event.network.lat,
            "lon": event.network.lon,
            "gps_source": event.network.gps_source,
            "raw_line": event.raw_line,
        }
    if isinstance(event, ClientAssociated):
        return {
            "event": "client_associated",
            "timestamp": event.timestamp.isoformat(),
            "firmware": event.firmware,
            "source": event.source,
            "mac": event.client.mac,
            "bssid": event.client.bssid,
            "raw_line": event.raw_line,
        }
    if isinstance(event, StatusEvent):
        return {
            "event": "status",
            "timestamp": event.timestamp.isoformat(),
            "firmware": event.firmware,
            "source": event.source,
            "message": event.message,
            "raw_line": event.raw_line,
        }
    raise TypeError(f"evento desconocido: {event!r}")
