"""Colector: orquesta la pipeline source -> parser -> store."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime

from ..location import Position
from ..models import NetworkSeen, ObservationEvent, SourceType, utc_now
from ..parser.base import AbstractParser
from ..source.base import AbstractSource
from ..store.base import AbstractStore

logger = logging.getLogger(__name__)


class Collector:
    """Une una fuente, un parser y un store.

    El callback de linea es sincrono (por contrato de :class:`AbstractSource`),
    asi que el colector procesa cada linea en bloque: parsear -> aplicar al
    store. Los errores de una linea no derriban la pipeline: se cuentan y se
    registran, y se sigue con la siguiente.

    - ``source_type``: etiqueta ('serial' | 'file') que el parser mete en los
      eventos; lo aporta quien orquesta porque el mismo flujo puede venir de
      serial o de archivo.
    - ``clock``: reloj inyectable (default :func:`utc_now`) para que los tests
      sean deterministas; se usa como ``received_at`` del parser.
    - ``position_provider`` (G4.3, wardriving): callable que devuelve la
      coordenada vigente o None. Cada `NetworkSeen` sin coordenada se estampa con
      ella, asi el historico guarda donde se vio cada red. Sin GPS devuelve None
      y la pipeline funciona igual.
    """

    def __init__(
        self,
        source: AbstractSource,
        parser: AbstractParser,
        store: AbstractStore,
        *,
        source_type: SourceType = "file",
        clock: Callable[[], datetime] | None = None,
        position_provider: Callable[[], Position | None] | None = None,
    ) -> None:
        self._source = source
        self._parser = parser
        self._store = store
        self._source_type = source_type
        self._clock = clock if clock is not None else utc_now
        self._position_provider = position_provider
        self._positioned_events = 0
        self._stats = {"lines": 0, "events": 0, "errors": 0}
        self._observers: list[Callable[[ObservationEvent], None]] = []

    @property
    def source_type(self) -> SourceType:
        return self._source_type

    @property
    def source(self) -> AbstractSource:
        """La fuente activa (T-F6-01, S2.1): la consola serial la necesita para
        enviar comandos; el resto de fuentes son pasivas."""
        return self._source

    def observe(self, callback: Callable[[ObservationEvent], None]) -> None:
        """Registra un observador de eventos en vivo (p. ej. el hub SSE o el
        exporter Splunk HEC).

        Se invoca tras cada `store.apply` exitoso, desde el hilo que procesa
        la linea (puede ser el hilo lector serial): el callback debe ser
        thread-safe. Admite varios observadores; se invocan en orden.
        """
        self._observers.append(callback)

    async def run(self) -> None:
        """Arranca la fuente y procesa lineas hasta que termine o se pare."""
        await self._source.start(self._on_line)

    async def stop(self) -> None:
        await self._source.stop()

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    @property
    def positioned_events(self) -> int:
        """Eventos a los que se estampó una coordenada (G4.3, wardriving)."""
        return self._positioned_events

    def set_position_provider(self, provider: Callable[[], Position | None] | None) -> None:
        """Cambiar el proveedor de coordenadas en caliente (wardriving, G4.3)."""
        self._position_provider = provider

    def status(self) -> dict[str, object]:
        """Estado de conexion para el dashboard: estado de la fuente + parser."""
        info = dict(self._source.status())
        info["firmware"] = self._parser.firmware_id
        return info

    def submit_events(self, events: list[ObservationEvent]) -> None:
        """Aplica eventos ya parseados (canal de ficheros binarios, p. ej. un
        pcap entregado por ``BruceStorageSource``) a store + observadores.

        Mismo tratamiento de errores que el canal de lineas: un evento malo
        no derriba la pipeline.
        """
        for event in events:
            self._apply_event(event)

    # ---- interno ----
    def _on_line(self, line: str) -> None:
        self._stats["lines"] += 1
        try:
            event = self._parser.parse(line, received_at=self._clock(), source=self._source_type)
        except Exception:  # una linea mala no para la pipeline.
            self._stats["errors"] += 1
            logger.exception("error parseando linea: %r", line)
            return
        if event is None:
            return
        self._apply_event(event)

    def _stamp_position(self, event: ObservationEvent) -> ObservationEvent:
        """Adjuntar la coordenada vigente a una red que no la trae (G4.3).

        Si el proveedor falla, se devuelve el evento sin coordenada: la posicion
        es opcional y una linea mala no derriba la pipeline.
        """
        if not isinstance(event, NetworkSeen) or event.network.lat is not None:
            return event
        provider = self._position_provider
        if provider is None:
            return event
        try:
            position = provider()
        except Exception:  # noqa: BLE001 - la posicion es opcional
            logger.warning("no se pudo resolver la posicion; se guarda la red sin coordenada")
            return event
        if position is None:
            return event
        network = replace(
            event.network, lat=position.lat, lon=position.lon, gps_source=position.source
        )
        self._positioned_events += 1
        return replace(event, network=network)

    def _apply_event(self, event: ObservationEvent) -> None:
        event = self._stamp_position(event)
        try:
            self._store.apply(event)
        except Exception:  # un fallo de store no para la pipeline.
            self._stats["errors"] += 1
            logger.exception("error aplicando evento al store")
            return
        self._stats["events"] += 1
        for observer in self._observers:
            try:
                observer(event)
            except Exception:  # un fallo del observador no para la pipeline.
                self._stats["errors"] += 1
                logger.exception("error en el observador de eventos")
