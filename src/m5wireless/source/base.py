"""Contrato comun de las fuentes de datos (serial y archivo)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable

# Callback que recibe cada linea raw (sin newline) leida por la fuente.
LineCallback = Callable[[str], None]


class AbstractSource(ABC):
    """Fuente de lineas de log.

    - `start(callback)` abre la fuente y empieza a entregar lineas al callback
      hasta que se pare (o termine, en el caso de una reproduccion unica).
    - `stop()` pide el cese; `start` debe terminar poco despues.

    El parser NO decide el `source`: lo aporta quien orquesta (el colector),
    porque un mismo flujo puede venir de serial o de archivo.
    """

    @abstractmethod
    async def start(self, callback: LineCallback) -> None: ...

    @abstractmethod
    async def stop(self) -> None: ...

    def status(self) -> dict[str, object]:
        """Estado de la fuente para el dashboard (p. ej. puerto, estado).

        Implementacion por defecto minima; las fuentes concretas lo amplian.
        """
        return {"state": "desconocido"}

    def supports_commands(self) -> bool:
        """True si la fuente admite comandos desde la consola de la UI.

        La fuente de la antena del PC (`WlanSource`) los admite (`scan`), aunque
        no sea una fuente serial: por eso el endpoint no decide por el tipo de
        fuente, sino por esta capacidad.
        """
        return False

    def send_line(self, text: str) -> None:
        """Enviar una linea de comando a la fuente, si la fuente es interactiva.

        Solo las fuentes con un canal de escritura (la serial: Marauder, Bruce,
        M5StickC) lo implementan. El resto de fuentes (archivo, SD, WebUI) son
        pasivas y lanzan `NotImplementedError`: la consola de la UI deshabilita
        la entrada en ese caso.
        """
        raise NotImplementedError("esta fuente no admite comandos")
