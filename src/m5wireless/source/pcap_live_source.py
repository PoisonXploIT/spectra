"""Fuente de datos: captura 802.11 EN VIVO desde una interfaz en modo promiscuo.

Caso de uso (G3.3): una tarjeta USB WiFi externa (p. ej. Alfa, RTL8811AU/AW,
RT2500) conectada al PC y puesta en modo monitor/monitor-promiscuo. La fuente
usa **Scapy** (que en Windows se apoya en npcap/WinPcap y en Linux en libpcap)
para leer frames 802.11 de esa interfaz, y extrae unicamente **beacon** y
**probe response**: lo que hace una red, no lo que se inyecta. No se envia
ningun paquete: la fuente es pasiva.

Diseño:

- Scapy es **opcional**. Se importa dentro de la funcion que lo necesita, igual
  que pyserial en `serial_source.py`. Sin Scapy la app sigue funcionando con el
  resto de fuentes.
- El sniffer es inyectable (`sniffer=`): los tests pasan una fabrica de frames
  y no necesitan hardware ni permisos de administrador.
- El sniffing bloquea, asi que corre en un **hilo dedicado** que vuelca cada
  linea a una cola `asyncio` (misma forma que `WlanSource`).
- Cada frame de gestion se convierte en una linea de texto
  `[pcap-live] beacon bssid=... ssid="..." ...` con el MISMO extractor que
  `parser/pcap.py` (`frame_to_network`), y ademas se acumula en un pcap real
  (linktype 105) que `PcapParser` puede relear tal cual: la captura en vivo y la
  captura en fichero convergen al mismo `Network`.
- Fallos honestos y sin crash: sin Scapy, sin npcap, sin permisos de admin o
  interfaz inexistente -> `PcapLiveError` con mensaje instructivo y salida 1 en
  la CLI (comprobado en `tests/test_pcap_live_source.py`).

Activar modo monitor (fuente externa, no de este codigo):
- Linux: `sudo ip link set <iface> down; sudo iw <iface> set type monitor;
  sudo ip link set <iface> up`
- Windows: npcap instalado y el adaptador con soporte de monitor en el driver;
  si no llega ningun beacon, la fuente informa de ello en la linea de estado.
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import re
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..models import utc_now
from ..parser.pcap import frame_to_network, pcap_record, pcap_stream_header, strip_radiotap
from ..parser.pcap_live import format_frame_line
from .base import AbstractSource, LineCallback

logger = logging.getLogger(__name__)

_SENTINEL: object = object()

# Frames de gestion que interesan: beacon (8) y probe response (5).
_SUBTYPE_NAMES = {8: "beacon", 5: "probe-response"}

DEFAULT_BATCH_TIMEOUT = 2.0

Sniffer = Callable[[str, float, int], list[Any]]


def artifact_name(interface: str) -> str:
    """Nombre de fichero seguro para el pcap acumulado.

    Las interfaces npcap de Windows llevan backslashes (`\\Device\\NPF_{GUID}`)
    que `Path` interpreta como separadores: sin sanitizar, el artifact cae en
    carpetas anidadas y el pcap nunca aparece (detectado el 2026-11-06, H2.2).
    """
    slug = re.sub(r"[^0-9A-Za-z._-]+", "_", str(interface)).strip("_")
    slug = re.sub(r"_+", "_", slug)
    return slug or "interfaz"


class PcapLiveError(RuntimeError):
    """Falta Scapy, npcap o permisos: la fuente no puede capturar."""


def _load_scapy() -> Any:
    """Importar Scapy perezosamente (es un extra, no una dependencia base)."""
    try:
        return importlib.import_module("scapy.all")
    except ImportError as exc:
        hint = (
            "scapy no esta instalado. Instalarlo con: "
            "pip install 'm5wireless[pcap-live]' (o pip install scapy). "
            "En Windows hace falta ademas npcap https://npcap.com para leer "
            "interfaces 802.11, y ejecutar la captura con permisos de "
            "administrador. En Linux basta libpcap (apt install libpcap-dev) y "
            "poner la interfaz en modo monitor con `iw <iface> set type monitor`. "
            "Mientras tanto, usa --source wlan (antena del PC: netsh en Windows, "
            "iw/nmcli en Linux) o importa un pcap con --source file."
        )
        raise PcapLiveError(hint) from exc


def _npcap_detected(scapy: Any) -> bool | None:
    """Detectar si npcap esta operativo en Windows (orientativo, nunca un fallo).

    Dos senales: el modo pcap/winpcap activado en la configuracion de Scapy y los
    nombres `\\Device\\NPF_...` que npcap registra como interfaces.
    """
    try:
        if getattr(scapy.config.conf, "use_pcap", False):
            return True
        names: list[Any] = list(getattr(scapy, "get_if_list", list)())
        return any(str(name).startswith("\\Device\\NPF_") for name in names)
    except (AttributeError, OSError, ValueError):  # defensivo: la deteccion es orientativa
        return None


def availability() -> dict[str, object]:
    """Estado de las dependencias de la captura en vivo (sin abrir la interfaz).

    Devuelve `ok`, si scapy esta importable, si el SO es Windows (donde npcap es
    obligatorio para sniff raw) y el mensaje instructivo a mostrar.
    """
    scapy: Any = None
    try:
        scapy = importlib.import_module("scapy.all")
        scapy_ok = True
    except ImportError:
        scapy_ok = False
    npcap_expected = sys.platform == "win32"
    npcap_detected: bool | None = None
    if scapy_ok and npcap_expected:
        # Sin npcap el sniff raw fallara al abrir la interfaz: se avisa, no se aborta.
        npcap_detected = _npcap_detected(scapy)
    status: dict[str, object] = {
        "ok": scapy_ok,
        "scapy": scapy_ok,
        "npcap_expected": npcap_expected,
        "npcap_detected": npcap_detected,
        "platform": sys.platform,
    }
    if not scapy_ok:
        status["motivo"] = "scapy no esta instalado"
        status["ayuda"] = (
            "pip install 'm5wireless[pcap-live]' o pip install scapy; "
            "en Windows, instalar npcap y ejecutar como administrador. "
            "Alternativa sin hardware: --source wlan."
        )
    else:
        status["motivo"] = ""
        status["ayuda"] = (
            "Poner la interfaz en modo monitor antes de capturar "
            "(Linux: iw <iface> set type monitor). "
            "Listar interfaces con: m5wireless pcap-interfaces"
        )
    return status


def explain_requirements(status: dict[str, object]) -> str:
    """Texto instructivo para la consola sobre la fuente `pcap-live`.

    Con `ok` True devuelve una linea de estado y no un error: la CLI solo lo imprime
    cuando la fuente no puede arrancar, pero el texto no debe contradecir el estado.
    """
    if status.get("ok"):
        lines = [
            "pcap-live: scapy disponible; elegir interfaz con m5wireless pcap-interfaces"
        ]
        if status.get("npcap_expected") and status.get("npcap_detected") is False:
            lines.append("  aviso: npcap no detectado en Windows: instalar https://npcap.com")
        lines.append(f"  ayuda: {status.get('ayuda', '')}")
        return "\n".join(lines)
    lines = ["m5wireless: fuente pcap-live no disponible"]
    motivo = str(status.get("motivo") or "dependencias o permisos insuficientes")
    lines.append(f"  motivo: {motivo}")
    if status.get("npcap_expected") and status.get("npcap_detected") is False:
        lines.append("  npcap no detectado en Windows: instalar https://npcap.com")
    lines.append(f"  ayuda: {status.get('ayuda', '')}")
    return "\n".join(lines)


def list_interfaces() -> list[str]:
    """Enumerar las interfaces que Scapy puede abrir (para elegir la USB).

    Sin Scapy lanza `PcapLiveError` con el mensaje instructivo.
    """
    scapy = _load_scapy()
    names: list[str] = []
    for getter in ("get_if_list", "get_window_list"):
        try:
            found = getattr(scapy, getter)()
        except (AttributeError, OSError, ValueError):  # depende de la version/arch de scapy
            found = []
        for name in found:
            if isinstance(name, tuple):
                name = name[0]
            if name and name not in names:
                names.append(str(name))
    return names


def _scapy_sniff(interface: str, timeout: float, count: int) -> list[Any]:
    """Abrir la interfaz con Scapy y devolver los frames de ese lote."""
    scapy = _load_scapy()
    try:
        # Scapy llama al parámetro `iface`, no `interface`: con Scapy 2.8.0 el
        # nombre equivocado peta con TypeError (detectado el 2026-11-06 en H2.2).
        packets = scapy.sniff(iface=interface, timeout=timeout, count=count)
    except (OSError, PermissionError, ValueError, TypeError) as exc:
        raise PcapLiveError(
            f"no se pudo abrir la interfaz {interface!r}: {exc}. "
            "Comprueba que existe (m5wireless pcap-interfaces), que esta en modo "
            "monitor y que tienes permisos (administrador en Windows, npcap "
            "instalado)."
        ) from exc
    return list(packets)


def _raw_frame(packet: Any) -> bytes:
    """Bytes del frame 802.11 de un paquete de Scapy, sin cabecera de captura."""
    try:
        return bytes(packet)
    except (TypeError, ValueError):  # paquete exotico o corrupto
        return b""


def _looks_like_80211(packet: Any) -> bool:
    """Descartar lo que llega encapsulado en Ethernet: no es un frame 802.11.

    En Windows npcap abre la interfaz WiFi como Ethernet (DLT_EN10MB): los
    paquetes vienen con capa Ether/IP y el primer byte del frame Ethernet
    (`0x50`, la MAC destino) se leeria como subtipo 5, un falso 'probe response'.
    Comprobado el 2026-11-06 (H2.2) con la Realtek 8852CE interna: 70 registros
    falsos en 12 s de captura. Sin modo monitor real no hay frames 802.11 que
    procesar, asi que se descartan y se cuentan.
    """
    getlayer = getattr(packet, "getlayer", None)
    if getlayer is None:
        return True  # sniffer inyectado con frames crudos (tests)
    try:
        scapy = _load_scapy()
    except PcapLiveError:
        return True
    try:
        if getlayer(scapy.Dot11) is not None:
            return True
        return getlayer(scapy.Ether) is None
    except (AttributeError, TypeError):  # Scapy raro: no se descarta nada
        return True


def _packet_rssi(packet: Any) -> int | None:
    """RSSI si la captura trae radiotap; None si no (no se inventa)."""
    value = getattr(packet, "rssi", None)
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _subtype_of(frame: bytes) -> int | None:
    """Subtipo 802.11 del frame (8 = beacon, 5 = probe response)."""
    if len(frame) < 2:
        return None
    control = int.from_bytes(frame[0:2], "little")
    if control & 0x03 != 0:
        return None
    return (control >> 4) & 0x0F


class PcapLiveSource(AbstractSource):
    """Fuente pasiva que captura beacons y probe responses de una interfaz USB."""

    def __init__(
        self,
        *,
        interface: str,
        sniffer: Sniffer | None = None,
        batch_timeout: float = DEFAULT_BATCH_TIMEOUT,
        max_seconds: float | None = None,
        max_frames: int | None = None,
        clock: Callable[[], datetime] | None = None,
        pcap_artifact: Path | None = None,
    ) -> None:
        if not interface:
            raise PcapLiveError(
                "la fuente pcap-live necesita una interfaz (--interface <nombre o GUID>)"
            )
        self._interface = interface
        self._sniffer = sniffer if sniffer is not None else _scapy_sniff
        self._batch_timeout = max(0.5, float(batch_timeout))
        self._max_seconds = max_seconds
        self._max_frames = max_frames
        self._clock: Callable[[], datetime] = clock if clock is not None else utc_now
        self._pcap_artifact = pcap_artifact
        self._running = False
        self._completed = False
        self._queue: asyncio.Queue[Any] | None = None
        self._state = "esperando"
        self._error: str | None = None
        self._frames = 0
        self._management_frames = 0
        self._beacons = 0
        self._probe_responses = 0
        self._non_dot11_frames = 0
        self._bssids: set[str] = set()
        self._pcap_chunks: list[bytes] = [pcap_stream_header()]
        self._started_at: datetime | None = None

    # ---- API publica ----
    def status(self) -> dict[str, object]:
        return {
            "state": self._state,
            "interface": self._interface,
            "frames": self._frames,
            "management_frames": self._management_frames,
            "beacons": self._beacons,
            "probe_responses": self._probe_responses,
            "non_dot11_frames": self._non_dot11_frames,
            "networks": len(self._bssids),
            "batch_timeout": self._batch_timeout,
            "max_seconds": self._max_seconds,
            "pcap_bytes": sum(len(chunk) for chunk in self._pcap_chunks),
            "error": self._error,
            "display": f"captura en vivo {self._interface}",
        }

    def pcap_bytes(self) -> bytes:
        """La captura acumulada como un pcap 802.11 (linktype 105) valido."""
        return b"".join(self._pcap_chunks)

    def interfaces(self) -> list[str]:
        """Interfaces disponibles segun Scapy (para elegir la tarjeta USB)."""
        return list_interfaces()

    def supports_commands(self) -> bool:
        return False

    async def start(self, callback: LineCallback) -> None:
        loop = asyncio.get_running_loop()
        self._running = True
        self._started_at = self._clock()
        queue: asyncio.Queue[Any] = asyncio.Queue()
        self._queue = queue
        sniffer_thread = threading.Thread(
            target=self._capture, args=(queue, loop), daemon=True
        )
        sniffer_thread.start()
        while True:
            item = await queue.get()
            if item is _SENTINEL:
                break
            callback(item)
        sniffer_thread.join()

    async def stop(self) -> None:
        self._running = False
        if self._queue is not None:
            self._queue.put_nowait(_SENTINEL)

    # ---- internos ----
    def _capture(self, queue: asyncio.Queue[Any], loop: asyncio.AbstractEventLoop) -> None:
        """Bucle de captura: snifear lotes -> lineas -> cola."""
        try:
            while self._running:
                remaining = None
                if self._max_seconds is not None and self._started_at is not None:
                    remaining = self._max_seconds - (self._clock() - self._started_at).total_seconds()
                    if remaining <= 0:
                        self._completed = True
                        break
                batch_count = 0
                if self._max_frames is not None:
                    batch_count = max(1, self._max_frames - self._frames)
                timeout = (
                    self._batch_timeout
                    if remaining is None
                    else min(self._batch_timeout, remaining)
                )
                try:
                    packets = self._sniffer(self._interface, timeout, batch_count)
                except PcapLiveError as exc:
                    self._error = str(exc)
                    self._state = "sin_dependencia"
                    logger.error("pcap-live: %s", exc)
                    loop.call_soon_threadsafe(queue.put_nowait, f"[pcap-live] error: {exc}")
                    break
                except Exception as exc:  # cualquier fallo -> cerrar sin derribar la app
                    self._error = str(exc)
                    self._state = "error"
                    logger.exception("pcap-live: fallo de captura")
                    loop.call_soon_threadsafe(
                        queue.put_nowait, f"[pcap-live] error: {exc}"
                    )
                    break

                for packet in packets:
                    if not self._running:
                        break
                    self._frames += 1
                    if not _looks_like_80211(packet):
                        self._non_dot11_frames += 1
                        continue
                    # Scapy puede entregar el frame con cabecera radiotap
                    # (linktype 127); se quita antes de mirar el subtipo.
                    frame = strip_radiotap(_raw_frame(packet))
                    if not frame:
                        continue
                    subtype = _subtype_of(frame)
                    if subtype not in _SUBTYPE_NAMES:
                        continue
                    self._management_frames += 1
                    if subtype == 8:
                        self._beacons += 1
                    else:
                        self._probe_responses += 1
                    received = self._clock()
                    packet_time = getattr(packet, "time", None)
                    timestamp = (
                        datetime.fromtimestamp(float(packet_time), tz=UTC)
                        if packet_time is not None
                        else received
                    )
                    network = frame_to_network(frame, received_at=received)
                    if network is None:
                        continue
                    rssi = _packet_rssi(packet)
                    if rssi is not None:
                        network.rssi = rssi
                    # Acumular el pcap real (linktype 105) para poder reevaluarlo
                    # luego con PcapParser.
                    self._pcap_chunks.append(pcap_record(frame, timestamp))
                    self._bssids.add(network.bssid)
                    loop.call_soon_threadsafe(
                        queue.put_nowait,
                        format_frame_line(network, _SUBTYPE_NAMES[subtype]),
                    )
                if self._max_frames is not None and self._frames >= self._max_frames:
                    self._completed = True
                    break
        finally:
            if self._pcap_artifact is not None:
                try:
                    self._pcap_artifact.parent.mkdir(parents=True, exist_ok=True)
                    self._pcap_artifact.write_bytes(self.pcap_bytes())
                except OSError as exc:
                    logger.warning("pcap-live: no se pudo escribir el artifact: %s", exc)
            if self._state not in ("sin_dependencia", "error"):
                self._state = "detenido"
            loop.call_soon_threadsafe(
                queue.put_nowait,
                f"[pcap-live] fin de captura: {self._management_frames} frames de gestion "
                f"({self._beacons} beacon, {self._probe_responses} probe response), "
                f"{len(self._bssids)} redes distintas ({self._interface})",
            )
            if self._non_dot11_frames:
                loop.call_soon_threadsafe(
                    queue.put_nowait,
                    f"[pcap-live] aviso: {self._non_dot11_frames} paquetes recibidos no son "
                    f"frames 802.11 (la interfaz {self._interface} entrega trafico "
                    "encapsulado en Ethernet): el adaptador no esta en modo monitor. "
                    "En Linux: sudo iw <iface> set type monitor. En Windows hace falta "
                    "un adaptador USB con driver que soporte monitor (Alfa, RTL8811AU/AW).",
                )
            loop.call_soon_threadsafe(queue.put_nowait, _SENTINEL)
