"""Fuente de datos: la antena WiFi del propio PC (sin hardware externo).

Idea: mientras el resto de fuentes necesitan un ESP32 (Marauder, Bruce,
Evil-M5Project) o un pcap, esta fuente usa la interfaz inalámbrica del PC que
ejecuta Spectra. En Windows se apoya en `netsh wlan show networks mode=bssid`,
que devuelve SSID, BSSID, señal, banda, canal, autenticación y cifrado de todas
las redes visibles.

Diseño:

- `subprocess` bloquea, así que el escaneo corre en un **hilo dedicado** que
  vuelca cada línea a una cola `asyncio`; `start` las entrega al callback sin
  bloquear el event loop (misma forma que `SerialSource`).
- Tras cada escaneo la fuente manda una línea de cierre
  `[wlan] fin de escaneo: N redes visibles`, que el parser usa para cerrar el
  último registro y que la consola muestra como línea de estado.
- `runner` inyectable: `callable(argv) -> str`. Los tests lo sustituyen por una
  salida fija; en producción es `subprocess.run` sobre `netsh`.
- Si no hay antena (netsh falla o no devuelve interfaces), reintenta con backoff
  exponencial y deja el estado en `sin_antena`: no derriba la app.
- `send_line` admite los comandos locales `scan` (escaneo inmediato) y `status`,
  así la consola de la UI sigue siendo útil con esta fuente.
"""

from __future__ import annotations

import asyncio
import logging
import subprocess
import threading
from collections.abc import Callable
from datetime import datetime
from typing import Any

from ..models import utc_now
from .base import AbstractSource, LineCallback

logger = logging.getLogger(__name__)

_SENTINEL: object = object()

# netsh no admite `mode=all` en esta version: `mode=bssid` es el que detalle
# (canal, banda, BSSID por SSID).
NETSH_ARGV: tuple[str, ...] = ("netsh", "wlan", "show", "networks", "mode=bssid")

DEFAULT_INTERVAL = 5.0


def _run_netsh(argv: list[str]) -> str:
    """Ejecutar netsh y devolver su stdout (texto, con tolerancia a codigos raros)."""
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=15,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("netsh no esta disponible (esta fuente es de Windows)") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(f"netsh fallo ({completed.returncode}): {detail}")
    return completed.stdout


class WlanSource(AbstractSource):
    """Fuente que lee la antena WiFi del PC de forma periódica."""

    def __init__(
        self,
        *,
        interval: float = DEFAULT_INTERVAL,
        interface: str | None = None,
        runner: Callable[[list[str]], str] | None = None,
        max_retries: int = 3,
        max_scans: int | None = None,
        base_backoff: float = 1.0,
        max_backoff: float = 30.0,
    ) -> None:
        self._interval = max(1.0, float(interval))
        self._interface = interface
        self._runner = runner if runner is not None else _run_netsh
        self._max_retries = max_retries
        self._max_scans = max_scans
        self._completed = False
        self._base_backoff = base_backoff
        self._max_backoff = max_backoff
        self._running = False
        self._queue: asyncio.Queue[Any] | None = None
        self._state = "esperando"
        self._networks = 0
        self._last_scan: datetime | None = None
        self._scan_requested = threading.Event()

    # ---- API publica ----
    def status(self) -> dict[str, object]:
        return {
            "state": self._state,
            "interface": self._interface or "todas",
            "networks": self._networks,
            "interval": self._interval,
            "last_scan": self._last_scan.isoformat() if self._last_scan else None,
            "display": "antena wifi del PC",
        }

    def supports_commands(self) -> bool:
        return True

    async def start(self, callback: LineCallback) -> None:
        loop = asyncio.get_running_loop()
        self._running = True
        attempt = 0
        while self._running:
            queue: asyncio.Queue[Any] = asyncio.Queue()
            self._queue = queue
            scanner = threading.Thread(
                target=self._scanner, args=(queue, loop), daemon=True
            )
            scanner.start()
            await self._consume(queue, callback)
            reader_join = getattr(scanner, "join", None)
            if reader_join is not None:
                reader_join()
            if not self._running or self._completed:
                break
            attempt += 1
            if attempt > self._max_retries:
                logger.error(
                    "agotados los %d reintentos de escaneo wifi; fuente parada",
                    self._max_retries,
                )
                self._state = "sin_antena"
                self._running = False
                break
            delay = min(self._base_backoff * (2 ** (attempt - 1)), self._max_backoff)
            logger.warning(
                "escaneo wifi fallido; reintento %d/%d en %.1fs",
                attempt,
                self._max_retries,
                delay,
            )
            self._state = "reintentando"
            await asyncio.sleep(delay)

    async def stop(self) -> None:
        self._running = False
        self._scan_requested.set()
        if self._queue is not None:
            self._queue.put_nowait(_SENTINEL)

    def scan_text(self) -> str:
        """Salida cruda de netsh para un escaneo puntual (CLI, tests, UI)."""
        return self._runner(self._argv())

    def send_line(self, text: str) -> None:
        """Comandos locales de la consola: `scan` fuerza un escaneo inmediato."""
        command = text.strip().lower()
        if command in ("scan", "scanwifi", "scan wifi"):
            self._scan_requested.set()
            return
        raise NotImplementedError(
            "la antena del PC no admite comandos de firmware; usa 'scan' para escanear ahora"
        )

    # ---- internos ----
    def _argv(self) -> list[str]:
        argv = list(NETSH_ARGV)
        if self._interface:
            argv.append(f"interface={self._interface}")
        return argv

    def _scanner(self, queue: asyncio.Queue[Any], loop: asyncio.AbstractEventLoop) -> None:
        """Bucle de escaneo: netsh -> lineas -> cola, con espera del intervalo."""
        try:
            scans = 0
            while self._running:
                try:
                    output = self.scan_text()
                except (OSError, RuntimeError, ValueError) as exc:
                    logger.warning("no se pudo escanear la antena wifi: %s", exc)
                    self._state = "sin_antena"
                    loop.call_soon_threadsafe(queue.put_nowait, _SENTINEL)
                    return

                scans += 1
                lines = [line for line in output.splitlines()]
                visible = sum(1 for line in lines if line.strip().upper().startswith("SSID"))
                self._networks = visible
                self._last_scan = utc_now()
                self._state = "conectado"
                for line in lines:
                    loop.call_soon_threadsafe(queue.put_nowait, line)
                loop.call_soon_threadsafe(
                    queue.put_nowait, f"[wlan] fin de escaneo: {visible} redes visibles"
                )
                if self._max_scans is not None and scans >= self._max_scans:
                    self._completed = True
                    loop.call_soon_threadsafe(queue.put_nowait, _SENTINEL)
                    return
                # Esperar el intervalo, permitiendo que la UI pida un escaneo ya.
                self._scan_requested.wait(timeout=self._interval)
                self._scan_requested.clear()
        except Exception:  # cualquier fallo -> cerrar la fuente y reintentar en start()
            logger.exception("error en el escaneo wifi; se reintentara")
            loop.call_soon_threadsafe(queue.put_nowait, _SENTINEL)

    async def _consume(self, queue: asyncio.Queue[Any], callback: LineCallback) -> None:
        while True:
            item = await queue.get()
            if item is _SENTINEL:
                return
            callback(item)

    def status_event(self) -> object:
        """Linea de estado legible para la consola (no se persiste).

        Devuelve el texto, no un `StatusEvent`: la fuente entrega lineas raw al
        parser y el parser decide el evento; crear aqui un evento romperia la
        separacion fuente/parser.
        """
        return f"[wlan] {self._networks} redes visibles ({self._state})"
