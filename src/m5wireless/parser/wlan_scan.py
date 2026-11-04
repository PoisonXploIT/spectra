"""Parser de la antena WiFi del propio PC (Windows: `netsh wlan show networks mode=bssid`).

Salida real de netsh (etiquetas en espanol; el parser tolera tambien ingles):

    Nombre de interfaz : Wi-Fi
    Actualmente hay 1 redes visibles.

    SSID 1 : Red-Test-A
        Tipo de red             : Infraestructura
        Autenticacion           : WPA2-Personal
        Cifrado                 : CCMP
        BSSID 1                 : 12:34:56:78:9a:bc
             Senal             : 87%
             Banda               : 5 GHz
             Canal            : 48
             Carga Bss:
                 Estaciones conectadas:          6

Un registro de red no cabe en una linea, asi que el parser es stateful (igual que
`evil_m5project.py`): acumula los campos del bloque y emite el `NetworkSeen` cuando
empieza el siguiente SSID o BSSID, cuando aparece una linea en blanco (fin de bloque)
o cuando la fuente manda la linea de cierre `[wlan] fin de escaneo`.

Limites honestos:
- netsh no da el canal de una red no conectada... si lo da (modo bssid); lo usa.
- netsh no informa de WPS: `wps` queda False (no se inventa).
- La senal viene como porcentaje, no en dBm. Se convierte con la aproximacion
  lineal `-100 + 0.7 * %` (100 % = -30 dBm, 0 % = -100 dBm) y el porcentaje se
  conserva en la linea raw para que el dato sea auditable.
"""

from __future__ import annotations

import re
from datetime import datetime

from ..models import Network, NetworkSeen, ObservationEvent, SourceType
from .base import AbstractParser
from .registry import register_parser

# Las etiquetas se reconocen por nombre y por el patron del valor, no por el idioma:
# netsh traduce "Canal"/"Channel", "Senal"/"Signal strength", etc.
SSID_RE = re.compile(r"^\s*ssid\s*\d*\s*[:=]\s*(.*\S)\s*$", re.IGNORECASE)
BSSID_RE = re.compile(
    r"^\s*bssid\s*\d*\s*[:=]\s*([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s*$",
    re.IGNORECASE,
)
SIGNAL_RE = re.compile(
    r"^\s*(?:senal|señal|signal(?:\s+strength)?)\s*[:=]\s*(\d{1,3})\s*%\s*$",
    re.IGNORECASE,
)
CHANNEL_RE = re.compile(r"^\s*(?:canal|channel)\s*[:=]\s*(\d{1,3})\s*$", re.IGNORECASE)
BAND_RE = re.compile(
    r"^\s*(?:banda|band(?:\s+width)?)\s*[:=]\s*([\d.]+\s*GHz)\s*$",
    re.IGNORECASE,
)
AUTH_RE = re.compile(
    r"^\s*(?:autenticaci[oó]n|authentication)\s*[:=]\s*(.+?)\s*$",
    re.IGNORECASE,
)
CIPHER_RE = re.compile(
    r"^\s*(?:cifrado|encryption)\s*[:=]\s*(.+?)\s*$",
    re.IGNORECASE,
)
STATIONS_RE = re.compile(
    r"^\s*(?:estaciones conectadas|connected stations|stations connected)\s*[:=]\s*(\d{1,4})\s*$",
    re.IGNORECASE,
)
SCAN_END_RE = re.compile(r"^\s*\[wlan\]\s*fin de escaneo", re.IGNORECASE)

# Lineas que el parser entiende aunque no produzcan evento (para `can_parse`).
_LABEL_RE = re.compile(
    r"^\s*(?:ssid|bssid|senal|señal|signal|canal|channel|banda|band|autenticaci[oó]n|"
    r"authentication|cifrado|encryption|estaciones conectadas|connected stations)",
    re.IGNORECASE,
)

_SECURITY_ORDER = ("wpa3", "wpa2", "wpa", "wep", "open")


def _security_from_auth(text: str) -> str | None:
    """Traducir la etiqueta de autenticacion de netsh a la clave usada por las reglas."""
    lowered = text.lower()
    if "wpa3" in lowered:
        return "wpa3"
    if "wpa2" in lowered:
        return "wpa2"
    if "wpa" in lowered:
        return "wpa"
    if "wep" in lowered:
        return "wep"
    if "open" in lowered or "abierto" in lowered or "sin autentic" in lowered:
        return "open"
    return None


def _security_from_cipher(text: str) -> str | None:
    lowered = text.lower()
    if "ccmp" in lowered:
        return "wpa2"
    if "tkip" in lowered:
        return "wpa"
    if "wep" in lowered:
        return "wep"
    return None


def _signal_to_dbm(percent: int) -> int:
    """Aproximacion lineal del porcentaje de netsh a dBm (documentada arriba)."""
    return -100 + round(percent * 0.7)


def _summary(network: Network, percent: int | None) -> str:
    """Linea legible para la consola serial (el registro abarca varias lineas)."""
    parts = [f"wlan {network.bssid}"]
    if network.ssid:
        parts.append(f'"{network.ssid}"')
    if network.channel is not None:
        parts.append(f"canal {network.channel}")
    if network.rssi is not None:
        extra = f" ({percent}%)" if percent is not None else ""
        parts.append(f"{network.rssi} dBm{extra}")
    if network.security:
        parts.append(network.security)
    if network.n_clients:
        parts.append(f"{network.n_clients} clientes")
    return " ".join(parts)


@register_parser
class WlanScanParser(AbstractParser):
    """Convierte la salida de netsh en observaciones de red."""

    def __init__(self) -> None:
        self._ssid: str | None = None
        self._bssid: str | None = None
        self._channel: int | None = None
        self._percent: int | None = None
        self._security: str | None = None
        self._stations: int = 0

    @property
    def firmware_id(self) -> str:
        return "wlan"

    def can_parse(self, line: str) -> bool:
        return bool(SSID_RE.match(line) or BSSID_RE.match(line) or _LABEL_RE.match(line) or SCAN_END_RE.match(line))

    def parse(
        self, line: str, *, received_at: datetime, source: SourceType
    ) -> ObservationEvent | None:
        stripped = line.strip()

        # Fin de bloque o fin de escaneo: cierra el registro acumulado.
        if not stripped or SCAN_END_RE.match(stripped):
            return self._flush(received_at, source)

        ssid_match = SSID_RE.match(stripped)
        if ssid_match is not None:
            # Un SSID nuevo empieza un bloque: lo anterior ya esta cerrado.
            flushed = self._flush(received_at, source)
            self._ssid = ssid_match.group(1)
            return flushed

        bssid_match = BSSID_RE.match(stripped)
        if bssid_match is not None:
            # Un BSSID nuevo (un SSID puede tener varios) cierra el anterior.
            flushed = self._flush(received_at, source)
            self._bssid = bssid_match.group(1).lower()
            return flushed

        signal_match = SIGNAL_RE.match(stripped)
        if signal_match is not None:
            self._percent = int(signal_match.group(1))
            return None

        channel_match = CHANNEL_RE.match(stripped)
        if channel_match is not None:
            self._channel = int(channel_match.group(1))
            return None

        auth_match = AUTH_RE.match(stripped)
        if auth_match is not None:
            security = _security_from_auth(auth_match.group(1))
            if security is not None:
                self._security = security
            return None

        cipher_match = CIPHER_RE.match(stripped)
        if cipher_match is not None:
            if self._security is None:
                self._security = _security_from_cipher(cipher_match.group(1))
            return None

        stations_match = STATIONS_RE.match(stripped)
        if stations_match is not None:
            self._stations = int(stations_match.group(1))
            return None

        # Banda, tipo de radio, velocidades... no generan evento.
        return None

    def _flush(self, received_at: datetime, source: SourceType) -> ObservationEvent | None:
        """Emitir el registro acumulado, si tiene BSSID."""
        if self._bssid is None:
            # Todavia no hay BSSID: el SSID del bloque sigue vigente para el
            # proximo registro (un SSID puede traer varios BSSID). No se borra.
            return None
        network = Network(
            bssid=self._bssid,
            ssid=self._ssid,
            channel=self._channel,
            rssi=_signal_to_dbm(self._percent) if self._percent is not None else None,
            security=self._security,
            wps=False,
            n_clients=self._stations,
        )
        raw = _summary(network, self._percent)
        # El bloque siguiente parte de cero, pero el SSID sigue vigente.
        self._bssid = None
        self._channel = None
        self._percent = None
        self._stations = 0
        return NetworkSeen(
            timestamp=received_at,
            firmware=self.firmware_id,
            source=source,
            raw_line=raw,
            network=network,
        )
