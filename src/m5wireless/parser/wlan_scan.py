"""Parser de la antena WiFi del propio PC (fuente `wlan`).

Tres formatos, el mismo estado (un registro de red abarca varias lineas):

1) Windows, `netsh wlan show networks mode=bssid` (etiquetas en espanol; se
toleran las de ingles):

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

2) Linux, `iw dev wlan0 scan` (senal ya en dBm, canal en "Chan"):

    Cell 1:
        Address: 12:34:56:78:9a:bc
        SSID: "Red-Test-A"
        Quality: 58
        signal: -58 dBm
        Chan: 6
        Encryption key: on
        IE: WPS Version: 1.0

3) Linux sin root, `nmcli -o dev wifi list` (una red por linea):

    IN-USE  BSSID              SSID         MODE  CHAN  FREQ     RATE  SIGNAL  SECURITY
            12:34:56:78:9a:bc "Red-Test-A" IB    6     2412 MHz 54M   87      WPA2

El parser es stateful (igual que `evil_m5project.py`): acumula los campos del
bloque y emite el `NetworkSeen` cuando empieza el siguiente SSID/BSSID/Cell, al
ver una linea en blanco o cuando la fuente manda `[wlan] fin de escaneo`. En el
formato de nmcli cada linea es un registro completo y se emite al instante.

Limites honestos:
- netsh da la senal en porcentaje; iw la da en dBm. La conversion
  `-100 + 0.7 * %` (100 % = -30 dBm) solo se aplica cuando viene en porcentaje y
  el porcentaje se conserva en la linea raw para que sea auditable.
- netsh no informa de WPS: `wps` queda False (no se inventa). iw si lo aporta
  ("IE: WPS Version").
- iw dice "Encryption key: on" pero no que protocolo: `security` queda None y las
  reglas dependientes no disparan. "Encryption key: off" si es una red abierta.
- nmcli no da el numero de estaciones: `n_clients` queda 0.
"""

from __future__ import annotations

import re
from datetime import datetime

from ..models import Network, NetworkSeen, ObservationEvent, SourceType
from .base import AbstractParser
from .registry import register_parser

# Las etiquetas se reconocen por nombre y por el patron del valor, no por el idioma:
# netsh traduce "Canal"/"Channel", "Senal"/"Signal strength", etc.
# netsh numeraba el SSID ("SSID 1 :"); iw lo imprime sin numero ("SSID: ...").
# El numero es el discriminador: en netsh el SSID abre un bloque (hay que cerrar
# el anterior), en iw pertenece a la celda ya abierta por "Cell N:".
SSID_RE = re.compile(r"^\s*ssid\s*(\d*)\s*[:=]\s*(.*\S)\s*$", re.IGNORECASE)
BSSID_RE = re.compile(
    r"^\s*(?:bssid|address)\s*\d*\s*[:=]\s*([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s*$",
    re.IGNORECASE,
)
SIGNAL_RE = re.compile(
    r"^\s*(?:senal|señal|signal(?:\s+strength)?)\s*[:=]\s*(\d{1,3})\s*%\s*$",
    re.IGNORECASE,
)
# iw entrega la senal en dBm directo; netsh la da en porcentaje (SIGNAL_RE).
SIGNAL_DBM_RE = re.compile(
    r"^\s*(?:senal|señal|signal)\s*[:=]\s*(-?\d{1,3})\s*(?:dBm)?\s*$",
    re.IGNORECASE,
)
CHANNEL_RE = re.compile(
    r"^\s*(?:canal|channel|chan)\s*[:=]\s*(\d{1,3})\s*$",
    re.IGNORECASE,
)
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
IW_CELL_RE = re.compile(r"^\s*cell\s+\d+\s*:\s*$", re.IGNORECASE)
IW_ENCRYPTION_RE = re.compile(
    r"^\s*encryption key\s*[:=]\s*(on|off|yes|no|enabled|disabled)\s*$",
    re.IGNORECASE,
)
IW_WPS_RE = re.compile(r"^\s*ie:\s*wps\s+version\s*[:=]", re.IGNORECASE)
# Una linea de nmcli es un registro completo: BSSID, SSID, MODE, CHAN, FREQ, RATE,
# SIGNAL (0-100) y SECURITY.
NMCLI_ROW_RE = re.compile(
    r"^\s*(?:[X*]\s+)?([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+"
    r"(.*?)\s+(?:IB|AB|IH)\s+(\d{1,3})\s+[\d.]+\s*(?:GHz|MHz)\s+\S+\s+(\d{1,3})\s*(.*)$",
    re.IGNORECASE,
)

# Lineas que el parser entiende aunque no produzcan evento (para `can_parse`).
_LABEL_RE = re.compile(
    r"^\s*(?:ssid|bssid|address|cell|encryption key|signal|senal|señal|canal|channel|chan|banda|band|"
    r"autenticaci[oó]n|authentication|cifrado|encryption|estaciones conectadas|connected stations)",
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


def _clean_ssid(raw: str) -> str | None:
    """Quitar comillas y espacios: iw imprime el SSID entre comillas a veces."""
    text = raw.strip().strip('"').strip()
    if not text or text.lower() in ("<unknown>", "unknown"):
        return None
    return text


def _summary(network: Network, percent: int | None, encrypted: bool = False) -> str:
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
    elif encrypted:
        parts.append("cifrada (sin protocolo) ")
    if network.wps:
        parts.append("wps")
    if network.n_clients:
        parts.append(f"{network.n_clients} clientes")
    return " ".join(part for part in parts if part.strip())


@register_parser
class WlanScanParser(AbstractParser):
    """Convierte la salida de netsh en observaciones de red."""

    def __init__(self) -> None:
        self._ssid: str | None = None
        self._bssid: str | None = None
        self._channel: int | None = None
        self._percent: int | None = None
        self._dbm: int | None = None
        self._security: str | None = None
        self._encrypted: bool = False
        self._wps: bool = False
        self._stations: int = 0

    @property
    def firmware_id(self) -> str:
        return "wlan"

    def can_parse(self, line: str) -> bool:
        return bool(
            SSID_RE.match(line)
            or BSSID_RE.match(line)
            or NMCLI_ROW_RE.match(line)
            or IW_CELL_RE.match(line)
            or IW_ENCRYPTION_RE.match(line)
            or _LABEL_RE.match(line)
            or SCAN_END_RE.match(line)
        )

    def parse(
        self, line: str, *, received_at: datetime, source: SourceType
    ) -> ObservationEvent | None:
        stripped = line.strip()

        # Fin de bloque o fin de escaneo: cierra el registro acumulado.
        if not stripped or SCAN_END_RE.match(stripped):
            return self._flush(received_at, source)

        # nmcli: una linea = una red completa.
        nmcli_match = NMCLI_ROW_RE.match(stripped)
        if nmcli_match is not None:
            self._flush(received_at, source)
            self._bssid = nmcli_match.group(1).lower()
            self._ssid = _clean_ssid(nmcli_match.group(2))
            self._channel = int(nmcli_match.group(3))
            self._percent = int(nmcli_match.group(4))
            self._security = _security_from_auth(nmcli_match.group(5))
            return self._flush(received_at, source)

        # iw: cada celda es una red nueva.
        if IW_CELL_RE.match(stripped):
            return self._flush(received_at, source)

        ssid_match = SSID_RE.match(stripped)
        if ssid_match is not None:
            if ssid_match.group(1):
                # netsh ("SSID 2 :"): un SSID numerado abre un bloque nuevo, el
                # anterior queda cerrado.
                flushed = self._flush(received_at, source)
            else:
                # iw ("SSID: ..."): el SSID completa la celda ya abierta; no cierra.
                flushed = None
            self._ssid = _clean_ssid(ssid_match.group(2))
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

        dbm_match = SIGNAL_DBM_RE.match(stripped)
        if dbm_match is not None:
            self._dbm = int(dbm_match.group(1))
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

        # iw no dice el protocolo: "Encryption key: off" es abierta; "on" solo
        # significa cifrada, y security se deja None (no se inventa WPA2).
        enc_match = IW_ENCRYPTION_RE.match(stripped)
        if enc_match is not None:
            if enc_match.group(1) in ("off", "no", "disabled"):
                self._security = "open"
            else:
                self._encrypted = True
            return None

        if IW_WPS_RE.match(stripped):
            self._wps = True
            return None

        stations_match = STATIONS_RE.match(stripped)
        if stations_match is not None:
            self._stations = int(stations_match.group(1))
            return None

        # Quality, banda, tipo de radio, velocidades... no generan evento.
        return None

    def _flush(self, received_at: datetime, source: SourceType) -> ObservationEvent | None:
        """Emitir el registro acumulado, si tiene BSSID."""
        if self._bssid is None:
            # Todavia no hay BSSID: el SSID del bloque sigue vigente para el
            # proximo registro (un SSID puede traer varios BSSID). No se borra.
            return None
        if self._dbm is not None:
            rssi: int | None = self._dbm
        elif self._percent is not None:
            rssi = _signal_to_dbm(self._percent)
        else:
            rssi = None
        network = Network(
            bssid=self._bssid,
            ssid=self._ssid,
            channel=self._channel,
            rssi=rssi,
            security=self._security,
            wps=self._wps,
            n_clients=self._stations,
        )
        raw = _summary(network, self._percent, self._encrypted)
        # El bloque siguiente parte de cero, pero el SSID sigue vigente.
        self._bssid = None
        self._channel = None
        self._percent = None
        self._dbm = None
        self._encrypted = False
        self._wps = False
        self._stations = 0
        return NetworkSeen(
            timestamp=received_at,
            firmware=self.firmware_id,
            source=source,
            raw_line=raw,
            network=network,
        )
