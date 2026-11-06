"""Parser de la captura 802.11 en vivo (interfaz USB en modo monitor/promiscuo).

La fuente `PcapLiveSource` (G3.3) no entrega bytes crudos al colector: entrega
**lineas de texto** con el resumen de cada frame de gestion utile (beacon o probe
response), extraido con los mismos helpers que `parser/pcap.py`. Formato:

    [pcap-live] beacon bssid=12:34:56:78:9a:bc ssid="Red-Test-A" canal=6 security=wpa2 wps=False

Lineas de estado (no generan evento):

    [pcap-live] fin de captura: 12 frames de gestion, 5 redes distintas (Wi-Fi USB)
    [pcap-live] error: scapy no esta instalado; ...

Por que lineas y no pcap: el contrato del colector (`Collector`) es por lineas y
los parsers son por linea. La compatibilidad con `parser/pcap.py` se garantiza
dos veces: el SSID/seguridad/canal salen de `frame_to_network` (el mismo codigo
que lee un pcap), y la fuente acumula ademas un pcap real (linktype 105) que
`PcapParser` puede relear byte a byte.

Limites honestos:
- Un modo monitor no da RSSI (salvo radiotap, y eso no se intenta aqui): rssi
  queda None, no se inventa.
- El probe response no trae IE de canal: canal None si solo se ve probe response.
- Solo se extraen beacon y probe response: no se inyecta trafico, no se ejecuta
  ninguna prueba activa (G4.1).
"""

from __future__ import annotations

import re
from datetime import datetime

from ..models import Network, NetworkSeen, ObservationEvent, SourceType
from .base import AbstractParser
from .registry import register_parser

PREFIX = "[pcap-live]"
_SUBTYPES = ("beacon", "probe-response")

LINE_RE = re.compile(
    r"^\s*\[pcap-live\]\s+(?P<subtype>beacon|probe-response)\s+"
    r"bssid=([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
    r"(?:\s+ssid=\"([^\"]*)\")?"
    r"(?:\s+canal=(\d{1,3}))?"
    r"(?:\s+security=(wpa3|wpa2|wpa|wep|open))?"
    r"(?:\s+wps=(True|False))?"
    r"(?:\s+rssi=(-?\d{1,3}))?\s*$",
    re.IGNORECASE,
)
STATUS_RE = re.compile(r"^\s*\[pcap-live\]", re.IGNORECASE)


def format_frame_line(network: Network, subtype: str) -> str:
    """Construir la linea de una red capturada en directo.

    `subtype` es "beacon" o "probe-response". Los campos ausentes (None) no se
    escriben: el parser los deja None y las reglas no disparan sobre suposiciones.
    """
    parts = [f"{PREFIX} {subtype} bssid={network.bssid.lower()}"]
    if network.ssid is not None:
        parts.append(f'ssid="{network.ssid}"')
    if network.channel is not None:
        parts.append(f"canal={network.channel}")
    if network.security is not None:
        parts.append(f"security={network.security}")
    if network.wps:
        parts.append("wps=True")
    if network.rssi is not None:
        parts.append(f"rssi={network.rssi}")
    return " ".join(parts)


@register_parser
class PcapLiveParser(AbstractParser):
    """Convierte las lineas de la captura en vivo en observaciones de red."""

    @property
    def firmware_id(self) -> str:
        return "pcap_live"

    def can_parse(self, line: str) -> bool:
        return bool(STATUS_RE.match(line))

    def parse(
        self, line: str, *, received_at: datetime, source: SourceType
    ) -> ObservationEvent | None:
        match = LINE_RE.match(line.strip())
        if match is None:
            # Lineas de estado o de error: se muestran en consola, no generan
            # observacion (un beacon sin BSSID util no es una red).
            return None
        _, bssid, ssid, channel, security, wps, rssi = match.groups()
        network = Network(
            bssid=bssid.lower(),
            ssid=ssid,
            channel=int(channel) if channel is not None else None,
            rssi=int(rssi) if rssi is not None else None,
            security=security.lower() if security else None,
            wps=wps == "True",
        )
        return NetworkSeen(
            timestamp=received_at,
            firmware=self.firmware_id,
            source=source,
            raw_line=line.strip(),
            network=network,
        )
