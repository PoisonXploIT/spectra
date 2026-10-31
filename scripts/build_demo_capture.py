"""Generar la captura de ejemplo del paquete (T-F3-01, cierra D8).

Procedencia: la captura es 100 % sintetica. No se ha capturado ningun aire real
y no contiene MAC, SSID ni BSSID de terceros: todos los identificadores son
inventados y usan el bit "locally administered" (primer octeto 02), que no
corresponde a ningun fabricante real.

La estructura de los frames es la misma que la del captureo real de Bruce
(linktype 105, IEEE 802.11) usada en tests/test_pcap_parser.py, de modo que
`m5wireless.parser.pcap.PcapParser` la lee sin trucos.

Uso:
    python scripts/build_demo_capture.py
Escribe (sobrescribe) src/m5wireless/data/demo_capture.pcap. Es determinista:
la misma salida en cualquier maquina, por eso el fichero se commitea.
"""

from __future__ import annotations

import struct
from pathlib import Path

OUTPUT = (
    Path(__file__).resolve().parent.parent / "src" / "m5wireless" / "data" / "demo_capture.pcap"
)

# Identificadores inventados. El prefijo "Spectra-Demo" deja claro que es un
# fixture; las MAC empiezan por 02 (locally administered), no por un OUI real.
AP_WPA2 = "02:aa:bb:cc:dd:01"
AP_OPEN = "02:cc:dd:ee:ff:02"
AP_HIDDEN = "02:11:22:33:44:03"
CLIENT = "02:5e:1d:a6:e0:51"
TA_ARTIFACT = "ff:ff:ff:ff:e0:51"  # artefacto de TA broadcast del captureo Bruce

# Instante fijo (2026-05-28 00:26:40 UTC). Determinista y plausible: el parser
# rechaza los ts anteriores a 2000 o futuros.
BASE_TS = 1_780_000_000

_RSN_WPA2 = bytes.fromhex("01000000" + "000fac04" + "0100" + "000fac02" + "0100" + "000fac02")
_WPS_VENDOR = b"\x00\x50\xf2\x04" + b"\x01" + b"\x00" * 6
_CAP_PRIVACY = 0x0010


def _mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))


def _ie(ie_id: int, data: bytes) -> bytes:
    return bytes([ie_id, len(data)]) + data


def _record(timestamp: tuple[int, int], payload: bytes) -> bytes:
    return struct.pack("<IIII", timestamp[0], timestamp[1], len(payload), len(payload)) + payload


def _beacon(
    *,
    bssid: str,
    ssid: str | None,
    capabilities: int = 0,
    ies: bytes = b"",
    offset: int = 0,
    subtype: int = 8,
) -> bytes:
    """Frame de gestion (beacon o probe response) con el artefacto Bruce de TA."""
    header = (
        struct.pack("<HH", subtype << 4, 0)
        + _mac_bytes(CLIENT)  # RA
        + _mac_bytes(TA_ARTIFACT)  # TA broadcast-ish
        + _mac_bytes(bssid)  # SCA = BSSID real
        + struct.pack("<H", 0)  # sequence/fragment
    )
    body = struct.pack("<HH", capabilities, 100)
    if ssid is not None:
        body += b"\x00" + bytes([len(ssid)]) + ssid.encode("utf-8")
    body += ies
    return _record((BASE_TS + offset, 500_000), header + body)


def _eapol(offset: int) -> bytes:
    """Frame de datos con LLC/SNAP + ethertype EAPOL (4-way handshake WPA)."""
    header = (
        struct.pack("<HH", 3, 0)
        + _mac_bytes(CLIENT)  # RA
        + _mac_bytes(AP_WPA2)  # TA
        + _mac_bytes(CLIENT)  # SCA
        + struct.pack("<H", 0)
    )
    body = b"\xaa\xaa\x03\x00\x00\x00\xff" + b"\x88\x8e" + b"\x02\x03" + b"\x00" * 16
    return _record((BASE_TS + offset, 250_000), header + body)


def build() -> bytes:
    out = bytearray()
    out += b"\xd4\xc3\xb2\xa1"
    out += struct.pack("<HHiiII", 2, 4, 0, 0, 2500, 105)
    out += _beacon(
        bssid=AP_WPA2,
        ssid="Spectra-Demo-WPA2",
        capabilities=_CAP_PRIVACY,
        ies=_ie(48, _RSN_WPA2) + _ie(221, _WPS_VENDOR),
    )
    out += _beacon(bssid=AP_OPEN, ssid="Spectra-Demo-Abierta", offset=1)
    out += _beacon(bssid=AP_HIDDEN, ssid=None, capabilities=_CAP_PRIVACY, offset=2)
    out += _eapol(offset=3)
    out += _beacon(
        bssid=AP_WPA2,
        ssid="Spectra-Demo-WPA2",
        capabilities=_CAP_PRIVACY,
        ies=_ie(48, _RSN_WPA2),
        offset=4,
        subtype=5,
    )
    return bytes(out)


def main() -> None:
    data = build()
    OUTPUT.write_bytes(data)
    print(f"escrito: {OUTPUT} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
