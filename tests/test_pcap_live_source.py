"""Fuente de captura en vivo (G3.3): interfaz USB en modo promiscuo.

No hay hardware ni Scapy en el entorno de tests: el sniffer se inyecta con una
fabrica de frames 802.11 construidos a mano (beacon, probe response, frame de
datos y beacon con cabecera radiotap). El formato de las lineas es el mismo que
produce `format_frame_line`, y la captura acumulada es un pcap real que
`PcapParser` (parser/pcap.py) puede relear.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest

from m5wireless import cli
from m5wireless.parser.pcap import PcapParser, frame_to_network
from m5wireless.parser.pcap_live import PcapLiveParser, format_frame_line
from m5wireless.parser.registry import get_parser
from m5wireless.source.pcap_live_source import (
    PcapLiveError,
    PcapLiveSource,
    availability,
    explain_requirements,
    list_interfaces,
)
from m5wireless.store.memory_store import MemoryStore
from m5wireless.worker.collector import Collector

NOW = datetime(2026, 11, 6, 12, 0, 0, tzinfo=UTC)

_BROADCAST = b"\xff\xff\xff\xff\xff\xff"
_BSSID = b"\x12\x34\x56\x78\x9a\xbc"
_BSSID2 = b"\xaa\xbb\xcc\xdd\xee\x01"


def _mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def _mgmt_frame(subtype: int, body: bytes, ra: bytes = _BROADCAST, ta: bytes = _BSSID) -> bytes:
    """Frame 802.11 de gestion: control(2), duracion(2), RA, TA, SCA + cuerpo."""
    control = ((subtype << 4) & 0xFF).to_bytes(2, "little")
    return control + b"\x00\x00" + ra + ta + ta + body


def _ie(ie_id: int, data: bytes) -> bytes:
    return bytes([ie_id, len(data)]) + data


def beacon_body(ssid: str | None, channel: int, *, rsn: bool = True, privacy: bool = True) -> bytes:
    """Cuerpo de beacon estandar: capabilities, intervalo y IEs."""
    capabilities = (0x0010 if privacy else 0x0001).to_bytes(2, "little")
    interval = (100).to_bytes(2, "little")
    body = capabilities + interval
    body += _ie(0, ssid.encode("utf-8") if ssid else b"")
    body += _ie(3, bytes([channel]))
    if rsn:
        rsn_data = (
            b"\x01\x00\x00\x00"  # version
            b"\x01\x00"  # 1 group cipher
            b"\x00\x00\x00\x00"  # CCMP
            b"\x01\x00"  # 1 AKM
            b"\x00\x00\x00\x00"
        )
        body += _ie(48, rsn_data)
    return body


def beacon_frame(
    ssid: str | None = "Oficina-Corp",
    channel: int = 6,
    bssid: str = "12:34:56:78:9a:bc",
    **kwargs,
) -> bytes:
    return _mgmt_frame(8, beacon_body(ssid, channel, **kwargs), ta=_mac(bssid))


def probe_response_frame(ssid: str = "Oficina-Corp", bssid: str = "12:34:56:78:9a:bc") -> bytes:
    # Un probe response no lleva IE de canal: el canal queda None (no se inventa).
    body = (0x0010).to_bytes(2, "little") + b"\x00\x00" + _ie(0, ssid.encode()) + _ie(48, b"\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00")
    return _mgmt_frame(5, body, ta=_mac(bssid))


def data_frame() -> bytes:
    """Frame de datos (subtipo 0) con LLC/SNAP: la fuente lo ignora."""
    qos = bytes([0x00, 0x00])
    payload = b"\xaa\xaa\x03\x00\x00\x00\xff\x88\x8e" + b"\x01\x02\x03\x04"
    return (
        ((0 << 4) | 3).to_bytes(2, "little")
        + b"\x00\x00"
        + _BSSID
        + _BROADCAST
        + _BSSID
        + qos
        + payload
    )


def radiotap(frame: bytes, header_len: int = 20) -> bytes:
    """Envolverse con cabecera radiotap (linktype 127) tal y como la entrega Scapy."""
    magic = b"\x00\x01\x01\x00"
    version_reserved = b"\x01\x00"
    length = header_len.to_bytes(4, "little")
    padding = bytes(header_len - 10)
    return magic + version_reserved + length + padding + frame


class MockPacket:
    """Paquete compatible con lo que produce Scapy: bytes + .time (+ .rssi)."""

    def __init__(self, raw: bytes, time: float = 1762416000.0, rssi: int | None = None) -> None:
        self._raw = raw
        self.time = time
        if rssi is not None:
            self.rssi = rssi

    def __bytes__(self) -> bytes:
        return self._raw


def run_source(source: PcapLiveSource) -> list[str]:
    """Arrancar la fuente y devolver las lineas que entreg al colector."""

    async def _drive() -> list[str]:
        lines: list[str] = []
        await source.start(lines.append)
        return lines

    return asyncio.run(_drive())


def test_source_emits_parseable_lines_for_beacons():
    packets = [
        MockPacket(beacon_frame("Oficina-Corp", 6)),
        MockPacket(
            beacon_frame("Vecino-Open", 11, bssid="aa:bb:cc:dd:ee:01", rsn=False, privacy=False)
        ),
        MockPacket(probe_response_frame("Oficina-Corp")),
        MockPacket(data_frame()),
    ]
    source = PcapLiveSource(
        interface="Wi-Fi USB", sniffer=lambda iface, timeout, count: packets, max_frames=len(packets)
    )
    lines = run_source(source)

    parser = PcapLiveParser()
    events = [event for line in lines for event in [parser.parse(line, received_at=NOW, source="pcap-live")] if event]
    assert len(events) == 3
    first = events[0].network
    assert first.bssid == "12:34:56:78:9a:bc"
    assert first.ssid == "Oficina-Corp"
    assert first.channel == 6
    assert first.security == "wpa2"
    assert first.rssi is None
    # El parser de la fuente no inventa RSSI ni WPS.
    assert first.wps is False
    status = source.status()
    assert status["beacons"] == 2
    assert status["probe_responses"] == 1
    assert status["frames"] == 4
    assert status["networks"] == 2
    assert lines[-1].startswith("[pcap-live] fin de captura")
    assert "2 redes distintas" in lines[-1]


def test_hidden_ssid_stays_none():
    packets = [MockPacket(beacon_frame(None, 3))]
    source = PcapLiveSource(interface="RTL8811AU", sniffer=lambda *args: packets, max_frames=1)
    lines = run_source(source)
    assert 'ssid=""' not in lines[0]
    event = PcapLiveParser().parse(lines[0], received_at=NOW, source="pcap-live")
    assert event is not None and event.network.ssid is None


def test_radiotap_frames_are_stripped_and_rssi_kept():
    packets = [MockPacket(radiotap(beacon_frame("Hotel-Wi-Fi", 36), header_len=20), rssi=-62)]
    source = PcapLiveSource(interface="Wi-Fi USB", sniffer=lambda *args: packets, max_frames=1)
    lines = run_source(source)
    event = PcapLiveParser().parse(lines[0], received_at=NOW, source="pcap-live")
    assert event is not None
    assert event.network.ssid == "Hotel-Wi-Fi"
    assert event.network.rssi == -62
    # El pcap acumulado es linktype 105: los frames sin cabecera radiotap.
    parsed = PcapParser().parse(source.pcap_bytes(), source="pcap-live")
    assert parsed and parsed[0].network.bssid == "12:34:56:78:9a:bc"


def test_accumulated_pcap_is_read_by_pcap_parser():
    """Compatibilidad con parser/pcap.py: la captura en vivo round-trip."""
    packets = [
        MockPacket(beacon_frame("Oficina-Corp", 6)),
        MockPacket(beacon_frame("Vecino", 11, bssid="aa:bb:cc:dd:ee:01", rsn=False)),
    ]
    source = PcapLiveSource(interface="Wi-Fi USB", sniffer=lambda *args: packets, max_frames=2)
    run_source(source)
    events = PcapParser().parse(source.pcap_bytes(), source="pcap-live")
    ssids = sorted(event.network.ssid for event in events)
    assert ssids == ["Oficina-Corp", "Vecino"]
    # Los dos parsers convergen al mismo BSSID.
    live = PcapLiveParser().parse(
        format_frame_line(frame_to_network(beacon_frame("Oficina-Corp", 6), received_at=NOW), "beacon"),
        received_at=NOW,
        source="pcap-live",
    )
    assert live is not None and live.network.bssid == events[0].network.bssid


def test_collector_end_to_end_with_pcap_live(tmp_path):
    """Fuente + parser + colector alimentan el store (panel 'Nuevas redes wifi')."""
    packets = [
        MockPacket(beacon_frame("Oficina-Corp", 6)),
        MockPacket(
            beacon_frame("Vecino-Open", 11, bssid="aa:bb:cc:dd:ee:01", rsn=False, privacy=False)
        ),
    ]
    source = PcapLiveSource(
        interface="Wi-Fi USB",
        sniffer=lambda *args: packets,
        max_frames=2,
        pcap_artifact=tmp_path / "captura.pcap",
        clock=lambda: NOW,
    )
    store = MemoryStore()
    collector = Collector(source, get_parser("pcap_live"), store, source_type="pcap-live")
    asyncio.run(collector.run())
    networks = sorted(network.ssid for network in store.get_networks())
    assert networks == ["Oficina-Corp", "Vecino-Open"]
    assert collector.stats()["events"] == 2
    assert collector.stats()["errors"] == 0
    artifact = tmp_path / "captura.pcap"
    assert artifact.exists() and artifact.stat().st_size > 24


def test_missing_dependency_does_not_crash(monkeypatch, capsys):
    """Sin scapy/npcap: mensaje instructivo y estado 'sin_dependencia', sin traceback."""
    failing = PcapLiveSource(
        interface="Wi-Fi USB",
        sniffer=lambda *args: (_ for _ in ()).throw(PcapLiveError("scapy no esta instalado")),
    )
    lines = run_source(failing)
    assert lines and lines[0].startswith("[pcap-live] error:")
    assert failing.status()["state"] == "sin_dependencia"
    assert failing.status()["error"] == "scapy no esta instalado"

    status = availability()
    text = explain_requirements(status)
    assert "pcap-live" in text
    assert "scapy" in text.lower()
    assert "ayuda" in text

    monkeypatch.setattr(cli, "sys", cli.sys)
    # La CLI debe salir 1 sin lanzar excepcion cuando la dependencia falta.
    from m5wireless.source import pcap_live_source

    monkeypatch.setattr(pcap_live_source, "availability", lambda: {"ok": False, "motivo": "scapy no esta instalado", "ayuda": "pip install scapy"})
    rc = cli.main(["run", "--source", "pcap-live", "--interface", "Wi-Fi USB"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "pcap-live no disponible" in err
    assert "Traceback" not in err


def test_cli_requires_interface(monkeypatch, capsys):
    from m5wireless.source import pcap_live_source

    monkeypatch.setattr(pcap_live_source, "availability", lambda: {"ok": True, "motivo": "", "ayuda": "x"})
    rc = cli.main(["run", "--source", "pcap-live"])
    assert rc == 2
    assert "--interface" in capsys.readouterr().err


def test_pcap_interfaces_command_without_scapy(monkeypatch, capsys):
    from m5wireless.source import pcap_live_source

    monkeypatch.setattr(pcap_live_source, "availability", lambda: {"ok": False, "motivo": "scapy no esta instalado", "ayuda": "pip install scapy"})
    assert cli.main(["pcap-interfaces"]) == 1
    assert "pip install scapy" in capsys.readouterr().err


def test_list_interfaces_without_scapy_raises_instructive_error():
    if availability()["scapy"]:
        pytest.skip("scapy instalado: no se puede probar la ausencia de dependencia")
    with pytest.raises(PcapLiveError) as exc:
        list_interfaces()
    assert "scapy" in str(exc.value).lower()
    assert "pip install" in str(exc.value).lower()


def test_empty_interface_rejected():
    with pytest.raises(PcapLiveError):
        PcapLiveSource(interface="")
