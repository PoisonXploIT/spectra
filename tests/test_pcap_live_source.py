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
from pathlib import Path

import pytest

from m5wireless import cli
from m5wireless.parser.pcap import PcapParser, frame_to_network
from m5wireless.parser.pcap_live import PcapLiveParser, format_frame_line
from m5wireless.parser.registry import get_parser
from m5wireless.source.pcap_live_source import (
    PcapLiveError,
    PcapLiveSource,
    _npcap_detected,
    _scapy_sniff,
    artifact_name,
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
    body = (
        (0x0010).to_bytes(2, "little")
        + b"\x00\x00"
        + _ie(0, ssid.encode())
        + _ie(48, b"\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00")
    )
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
        interface="Wi-Fi USB",
        sniffer=lambda iface, timeout, count: packets,
        max_frames=len(packets),
    )
    lines = run_source(source)

    parser = PcapLiveParser()
    events = [
        event
        for line in lines
        for event in [parser.parse(line, received_at=NOW, source="pcap-live")]
        if event
    ]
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
        format_frame_line(
            frame_to_network(beacon_frame("Oficina-Corp", 6), received_at=NOW), "beacon"
        ),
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

    monkeypatch.setattr(
        pcap_live_source,
        "availability",
        lambda: {"ok": False, "motivo": "scapy no esta instalado", "ayuda": "pip install scapy"},
    )
    rc = cli.main(["run", "--source", "pcap-live", "--interface", "Wi-Fi USB"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "pcap-live no disponible" in err
    assert "Traceback" not in err


def test_cli_requires_interface(monkeypatch, capsys):
    from m5wireless.source import pcap_live_source

    monkeypatch.setattr(
        pcap_live_source, "availability", lambda: {"ok": True, "motivo": "", "ayuda": "x"}
    )
    rc = cli.main(["run", "--source", "pcap-live"])
    assert rc == 2
    assert "--interface" in capsys.readouterr().err


def test_pcap_interfaces_command_without_scapy(monkeypatch, capsys):
    from m5wireless.source import pcap_live_source

    monkeypatch.setattr(
        pcap_live_source,
        "availability",
        lambda: {"ok": False, "motivo": "scapy no esta instalado", "ayuda": "pip install scapy"},
    )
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


# ---- H2.1: comando pcap-interfaces y deteccion de npcap ----


def test_pcap_interfaces_lists_interfaces(monkeypatch, capsys):
    """Con scapy instalado, `pcap-interfaces` imprime las interfaces y sale 0."""
    from m5wireless.source import pcap_live_source

    monkeypatch.setattr(
        pcap_live_source,
        "availability",
        lambda: {"ok": True, "scapy": True, "motivo": "", "ayuda": "modo monitor"},
    )
    monkeypatch.setattr(
        pcap_live_source,
        "list_interfaces",
        lambda: ["\\Device\\NPF_{1111}", "\\Device\\NPF_{2222}"],
    )
    assert cli.main(["pcap-interfaces"]) == 0
    out = capsys.readouterr().out
    assert "NPF_{1111}" in out and "NPF_{2222}" in out


def test_pcap_interfaces_without_scapy_keeps_instructive_message(monkeypatch, capsys):
    """Sin scapy no hay crash: salida 1, mensaje con el pip y sin traceback."""
    from m5wireless.source import pcap_live_source

    monkeypatch.setattr(
        pcap_live_source,
        "availability",
        lambda: {
            "ok": False,
            "motivo": "scapy no esta instalado",
            "ayuda": "pip install 'm5wireless[pcap-live]'",
        },
    )
    assert cli.main(["pcap-interfaces"]) == 1
    err = capsys.readouterr().err
    assert "no disponible" in err and "pip install" in err
    assert "Traceback" not in err


def test_pcap_interfaces_no_interface_explains_monitor(monkeypatch, capsys):
    """Scapy instalado pero sin interfaz abrible: salida 2 y pista del modo monitor."""
    from m5wireless.source import pcap_live_source

    monkeypatch.setattr(pcap_live_source, "availability", lambda: {"ok": True, "motivo": ""})
    monkeypatch.setattr(pcap_live_source, "list_interfaces", list)
    assert cli.main(["pcap-interfaces"]) == 2
    assert "modo monitor" in capsys.readouterr().err


def test_explain_requirements_is_honest_when_scapy_is_present():
    """Con ok True el texto no puede decir 'no disponible' (corregido H2.1)."""
    text = explain_requirements(
        {"ok": True, "scapy": True, "npcap_expected": True, "npcap_detected": True, "ayuda": "x"}
    )
    assert "no disponible" not in text
    assert "scapy disponible" in text


def test_explain_requirements_warns_when_npcap_missing():
    text = explain_requirements(
        {"ok": True, "scapy": True, "npcap_expected": True, "npcap_detected": False, "ayuda": "y"}
    )
    assert "npcap" in text.lower()


def test_npcap_detected_reads_scapy_signals():
    """La deteccion de npcap usa la conf de Scapy o los nombres NPF_ de las interfaces."""
    from types import SimpleNamespace

    class FakeScapy:
        config = SimpleNamespace(conf=SimpleNamespace(use_pcap=True))
        get_if_list = staticmethod(list)

    assert _npcap_detected(FakeScapy()) is True

    class FakeScapyNoPcap:
        config = SimpleNamespace(conf=SimpleNamespace(use_pcap=False))
        get_if_list = staticmethod(lambda: ["\\Device\\NPF_{AABB}", "eth0"])

    assert _npcap_detected(FakeScapyNoPcap()) is True

    class FakeScapyNothing:
        config = SimpleNamespace(conf=SimpleNamespace(use_pcap=False))
        get_if_list = staticmethod(lambda: ["eth0"])

    assert _npcap_detected(FakeScapyNothing()) is False


def test_npcap_detected_is_defensive():
    """Un Scapy raro (sin conf ni get_if_list) no derriba la app: devuelve None."""
    from types import SimpleNamespace

    assert _npcap_detected(SimpleNamespace()) is None


# ---- H2.2: flags de la CLI y firma real de scapy.sniff (2026-11-06) ----


def test_cli_pcap_flags_reach_run_config():
    """`--interface`, `--pcap-batch`, `--pcap-duration` y `--pcap-max-frames` deben
    llegar a la config de `run`. Bug detectado el 2026-11-06: `cli_keys` no
    incluia las claves pcap y la CLI respondia 'necesita --interface'."""
    args = cli.build_parser().parse_args(
        [
            "run",
            "--source",
            "pcap-live",
            "--interface",
            "\\Device\\NPF_{5E5577BF-F47C-4D66-8D0D-AF37DE0FE70C}",
            "--pcap-batch",
            "3",
            "--pcap-duration",
            "20",
            "--pcap-max-frames",
            "150",
        ]
    )
    cfg = cli._resolve_run_config(args)
    assert cfg["pcap_interface"] == r"\Device\NPF_{5E5577BF-F47C-4D66-8D0D-AF37DE0FE70C}"
    assert cfg["pcap_batch_timeout"] == 3.0
    assert cfg["pcap_duration"] == 20.0
    assert cfg["pcap_max_frames"] == 150


def test_scapy_sniff_uses_iface_kwarg(monkeypatch):
    """Scapy llama al argumento `iface`; con `interface` peta TypeError (Scapy 2.8.0).

    Se comprueba con un Scapy falso que registra los argumentos recibidos.
    """
    from m5wireless.source import pcap_live_source

    captured: dict[str, object] = {}

    class FakeScapy:
        def sniff(self, **kwargs):
            captured.update(kwargs)
            return [b"frame1", b"frame2"]

    monkeypatch.setattr(pcap_live_source, "_load_scapy", lambda: FakeScapy())
    packets = _scapy_sniff("Wi-Fi USB", 2.0, 10)
    assert len(packets) == 2
    assert captured["iface"] == "Wi-Fi USB"
    assert "interface" not in captured


def test_scapy_sniff_bad_signature_raises_instructive_error(monkeypatch):
    """Un Scapy que no acepta el argumento se traduce en PcapLiveError, no en TypeError."""
    from m5wireless.source import pcap_live_source

    class FakeScapyOld:  # firma al estilo de la correccion antigua
        def sniff(self, interface=None, timeout=None, count=None):
            raise TypeError(
                "L2pcapListenSocket.__init__() got an unexpected keyword argument 'iface'"
            )

    monkeypatch.setattr(pcap_live_source, "_load_scapy", lambda: FakeScapyOld())
    with pytest.raises(PcapLiveError) as exc:
        _scapy_sniff("Wi-Fi USB", 2.0, 10)
    assert "interfaz" in str(exc.value).lower()
    assert "modo monitor" in str(exc.value).lower()


def test_artifact_name_sanitizes_npcap_guid():
    """El GUID npcap con backslashes no puede convertirse en una ruta anidada.

    Bug detectado el 2026-11-06 (H2.2): la ruta del artifact acababa
    anidando carpetas (`pcap_live_` + Device + NPF...) y el pcap no aparecia."""
    name = artifact_name(r"\Device\NPF_{5E5577BF-F47C-4D66-8D0D-AF37DE0FE70C}")
    assert "\\" not in name and "/" not in name
    assert name == "Device_NPF_5E5577BF-F47C-4D66-8D0D-AF37DE0FE70C"
    assert artifact_name("Wi-Fi USB") == "Wi-Fi_USB"
    assert artifact_name("") == "interfaz"


def test_ethernet_frames_are_not_80211():
    """Un paquete Ether/IP de Scapy no es un frame 802.11 (H2.2, 2026-11-06).

    Sin esta comprobacion, el primer byte de la MAC destino (`0x50`) se leia
    como subtipo 5 y la fuente fabricaba 'probe responses'."""
    scapy = pytest.importorskip("scapy.all")
    from m5wireless.source.pcap_live_source import _looks_like_80211

    assert _looks_like_80211(scapy.Ether(dst="12:34:56:78:9a:bd", src="12:34:56:78:9a:bc")) is False
    assert _looks_like_80211(b"\x50\x00\x00\x00") is True  # sniffer inyectado, frame crudo
    assert _looks_like_80211(scapy.Dot11(subtype=8)) is True


def test_pcap_live_chain_reaches_session_report_with_wifi_open(tmp_path):
    """H2.3 (2026-11-06): fuente pcap-live -> NetworkSeen -> store -> cierre -> informe.

    La captura real esta bloqueada por hardware (ningun adaptador de esta maquina
    admite modo monitor), de modo que la cadena se verifica con frames 802.11
    inyectados y SSID/BSSID inventados: se comprueba el codigo, no el aire.
    """
    from m5wireless.findings.engine import evaluate_session, session_context
    from m5wireless.report import build_context, write_report
    from m5wireless.session import close_session, create_session, session_dir
    from m5wireless.store.sqlite_store import SQLiteStore

    packets = [
        MockPacket(
            beacon_frame("Red-Abierta-Test", 1, bssid="aa:bb:cc:dd:ee:01", rsn=False, privacy=False)
        ),
        MockPacket(beacon_frame("Oficina-Corp", 6)),
    ]
    source = PcapLiveSource(
        interface="adaptador-inyectado",
        sniffer=lambda *args: packets,
        max_frames=2,
        pcap_artifact=tmp_path / "captura.pcap",
        clock=lambda: NOW,
    )
    root = tmp_path / "sessions"
    store = SQLiteStore(str(tmp_path / "chain.db"))
    try:
        collector = Collector(source, get_parser("pcap_live"), store, source_type="pcap-live")
        asyncio.run(collector.run())
        session = create_session(
            store,
            "Captura pcap-live",
            root=str(root),
            source="pcap-live",
            version_app="test",
        )
        evaluate_session(store, session_context(store, session.id, root=str(root)))
        closed = close_session(store, session.id, root=str(root))
        findings = store.list_findings(session_id=session.id)
        written = write_report(
            session_dir(str(root), session.id), build_context(store, session.id), ("md",)
        )
        report = Path(written[0]).read_text(encoding="utf-8")
    finally:
        store.close()
    assert closed.id == session.id
    assert any(f.rule_id == "WIFI-OPEN" for f in findings)
    assert "WIFI-OPEN" in report


def test_capture_warns_when_the_interface_has_no_monitor_mode():
    """Si la interfaz entrega Ethernet, la fuente lo dice en lugar de inventar redes."""
    scapy = pytest.importorskip("scapy.all")
    packets = [scapy.Ether(dst="12:34:56:78:9a:bd", src="12:34:56:78:9a:bc") for _ in range(3)]
    source = PcapLiveSource(interface="Wi-Fi", sniffer=lambda *args: packets, max_frames=3)
    lines = run_source(source)
    status = source.status()
    assert status["frames"] == 3
    assert status["management_frames"] == 0
    assert status["non_dot11_frames"] == 3
    assert status["networks"] == 0
    assert any("no esta en modo monitor" in line for line in lines)
