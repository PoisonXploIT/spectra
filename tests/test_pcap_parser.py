"""Tests de PcapParser (pcaps IEEE 802.11 de Bruce, linktype 105).

Dos fuentes de verdad:

- Frames sinteticos construidos con la estructura EXACTA del fixture real
  ``data/bruce_HS_*.pcap`` (no commiteado): magic LE, linktype 105, frames
  de gestion con SSID y el artefacto Bruce de TA broadcast, EAPOL en data.
- El fixture real mismo, si existe localmente (datos de casa; no commiteado).
"""

from __future__ import annotations

import glob
import struct
from datetime import UTC, datetime, timedelta

import pytest

from m5wireless.models import ClientAssociated, NetworkSeen
from m5wireless.parser.pcap import PcapParseError, PcapParser

AP_MAC = "aa:bb:cc:dd:ee:01"
CLIENT_MAC = "0a:5e:1d:a6:e0:51"
# Instante de recepcion fijo para los tests de timestamps (aware UTC).
NOW = datetime(2026, 9, 3, 12, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# Builder sintético (misma estructura que el captureo real)
# ---------------------------------------------------------------------------


def _record(ts: tuple[int, int], payload: bytes) -> bytes:
    """Registro pcap: header de 16 bytes + frame."""
    return struct.pack("<IIII", ts[0], ts[1], len(payload), len(payload)) + payload


def _mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))


def _build_mgmt(
    *,
    ssid: str | None = None,
    ts: tuple[int, int],
    subtype: int = 8,
    capabilities: int = 0,
    ies: bytes = b"",
    bssid: str = AP_MAC,
) -> bytes:
    """Beacon con el artefacto real: TA broadcast-ish, SCA = BSSID.

    `capabilities` y `ies` permiten construir beacons con RSN, WPA vendor, WPS
    o bit Privacy, que es lo que lee `_extract_security`.
    """
    frame_control = subtype << 4  # mgmt, no QoS
    ta_bcast = "ff:ff:ff:ff:e0:51"
    header = (
        struct.pack("<HH", frame_control, 0)
        + _mac_bytes(CLIENT_MAC)  # RA
        + _mac_bytes(ta_bcast)  # TA
        + _mac_bytes(bssid)  # SCA
        + struct.pack("<H", 0)  # sequence/fragment
    )
    # Cuerpo de beacon/probe response: Capability Info (2 B) + Interval (2 B) + IEs.
    body = struct.pack("<HH", capabilities, 100)
    if ssid is not None:
        body += b"\x00" + bytes([len(ssid)]) + ssid.encode("utf-8")
    body += ies
    return _record(ts, header + body)


_RSN_WPA2 = bytes.fromhex("01000000" + "000fac04" + "0100" + "000fac02" + "0100" + "000fac02")
_RSN_SAE = bytes.fromhex("01000000" + "000fac04" + "0100" + "000fac08" + "0100" + "000fac02")
_RSN_OWE = bytes.fromhex("01000000" + "000fac04" + "0100" + "000fac09")
_WPA_VENDOR = (
    b"\x00\x50\xf2\x01"
    + b"\x01\x00\x00\x00"
    + b"\x00\x0f\xac\x04"
    + b"\x01\x00"
    + b"\x00\x0f\xac\x02"
)
_WPS_VENDOR = b"\x00\x50\xf2\x04" + b"\x01" + b"\x00" * 6


def _ie(ie_id: int, data: bytes) -> bytes:
    return bytes([ie_id, len(data)]) + data


def _build_eapol(*, ts: tuple[int, int]) -> bytes:
    """Frame de datos con LLC/SNAP + ethertype EAPOL (handshake WPA)."""
    frame_control = 3  # data, no QoS
    header = (
        struct.pack("<HH", frame_control, 0)
        + _mac_bytes(CLIENT_MAC)  # RA
        + _mac_bytes(AP_MAC)  # TA
        + _mac_bytes(CLIENT_MAC)  # SCA
        + struct.pack("<H", 0)  # sequence/fragment
    )
    # LLC: DSAP=AA SSAP=AA CTRL=03, OUI 00:00:00, proto FF + ethertype EAPOL.
    body = b"\xaa\xaa\x03\x00\x00\x00\xff" + b"\x88\x8e" + b"\x02\x03" + b"\x00" * 16
    return _record(ts, header + body)


def _wrap_pcap(frames: list[bytes]) -> bytes:
    out = bytearray()
    out += b"\xd4\xc3\xb2\xa1"
    out += struct.pack("<HHiiII", 2, 4, 0, 0, 2500, 105)
    for frame in frames:
        out += frame
    return bytes(out)


# ---------------------------------------------------------------------------
# Tests sinteticos
# ---------------------------------------------------------------------------


class TestPcapParserSynthetic:
    def test_hidden_ssid_network_seen(self) -> None:
        beacon = _build_mgmt(ts=(1_780_000_000, 500_000))
        events = PcapParser().parse(_wrap_pcap([beacon]), received_at=NOW)
        assert len(events) == 1
        event = events[0]
        assert isinstance(event, NetworkSeen)
        assert event.network.bssid == AP_MAC
        assert event.network.ssid is None
        # ts plausible (año >= 2000, no futuro): se conserva tal cual.
        expected = datetime.fromtimestamp(1_780_000_000, tz=UTC).replace(microsecond=500_000)
        assert event.timestamp == expected

    def test_unsynced_clock_anchors_to_received(self) -> None:
        # Bruce sin NTP: reloj a cero -> epoch ~0 (1970), implausible.
        beacon = _build_mgmt(ssid="SinReloj", ts=(3, 18_000))
        events = PcapParser().parse(_wrap_pcap([beacon]), received_at=NOW)
        assert len(events) == 1
        assert events[0].timestamp == NOW

    def test_future_clock_anchors_to_received(self) -> None:
        future_epoch = int((NOW + timedelta(hours=48)).timestamp())
        beacon = _build_mgmt(ssid="Viajero", ts=(future_epoch, 0))
        events = PcapParser().parse(_wrap_pcap([beacon]), received_at=NOW)
        assert len(events) == 1
        assert events[0].timestamp == NOW

    def test_ssid_extracted(self) -> None:
        beacon = _build_mgmt(ssid="MiFibra-B6E8", ts=(198, 933_716))
        events = PcapParser().parse(_wrap_pcap([beacon]))
        assert len(events) == 1
        assert isinstance(events[0], NetworkSeen)
        assert events[0].network.ssid == "MiFibra-B6E8"

    def test_eapol_produces_client_associated(self) -> None:
        beacon = _build_mgmt(ssid="CafeWiFi", ts=(1, 0))
        eapol = _build_eapol(ts=(2, 0))
        events = PcapParser().parse(_wrap_pcap([beacon, eapol]))
        assert [type(e) for e in events] == [NetworkSeen, ClientAssociated]
        client_event = events[1]
        assert isinstance(client_event, ClientAssociated)
        assert client_event.client.mac == CLIENT_MAC
        assert client_event.client.bssid == AP_MAC

    def test_eapol_without_ap_context_is_skipped(self) -> None:
        # Sin frame de gestion previo no hay BSSID que atribuir.
        eapol = _build_eapol(ts=(2, 0))
        events = PcapParser().parse(_wrap_pcap([eapol]))
        assert events == []

    def test_duplicate_frames_deduplicated(self) -> None:
        beacon = _build_mgmt(ssid="Dups", ts=(1, 0))
        events = PcapParser().parse(_wrap_pcap([beacon, beacon]))
        assert len(events) == 1

    def test_command_echo_before_magic_is_tolerated(self) -> None:
        data = b"COMMAND: storage read BrucePCAP/handshakes/HS_x.pcap\r\n" + _wrap_pcap(
            [_build_mgmt(ssid="Echo", ts=(1, 0))]
        )
        events = PcapParser().parse(data)
        assert len(events) == 1

    def test_bad_magic_raises(self) -> None:
        with pytest.raises(PcapParseError):
            PcapParser().parse(b"esto no es un pcap")

    def test_wrong_linktype_raises(self) -> None:
        data = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 2500, 1)
        with pytest.raises(PcapParseError):
            PcapParser().parse(data)

    def test_source_label_propagates(self) -> None:
        events = PcapParser().parse(_wrap_pcap([_build_mgmt(ts=(1, 0))]), source="file")
        assert events[0].source == "file"


# ---------------------------------------------------------------------------
# Seguridad desde beacons (T-F1-05)
# ---------------------------------------------------------------------------


class TestPcapParserSecurity:
    """Cada beacon sintetico debe emitir la `security` y el `wps` correctos."""

    def _security(self, **kwargs) -> tuple[str | None, bool]:
        events = PcapParser().parse(_wrap_pcap([_build_mgmt(ts=(1_780_000_000, 0), **kwargs)]))
        assert len(events) == 1
        network = events[0].network
        return network.security, network.wps

    def test_open_beacon(self) -> None:
        assert self._security(ssid="Abierta") == ("open", False)

    def test_wep_beacon_privacy_bit(self) -> None:
        assert self._security(ssid="Legado", capabilities=0x0010) == ("wep", False)

    def test_wpa_vendor_ie(self) -> None:
        assert self._security(ssid="WPA1", ies=_ie(221, _WPA_VENDOR)) == ("wpa", False)

    def test_rsn_wpa2(self) -> None:
        assert self._security(ssid="WPA2", capabilities=0x0010, ies=_ie(48, _RSN_WPA2)) == (
            "wpa2",
            False,
        )

    def test_rsn_sae_is_wpa3(self) -> None:
        assert self._security(ssid="WPA3", ies=_ie(48, _RSN_SAE)) == ("wpa3", False)

    def test_rsn_owe_is_wpa3(self) -> None:
        assert self._security(ssid="OWE", ies=_ie(48, _RSN_OWE)) == ("wpa3", False)

    def test_wps_flag_from_vendor_oui(self) -> None:
        ies = _ie(48, _RSN_WPA2) + _ie(221, _WPS_VENDOR)
        assert self._security(ssid="ConWPS", ies=ies) == ("wpa2", True)

    def test_rsn_wins_over_privacy_bit(self) -> None:
        # El bit Privacy solo significa WEP si no hay RSN ni IE WPA: con RSN
        # la red es WPA2, no WEP.
        assert self._security(ssid="Mixta", capabilities=0x0010, ies=_ie(48, _RSN_WPA2)) == (
            "wpa2",
            False,
        )

    def test_probe_response_also_evaluated(self) -> None:
        events = PcapParser().parse(
            _wrap_pcap([_build_mgmt(ssid="Probe", ts=(1, 0), subtype=5, ies=_ie(48, _RSN_SAE))])
        )
        assert len(events) == 1
        assert events[0].network.security == "wpa3"

    def test_probe_request_has_no_security(self) -> None:
        # Un probe request (subtype 6) no trae Capability Info: no se afirma nada.
        events = PcapParser().parse(
            _wrap_pcap([_build_mgmt(ssid="Solicitud", ts=(1, 0), subtype=6)])
        )
        assert len(events) == 1
        assert events[0].network.security is None
        assert events[0].network.wps is False

    def test_bruce_artifact_alignment(self) -> None:
        """El captureo real de Bruce mete 8 bytes de artefacto antes de los IEs.

        Ahi las capabilities estan en body[10:12] y los IEs arrancan en body[12:];
        el parser debe reconocer la alineacion y seguir sacando la seguridad.
        """
        junk = bytes.fromhex("8b81b244100000006400")  # 10 bytes previos
        body = (
            junk
            + struct.pack("<H", 0x1411)
            + _ie(0, b"MiFibra")
            + _ie(48, _RSN_WPA2)
            + _ie(221, _WPS_VENDOR)
        )
        frame = (
            struct.pack("<HH", 8 << 4, 0)
            + _mac_bytes(CLIENT_MAC)
            + _mac_bytes("ff:ff:ff:ff:e0:51")
            + _mac_bytes(AP_MAC)
            + struct.pack("<H", 0)
            + body
        )
        events = PcapParser().parse(_wrap_pcap([_record((1, 0), frame)]))
        assert len(events) == 1
        assert events[0].network.security == "wpa2"
        assert events[0].network.wps is True

    def test_beacon_with_eapol_body_is_unknown(self) -> None:
        """Un 'beacon' cuyo cuerpo es LLC/SNAP + EAPOL no afirma seguridad."""
        body = b"\x00\x00\xaa\xaa\x03\x00\x00\x00\xff\x88\x8e" + b"\x02\x03" + b"\x00" * 16
        frame = (
            struct.pack("<HH", 8 << 4, 0)
            + _mac_bytes(CLIENT_MAC)
            + _mac_bytes("ff:ff:ff:ff:e0:51")
            + _mac_bytes(AP_MAC)
            + struct.pack("<H", 0)
            + body
        )
        events = PcapParser().parse(_wrap_pcap([_record((1, 0), frame)]))
        assert len(events) == 1
        assert events[0].network.security is None

    def test_beacon_without_body_is_unknown_not_open(self) -> None:
        # Sin cuerpo no hay capabilities: seguridad desconocida (None), no 'open'.
        frame = _record(
            (1, 0),
            struct.pack("<HH", 8 << 4, 0)
            + _mac_bytes(CLIENT_MAC)
            + _mac_bytes(AP_MAC)
            + _mac_bytes(AP_MAC)
            + struct.pack("<H", 0),
        )
        events = PcapParser().parse(_wrap_pcap([frame]))
        assert len(events) == 1
        assert events[0].network.security is None

    def test_store_keeps_security_and_wps_after_merge(self) -> None:
        """T-F1-01: el merge del store conserva security/wps (no se pierden)."""
        from m5wireless.store import MemoryStore

        store = MemoryStore()
        beacon_wpa3_wps = _build_mgmt(
            ssid="Casa", ts=(1_780_000_000, 0), ies=_ie(48, _RSN_SAE) + _ie(221, _WPS_VENDOR)
        )
        beacon_sin_seguridad = _build_mgmt(ssid="Casa", ts=(1_780_000_010, 0))
        for event in PcapParser().parse(_wrap_pcap([beacon_wpa3_wps, beacon_sin_seguridad])):
            store.apply(event)
        network = store.get_network(AP_MAC)
        assert network is not None
        assert network.security == "wpa3"
        assert network.wps is True

    def test_rules_can_fire_from_parsed_beacons(self) -> None:
        """WIFI-OPEN y WIFI-WEP disparan con la seguridad sacada del pcap."""
        from m5wireless.findings.engine import context_from_store
        from m5wireless.findings.rules import open_network, wep
        from m5wireless.store import MemoryStore

        store = MemoryStore()
        frames = [
            _build_mgmt(ssid="Abierta", ts=(1_780_000_000, 0), bssid="aa:bb:cc:dd:ee:02"),
            _build_mgmt(
                ssid="Legado",
                ts=(1_780_000_001, 0),
                capabilities=0x0010,
                bssid="aa:bb:cc:dd:ee:03",
            ),
        ]
        for event in PcapParser().parse(_wrap_pcap(frames)):
            store.apply(event)
        ctx = context_from_store(store, session_id="s-pcap")
        assert [f.rule_id for f in open_network.evaluate(ctx)] == ["WIFI-OPEN"]
        assert [f.rule_id for f in wep.evaluate(ctx)] == ["WIFI-WEP"]


# ---------------------------------------------------------------------------
# Fixture real (solo si existe localmente; datos de casa, no commiteado)
# ---------------------------------------------------------------------------

REAL_PCAP = sorted(glob.glob("data/bruce_HS_*.pcap"))


@pytest.mark.skipif(not REAL_PCAP, reason="fixture real no presente (datos de casa)")
class TestPcapParserRealFixture:
    def test_real_handshake_parses(self) -> None:
        with open(REAL_PCAP[0], "rb") as handle:
            data = handle.read()
        events = PcapParser().parse(data)
        networks = [e for e in events if isinstance(e, NetworkSeen)]
        assert len(networks) >= 1
        # El captureo real: BSSID de la red de casa + SSID visible (el
        # artefacto TA broadcast se resuelve por SCA).
        bssids = {e.network.bssid for e in networks}
        ssids = {e.network.ssid for e in networks if e.network.ssid is not None}
        assert len(bssids) >= 1
        assert len(ssids) >= 1

    def test_real_fixture_timestamps_are_utc_aware(self) -> None:
        with open(REAL_PCAP[0], "rb") as handle:
            data = handle.read()
        events = PcapParser().parse(data)
        assert all(e.timestamp.tzinfo is not None for e in events)

    def test_real_fixture_unsynced_clock_is_anchored(self) -> None:
        # El captureo real sale con el reloj de Bruce sin NTP (epoch ~0):
        # los eventos NO deben quedar en 1970, sino anclados a la recepcion.
        with open(REAL_PCAP[0], "rb") as handle:
            data = handle.read()
        events = PcapParser().parse(data)
        assert all(e.timestamp.year >= 2024 for e in events)
