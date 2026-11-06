"""Parser de pcaps IEEE 802.11 capturados por Bruce (linktype 105).

No hereda de ``AbstractParser`` a proposito: su entrada es un **fichero
binario** completo, no lineas de log, asi que no entra en el registro de
parsers por linea. Lo invoca quien tenga los bytes del fichero
(``BruceStorageSource`` o un import manual).

Formato (validado con el handshake real
``data/bruce_HS_E051630EB6EA_MiFibra-B6E8.pcap``, no commiteado):

- Cabecera global pcap v2: magic ``d4c3b2a1`` (little-endian; se acepta
  tambien el big-endian ``a1b2c3d4``), version, snaplen y linktype.
  Solo se soporta **linktype 105** (``IEEE_802_11``).
- Cada registro: ts_sec/ts_usec/incl_len/orig_len + frame 802.11.

Eventos emitidos (uno por unidad nueva, en orden de aparicion):

- Frame de gestion (beacon/probe) con SSID -> ``NetworkSeen``
  (bssid = TA; el fixture real muestra un artefacto Bruce con TA
  ``ff:ff:ff:ff:*`` y en ese caso se usa SCA, que es el BSSID real).
- Frame de datos con payload EAPOL (ethertype ``0x888E``, handshake WPA)
  -> ``ClientAssociated``: cliente = la direccion unicast que NO es el AP.

Los timestamps de los eventos salen del pcap (UTC), no del reloj local. Si el
campo del dispositivo no tiene reloj sincronizado (Bruce sin NTP: ts en 1970)
o esta adelantado mas alla del margen, el timestamp se ancla al momento de
recepcion (``received_at``, inyectable para tests).
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ..models import (
    Client,
    ClientAssociated,
    Network,
    NetworkSeen,
    ObservationEvent,
    SourceType,
    normalize_mac,
    utc_now,
)

_MAGIC_LE = b"\xd4\xc3\xb2\xa1"
_MAGIC_BE = b"\xa1\xb2\xc3\xd4"
_LINKTYPE_IEEE_802_11 = 105
_EAPOL_ETHERTYPE = b"\x88\x8e"
# Subtipos de gestion cuyo cuerpo trae capabilities y elementos de informacion.
_SUBTYPE_BEACON = 8
_SUBTYPE_PROBE_RESPONSE = 5
# Bit Privacy de la Capability Info (little-endian): WEP activado.
_CAP_PRIVACY_BIT = 0x0010
_IE_RSN = 48
_IE_CHANNEL = 3
_IE_VENDOR = 221
_OUI_WPA = b"\x00\x50\xf2\x01"
_OUI_WPS = b"\x00\x50\xf2\x04"
# AKM del RSN que implican WPA3: SAE (00:0F:AC:08) y OWE (00:0F:AC:09).
_AKM_WPA3 = (b"\x00\x0f\xac\x08", b"\x00\x0f\xac\x09")
# LLC/SNAP: AA AA 03 00 00 (00|FF) FF 88 8E.
_SNAP_PREFIX_RE = re.compile(rb"\xaa\xaa\x03\x00\x00[\x00\xff]\xff")
# Margin de reloj futuro tolerado antes de anclar al tiempo de recepcion.
_FUTURE_SKEW_MAX = timedelta(hours=24)


class PcapParseError(ValueError):
    """El fichero no es un pcap 802.11 soportado (magic/linktype mal)."""


@dataclass(frozen=True)
class _Frame:
    timestamp: datetime
    frame_type: int  # bits bajos de frame_control: 0 mgmt, 3 data...
    subtype: int  # bits 4-7 de frame_control: 8 beacon, 5 probe response...
    ra: str  # addr1
    ta: str  # addr2
    sca: str  # addr3
    payload: bytes  # tras cabecera (ya descontado QoS si lo hay)


def _is_broadcastish(mac: str) -> bool:
    """TA de gestion con broadcast/multicast (artefacto de captura)."""
    return mac.count("ff") >= 4


class PcapParser:
    """Convierte los bytes de un pcap Bruce en eventos normalizados."""

    def parse(
        self,
        data: bytes,
        *,
        source: SourceType = "serial",
        received_at: datetime | None = None,
    ) -> list[ObservationEvent]:
        offset = _find_magic(data)
        if offset is None:
            raise PcapParseError("magic de pcap no encontrado (d4c3b2a1)")
        endian = "<" if data[offset : offset + 4] == _MAGIC_LE else ">"
        # Cabecera global (24 B): magic(4) version(4) thiszone(4) sigfigs(4)
        # snaplen(4) linktype(4).
        linktype = struct.unpack_from(endian + "I", data, offset + 20)[0]
        if linktype != _LINKTYPE_IEEE_802_11:
            raise PcapParseError(
                f"linktype no soportado: {linktype} (solo {_LINKTYPE_IEEE_802_11}=IEEE 802.11)"
            )
        cursor = offset + 24
        received = received_at if received_at is not None else utc_now()
        events: list[ObservationEvent] = []
        # bssid -> ssid de la ultima NetworkSeen emitida (None hasta que aparece).
        seen_networks: dict[str, str | None] = {}
        seen_clients: set[tuple[str, str]] = set()
        ap_mac: str | None = None

        while cursor + 16 <= len(data):
            ts_sec, ts_usec, incl_len = struct.unpack_from(endian + "III", data, cursor)
            payload = data[cursor + 16 : cursor + 16 + incl_len]
            cursor += 16 + incl_len
            frame = _decode_frame(payload, ts_sec, ts_usec, received)
            if frame is None:
                continue
            if frame.frame_type == 0:  # gestion (beacon/probe/auth)
                event, ap_mac = self._management_event(frame, ap_mac, seen_networks, source)
                if event is not None:
                    events.append(event)
            elif frame.frame_type == 3 and ap_mac is not None:
                client = _eapol_client(frame, ap_mac)
                if client is not None:
                    key = (client, ap_mac)
                    if key not in seen_clients:
                        seen_clients.add(key)
                        events.append(
                            ClientAssociated(
                                timestamp=frame.timestamp,
                                firmware="bruce",
                                source=source,
                                raw_line=f"eapol {client} <-> {ap_mac}",
                                client=Client(mac=client, bssid=ap_mac),
                            )
                        )
        return events

    # ---- interno ----
    def _management_event(
        self,
        frame: _Frame,
        ap_mac: str | None,
        seen_networks: dict[str, str | None],
        source: SourceType,
    ) -> tuple[NetworkSeen | None, str | None]:
        ssid = _extract_ssid(frame.payload)
        bssid = frame.ta if not _is_broadcastish(frame.ta) else frame.sca
        if _is_broadcastish(bssid):
            return None, ap_mac
        if bssid != ap_mac:
            ap_mac = bssid
        # Dedup por BSSID; si la primera emision no tenia SSID y ahora si,
        # se re-emite para que el store reciba el SSID.
        if bssid in seen_networks:
            previous = seen_networks[bssid]
            if previous == ssid or ssid is None:
                return None, ap_mac
        seen_networks[bssid] = ssid
        security, wps = _extract_security(frame.payload, frame.subtype)
        network = Network(
            bssid=bssid,
            ssid=ssid,
            channel=None,
            rssi=None,
            security=security,
            wps=wps,
        )
        return (
            NetworkSeen(
                timestamp=frame.timestamp,
                firmware="bruce",
                source=source,
                raw_line=f"mgmt {bssid} ssid={ssid!r} security={security} wps={wps}",
                network=network,
            ),
            ap_mac,
        )


def pcap_stream_header(linktype: int = _LINKTYPE_IEEE_802_11) -> bytes:
    """Cabecera global pcap (24 B) lista para ir alimentando con registros.

    La usa la captura en vivo (`PcapLiveSource`) para construir un pcap real a
    partir de los frames que va leyendo, de modo que el fichero resultante lo
    pueda relear `PcapParser` sin cambios.
    """
    return _MAGIC_LE + struct.pack("<IIIII", 2, 0, 0, 262144, linktype)


def pcap_record(frame: bytes, timestamp: datetime) -> bytes:
    """Un registro pcap (16 B de cabecera + frame) para el stream anterior."""
    ts_sec = int(timestamp.timestamp())
    ts_usec = timestamp.microsecond
    return struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)) + frame


def strip_radiotap(frame: bytes) -> bytes:
    """Quitar la cabecera radiotap (linktype 127) si el frame la lleva.

    Radiotap: magic `00 01 01 00`, version(1), reserved(1), longitud total(4 LE).
    Si no es radiotap, devuelve el frame tal cual.
    """
    if frame[:4] != b"\x00\x01\x01\x00":
        return frame
    header_len = int.from_bytes(frame[6:10], "little")
    if 12 <= header_len <= len(frame):
        return frame[header_len:]
    return frame


def frame_to_network(
    frame: bytes,
    *,
    received_at: datetime,
) -> Network | None:
    """Decodificar UN frame 802.11 suelto y devolver la red que anuncia.

    Es el punto de reutilizacion entre la captura en vivo (frames sueltos de
    Scapy/npcap) y la lectura de ficheros pcap: ambos pasan por el mismo
    extractor de SSID, seguridad, WPS y canal, asi que un beacon capturado en
    directo y el mismo beacon guardado en un pcap dan la misma `Network`. Solo
    se aceptan beacon (subtipo 8) y probe response (subtipo 5); el resto de
    frames de gestion o de datos devuelven None.

    La cabecera de un frame de gestion son 22 bytes (control, duracion, RA, TA,
    SCA). El cuerpo puede venir desplazado (el captureo de Bruce mete basura
    antes de las capabilities); por eso `_pick_alignment` prueba las alineaciones
    (4,0) estandar y (12,10) del artefacto Bruce.
    """
    frame = strip_radiotap(frame)
    if len(frame) < 22:
        return None
    control = int.from_bytes(frame[0:2], "little")
    if control & 0x03 != 0:  # no es un frame de gestion
        return None
    subtype = (control >> 4) & 0x0F
    if subtype not in (_SUBTYPE_BEACON, _SUBTYPE_PROBE_RESPONSE):
        return None
    ta = normalize_mac(frame[10:16].hex(":"))
    sca = normalize_mac(frame[16:22].hex(":"))
    bssid = ta if not _is_broadcastish(ta) else sca
    if _is_broadcastish(bssid):
        return None
    body = frame[22:]
    security, wps = _extract_security(body, subtype)
    return Network(
        bssid=bssid,
        ssid=_extract_ssid(body),
        channel=_extract_channel(body),
        rssi=None,
        security=security,
        wps=wps,
    )


def _find_magic(data: bytes) -> int | None:
    """Posicion del magic, tolerando basura previa (echo `COMMAND: ...`)."""
    for magic in (_MAGIC_LE, _MAGIC_BE):
        offset = data.find(magic)
        if offset != -1:
            return offset
    return None


def _sanitize_ts(ts: datetime, received: datetime) -> datetime:
    """Ancla al tiempo de recepcion si el ts del dispositivo es implausible.

    Bruce sin NTP arranca con el reloj a cero (epoch ~0 -> 1970); un reloj
    futuro mas alla del margen tampoco se puede creer. Lo que SÍ es
    plausible (año >= 2000 y no futuro) se conserva tal cual.
    """
    if ts.year < 2000 or ts > received + _FUTURE_SKEW_MAX:
        return received
    return ts


def _decode_frame(payload: bytes, ts_sec: int, ts_usec: int, received: datetime) -> _Frame | None:
    # Cabecera 802.11: frame_control(2) duration(2) RA(6) TA(6) SCA(6).
    if len(payload) < 24:
        return None
    frame_control = int.from_bytes(payload[0:2], "little")
    frame_type = frame_control & 0x03
    subtype = (frame_control >> 4) & 0x0F
    is_qos = (frame_control >> 2) & 0x03 == 3
    ra = normalize_mac(payload[4:10].hex(":"))
    ta = normalize_mac(payload[10:16].hex(":"))
    sca = normalize_mac(payload[16:22].hex(":"))
    body = payload[24 + (8 if is_qos else 0) :]
    timestamp = datetime.fromtimestamp(ts_sec, tz=UTC)
    if ts_usec:
        timestamp = timestamp.replace(microsecond=ts_usec % 1_000_000)
    timestamp = _sanitize_ts(timestamp, received)
    return _Frame(timestamp, frame_type, subtype, ra, ta, sca, body)


# Alineaciones posibles del cuerpo de un beacon. El beacon estandar trae
# Capability Info e Interval y luego los IEs (IEs desde el offset 4). El captureo
# real de Bruce mete un artefacto de 8 bytes entre la cabecera y los IEs: alli
# las capabilities caen en body[10:12] y los IEs empiezan en body[12:]. Se prueba
# cada alineacion y se queda la que reconoce mas IEs reales.
_IE_ALIGNMENTS = ((4, 0), (12, 10))  # (inicio de IEs, offset de Capability Info)
_RECOGNIZED_IE_IDS = frozenset({0, 1, 3, 5, 48, 221})


def _looks_like_data_payload(body: bytes) -> bool:
    """True si el 'cuerpo' es en realidad un payload de datos (LLC/SNAP + EAPOL)."""
    match = _SNAP_PREFIX_RE.search(body[:16])
    if match is None:
        return False
    return body[match.end() : match.end() + 2] == _EAPOL_ETHERTYPE


def _pick_alignment(body: bytes) -> tuple[int, int]:
    """(inicio de los IEs, offset de la Capability Info) mas plausible."""
    best: tuple[int, int, int] | None = None
    for ie_start, caps_start in _IE_ALIGNMENTS:
        if caps_start + 2 > len(body):
            continue
        score = sum(1 for ie_id, _ in _iter_ies(body[ie_start:]) if ie_id in _RECOGNIZED_IE_IDS)
        if best is None or score > best[2]:
            best = (ie_start, caps_start, score)
    return (4, 0) if best is None else (best[0], best[1])


def _iter_ies(body: bytes) -> list[tuple[int, bytes]]:
    """Elementos de informacion (id, longitud, datos) del cuerpo de un beacon.

    El cuerpo de un beacon/probe response va: Capability Info (2 B), Interval (2 B)
    y luego los IEs. Aqui se recibe ya la parte de los IEs.
    """
    ies: list[tuple[int, bytes]] = []
    cursor = 0
    while cursor + 2 <= len(body):
        ie_id = body[cursor]
        length = body[cursor + 1]
        data = body[cursor + 2 : cursor + 2 + length]
        if len(data) < length:
            break  # IE truncado: el resto no es fiable.
        ies.append((ie_id, data))
        cursor += 2 + length
    return ies


def _extract_channel(body: bytes) -> int | None:
    """Canal (elemento de informacion id 3) de un beacon; None si no lo trae.

    El probe response normal no lleva IE de canal, asi que queda None (no se
    inventa). El primer byte del IE 3 es el numero de canal.
    """
    ie_start, _ = _pick_alignment(body)
    for ie_id, ie_data in _iter_ies(body[ie_start:]):
        if ie_id == _IE_CHANNEL and ie_data:
            channel = ie_data[0]
            if 1 <= channel <= 200:
                return channel
    return None


def _rsn_admits_wpa3(rsn: bytes) -> bool:
    """True si la lista AKM del RSN incluye SAE (00:0F:AC:08) u OWE (00:0F:AC:09).

    Estructura RSN: version(4) | cipher de grupo(4) | n_AKM(2) | AKMs (4 B cada uno).
    """
    if len(rsn) < 10:
        return False
    akm_count = int.from_bytes(rsn[8:10], "little")
    akm_block = rsn[10 : 10 + 4 * akm_count]
    return any(akm_block[i : i + 4] in _AKM_WPA3 for i in range(0, len(akm_block), 4))


def _extract_security(body: bytes, subtype: int) -> tuple[str | None, bool]:
    """Seguridad y WPS de un beacon o probe response; (None, False) si no aplica.

    Solo se evaluan beacon (8) y probe response (5): son los unicos frames de
    gestion cuyo cuerpo trae Capability Info y los IEs RSN/vendor. El orden de
    decision es: RSN (id 48) -> WPA vendor (id 221, OUI 00:50:f2:01) -> bit
    Privacy de la capability (WEP) -> open. WPS se marca con el OUI 00:50:f2:04
    del mismo IE vendor y es independiente de la seguridad.
    """
    if subtype not in (_SUBTYPE_BEACON, _SUBTYPE_PROBE_RESPONSE):
        return None, False
    if len(body) < 2:
        # Beacon sin cuerpo: no se puede afirmar nada (queda None, no 'open').
        return None, False
    # Artefacto de la captura Bruce: un frame etiquetado como beacon cuyo cuerpo
    # es en realidad un payload de datos (LLC/SNAP + EAPOL). No trae capabilities
    # ni IEs: no se puede afirmar nada, y decir 'open' seria inventar.
    if _looks_like_data_payload(body):
        return None, False
    ie_start, caps_start = _pick_alignment(body)
    capabilities = int.from_bytes(body[caps_start : caps_start + 2], "little")
    rsn: bytes | None = None
    wpa_vendor = False
    wps = False
    for ie_id, ie_data in _iter_ies(body[ie_start:]):
        if ie_id == _IE_RSN:
            rsn = ie_data
        elif ie_id == _IE_VENDOR:
            if ie_data[:4] == _OUI_WPA:
                wpa_vendor = True
            elif ie_data[:4] == _OUI_WPS:
                wps = True
    if rsn is not None:
        security = "wpa3" if _rsn_admits_wpa3(rsn) else "wpa2"
    elif wpa_vendor:
        security = "wpa"
    elif capabilities & _CAP_PRIVACY_BIT:
        security = "wep"
    else:
        security = "open"
    return security, wps


def _extract_ssid(body: bytes) -> str | None:
    """SSID (elemento id 0) del cuerpo de un frame de gestion.

    Busqueda por posicion (no regex): el primer `\\x00 <len<=32> <printable>`
    con contenido imprimible es el SSID; si no hay, red oculta -> None.
    """
    for i in range(len(body) - 2):
        if body[i] != 0:
            continue
        length = body[i + 1]
        if length == 0 or length > 32:
            continue
        candidate = body[i + 2 : i + 2 + length]
        if len(candidate) < length:
            break
        try:
            text = candidate.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if text and all(32 <= ord(c) < 127 for c in text):
            return text
    return None


def _eapol_client(frame: _Frame, ap_mac: str) -> str | None:
    """MAC del cliente en un frame EAPOL, o None si no es handshake.

    El payload de datos 802.11 empieza por LLC/SNAP; el ethertype 0x888E
    identifica EAPOL (4-way handshake WPA).
    """
    match = _SNAP_PREFIX_RE.search(frame.payload[:32])
    if match is None:
        return None
    if frame.payload[match.end() : match.end() + 2] != _EAPOL_ETHERTYPE:
        return None
    for candidate in (frame.ra, frame.ta):
        if candidate != ap_mac and not _is_broadcastish(candidate):
            return candidate
    return None
