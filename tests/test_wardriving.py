"""G4.3 wardriving: cada NetworkSeen guarda donde se vio la red.

Mocks de ubicacion: no hay GPS real ni antena. La fuente `wlan` se inyecta con
una salida fija de netsh y la coordenada se aporta por proveedor de posicion,
por entorno o por `--lat/--lon`. Sin coordenada, todo sigue funcionando y el
export declara 'sin posicion' en lugar de inventar 0,0.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree

from m5wireless.cli import _resolve_position
from m5wireless.export.geojson import geojson, geojson_payload, validate_geojson
from m5wireless.export.kml import kml, placemark_count
from m5wireless.location import ENV_LAT, ENV_LON, Position, detect_position
from m5wireless.models import Network, NetworkSeen, Session, validate_coordinates
from m5wireless.parser.wlan_scan import WlanScanParser
from m5wireless.source.wlan_source import WlanSource
from m5wireless.store.memory_store import MemoryStore
from m5wireless.store.sqlite_store import SQLiteStore
from m5wireless.web.schemas import event_to_json, network_read
from m5wireless.worker.collector import Collector

NOW = datetime(2026, 11, 6, 10, 0, 0, tzinfo=UTC)

NETSH = """Nombre de interfaz : Wi-Fi
Actualmente hay 2 redes visibles.

SSID 1 : Red-Test-A
    Tipo de red             : Infraestructura
    Autenticacion           : WPA2-Personal
    Cifrado                 : CCMP
    BSSID 1                 : 12:34:56:78:9a:bc
         Senal             : 87%
         Banda               : 5 GHz
         Canal            : 48

SSID 2 : Vecino-Wi-Fi
    Tipo de red             : Infraestructura
    Autenticacion           : Open
    Cifrado                 : Ninguno
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Senal             : 40%
         Banda               : 2.4 GHz
         Canal            : 6
"""


def _session(lat: float | None = None, lon: float | None = None, gps_source: str = "") -> Session:
    return Session(
        id="20261106-wardriving",
        nombre="Wardriving G4.3",
        source="wlan",
        lat=lat,
        lon=lon,
        gps_source=gps_source,
    )


def _collector(store, position: Position | None) -> Collector:
    source = WlanSource(runner=lambda argv: NETSH, interval=1.0, max_scans=1)
    return Collector(
        source,
        WlanScanParser(),
        store,
        source_type="wlan",
        clock=lambda: NOW,
        position_provider=lambda: position,
    )


def _feed(collector: Collector, output: str) -> None:
    """Dar las lineas de netsh al colector y cerrar el escaneo (el parser emite
    la red al cerrar el bloque, no al leer el BSSID)."""
    for line in output.splitlines():
        collector._on_line(line)
    collector._on_line("[wlan] fin de escaneo: 2 redes visibles")


# ---- el colector estampa la coordenada ----


def test_el_colector_estampa_posicion_en_cada_network_seen():
    store = MemoryStore()
    collector = _collector(store, Position(lat=40.0, lon=-3.0, source="manual"))
    _feed(collector, NETSH)
    network = store.get_network("12:34:56:78:9a:bc")
    assert network is not None
    assert network.lat == 40.0
    assert network.lon == -3.0
    assert network.gps_source == "manual"
    assert collector.positioned_events == 2


def test_sin_proveedor_de_posicion_no_hay_coordenada():
    store = MemoryStore()
    collector = _collector(store, None)
    _feed(collector, NETSH)
    network = store.get_network("12:34:56:78:9a:bc")
    assert network is not None
    assert network.lat is None
    assert network.lon is None
    assert collector.positioned_events == 0


def test_un_escaneo_sin_gps_no_borra_la_coordenada_previa():
    store = MemoryStore()
    store.upsert_network(
        Network(bssid="aa:bb:cc:dd:ee:ff", ssid="Vecino", channel=6, rssi=-70, lat=40.0, lon=-3.0),
        at=NOW,
    )
    collector = _collector(store, None)
    _feed(collector, "SSID 2 : Vecino-Wi-Fi\nBSSID 1 : aa:bb:cc:dd:ee:ff\n")
    network = store.get_network("aa:bb:cc:dd:ee:ff")
    assert network is not None
    assert network.lat == 40.0
    assert network.lon == -3.0


def test_un_proveedor_que_lanza_no_derriba_la_pipeline():
    store = MemoryStore()
    source = WlanSource(runner=lambda argv: NETSH, interval=1.0, max_scans=1)

    def boom() -> Position:
        raise RuntimeError("GPS roto")

    collector = Collector(
        source, WlanScanParser(), store, source_type="wlan", position_provider=boom
    )
    _feed(collector, NETSH)
    network = store.get_network("12:34:56:78:9a:bc")
    assert network is not None
    assert network.lat is None
    assert collector.stats()["errors"] == 0


def test_network_seen_position_atajo():
    event = NetworkSeen(
        timestamp=NOW,
        firmware="wlan",
        source="wlan",
        raw_line="BSSID 1 : 12:34:56:78:9a:bc",
        network=Network(bssid="12:34:56:78:9a:bc", ssid=None, channel=None, rssi=None),
    )
    assert event.position() is None
    stamped = Collector(
        WlanSource(runner=lambda argv: ""),
        WlanScanParser(),
        MemoryStore(),
        position_provider=lambda: Position(lat=40.4, lon=-3.7, source="manual"),
    )._stamp_position(event)
    assert stamped.position() == (40.4, -3.7)


# ---- persistencia ----


def test_sqlite_guarda_y_recupera_la_coordenada(tmp_path: Path):
    db = tmp_path / "wardriving.db"
    store = SQLiteStore(db)
    network = Network(
        bssid="12:34:56:78:9a:bc",
        ssid="Red-Test-A",
        channel=48,
        rssi=-39,
        lat=40.0,
        lon=-3.0,
        gps_source="manual",
    )
    event = NetworkSeen(
        timestamp=NOW,
        firmware="wlan",
        source="wlan",
        raw_line="wlan 12:34:56:78:9a:bc",
        network=network,
    )
    store.apply(event)
    stored = store.get_network("12:34:56:78:9a:bc")
    assert stored is not None
    assert (stored.lat, stored.lon, stored.gps_source) == (40.0, -3.0, "manual")
    rows = list(store.iter_observations())
    assert rows and rows[0].lat == 40.0 and rows[0].lon == -3.0
    store.close()


def test_sqlite_no_pisa_la_coordenada_con_un_escaneo_sin_gps(tmp_path: Path):
    db = tmp_path / "wardriving2.db"
    store = SQLiteStore(db)
    store.upsert_network(
        Network(bssid="11:22:33:44:55:66", ssid=None, channel=None, rssi=None, lat=40.0, lon=-3.0),
        at=NOW,
    )
    store.upsert_network(
        Network(bssid="11:22:33:44:55:66", ssid=None, channel=None, rssi=-80),
        at=NOW,
    )
    network = store.get_network("11:22:33:44:55:66")
    assert network is not None
    assert (network.lat, network.lon) == (40.0, -3.0)
    store.close()


def test_migracion_de_bd_antigua_sin_lat_lon(tmp_path: Path):
    """Una BD anterior a G4.3 sigue abierta: se le anaden las columnas."""
    db = tmp_path / "antigua.db"
    conn = sqlite3.connect(db)
    conn.execute(
        """
        CREATE TABLE networks (
            bssid TEXT PRIMARY KEY,
            ssid TEXT,
            channel INTEGER,
            rssi INTEGER,
            first_seen TIMESTAMP,
            last_seen TIMESTAMP
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP,
            firmware TEXT,
            source TEXT,
            event_type TEXT,
            bssid TEXT,
            rssi INTEGER,
            client_mac TEXT,
            raw_line TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO networks (bssid, first_seen, last_seen) VALUES (?, ?, ?)",
        ("zz", NOW.isoformat(), NOW.isoformat()),
    )
    conn.commit()
    conn.close()

    store = SQLiteStore(db)
    columns = {row["name"] for row in store._conn.execute("PRAGMA table_info(networks)")}
    assert {"lat", "lon", "gps_source"} <= columns
    obs_columns = {row["name"] for row in store._conn.execute("PRAGMA table_info(observations)")}
    assert {"lat", "lon"} <= obs_columns
    store.upsert_network(
        Network(
            bssid="zz", ssid=None, channel=None, rssi=None, lat=41.0, lon=2.0, gps_source="nmea"
        ),
        at=NOW,
    )
    network = store.get_network("zz")
    assert network is not None
    assert (network.lat, network.lon, network.gps_source) == (41.0, 2.0, "nmea")
    store.close()


# ---- exports ----


def test_geojson_usa_la_coordenada_de_cada_red():
    session = _session()
    networks = [
        Network(bssid="aa:bb:cc:dd:ee:ff", ssid="A", channel=6, rssi=-50, lat=40.0, lon=-3.0),
        Network(bssid="11:22:33:44:55:66", ssid="B", channel=1, rssi=-80),
    ]
    payload = geojson_payload(session, networks)
    assert validate_geojson(payload) == []
    network_features = [f for f in payload["features"] if f["properties"].get("bssid")]
    assert payload["metadata"]["positioned_networks"] == 1
    with_coords = [f for f in network_features if f["geometry"] is not None]
    assert len(with_coords) == 1
    assert with_coords[0]["geometry"]["type"] == "Point"
    assert with_coords[0]["geometry"]["coordinates"] == [-3.0, 40.0]
    assert with_coords[0]["properties"]["position_source"] == "red"
    without = [f for f in network_features if f["geometry"] is None]
    assert len(without) == 1
    assert without[0]["properties"]["position_source"] == "sesion"


def test_geojson_degrada_al_punto_de_la_sesion():
    session = _session(lat=40.4, lon=-3.7, gps_source="manual")
    networks = [Network(bssid="aa:bb:cc:dd:ee:ff", ssid="A", channel=6, rssi=-50)]
    payload = geojson_payload(session, networks)
    assert validate_geojson(payload) == []
    assert payload["metadata"]["positioned_networks"] == 1
    assert payload["metadata"]["positioned"] is True


def test_kml_incluye_la_coordenada_por_placemark():
    session = _session(lat=40.4, lon=-3.7, gps_source="manual")
    networks = [
        Network(
            bssid="aa:bb:cc:dd:ee:ff", ssid="Red Mueve", channel=6, rssi=-50, lat=41.5, lon=2.5
        ),
        Network(bssid="11:22:33:44:55:66", ssid="Red Sesion", channel=1, rssi=-80),
    ]
    text = kml(session, networks)
    assert placemark_count(text) == 3  # 2 redes + 1 punto de sesion
    root = ElementTree.fromstring(text)
    coords = [
        el.findtext(".//{http://www.opengis.net/kml/2.2}coordinates")
        for el in root.findall(".//{http://www.opengis.net/kml/2.2}Placemark")
    ]
    assert "2.5,41.5,0.0" in coords
    assert "-3.7,40.4,0.0" in coords
    assert "Red Mueve" in text


def test_sin_posicion_el_export_no_inventa_coordenadas():
    session = _session()
    networks = [Network(bssid="aa:bb:cc:dd:ee:ff", ssid="A", channel=6, rssi=-50)]
    payload = geojson_payload(session, networks)
    assert validate_geojson(payload) == []
    assert all(f["geometry"] is None for f in payload["features"])
    assert payload["metadata"]["positioned_networks"] == 0
    text = kml(session, networks)
    assert placemark_count(text) == 1
    assert "<Point>" not in text


def test_geojson_text_serializa_sin_perder_la_coordenada():
    session = _session(lat=40.4, lon=-3.7, gps_source="manual")
    networks = [
        Network(bssid="aa:bb:cc:dd:ee:ff", ssid="A", channel=6, rssi=-50, lat=40.0, lon=-3.0)
    ]
    payload = json.loads(geojson(session, networks))
    assert validate_geojson(payload) == []
    feature = next(f for f in payload["features"] if f["properties"].get("bssid"))
    assert feature["geometry"]["coordinates"] == [-3.0, 40.0]


def test_api_y_sse_exponen_la_coordenada():
    network = Network(
        bssid="aa:bb:cc:dd:ee:ff",
        ssid="A",
        channel=6,
        rssi=-50,
        lat=40.0,
        lon=-3.0,
        gps_source="manual",
    )
    read = network_read(network)
    assert read.lat == 40.0 and read.lon == -3.0 and read.gps_source == "manual"
    event = NetworkSeen(
        timestamp=NOW,
        firmware="wlan",
        source="wlan",
        raw_line="wlan aa:bb:cc:dd:ee:ff",
        network=network,
    )
    payload = event_to_json(event)
    assert payload["lat"] == 40.0
    assert payload["lon"] == -3.0
    assert payload["gps_source"] == "manual"


# ---- mocks de ubicacion ----


def test_detect_position_manual_prioritaria():
    position, notes = detect_position(lat=40.0, lon=-3.0)
    assert position is not None
    assert position.source == "manual"
    assert notes == []


def test_detect_position_por_entorno(monkeypatch):
    monkeypatch.setenv(ENV_LAT, "40.4168")
    monkeypatch.setenv(ENV_LON, "-3.7038")
    position, notes = detect_position()
    assert position is not None
    assert position.source == "environment"
    assert abs(position.lat - 40.4168) < 1e-6
    assert notes == []


def test_detect_position_sin_nada_devuelve_none(monkeypatch):
    monkeypatch.delenv(ENV_LAT, raising=False)
    monkeypatch.delenv(ENV_LON, raising=False)
    position, notes = detect_position()
    assert position is None
    assert notes == []


def test_coordenada_absurda_no_se_cuela_en_el_network():
    try:
        Network(bssid="aa:bb:cc:dd:ee:ff", ssid=None, channel=None, rssi=None, lat=200.0, lon=-3.0)
    except ValueError as exc:
        assert "lat fuera de rango" in str(exc)
    else:
        raise AssertionError("la validacion no ha fallado")
    validate_coordinates(0.0, 0.0)  # 0,0 es una coordenada real, no un hueco


# ---- wiring de CLI ----


def test_cli_resuelve_lat_lon_manual():
    args = argparse.Namespace(
        lat=40.0, lon=-3.0, gps=False, gps_port=None, gps_baudrate=9600, gps_source=""
    )
    lat, lon, source = _resolve_position(args)
    assert (lat, lon) == (40.0, -3.0)
    assert source == "manual"


def test_cli_sin_coordenadas_no_inventa():
    args = argparse.Namespace(
        lat=None, lon=None, gps=False, gps_port=None, gps_baudrate=9600, gps_source=""
    )
    lat, lon, source = _resolve_position(args)
    assert lat is None and lon is None and source == ""


def test_source_wlan_acepta_max_scans_sin_romper_el_baseline():
    source = WlanSource(runner=lambda argv: NETSH, interval=1.0, max_scans=1)
    assert source.scan_text().startswith("Nombre de interfaz")
    assert source.status()["state"] == "esperando"
