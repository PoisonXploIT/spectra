"""Tests del export GeoJSON y KML (G4.2).

Coordenadas FIJAS a proposito (40.4, -3.7 = Madrid): el GPS real no es
determinista, asi que la geometria se fija en el test y solo se comprueba la
serializacion, el orden [lon, lat] y la validacion.

Cubre:
1. `Session` con lat/lon (validacion, range, mitad de par);
2. persistencia en SQLite y en `session.json`;
3. GeoJSON: FeatureCollection valido, features por BSSID, geometry null sin
   coordenadas;
4. KML: XML parseable, placemarks, coordenadas [lon,lat,alt] y escape de SSID;
5. CLI `export --session <id> --fmt geojson|kml`;
6. endpoint `GET /api/sessions/{id}/geojson` y `/kml`.

Ningun test toca la red ni el hardware.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree

import pytest
from web_auth import auth_client

from m5wireless.cli import main
from m5wireless.export.geojson import (
    GEOJSON_TYPE,
    geojson,
    geojson_payload,
    validate_geojson,
    write_geojson,
)
from m5wireless.export.kml import KML_NAMESPACE, kml, placemark_count, write_kml
from m5wireless.models import Network, Session
from m5wireless.store.sqlite_store import SQLiteStore
from m5wireless.web import create_app

LAT = 40.4
LON = -3.7
NOW = datetime(2026, 11, 6, 9, 0, 0, tzinfo=UTC)


def _session(lat: float | None = LAT, lon: float | None = LON, **kwargs) -> Session:
    return Session(
        id="20261106-madrid",
        nombre="Auditoria Madrid",
        lugar="Madrid",
        inicio=NOW,
        lat=lat,
        lon=lon,
        gps_source=kwargs.get("gps_source", "manual"),
    )


def _networks() -> list[Network]:
    return [
        Network(
            bssid="a8:bb:cc:dd:ee:01",
            ssid="Oficina-A",
            channel=1,
            rssi=-55,
            security="wpa2",
            wps=False,
            n_clients=2,
            first_seen=NOW,
            last_seen=NOW,
        ),
        Network(
            bssid="11:22:33:44:55:01",
            ssid="R & <Cafe>",
            channel=6,
            rssi=-70,
            security=None,
            wps=True,
            n_clients=0,
            first_seen=NOW,
            last_seen=NOW,
        ),
    ]


# ---------------------------------------------------------------------------
# Modelo Session: coordenadas opcionales y validadas
# ---------------------------------------------------------------------------


def test_session_acepta_coordenadas():
    session = _session()
    assert session.lat == LAT
    assert session.lon == LON
    assert session.gps_source == "manual"


def test_session_sin_coordenadas_es_valida():
    session = Session(id="20261106-sin-gps", nombre="Sin GPS", inicio=NOW)
    assert session.lat is None
    assert session.lon is None


@pytest.mark.parametrize(
    "lat, lon",
    [
        (91.0, -3.7),
        (-90.1, 0.0),
        (40.4, 181.0),
        (40.4, -180.1),
    ],
)
def test_session_rechaza_coordenadas_fuera_de_rango(lat: float, lon: float) -> None:
    with pytest.raises(ValueError):
        Session(id="mala", nombre="Mala", inicio=NOW, lat=lat, lon=lon)


def test_session_rechaza_una_sola_coordenada():
    with pytest.raises(ValueError, match="juntas"):
        Session(id="mala", nombre="Mala", inicio=NOW, lat=LAT)
    with pytest.raises(ValueError, match="juntas"):
        Session(id="mala", nombre="Mala", inicio=NOW, lon=LON)


def test_zero_no_es_lo_mismo_que_no_medido():
    """0.0 es una coordenada real (Null Island), no un hueco."""
    session = Session(id="cero", nombre="Cero", inicio=NOW, lat=0.0, lon=0.0)
    payload = geojson_payload(session, _networks())
    assert payload["metadata"]["positioned"] is True
    assert payload["features"][0]["geometry"]["coordinates"] == [0.0, 0.0]


# ---------------------------------------------------------------------------
# GeoJSON
# ---------------------------------------------------------------------------


def test_geojson_es_featurecollection_valido():
    payload = json.loads(geojson(_session(), _networks()))
    assert payload["type"] == GEOJSON_TYPE
    assert validate_geojson(payload) == []
    # 1 feature de la posicion + 2 BSSIDs
    assert len(payload["features"]) == 3
    assert payload["metadata"]["positioned"] is True
    assert payload["metadata"]["network_count"] == 2


def test_geojson_usa_orden_lon_lat():
    payload = json.loads(geojson(_session(), _networks()))
    coords = payload["features"][0]["geometry"]["coordinates"]
    assert coords == [LON, LAT]
    for feature in payload["features"]:
        lon, lat = feature["geometry"]["coordinates"]
        assert lat == pytest.approx(LAT)
        assert lon == pytest.approx(LON)


def test_geojson_un_feature_por_bssid():
    payload = json.loads(geojson(_session(), _networks()))
    bssids = [f["properties"]["bssid"] for f in payload["features"] if "bssid" in f["properties"]]
    assert len(bssids) == 2
    # Orden determinista: RSSI descendente
    assert bssids[0] == "a8:bb:cc:dd:ee:01"
    assert bssids[1] == "11:22:33:44:55:01"
    props = payload["features"][1]["properties"]
    assert props["channel"] == 1
    assert props["security"] == "wpa2"
    assert props["lugar"] == "Madrid"
    assert props["gps_source"] == "manual"


def test_geojson_sin_coordenadas_no_inventa_un_punto():
    payload = json.loads(geojson(_session(lat=None, lon=None, gps_source=""), _networks()))
    assert payload["metadata"]["positioned"] is False
    assert validate_geojson(payload) == []
    assert len(payload["features"]) == 2
    for feature in payload["features"]:
        assert feature["geometry"] is None
        assert "position_note" in feature["properties"]


def test_geojson_validacion_detecta_coordenadas_absurdas():
    payload = geojson_payload(_session(), _networks())
    payload["features"][0]["geometry"]["coordinates"] = [200, 200]
    problems = validate_geojson(payload)
    assert any("fuera de rango" in problem for problem in problems)


def test_write_geojson_crea_la_ruta(tmp_path: Path):
    path = write_geojson(tmp_path / "sub" / "redes.geojson", _session(), _networks())
    assert path.exists()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["type"] == GEOJSON_TYPE


# ---------------------------------------------------------------------------
# KML
# ---------------------------------------------------------------------------


def test_kml_es_parseable_y_contiene_placemarks():
    text = kml(_session(), _networks())
    root = ElementTree.fromstring(text)
    assert root.tag == f"{{{KML_NAMESPACE}}}kml"
    assert placemark_count(text) == 3
    names = [
        p.find(f"{{{KML_NAMESPACE}}}name").text for p in root.iter(f"{{{KML_NAMESPACE}}}Placemark")
    ]
    assert "Oficina-A" in names


def test_kml_coordena_lon_lat_altitud():
    text = kml(_session(), _networks())
    root = ElementTree.fromstring(text)
    coords = [
        p.find(f"{{{KML_NAMESPACE}}}Point").find(f"{{{KML_NAMESPACE}}}coordinates").text
        for p in root.iter(f"{{{KML_NAMESPACE}}}Placemark")
    ]
    assert coords[0] == f"{LON},{LAT},0.0"


def test_kml_escapa_ssid_con_caracteres_especiales():
    text = kml(_session(), _networks())
    assert "R &amp; &lt;Cafe&gt;" in text
    ElementTree.fromstring(text)  # sin escape, esto revienta


def test_kml_sin_coordenadas_emite_placemark_sin_point():
    text = kml(_session(lat=None, lon=None, gps_source=""), _networks())
    root = ElementTree.fromstring(text)
    placemarks = list(root.iter(f"{{{KML_NAMESPACE}}}Placemark"))
    assert len(placemarks) == 2
    assert all(p.find(f"{{{KML_NAMESPACE}}}Point") is None for p in placemarks)
    assert "sin coordenadas" in text


def test_write_kml_crea_la_ruta(tmp_path: Path):
    path = write_kml(tmp_path / "out" / "redes.kml", _session(), _networks())
    assert path.exists()
    assert placemark_count(path.read_text(encoding="utf-8")) == 3


# ---------------------------------------------------------------------------
# Persistencia (store + session.json)
# ---------------------------------------------------------------------------


def test_posicion_se_persiste_en_sqlite(tmp_path: Path):
    from m5wireless.session import close_session, create_session

    db = tmp_path / "g42.db"
    root = tmp_path / "sessions"
    store = SQLiteStore(str(db))
    try:
        session = create_session(
            store,
            "Auditoria Madrid",
            root=root,
            lugar="Madrid",
            lat=LAT,
            lon=LON,
            gps_source="manual",
        )
        closed = close_session(store, session.id, root=root)
        stored = store.get_session(session.id)
        assert stored is not None
        assert stored.lat == LAT
        assert stored.lon == LON
        assert stored.gps_source == "manual"
        payload = json.loads((root / session.id / "session.json").read_text(encoding="utf-8"))
        assert payload["lat"] == LAT
        assert payload["lon"] == LON
        assert payload["gps_source"] == "manual"
        assert closed.lat == LAT
    finally:
        store.close()


def test_bd_anterior_sin_columnas_de_posicion_migra(tmp_path: Path):
    """Una BD creada antes de G4.2 gana las columnas lat/lon por ALTER."""
    db = tmp_path / "vieja.db"
    store = SQLiteStore(str(db))
    store.close()
    # Simular una BD sin las columnas de G4.2.
    import sqlite3

    conn = sqlite3.connect(str(db))
    conn.execute("ALTER TABLE sessions DROP COLUMN lat")
    conn.execute("ALTER TABLE sessions DROP COLUMN lon")
    conn.execute("ALTER TABLE sessions DROP COLUMN gps_source")
    conn.commit()
    conn.close()

    store = SQLiteStore(str(db))
    try:
        from m5wireless.session import create_session

        session = create_session(store, "Sesion vieja", root=tmp_path / "s", lat=41.0, lon=2.0)
        reloaded = store.get_session(session.id)
        assert reloaded is not None
        assert (reloaded.lat, reloaded.lon, reloaded.gps_source) == (41.0, 2.0, "")
    finally:
        store.close()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_export_geojson(tmp_path: Path):
    from m5wireless.session import create_session

    db = tmp_path / "cli.db"
    store = SQLiteStore(str(db))
    try:
        create_session(
            store,
            "Cli geo",
            root=tmp_path / "s",
            lat=LAT,
            lon=LON,
            gps_source="manual",
            session_id="20261106-cli-geo",
        )
    finally:
        store.close()

    out = tmp_path / "red.geojson"
    code = main(
        [
            "export",
            "--session",
            "20261106-cli-geo",
            "--fmt",
            "geojson",
            "--db",
            str(db),
            "--output",
            str(out),
        ]
    )
    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert validate_geojson(payload) == []
    assert payload["metadata"]["positioned"] is True


def test_cli_export_kml(tmp_path: Path):
    from m5wireless.session import create_session

    db = tmp_path / "cli.db"
    store = SQLiteStore(str(db))
    try:
        create_session(
            store,
            "Cli kml",
            root=tmp_path / "s",
            lat=LAT,
            lon=LON,
            session_id="20261106-cli-kml",
        )
    finally:
        store.close()
    out = tmp_path / "red.kml"
    code = main(
        [
            "export",
            "--session",
            "20261106-cli-kml",
            "--fmt",
            "kml",
            "--db",
            str(db),
            "--output",
            str(out),
        ]
    )
    assert code == 0
    text = out.read_text(encoding="utf-8")
    assert placemark_count(text) >= 1
    ElementTree.fromstring(text)


def test_cli_export_sin_formato_de_sesion_sale_2(tmp_path: Path):
    code = main(["export", "--fmt", "geojson", "--db", str(tmp_path / "x.db")])
    assert code == 2


def test_cli_lat_lon_sin_punto_y_lon_no_rompe(tmp_path: Path):
    """Solo lat: se avisa y la sesion queda sin coordenadas (no a 0,0)."""
    code = main(
        [
            "session",
            "--nombre",
            "Solo lat",
            "--lat",
            "40.4",
            "--db",
            str(tmp_path / "s.db"),
            "--root",
            str(tmp_path / "s"),
        ]
    )
    assert code == 0
    store = SQLiteStore(str(tmp_path / "s.db"))
    try:
        sessions = store.list_sessions()
        assert sessions and sessions[0].lat is None and sessions[0].lon is None
    finally:
        store.close()


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


def test_api_geojson_y_kml():
    from m5wireless.store import MemoryStore

    store = MemoryStore()
    session = Session(
        id="20261106-api", nombre="API geo", inicio=NOW, lat=LAT, lon=LON, gps_source="manual"
    )
    store.save_session(session)
    for net in _networks():
        store.upsert_network(net, at=NOW)

    client = auth_client(create_app(store, session_token="m5w-token-de-test"))
    geo = client.get("/api/sessions/20261106-api/geojson")
    assert geo.status_code == 200
    assert geo.headers["content-type"].startswith("application/geo+json")
    payload = geo.json()
    assert validate_geojson(payload) == []

    xml = client.get("/api/sessions/20261106-api/kml")
    assert xml.status_code == 200
    assert xml.headers["content-type"].startswith("application/vnd.google-earth.kml")
    assert placemark_count(xml.text) >= 1

    missing = client.get("/api/sessions/no-existe/geojson")
    assert missing.status_code == 404


def test_api_create_session_con_coordenadas():
    from m5wireless.store import MemoryStore

    store = MemoryStore()
    client = auth_client(create_app(store, session_token="m5w-token-de-test"))
    response = client.post(
        "/api/sessions",
        json={"nombre": "Con GPS", "lat": 40.4, "lon": -3.7, "gps_source": "manual"},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["lat"] == 40.4
    assert data["lon"] == -3.7
    assert data["gps_source"] == "manual"

    bad = client.post("/api/sessions", json={"nombre": "Mal", "lat": 200.0, "lon": 0.0})
    assert bad.status_code == 422
