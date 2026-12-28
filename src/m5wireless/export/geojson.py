"""Export GeoJSON (G4.2): una red observada = un feature.

GeoJSON (RFC 8223) trabaja en WGS84 y el orden de las coordenadas es
`[longitud, latitud]` — al revés que la costumbre española. Aquí se documenta
una sola vez y se respeta en `geojson_point`, `session_point` y los tests: es
la fuente de errores más frecuente al cargar el fichero en QGIS u Orbit.

Una sesión puede no tener posición (G4.2 hace el GPS opcional). En ese caso el
feature sigue existiendo con `"geometry": null`, que es legal en GeoJSON, y el
metadato `positioned: false` avisa al consumidor. No se escribe un punto 0,0:
eso colocaría la auditoría en el golfo de Guinea y convertiría la ausencia de
dato en un dato falso.

Una BSSID no tiene posición propia: la posición de la sesión (el lugar desde el
que se capturé) se asigna a todos los BSSIDs observados. Se dice en la
propiedad `position_note` para no insinuar que cada router fue geolocalizado.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..models import Network, Session

GEOJSON_TYPE = "FeatureCollection"
GEOJSON_VERSION = "1.0"
# Los features sin posición llevan geometry null; lo exponemos para el test.
POSITION_NOTE = "La coordenada es la de la sesion (desde donde se escaneo), no la de cada BSSID."


def geojson_point(lat: float, lon: float) -> dict[str, Any]:
    """Un Point GeoJSON con el orden [lon, lat] exigido por la RFC 8223."""
    return {"type": "Point", "coordinates": [round(float(lon), 6), round(float(lat), 6)]}


def _network_geometry(network: Network, session: Session) -> dict[str, Any] | None:
    """Geometria de una red: su propia coordenada si la tiene, si no la de la sesion.

    G4.3 (wardriving): cada red guarda donde se observo. Si ni la red ni la sesion
    tienen coordenada, la geometria es null (legal en GeoJSON) y no se inventa 0,0.
    """
    if network.lat is not None and network.lon is not None:
        return geojson_point(network.lat, network.lon)
    if session.lat is not None and session.lon is not None:
        return geojson_point(session.lat, session.lon)
    return None


def _network_properties(network: Network, session: Session) -> dict[str, Any]:
    return {
        "bssid": network.bssid,
        "ssid": network.ssid,
        "channel": network.channel,
        "rssi": network.rssi,
        "security": network.security,
        "wps": bool(network.wps),
        "n_clients": network.n_clients,
        "first_seen": network.first_seen.isoformat(),
        "last_seen": network.last_seen.isoformat(),
        "session_id": session.id,
        "session_name": session.nombre,
        "lugar": session.lugar,
        "gps_source": session.gps_source or "no declarado",
        # G4.3: la coordenada medida por la propia red y su origen.
        "lat": network.lat,
        "lon": network.lon,
        "gps_source_network": network.gps_source or "no declarado",
        "position_source": "red"
        if (network.lat is not None and network.lon is not None)
        else "sesion",
        "position_note": POSITION_NOTE,
    }


def network_features(session: Session, networks: Iterable[Network]) -> list[dict[str, Any]]:
    """Un feature por BSSID, ordenado por RSSI descendente y luego BSSID."""
    ordered = sorted(
        networks,
        key=lambda n: (
            -(n.rssi if n.rssi is not None else -999),
            n.bssid,
        ),
    )
    features: list[dict[str, Any]] = []
    for network in ordered:
        features.append(
            {
                "type": "Feature",
                "geometry": _network_geometry(network, session),
                "properties": _network_properties(network, session),
            }
        )
    return features


def session_feature(session: Session) -> dict[str, Any] | None:
    """Feature de la posición de la sesión (un punto con los metadatos).

    None si la sesión no tiene coordenadas: no se emite un punto inexistente.
    """
    if session.lat is None or session.lon is None:
        return None
    return {
        "type": "Feature",
        "geometry": geojson_point(session.lat, session.lon),
        "properties": {
            "kind": "session-position",
            "session_id": session.id,
            "session_name": session.nombre,
            "lugar": session.lugar,
            "gps_source": session.gps_source or "no declarado",
        },
    }


def geojson_payload(
    session: Session,
    networks: Iterable[Network],
    *,
    include_session_point: bool = True,
) -> dict[str, Any]:
    """El FeatureCollection completo como dict, listo para serializar."""
    features = network_features(session, networks)
    if include_session_point:
        point = session_feature(session)
        if point is not None:
            features.insert(0, point)
    return {
        "type": GEOJSON_TYPE,
        "name": f"Spectra - {session.nombre}",
        "metadata": {
            "version": GEOJSON_VERSION,
            "session_id": session.id,
            "positioned": session.lat is not None and session.lon is not None,
            "positioned_networks": len(
                [f for f in features if f["geometry"] is not None and f["properties"].get("bssid")]
            ),
            "lat": session.lat,
            "lon": session.lon,
            "gps_source": session.gps_source or "no declarado",
            "crs": "WGS84",
            "coordinate_order": "[lon, lat]",
            "network_count": len([n for n in features if n["properties"].get("bssid")]),
        },
        "features": features,
    }


def geojson(session: Session, networks: Iterable[Network], *, indent: int = 2) -> str:
    """Serie GeoJSON determinista de una sesión y sus redes."""
    return json.dumps(geojson_payload(session, networks), ensure_ascii=False, indent=indent)


def write_geojson(path: Path | str, session: Session, networks: Iterable[Network]) -> Path:
    """Escribir el GeoJSON (crea los directorios) y devolver la ruta."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(geojson(session, networks), encoding="utf-8", newline="")
    return target


def validate_geojson(payload: Any) -> list[str]:
    """Problemas estructurales del FeatureCollection (sin librerías externas)."""
    problems: list[str] = []
    if not isinstance(payload, dict):
        return ["el GeoJSON no es un objeto"]
    if payload.get("type") != GEOJSON_TYPE:
        problems.append(f"type debe ser {GEOJSON_TYPE}")
    features = payload.get("features")
    if not isinstance(features, list):
        problems.append("features debe ser una lista")
        return problems
    for index, feature in enumerate(features):
        if not isinstance(feature, dict):
            problems.append(f"feature {index} no es un objeto")
            continue
        if feature.get("type") != "Feature":
            problems.append(f"feature {index} no es un Feature")
        geometry = feature.get("geometry")
        if geometry is None:
            continue
        if not isinstance(geometry, dict) or geometry.get("type") != "Point":
            problems.append(f"feature {index} no es un Point")
            continue
        coords = geometry.get("coordinates")
        if not isinstance(coords, list) or len(coords) != 2:
            problems.append(f"feature {index} necesita dos coordenadas")
            continue
        lon, lat = coords
        if not isinstance(lon, (int, float)) or not isinstance(lat, (int, float)):
            problems.append(f"feature {index} tiene coordenadas no numericas")
            continue
        if not (-180.0 <= float(lon) <= 180.0) or not (-90.0 <= float(lat) <= 90.0):
            problems.append(f"feature {index} tiene coordenadas fuera de rango WGS84")
    return problems
