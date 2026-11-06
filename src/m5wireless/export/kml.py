"""Export KML (G4.2): una red observada = un placemark.

KML 2.2 (OGC) usa `<coordinates>longitud,latitud,altitud</coordinates>`, de
nuevo con la longitud primero. La altitud se escribe 0: no tenemos altitud, y
poner un valor inventado sería peor que no ponerla.

Sin posición de sesión (G4.2 hace el GPS opcional) el placemark se emite **sin
`<Point>`**, que es un Placemark legal: Google Earth lo lista pero no lo dibuja,
y la descripción dice explícitamente "sin posición declarada". No se escribe
`0,0` para no fingir una ubicación.

El XML se construye escapando con `xml.sax.saxutils.escape`: un SSID con `&` o
`<` rompería el parseo si se interpolara crudo, y un KML que no parsea no es
evidencia.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from xml.sax.saxutils import escape

from ..models import Network, Session

KML_NAMESPACE = "http://www.opengis.net/kml/2.2"
KML_VERSION = "2.2"


def _format_coordinates(lat: float, lon: float, altitude: float = 0.0) -> str:
    return f"{round(float(lon), 6)},{round(float(lat), 6)},{round(float(altitude), 2)}"


def _description(network: Network, session: Session, positioned: bool) -> str:
    lines = [
        f"BSSID: {network.bssid}",
        f"SSID: {network.ssid or '(oculto)'}",
        f"Canal: {network.channel if network.channel is not None else 'desconocido'}",
        f"RSSI: {network.rssi if network.rssi is not None else 'desconocido'} dB",
        f"Seguridad: {network.security or 'desconocida'}",
        f"WPS: {'si' if network.wps else 'no'}",
        f"Clientes: {network.n_clients}",
        (
            f"Primera / ultima observacion: {network.first_seen.isoformat()} / "
            f"{network.last_seen.isoformat()}"
        ),
        f"Sesion: {session.id} ({session.nombre})",
        f"Fuente de posicion: {session.gps_source or 'no declarada'}",
        (
            f"Coordenada de la red: {network.lat}, {network.lon} "
            f"(fuente {network.gps_source or 'no declarada'})"
            if network.lat is not None and network.lon is not None
            else "Coordenada de la red: no medida"
        ),
    ]
    if not positioned:
        lines.append("Posicion: sin coordenadas declaradas (el placemark no se dibuja)")
    return "<br/>".join(escape(line) for line in lines)


def placemark(network: Network, session: Session) -> str:
    """Un <Placemark> KML para una red; sin <Point> si ni la red ni la sesion tienen coordenada.

    G4.3: la coordenada de la propia red (wardriving) manda sobre la de la sesion.
    """
    positioned = (network.lat is not None and network.lon is not None) or (
        session.lat is not None and session.lon is not None
    )
    name = network.ssid or network.bssid
    point = ""
    if network.lat is not None and network.lon is not None:
        coordinates = _format_coordinates(network.lat, network.lon)
        point = (
            "    <Point>\n"
            f"      <coordinates>{coordinates}</coordinates>\n"
            "    </Point>\n"
        )
    elif session.lat is not None and session.lon is not None:
        coordinates = _format_coordinates(session.lat, session.lon)
        point = (
            "    <Point>\n"
            f"      <coordinates>{coordinates}</coordinates>\n"
            "    </Point>\n"
        )
    return (
        "  <Placemark>\n"
        f"    <name>{escape(name)}</name>\n"
        f"    <description>{_description(network, session, positioned)}</description>\n"
        f"{point}"
        "  </Placemark>\n"
    )


def session_placemark(session: Session) -> str:
    """Placemark del punto de escaneo, si la sesión tiene coordenadas."""
    if session.lat is None or session.lon is None:
        return ""
    description = escape(
        f"Posicion de la evaluacion ({session.lugar or 'lugar no declarado'}) "
        f"obtenida por {session.gps_source or 'fuente no declarada'}"
    )
    return (
        "  <Placemark>\n"
        f"    <name>{escape(session.nombre or 'Sesion')}</name>\n"
        f"    <description>{description}</description>\n"
        "    <Point>\n"
        f"      <coordinates>{_format_coordinates(session.lat, session.lon)}</coordinates>\n"
        "    </Point>\n"
        "  </Placemark>\n"
    )


def kml(session: Session, networks: Iterable[Network]) -> str:
    """Documento KML 2.2 completo de una sesión y sus redes."""
    ordered = sorted(
        networks,
        key=lambda n: (-(n.rssi if n.rssi is not None else -999), n.bssid),
    )
    body = session_placemark(session)
    body += "".join(placemark(network, session) for network in ordered)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<kml xmlns="{KML_NAMESPACE}">\n'
        "  <Document>\n"
        f"    <name>{escape(f'Spectra - {session.nombre}')}</name>\n"
        f"    <description>{escape(f'Export G4.2 de la sesion {session.id}')}</description>\n"
        f"{body}"
        "  </Document>\n"
        "</kml>\n"
    )


def placemark_count(text: str) -> int:
    """Cuantos <Placemark> hay en un KML, namespace de OGC incluido.

    `findall(".//Placemark")` sin namespace devuelve 0: los elementos estan
    cualificados por `http://www.opengis.net/kml/2.2`. Esta función evita ese
    error tipico al validar la salida (CLI y tests).
    """
    from xml.etree import ElementTree

    root = ElementTree.fromstring(text)
    qualified = f"{{{KML_NAMESPACE}}}Placemark"
    return len(root.findall(f".//{qualified}"))


def write_kml(path: Path | str, session: Session, networks: Iterable[Network]) -> Path:
    """Escribir el KML (crea los directorios) y devolver la ruta."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(kml(session, networks), encoding="utf-8", newline="")
    return target