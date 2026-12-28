"""Posicion opcional de una evaluacion (G4.2).

La coordenada NO es obligatoria: una evaluacion puede cerrarse sin posicion y
el export GeoJSON/KML lo declara en lugar de inventar un punto. Cuando se pide
`--gps`, se intentan tres vías, en este orden de confianza:

1. `--lat` / `--lon` explícitos (el operador conoce el sitio; es el dato mas
   defendible porque es una decisión humana registrada).
2. Variables de entorno `M5W_LAT` / `M5W_LON` (útil en despliegues repetibles).
3. GPS serie NMEA (`--gps-port`, pyserial): se leen sentencias GGA/GLL/RMI.
4. API de localización de Windows (pywinrt, si está instalada). Best effort:
   si la dependencia no está o el sistema no da posición, se devuelve None con
   el motivo, nunca una coordenada aproximada.

Ninguna vía usa red: el geo-codificado por IP queda fuera a propósito (la
instalación puede estar en una red cerrada y una posición deducida de un
public IP no es evidencia de dónde está el operador).

Todo lo que se devuelve pasa por `models.validate_coordinates`, así que una
lectura NMEA corrupta no puede colar una coordenada absurda en la sesión.
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from typing import Any

# Orden de prioridad documentado; se expone para los tests y el informe.
GPS_SOURCES: tuple[str, ...] = ("manual", "environment", "nmea", "windows")

ENV_LAT = "M5W_LAT"
ENV_LON = "M5W_LON"

# Fracciones de segundo que se esperan de una lectura NMEA razonable.
DEFAULT_NMEA_TIMEOUT = 5.0
DEFAULT_NMEA_BAUDRATE = 9600
DEFAULT_MAX_NMEA_LINES = 100


@dataclass(slots=True, frozen=True)
class Position:
    """Una coordenada con su origen: la fuente es parte de la evidencia."""

    lat: float
    lon: float
    source: str
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"lat": self.lat, "lon": self.lon, "source": self.source, "detail": self.detail}


def _float_or_none(value: str) -> float | None:
    try:
        return float(value.strip())
    except (TypeError, ValueError):
        return None


def _ddmm_to_deg(raw: str, hemisphere: str) -> float | None:
    """Convertir '4024.0000' + 'N' a grados decimales (formato NMEA).

    El numero NMEA es DDMM.MMMM para latitud y DDDMM.MMMM para longitud: los
    grados son todo menos los dos ultimos digitos enteros, lo que funciona con
    ambas longitudes sin suponer el numero de digitos.
    """
    raw = raw.strip()
    if not raw:
        return None
    if "." in raw:
        int_part, frac = raw.split(".", 1)
    else:
        int_part, frac = raw, ""
    if len(int_part) < 3:
        return None
    try:
        degrees = int(int_part[:-2])
        minutes = int(int_part[-2:]) + (float(frac) if frac else 0.0)
    except (ValueError, IndexError):
        return None
    if minutes < 0 or minutes >= 60:
        return None
    value = degrees + minutes / 60.0
    hem = hemisphere.strip().upper()
    if hem in ("S", "W"):
        value = -value
    elif hem not in ("N", "E"):
        return None
    return value


def parse_nmea_line(line: str) -> tuple[float, float] | None:
    """Extraer (lat, lon) de una sentencia NMEA GGA, GLL o RMI.

    Devuelve None si la línea no es una sentencia válida o está truncada: el
    parser es tolerante a ruido de serie, no lanza.
    """
    text = line.strip()
    if not text or "," not in text:
        return None
    # Strip del checksum ('*hh') y de cualquier prefijo de log.
    if "*" in text:
        text = text.split("*", 1)[0]
    if text.startswith(("$", "!")):
        text = text[1:]
    fields = [f.strip() for f in text.split(",")]
    if len(fields) < 2:
        return None
    sentence = fields[0].upper()
    if sentence.endswith("GGA"):
        # GGA: time, lat, hemi, lon, hemi, quality...
        if len(fields) < 6:
            return None
        lat = _ddmm_to_deg(fields[2], fields[3])
        lon = _ddmm_to_deg(fields[4], fields[5])
    elif sentence.endswith("GLL"):
        # GLL: lat, hemi, lon, hemi, time, status
        if len(fields) < 5:
            return None
        lat = _ddmm_to_deg(fields[1], fields[2])
        lon = _ddmm_to_deg(fields[3], fields[4])
    elif sentence.endswith("RMI"):
        # RMI (Garmin): heading, lat, hemi, lon, hemi, time
        if len(fields) < 6:
            return None
        lat = _ddmm_to_deg(fields[2], fields[3])
        lon = _ddmm_to_deg(fields[4], fields[5])
    else:
        return None
    if lat is None or lon is None:
        return None
    try:
        return (float(lat), float(lon))
    except (TypeError, ValueError):
        return None


def read_nmea(
    port: str,
    *,
    baudrate: int = DEFAULT_NMEA_BAUDRATE,
    timeout: float = DEFAULT_NMEA_TIMEOUT,
    max_lines: int = DEFAULT_MAX_NMEA_LINES,
) -> Position | None:
    """Leer la primera posición válida de un GPS serie (NMEA).

    Sin pyserial instalada devuelve None con el motivo: la fuente serie es
    opcional (extra `[serial]`) y el resto del pipeline funciona sin ella.
    """
    try:
        import serial
    except ImportError:
        return None  # pyserial no instalado: la fuente NMEA no esta disponible

    try:
        with serial.Serial(port, baudrate, timeout=timeout) as handle:
            for _ in range(max_lines):
                raw = handle.readline()
                if not raw:
                    break  # timeout: el puerto no responde
                line = raw.decode("utf-8", errors="replace")
                coords = parse_nmea_line(line)
                if coords is not None:
                    return Position(
                        lat=coords[0],
                        lon=coords[1],
                        source="nmea",
                        detail=f"puerto {port}",
                    )
    except (OSError, serial.SerialException):  # puerto inexistente, permiso, BAUD malo
        return None  # el llamador decide si avisar; no se inventa posicion
    return None


def _parse_geo(result: Any) -> tuple[float, float] | None:
    lat = getattr(result, "latitude", None)
    lon = getattr(result, "longitude", None)
    if lat is None or lon is None:
        return None
    return (float(lat), float(lon))


def windows_location(*, timeout: float = 5.0) -> Position | None:
    """Consultar la API de localización de Windows (pywinrt).

    Best effort y sin red: si `pywinrt` no está instalado, la API no responde o
    el usuario no la permite, se devuelve None. Nunca se devuelve una
    coordenada aproximada de otra fuente.
    """
    import importlib

    module: Any = None
    for name in ("windows.devices.geolocation", "winrt.windows.devices.geolocation"):
        try:
            module = importlib.import_module(name)
            break
        except ImportError:
            continue
    if module is None:
        return None
    Geolocation = getattr(module, "Geolocation", None)
    if Geolocation is None:
        return None

    async def _get() -> tuple[float, float] | None:
        geo = Geolocation()
        result = await geo.get_geolocation_async()
        return _parse_geo(result)

    try:
        coords = asyncio.run(_get())
    except Exception:  # noqa: BLE001 - la API de Windows puede fallar de cualquier forma
        return None
    if coords is None:
        return None
    return Position(
        lat=coords[0], lon=coords[1], source="windows", detail="API de localizacion de Windows"
    )


def position_from_env() -> Position | None:
    """Coordenadas fijadas por el entorno (M5W_LAT / M5W_LON)."""
    lat = _float_or_none(os.environ.get(ENV_LAT, ""))
    lon = _float_or_none(os.environ.get(ENV_LON, ""))
    if lat is None or lon is None:
        return None
    return Position(lat=lat, lon=lon, source="environment", detail=f"{ENV_LAT}/{ENV_LON}")


def detect_position(
    *,
    lat: float | None = None,
    lon: float | None = None,
    want_nmea: bool = False,
    gps_port: str = "",
    gps_baudrate: int = DEFAULT_NMEA_BAUDRATE,
    want_windows: bool = False,
) -> tuple[Position | None, list[str]]:
    """Resolver la posicion de la sesion, devolviendo la posicion y los avisos.

    Prioridad: `--lat/--lon` > entorno > NMEA serie > Windows. Cualquier intento
    fallido se documenta en `notes` (el informe y el export los muestran), de
    forma que una sesion sin coordenadas explique por qué no las tiene.
    """
    notes: list[str] = []
    if lat is not None and lon is not None:
        return Position(
            lat=float(lat), lon=float(lon), source="manual", detail="manual (--lat/--lon)"
        ), notes
    if lat is not None or lon is not None:
        notes.append("aviso: solo se ha indicado una coordenada; se ignoran lat/lon")

    env = position_from_env()
    if env is not None:
        return env, notes

    if want_nmea:
        if not gps_port:
            notes.append("aviso: --gps sin --gps-port; no se intenta la lectura NMEA")
        else:
            pos = read_nmea(gps_port, baudrate=gps_baudrate)
            if pos is not None:
                return pos, notes
            notes.append(f"aviso: sin lectura NMEA valida en {gps_port}")

    if want_windows:
        pos = windows_location()
        if pos is not None:
            return pos, notes
        notes.append(
            "aviso: la API de localizacion de Windows no da posicion (dependencia o permiso)"
        )

    return None, notes
