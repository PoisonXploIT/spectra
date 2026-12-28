"""Tests del resolver de posicion (G4.2).

No se toca el hardware: la lectura NMEA se prueba con lineas NMEA reales de
un GPS (parseo) y con un puerto inexistente (degrade sin traceback). La API de
localizacion de Windows no esta instalada en esta maquina (pywinrt no es
dependencia), de modo que `windows_location()` debe devolver None y el
detector lo documenta en los avisos.

Ningun test usa red.
"""

from __future__ import annotations

import pytest

from m5wireless.location import (
    GPS_SOURCES,
    detect_position,
    parse_nmea_line,
    position_from_env,
    read_nmea,
    windows_location,
)
from m5wireless.models import validate_coordinates

# GGA de un GPS real: lat 4024.0000 N = 40.4, lon 00342.0000 W = -3.7
GGA = "$GPGGA,123519,4024.0000,N,00342.0000,W,1,08,1.2,50.0,M,46.9,M,,0000*4A"
GLL = "$GNGLL,4024.0000,N,00342.0000,W,123519,A,*12"
RMI = "$GARMI,236,4024.0000,N,00342.0000,W,123519,A*0C"


def test_parse_nmea_gga():
    lat, lon = parse_nmea_line(GGA)
    assert lat == pytest.approx(40.4)
    assert lon == pytest.approx(-3.7)


def test_parse_nmea_gll_y_rmi():
    assert parse_nmea_line(GLL) == pytest.approx((40.4, -3.7), abs=1e-6)
    lat, lon = parse_nmea_line(RMI)
    assert lat == pytest.approx(40.4)
    assert lon == pytest.approx(-3.7)


@pytest.mark.parametrize(
    "line",
    [
        "",
        "no es NMEA",
        "$GPGGA,123519,4024.0000,N*4A",  # truncada
        "$GPGGA,123519,4024.0000,X,00342.0000,W*4A",  # hemisferio invalido
        "$GPVTAM,1,2,3,4,5,6",  # sentencia que no lleva posicion
        "$GPGGA,123519,,N,,W,1,08,1.2*4A",  # vacio
    ],
)
def test_parse_nmea_rechaza_lineas_malas(line: str) -> None:
    assert parse_nmea_line(line) is None


def test_read_nmea_sin_puerto_no_revienta():
    """Un puerto inexistente degrada a None: no hay coordenada inventada."""
    assert read_nmea("COM999-CI-NO-EXISTE") is None


def test_windows_location_sin_pywinrt_es_none():
    assert windows_location() is None


def test_detect_position_manual_tiene_prioridad():
    position, notes = detect_position(lat=40.4, lon=-3.7)
    assert position is not None
    assert position.source == "manual"
    assert not notes


def test_detect_position_entorno_si_no_manual(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("M5W_LAT", "41.39")
    monkeypatch.setenv("M5W_LON", "2.36")
    position, notes = detect_position()
    assert position is not None
    assert position.source == "environment"
    assert position.lat == pytest.approx(41.39)
    assert not notes


def test_detect_position_sin_nada_devuelve_none_con_aviso(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("M5W_LAT", raising=False)
    monkeypatch.delenv("M5W_LON", raising=False)
    position, notes = detect_position(want_windows=True)
    assert position is None
    assert any("GPS" in note or "localizacion" in note for note in notes)


def test_detect_position_nmea_sin_puerto_avisa(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("M5W_LAT", raising=False)
    monkeypatch.delenv("M5W_LON", raising=False)
    position, notes = detect_position(want_nmea=True)
    assert position is None
    assert any("--gps-port" in note for note in notes)


def test_detect_position_media_coordenada_avisa(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("M5W_LAT", raising=False)
    monkeypatch.delenv("M5W_LON", raising=False)
    position, notes = detect_position(lat=40.4)
    assert position is None
    assert any("solo se ha indicado" in note for note in notes)


def test_position_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("M5W_LAT", "40.4")
    monkeypatch.setenv("M5W_LON", "-3.7")
    position = position_from_env()
    assert position is not None
    assert position.source == "environment"
    assert (position.lat, position.lon) == (40.4, -3.7)
    monkeypatch.delenv("M5W_LON")
    assert position_from_env() is None


def test_gps_sources_documentadas():
    assert GPS_SOURCES == ("manual", "environment", "nmea", "windows")


def test_validate_coordinates_acepta_cero():
    validate_coordinates(0.0, 0.0)
    validate_coordinates(None, None)
    validate_coordinates(-90.0, -180.0)


@pytest.mark.parametrize("lat, lon", [(90.0001, 0.0), (0.0, 180.0001), (None, 5.0), (5.0, None)])
def test_validate_coordinates_rechaza(lat: float | None, lon: float | None) -> None:
    with pytest.raises((ValueError, TypeError)):
        validate_coordinates(lat, lon)
