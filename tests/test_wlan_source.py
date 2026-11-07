"""Fuente y parser de la antena WiFi del propio PC (fuente `wlan`).

No hay hardware: el `runner` de `WlanSource` se inyecta con una salida fija de
netsh, copiada del formato real (etiquetas en espanol y en ingles).
"""

from __future__ import annotations

from datetime import UTC, datetime

from m5wireless.parser.registry import get_parser
from m5wireless.parser.wlan_scan import WlanScanParser
from m5wireless.source.wlan_source import WlanSource
from m5wireless.store.memory_store import MemoryStore
from m5wireless.worker.collector import Collector

NOW = datetime(2026, 11, 4, 12, 0, 0, tzinfo=UTC)

NETSH_ES = """Nombre de interfaz : Wi-Fi
Actualmente hay 2 redes visibles.

SSID 1 : Red-Test-A
    Tipo de red             : Infraestructura
    Autenticación           : WPA2-Personal
    Cifrado                 : CCMP
    BSSID 1                 : 12:34:56:78:9a:bc
         Señal             : 87%
         Banda               : 5 GHz
         Canal            : 48
         Carga Bss:
             Estaciones conectadas:          6

SSID 2 : Vecino-Wi-Fi
    Tipo de red             : Infraestructura
    Autenticación           : Open
    Cifrado                 : Ninguno
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Señal             : 40%
         Banda               : 2.4 GHz
         Canal            : 6
"""

NETSH_EN = """Interface : Wi-Fi
Currently there are 3 networks visible.

SSID 1 : OfficeNet
    Network type          : Infrastructure
    Authentication        : WPA3-Personal
    Encryption            : CCMP
    BSSID 1               : 11:22:33:44:55:66
         Signal strength   : 65%
         Band              : 5 GHz
         Channel           : 36
    BSSID 2               : 11:22:33:44:55:67
         Signal strength   : 50%
         Band              : 5 GHz
         Channel           : 44

SSID 2 : Lab-IOT
    Network type          : Infrastructure
    Authentication        : WEP
    Encryption            : WEP
    BSSID 1               : 99:aa:bb:cc:dd:ee
         Signal strength   : 30%
         Band              : 2.4 GHz
         Channel           : 11
"""


def _events(output: str) -> list:
    parser = WlanScanParser()
    events = []
    for line in output.splitlines():
        event = parser.parse(line, received_at=NOW, source="wlan")
        if event is not None:
            events.append(event)
    closing = parser.parse("[wlan] fin de escaneo", received_at=NOW, source="wlan")
    if closing is not None:
        events.append(closing)
    return events


def test_parser_extrae_redes_en_espanol():
    events = _events(NETSH_ES)
    assert len(events) == 2
    first = events[0].network
    assert first.bssid == "12:34:56:78:9a:bc"
    assert first.ssid == "Red-Test-A"
    assert first.channel == 48
    assert first.security == "wpa2"
    # 87 % -> aproximacion -100 + 0.7*87 = -39 dBm
    assert first.rssi == -39
    assert first.n_clients == 6
    assert first.wps is False
    assert "wlan 12:34:56:78:9a:bc" in events[0].raw_line
    assert "87%" in events[0].raw_line


def test_parser_open_network_y_varias_bssids_por_ssid():
    events = _events(NETSH_EN)
    assert len(events) == 3
    bssids = {e.network.bssid for e in events}
    assert bssids == {"11:22:33:44:55:66", "11:22:33:44:55:67", "99:aa:bb:cc:dd:ee"}
    # El segundo BSSID conserva el SSID del bloque.
    assert events[1].network.ssid == "OfficeNet"
    assert events[0].network.security == "wpa3"
    assert events[2].network.security == "wep"
    assert events[2].network.rssi == -79  # 30 % -> -100 + 21


def test_parser_ignora_lineas_de_encabezado():
    parser = WlanScanParser()
    assert parser.can_parse("Canal : 6")
    assert not parser.can_parse("Nombre de interfaz : Wi-Fi")
    assert parser.parse("Nombre de interfaz : Wi-Fi", received_at=NOW, source="wlan") is None


def test_parser_registrado_en_el_registry():
    parser = get_parser("wlan")
    assert isinstance(parser, WlanScanParser)
    assert parser.firmware_id == "wlan"


def test_fuente_entrega_lineas_y_status():
    import asyncio

    source = WlanSource(runner=lambda argv: NETSH_ES, interval=1.0, max_scans=1)
    lines: list[str] = []
    asyncio.run(source.start(lines.append))
    assert any(line.startswith("SSID 1") for line in lines)
    assert lines[-1].startswith("[wlan] fin de escaneo: 2 redes visibles")
    assert "baseline" in lines[-1] and "TTL" in lines[-1]
    status = source.status()
    assert status["state"] == "conectado"
    assert status["networks"] == 2
    assert status["display"].startswith("antena wifi del PC")
    assert status["tool"] in ("netsh", "iw", "nmcli")


def test_fuente_colector_llena_el_store():
    import asyncio

    source = WlanSource(runner=lambda argv: NETSH_ES, interval=1.0, max_scans=1)
    store = MemoryStore()
    collector = Collector(source, WlanScanParser(), store, source_type="wlan")
    asyncio.run(collector.run())
    networks = store.get_networks()
    assert len(networks) == 2
    bssids = {n.bssid for n in networks}
    assert "12:34:56:78:9a:bc" in bssids
    assert collector.stats()["events"] == 2
    assert collector.stats()["errors"] == 0


def test_fuente_sin_antena_no_derriba_la_pipeline():
    import asyncio

    def failing_runner(argv: list[str]) -> str:
        raise RuntimeError("netsh no esta disponible")

    source = WlanSource(
        runner=failing_runner, interval=1.0, max_retries=0, max_scans=1
    )
    collector = Collector(source, WlanScanParser(), MemoryStore(), source_type="wlan")
    asyncio.run(collector.run())
    assert source.status()["state"] == "sin_antena"


def test_fuente_admite_comando_scan():
    source = WlanSource(runner=lambda argv: NETSH_ES)
    assert source.supports_commands()
    source.send_line("scan")
    assert source._scan_requested.is_set()
