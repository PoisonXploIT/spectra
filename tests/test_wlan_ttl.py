"""G3.2: la fluctuacion de escaneos de netsh no elimina redes (TTL M5W_WLAN_TTL_SEC).

Simula tres escaneos con variabilidad de BSSID:

1. escaneo 1: 2 BSSID (aa:bb:cc:dd:ee:01 y aa:bb:cc:dd:ee:02)
2. escaneo 2: 1 BSSID (solo el 01) -> con el TTL defecto (300 s) AMBAS siguen
   presentes y activas; ninguna se borra
3. escaneo 3: 0 BSSID -> la red que no reaparece dentro del TTL queda marcada
   como 'old' (stale), pero sigue en el store y en su historico

El reloj se inyecta (`clock`) para que la prueba sea determinista.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from m5wireless.parser.wlan_scan import WlanScanParser
from m5wireless.source.wlan_source import WlanSource
from m5wireless.store.base import DEFAULT_WLAN_TTL_SEC, resolve_wlan_ttl_sec
from m5wireless.store.memory_store import MemoryStore
from m5wireless.store.sqlite_store import SQLiteStore
from m5wireless.worker.collector import Collector

T0 = datetime(2026, 11, 6, 12, 0, 0, tzinfo=UTC)

SCAN_2 = """Nombre de interfaz : Wi-Fi
Actualmente hay 2 redes visibles.

SSID 1 : Oficina
    Tipo de red             : Infraestructura
    Autenticación           : WPA2-Personal
    Cifrado                 : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Señal             : 80%
         Banda               : 5 GHz
         Canal            : 36

SSID 2 : Vecino
    Tipo de red             : Infraestructura
    Autenticación           : Open
    Cifrado                 : Ninguno
    BSSID 1                 : aa:bb:cc:dd:ee:02
         Señal             : 45%
         Banda               : 2.4 GHz
         Canal            : 6
"""

SCAN_1 = """Nombre de interfaz : Wi-Fi
Actualmente hay 1 redes visibles.

SSID 1 : Oficina
    Tipo de red             : Infraestructura
    Autenticación           : WPA2-Personal
    Cifrado                 : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Señal             : 78%
         Banda               : 5 GHz
         Canal            : 36
"""

SCAN_0 = """Nombre de interfaz : Wi-Fi
Actualmente hay 0 redes visibles.
"""

BSSID_A = "aa:bb:cc:dd:ee:01"
BSSID_B = "aa:bb:cc:dd:ee:02"


def _run_scan(
    store: MemoryStore | SQLiteStore, output: str, when: datetime, *, ttl_sec: int | None = None
) -> WlanSource:
    """Un escaneo puntual (max_scans=1) con el reloj fijado en `when`."""
    source = WlanSource(
        runner=lambda argv: output,
        interval=1.0,
        max_scans=1,
        ttl_sec=ttl_sec,
        clock=lambda: when,
    )
    collector = Collector(source, WlanScanParser(), store, source_type="wlan", clock=lambda: when)
    asyncio.run(collector.run())
    return source


def test_escaneo_corto_no_borra_redes_y_marca_la_antigua():
    """Escenario del criterio: 2 BSSID, luego 1, luego 0 con TTL defecto."""
    store = MemoryStore()
    assert store.ttl_sec() == DEFAULT_WLAN_TTL_SEC

    # Escaneo 1: dos redes.
    run = _run_scan(store, SCAN_2, T0)
    assert run.status()["networks"] == 2
    assert len(store.get_networks()) == 2

    # Escaneo 2: solo una red sigue visible; la otra NO se borra.
    _run_scan(store, SCAN_1, T0 + timedelta(seconds=120))
    networks = store.get_networks()
    assert len(networks) == 2, "un escaneo corto no puede eliminar una red"
    assert {n.bssid for n in networks} == {BSSID_A, BSSID_B}
    active = store.get_active_networks(reference=T0 + timedelta(seconds=120))
    assert {n.bssid for n in active} == {BSSID_A, BSSID_B}, "ambas dentro del TTL de 300 s"
    assert store.get_stale_networks(reference=T0 + timedelta(seconds=120)) == []

    # Escaneo 3: 0 redes. B se quedo sin aparecer mas de 300 s -> 'old'.
    _run_scan(store, SCAN_0, T0 + timedelta(seconds=400))
    assert len(store.get_networks()) == 2, "la red antigua sigue en el store"
    stale = store.get_stale_networks(reference=T0 + timedelta(seconds=400))
    assert {n.bssid for n in stale} == {BSSID_B}
    active = store.get_active_networks(reference=T0 + timedelta(seconds=400))
    assert {n.bssid for n in active} == {BSSID_A}
    assert store.is_stale(store.get_network(BSSID_B), reference=T0 + timedelta(seconds=400))
    assert not store.is_stale(store.get_network(BSSID_A), reference=T0 + timedelta(seconds=400))


def test_red_reaparecida_dentro_del_ttl_vuelve_a_estar_activa():
    """Una red 'old' que reaparece dentro del TTL deja de estar marcada como antigua."""
    store = MemoryStore(ttl_sec=100)
    _run_scan(store, SCAN_2, T0)
    _run_scan(store, SCAN_0, T0 + timedelta(seconds=200))
    assert {n.bssid for n in store.get_stale_networks(reference=T0 + timedelta(seconds=200))} == {
        BSSID_A,
        BSSID_B,
    }
    # B vuelve a verse: deja de ser antigua.
    _run_scan(store, SCAN_1.replace(BSSID_A, BSSID_B), T0 + timedelta(seconds=250))
    network = store.get_network(BSSID_B)
    assert network is not None
    assert network.last_seen == T0 + timedelta(seconds=250)
    assert not store.is_stale(network, reference=T0 + timedelta(seconds=250))
    assert store.get_network(BSSID_A) is not None, "la red vieja no se borra, solo envejece"


def test_baseline_de_la_fuente_mantiene_los_bssid_vistos():
    """La fuente acumula el baseline y distingue 'visible' de 'desaparecida'."""
    outputs = [SCAN_2, SCAN_1, SCAN_0]
    times = [T0, T0 + timedelta(seconds=120), T0 + timedelta(seconds=400)]
    state = {"i": 0}

    def runner(argv: list[str]) -> str:
        output = outputs[min(state["i"], len(outputs) - 1)]
        state["i"] += 1
        return output

    def clock() -> datetime:
        # Tras el escaneo N (i == N), el instante de ese escaneo es times[N-1].
        return times[max(min(state["i"] - 1, len(times) - 1), 0)]

    source = WlanSource(
        runner=runner,
        interval=1.0,
        max_scans=3,
        clock=clock,
    )
    lines: list[str] = []
    asyncio.run(source.start(lines.append))

    assert sorted(source.baseline_bssids()) == [BSSID_A, BSSID_B]
    status = source.status()
    assert status["ttl_sec"] == DEFAULT_WLAN_TTL_SEC
    assert status["baseline_total"] == 2
    # Al cerrar el tercer escaneo, B ya esta fuera del TTL.
    assert status["baseline_active"] == 1
    assert status["baseline_old"] == 1
    assert source.visible_bssids() == [BSSID_A]
    closing = [line for line in lines if line.startswith("[wlan] fin de escaneo")]
    assert len(closing) == 3
    assert "TTL 300s" in closing[-1]


def test_ttl_configurable_por_variable_de_entorno(monkeypatch):
    monkeypatch.setenv("M5W_WLAN_TTL_SEC", "60")
    assert resolve_wlan_ttl_sec() == 60
    assert MemoryStore().ttl_sec() == 60
    assert resolve_wlan_ttl_sec(120) == 120, "el valor explicito gana a la variable"

    monkeypatch.setenv("M5W_WLAN_TTL_SEC", "no-es-un-numero")
    assert MemoryStore().ttl_sec() == DEFAULT_WLAN_TTL_SEC
    monkeypatch.delenv("M5W_WLAN_TTL_SEC")
    assert MemoryStore(ttl_sec=0).ttl_sec() == DEFAULT_WLAN_TTL_SEC


def test_sqlite_store_respeta_el_ttl_sin_borrar_redes(tmp_path):
    store = SQLiteStore(tmp_path / "wlan-ttl.db", ttl_sec=300)
    _run_scan(store, SCAN_2, T0)
    _run_scan(store, SCAN_1, T0 + timedelta(seconds=120))
    _run_scan(store, SCAN_0, T0 + timedelta(seconds=400))
    assert len(store.get_networks()) == 2
    assert {n.bssid for n in store.get_stale_networks(reference=T0 + timedelta(seconds=400))} == {
        BSSID_B
    }
    assert {n.bssid for n in store.get_active_networks(reference=T0 + timedelta(seconds=400))} == {
        BSSID_A
    }
    # El historico conserva las tres apariciones de la red 'old'.
    history = store.get_network_history(BSSID_B)
    assert len(history) == 1, "B solo se vio en el primer escaneo"
    store.close()
