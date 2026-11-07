"""Fuente `wlan` en Linux: iw (`iw dev <iface> scan`) y nmcli (`nmcli -o dev wifi list`).

No se ejecutan comandos reales: el `runner` se inyecta con la salida tal y como
la entregan las herramientas. Los fixtures estan copiados del formato que
producen `iw` 5.x y `nmcli` 1.x (lineas de senal en dBm, "Encryption key: on",
tabla de nmcli con MODE/CHAN/FREQ/RATE/SIGNAL/SECURITY).
"""

from __future__ import annotations

from datetime import UTC, datetime

from m5wireless.parser.wlan_scan import WlanScanParser
from m5wireless.source.wlan_source import WlanSource, detect_scan_tool

NOW = datetime(2026, 11, 7, 10, 0, 0, tzinfo=UTC)

IW_SCAN = """BSS 0001
Cell 1:
	Address: 12:34:56:78:9a:bc
	SSID: "Vecino-Fibra"
	Quality: 60
	signal: -62 dBm
	Chan: 36
	Encryption key: on
	IE: WPS Version: 1.0
	IE: WPS: UUID: 1234567890abcdef

Cell 2:
	Address: aa:bb:cc:dd:ee:ff
	SSID: <unknown>
	Quality: 40
	signal: -84 dBm
	Chan: 6
	Encryption key: off
"""

IW_NO_RESULTS = "No visible AP in scan results.\n"

NMCLI_LIST = """IN-USE  BSSID              SSID           MODE   CHAN  FREQ      RATE  SIGNAL  SECURITY
        12:34:56:78:9a:bc  "Vecino-Fibra"  IB     36    5180 MHz  600M  88      WPA2
X       aa:bb:cc:dd:ee:ff   Café Casa       IB     1     2412 MHz  54M   52      Open
        11:22:33:44:55:66  Lab-IOT         IB     44    5220 MHz  240M  71
"""


def _networks_from(text: str) -> list:
    parser = WlanScanParser()
    networks = []
    for line in text.splitlines():
        event = parser.parse(line, received_at=NOW, source="wlan")
        if event is not None:
            networks.append(event.network)
    closing = parser.parse("[wlan] fin de escaneo", received_at=NOW, source="wlan")
    if closing is not None:
        networks.append(closing.network)
    return networks


def test_iw_scan_yields_networks_with_channel_and_dbm() -> None:
    networks = _networks_from(IW_SCAN)
    assert len(networks) == 2
    first = networks[0]
    assert first.bssid == "12:34:56:78:9a:bc"
    assert first.ssid == "Vecino-Fibra"
    assert first.channel == 36
    assert first.rssi == -62
    assert first.wps is True
    # iw no dice el protocolo: no se inventa (no es open, no es wpa2).
    assert first.security is None
    second = networks[1]
    assert second.bssid == "aa:bb:cc:dd:ee:ff"
    assert second.ssid is None  # SSID oculto: <unknown> no se convierte en nombre
    assert second.rssi == -84
    assert second.security == "open"
    assert second.wps is False


def test_iw_sin_resultos_no_emite_redes() -> None:
    assert _networks_from(IW_NO_RESULTS) == []


def test_nmcli_tabla_emite_una_red_por_linea() -> None:
    networks = _networks_from(NMCLI_LIST)
    assert len(networks) == 3
    bssids = {n.bssid for n in networks}
    assert bssids == {"12:34:56:78:9a:bc", "aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"}
    cafe = next(n for n in networks if n.bssid == "aa:bb:cc:dd:ee:ff")
    assert cafe.ssid == "Café Casa"
    assert cafe.channel == 1
    assert cafe.security == "open"
    # 88 % de nmcli equivale a -38 dBm con la aproximacion documentada.
    assert networks[0].rssi == -38
    assert networks[0].security == "wpa2"
    assert networks[2].security is None  # SECURITY vacio: no se infiere


def test_argv_por_herramienta() -> None:
    assert WlanSource(tool="netsh")._argv() == ["netsh", "wlan", "show", "networks", "mode=bssid"]
    assert WlanSource(tool="iw")._argv() == ["iw", "scan"]
    assert WlanSource(tool="iw", interface="wlan0")._argv() == ["iw", "dev", "wlan0", "scan"]
    assert WlanSource(tool="nmcli")._argv() == ["nmcli", "-o", "dev", "wifi", "list"]
    try:
        WlanSource(tool="wifi-duck")
    except ValueError as exc:
        assert "desconocida" in str(exc)
    else:
        raise AssertionError("una herramienta invalida no deberia aceptarse")


def test_detect_scan_tool_en_windows_es_netsh(monkeypatch) -> None:
    monkeypatch.setattr("sys.platform", "win32")
    assert detect_scan_tool() == "netsh"


def test_detect_scan_tool_en_linux_prefiere_iw(monkeypatch) -> None:
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/iw" if name == "iw" else None)
    assert detect_scan_tool() == "iw"


def test_detect_scan_tool_usa_nmcli_si_no_hay_iw(monkeypatch) -> None:
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmcli" if name == "nmcli" else None)
    assert detect_scan_tool() == "nmcli"


def test_iw_sin_permiso_reintenta_a_nmcli(monkeypatch) -> None:
    """`iw scan` exige root: si falla, la fuente cae a nmcli sin romper el escaneo."""
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/nmcli" if name == "nmcli" else None)
    calls: list[list[str]] = []

    def runner(argv: list[str]) -> str:
        calls.append(argv)
        if argv[0] == "iw":
            raise RuntimeError(
                "iw fallo (1): command failed: No permission to issue detected command"
            )
        return NMCLI_LIST

    source = WlanSource(tool="iw", runner=runner)
    output = source.scan_text()
    assert "Vecino-Fibra" in output
    assert source.status()["tool"] == "nmcli"
    assert calls == [["iw", "scan"], ["nmcli", "-o", "dev", "wifi", "list"]]


def test_status_reporta_la_herramienta_usada() -> None:
    source = WlanSource(tool="nmcli", runner=lambda argv: NMCLI_LIST)
    status = source.status()
    assert status["tool"] == "nmcli"
    assert "nmcli" in status["display"]
