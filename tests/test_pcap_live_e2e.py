r"""H3.2 (2026-11-06): e2e de la fuente `pcap-live` con captura real o bloqueo documentado.

Regla dura del repo: **no se inventa una captura real**. Por eso el e2e va en dos carriles:

1. `test_e2e_real_capture_short_if_monitor_capable`: intenta una captura real de
   unos segundos si hay scapy, npcap y una interfaz util. Si la interfaz no
   entrega frames 802.11 (no admite modo monitor), el test se SITA imprimiendo la
   evidencia medida; no fabrica redes ni simula una captura.
2. Tests condicionales/documentales: la cadena completa (fuente -> colector ->
   store -> hallazgos -> informe) se verifica con frames 802.11 construidos en el
   propio test, declarados como sinteticos, y se comprueba que el bloqueo de
   hardware esta documentado en `docs/pcap-live.md` y en `SEGUIMIENTO.md`.

Activar la captura real a mano (adaptador USB en modo monitor):

    set M5W_PCAP_E2E_INTERFACE=\\Device\NPF_{GUID}
    m5wireless pcap-interfaces
    pytest -q tests/test_pcap_live_e2e.py -k real_capture
"""

from __future__ import annotations

import asyncio
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from m5wireless.findings.engine import evaluate_session, session_context
from m5wireless.parser.pcap import PcapParser
from m5wireless.parser.registry import get_parser
from m5wireless.report import build_context, write_report
from m5wireless.session import close_session, create_session, session_dir
from m5wireless.source.pcap_live_source import (
    PcapLiveError,
    PcapLiveSource,
    availability,
    explain_requirements,
    list_interfaces,
)
from m5wireless.store.sqlite_store import SQLiteStore
from m5wireless.worker.collector import Collector

NOW = datetime(2026, 11, 6, 12, 0, 0, tzinfo=UTC)
REPO_ROOT = Path(__file__).resolve().parent.parent

# Presupuesto de la captura real: unos segundos, no un wardriving completo.
REAL_CAPTURE_SECONDS = 3.0
REAL_CAPTURE_MAX_FRAMES = 120
MAX_INTERFACES_PROBADAS = 3


def _mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def _mgmt_frame(subtype: int, body: bytes, ta: str) -> bytes:
    """Frame 802.11 de gestion construido a mano (sintetico, no una captura real)."""
    broadcast = b"\xff\xff\xff\xff\xff\xff"
    target = _mac(ta)
    control = ((subtype << 4) & 0xFF).to_bytes(2, "little")
    return control + b"\x00\x00" + broadcast + target + target + body


def _ie(ie_id: int, data: bytes) -> bytes:
    return bytes([ie_id, len(data)]) + data


def _beacon(ssid: str | None, channel: int, bssid: str, *, open_network: bool = False) -> bytes:
    capabilities = 0x0001 if open_network else 0x0010
    body = capabilities.to_bytes(2, "little") + (100).to_bytes(2, "little")
    body += _ie(0, ssid.encode("utf-8") if ssid else b"")
    body += _ie(3, bytes([channel]))
    if not open_network:
        body += _ie(48, b"\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00")
    return _mgmt_frame(8, body, bssid)


class SyntheticPacket:
    """Paquete inyectado en la fuente: bytes + .time. No es una captura real."""

    def __init__(self, raw: bytes, time: float = 1762416000.0) -> None:
        self._raw = raw
        self.time = time

    def __bytes__(self) -> bytes:
        return self._raw


def _drive_source(source: PcapLiveSource) -> list[str]:
    """Arrancar la fuente hasta que cierre (el propio bucle de captura para solo)."""

    async def _run() -> list[str]:
        lines: list[str] = []
        await source.start(lines.append)
        return lines

    return asyncio.run(_run())


def _candidate_interfaces() -> list[str]:
    """Interfaces a probar: la explicita del entorno o las que enumera Scapy.

    El filtro del loopback evita abrir el sniff contra si mismo (npcap loopback).
    """
    explicit = os.environ.get("M5W_PCAP_E2E_INTERFACE") or os.environ.get("M5W_PCAP_INTERFACE")
    if explicit:
        return [explicit]
    try:
        names = list_interfaces()
    except PcapLiveError:
        return []
    usable = [
        str(name)
        for name in names
        if "loopback" not in str(name).lower() and "Null" not in str(name)
    ]
    return usable[:MAX_INTERFACES_PROBADAS]


def _run_chain(source: PcapLiveSource, root: Path) -> dict[str, Any]:
    """Fuente -> colector -> SQLite -> sesion -> hallazgos -> informe.

    Es la cadena e2e real de la app: si hay redes, aparecen en el store y en el
    informe; si no las hay, el informe sale vacio (no se inventan hallazgos).
    """
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / "cadena-e2e.db"
    store = SQLiteStore(str(db_path))
    try:
        collector = Collector(source, get_parser("pcap_live"), store, source_type="pcap-live")
        asyncio.run(collector.run())
        session = create_session(
            store,
            "E2E pcap-live",
            root=str(root),
            source="pcap-live",
            version_app="test",
        )
        evaluate_session(store, session_context(store, session.id, root=str(root)))
        close_session(store, session.id, root=str(root))
        findings = store.list_findings(session_id=session.id)
        written = write_report(
            session_dir(str(root), session.id),
            build_context(store, session.id),
            ("md",),
        )
        report = Path(written[0]).read_text(encoding="utf-8")
        networks = store.get_networks()
    finally:
        store.close()
    return {
        "networks": networks,
        "findings": findings,
        "report": report,
        "report_path": written[0],
    }


# --------------------------------------------------------------------------
# Carril 1: captura REAL, condicional al hardware. Nunca se inventa.
# --------------------------------------------------------------------------
def test_e2e_real_capture_short_if_monitor_capable(tmp_path: Path) -> None:
    """Capturar unos segundos, parar y validar al menos una red si hay monitor.

    Sin scapy, sin npcap, sin permisos o sin interfaz en modo monitor el test se
    SITA con la evidencia, y la suite sigue verde en maquinas sin hardware.
    """
    pytest.importorskip("scapy.all", reason="scapy no instalado: pcap-live no puede capturar")
    status = availability()
    if not status["ok"]:
        pytest.skip(f"pcap-live no disponible: {status.get('motivo')}")

    candidates = _candidate_interfaces()
    if not candidates:
        pytest.skip("pcap-live: no hay interfaces utilizables (m5wireless pcap-interfaces)")

    evidence: list[str] = []
    for interface in candidates:
        artifact = tmp_path / "captura-real-e2e.pcap"
        source = PcapLiveSource(
            interface=interface,
            batch_timeout=2.0,
            max_seconds=REAL_CAPTURE_SECONDS,
            max_frames=REAL_CAPTURE_MAX_FRAMES,
            pcap_artifact=artifact,
        )
        try:
            lines = _drive_source(source)
        except PcapLiveError as exc:
            evidence.append(f"{interface}: no se pudo abrir ({exc})")
            continue
        stats = source.status()
        if stats["management_frames"] == 0:
            evidence.append(
                f"{interface}: {stats['frames']} paquetes, "
                f"{stats['non_dot11_frames']} no-80211, 0 frames de gestion "
                "(adaptador sin modo monitor)"
            )
            continue

        # Hardware util: la captura es real, no simulada.
        assert stats["networks"] >= 1, "la captura real no dio ninguna red"
        result = _run_chain(source, tmp_path / "sesion-real")
        assert len(result["networks"]) >= 1
        assert "[pcap-live]" in "\n".join(lines)
        assert artifact.exists()
        # El pcap acumulado se relee tal cual con el parser de ficheros.
        parsed = PcapParser().parse(artifact.read_bytes(), source="pcap-live")
        assert parsed, "el pcap real acumulado no se puede volver a leer"
        return

    pytest.skip(
        "sin interfaz en modo monitor: no se puede validar una captura real. "
        "Evidencia medida "
        f"{datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}: " + "; ".join(evidence)
    )


# --------------------------------------------------------------------------
# Carril 2: cadena e2e con frames sinteticos (se declaran como tales).
# --------------------------------------------------------------------------
def test_e2e_chain_with_injected_frames_end_to_end(tmp_path: Path) -> None:
    """Fuente -> store -> hallazgos -> informe con frames construidos en el test.

    Los frames son sinteticos y los SSID/BSSID son inventados a proposito: se
    comprueba el codigo de la cadena, no el aire (bloqueo de hardware H2.2/H2.3).
    """
    packets = [
        SyntheticPacket(_beacon("E2E-Abierta", 1, "aa:bb:cc:dd:ee:01", open_network=True)),
        SyntheticPacket(_beacon("E2E-WPA2", 6, "aa:bb:cc:dd:ee:02")),
        SyntheticPacket(_beacon(None, 11, "aa:bb:cc:dd:ee:03")),
    ]
    source = PcapLiveSource(
        interface="adaptador-inyectado",
        sniffer=lambda *args: packets,
        max_frames=len(packets),
        pcap_artifact=tmp_path / "sintetica.pcap",
        clock=lambda: NOW,
    )
    lines = _drive_source(source)
    stats = source.status()
    assert stats["beacons"] == 3
    assert stats["networks"] == 3
    assert lines[-1].startswith("[pcap-live] fin de captura")

    result = _run_chain(source, tmp_path / "sesion-sintetica")
    assert len(result["networks"]) >= 1
    assert any(f.rule_id == "WIFI-OPEN" for f in result["findings"])
    assert "WIFI-OPEN" in result["report"]
    # El pcap generado es un pcap valido linktype 105, vuelve a ser parseable.
    parsed = PcapParser().parse(source.pcap_bytes(), source="pcap-live")
    assert len(parsed) == 3


def test_e2e_no_capture_means_no_invented_networks(tmp_path: Path) -> None:
    """Si la interfaz entrega Ethernet, la cadena cierra con cero redes.

    Es el caso real de esta maquina (Realtek 8852CE sin monitor, medido
    2026-11-06): la fuente avisa en lugar de fabricar redes.
    """
    scapy = pytest.importorskip("scapy.all", reason="scapy no instalado")
    packets = [scapy.Ether(dst="aa:bb:cc:dd:ee:ff") for _ in range(5)]
    source = PcapLiveSource(
        interface="Wi-Fi-sin-monitor",
        sniffer=lambda *args: packets,
        max_frames=5,
        pcap_artifact=tmp_path / "sin-monitor.pcap",
        clock=lambda: NOW,
    )
    lines = _drive_source(source)
    stats = source.status()
    assert stats["frames"] == 5
    assert stats["management_frames"] == 0
    assert stats["non_dot11_frames"] == 5
    assert "no esta en modo monitor" in "\n".join(lines)

    result = _run_chain(source, tmp_path / "sesion-vacia")
    assert result["networks"] == []
    assert result["findings"] == []


# --------------------------------------------------------------------------
# Carril 3: documental. El bloqueo de hardware debe estar escrito y ser real.
# --------------------------------------------------------------------------
def test_e2e_monitor_block_is_documented() -> None:
    """`docs/pcap-live.md` y `SEGUIMIENTO.md` deben dejar constancia del bloqueo."""
    docs = (REPO_ROOT / "docs" / "pcap-live.md").read_text(encoding="utf-8")
    seguimiento = (REPO_ROOT / "SEGUIMIENTO.md").read_text(encoding="utf-8")
    assert "Modo monitor" in docs
    assert "BLOQUEADO" in docs
    assert "modo monitor" in docs.lower()
    assert re.search(r"H3\.2", seguimiento), "H3.2 no esta registrada en SEGUIMIENTO.md"
    assert re.search(r"pcap-live", docs)


def test_e2e_usb_card_chip_and_driver_are_documented() -> None:
    """La VIA USB2.0 WLAN (040d:3801) debe tener chip, driver y ruta de captura escritos.

    La tarjeta esta pinchada sin driver; la documentacion no puede prometer una captura
    que no se ha hecho, pero si decir que chip es y que driver la soporta.
    """
    docs = (REPO_ROOT / "docs" / "pcap-live.md").read_text(encoding="utf-8")
    assert "040D" in docs or "040d" in docs, "no se cita el vendor/product de la tarjeta"
    assert "AR9271" in docs, "no esta identificado el chip (Atheros AR9271)"
    assert "ath9k_htc" in docs, "no se nombra el driver Linux que soporta el chip"
    assert "pnputil" in docs, "no esta escrito el comando de instalacion en Windows"
    assert "usbipd" in docs, "no esta escrita la via Linux (WSL2 + usbipd)"
    assert "QCM1031" in docs, "no se documenta el firmware que exige ath9k_htc"


def test_e2e_requirements_contract_without_hardware() -> None:
    """Sin hardware la fuente explica que falta en lugar de prometer capturas."""
    status = availability()
    text = explain_requirements(status)
    assert "pcap-live" in text
    assert "modo monitor" in text or "pcap-interfaces" in text
    if not status["ok"]:
        assert "no disponible" in text
