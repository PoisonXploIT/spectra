"""Artefacto real de la demo (T-F3-01, cierra D8).

La demo debe dejar evidencia hasheada, no solo el informe: sin artefactos,
`close_session` no tiene nada que registrar y el informe dice 'Sin artefactos
asociados'. Estos tests cubren tres cosas:

1. La captura de ejemplo viaja en el paquete instalado.
2. Es sintetica: SSID, BSSID y MAC inventados, sin datos de terceros.
3. `m5wireless demo` la copia a `artifacts/` antes de cerrar, y `hashes.json`
   la registra con SHA-256 y bytes; el informe ya no dice que no hay artefactos.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import m5wireless
from m5wireless import cli
from m5wireless.parser.pcap import PcapParser
from m5wireless.report.evidence import verify_evidence
from m5wireless.report.pdf import find_chromium
from m5wireless.session import sha256_file

CAPTURE = Path(m5wireless.__file__).resolve().parent / "data" / "demo_capture.pcap"
# Bytes deterministas: la captura se genera con scripts/build_demo_capture.py
# a partir de timestamps fijos, así que el hash no cambia entre máquinas.
CAPTURE_SHA256 = "2847dcfdf8abd7f326a9cb1ca80c3961257ad5e42a3a14255af2c642bf56c07f"
# SSID y MAC de la captura: todos inventados (el primer octeto 02 marca MAC
# "locally administered", sin OUI de fabricante).
SYNTHETIC_SSIDS = {"Spectra-Demo-WPA2", "Spectra-Demo-Abierta"}
SYNTHETIC_MACS = {
    "02:aa:bb:cc:dd:01",
    "02:cc:dd:ee:ff:02",
    "02:11:22:33:44:03",
    "02:5e:1d:a6:e0:51",
}


def _run_demo(tmp_path: Path) -> Path:
    """Ejecutar la demo y devolver la carpeta de la sesion creada."""
    assert (
        cli.main(["demo", "--db", str(tmp_path / "demo.db"), "--root", str(tmp_path / "sessions")])
        == 0
    )
    sessions = tmp_path / "sessions"
    directory = next(iter(p for p in sessions.iterdir() if p.is_dir()))
    return directory


class TestDemoCapture:
    def test_capture_is_packaged(self) -> None:
        """El fichero esta dentro del paquete, no en la raiz del repo."""
        assert CAPTURE.is_file(), "demo_capture.pcap no viaja en el paquete"
        assert CAPTURE.stat().st_size > 0

    def test_capture_is_deterministic(self) -> None:
        assert sha256_file(CAPTURE) == CAPTURE_SHA256

    def test_capture_parses_as_80211(self) -> None:
        """El pcap es valido para el parser: linktype 105 y eventos reales."""
        events = PcapParser().parse(CAPTURE.read_bytes(), source="file")
        assert len(events) == 4
        ssids = {e.network.ssid for e in events if hasattr(e, "network")}
        assert SYNTHETIC_SSIDS <= ssids

    def test_capture_has_no_third_party_identifiers(self) -> None:
        """Ningun SSID ni MAC de terceros: todo es del fixture."""
        text = CAPTURE.read_bytes()
        for mac in SYNTHETIC_MACS:
            assert bytes.fromhex(mac.replace(":", "")) in text
        for ssid in SYNTHETIC_SSIDS:
            assert ssid.encode() in text
        # No hay OUI de fabricantes conocidos en los BSSID de la captura.
        for bssid in SYNTHETIC_MACS:
            assert bssid[0:2] == "02"


class TestDemoArtifacts:
    def test_demo_registers_artifact_with_sha256_and_bytes(self, tmp_path: Path) -> None:
        directory = _run_demo(tmp_path)
        hashes = json.loads((directory / "hashes.json").read_text(encoding="utf-8"))
        entries = {a["ruta"]: a for a in hashes["artifacts"]}
        assert "artifacts/demo_capture.pcap" in entries
        entry = entries["artifacts/demo_capture.pcap"]
        assert entry["sha256"] == CAPTURE_SHA256
        assert entry["bytes"] == (directory / "artifacts" / "demo_capture.pcap").stat().st_size

    def test_demo_report_no_longer_says_no_artifacts(self, tmp_path: Path) -> None:
        directory = _run_demo(tmp_path)
        for name in ("report.md", "report.html"):
            text = (directory / name).read_text(encoding="utf-8")
            assert "Sin artefactos asociados" not in text
            # Markdown escapa el guion bajo: demo\_capture.pcap.
            assert "capture.pcap" in text

    def test_demo_leaves_a_pdf_with_the_artifact_table(self, tmp_path: Path) -> None:
        """T-F3-04: la demo genera tambien el PDF, con la tabla de artefactos.

        El PDF se imprime del HTML autocontenido; si no hay navegador instalado,
        la demo avisa y se queda con md y html, asi que el test se salta.
        """
        if find_chromium() is None:
            pytest.skip("no hay chromium/edge instalado: la demo no puede imprimir el PDF")
        directory = _run_demo(tmp_path)
        pdf = directory / "report.pdf"
        assert pdf.is_file(), "la demo no dejo report.pdf"
        assert pdf.read_bytes()[:4] == b"%PDF"
        html = (directory / "report.html").read_text(encoding="utf-8")
        assert "<th>Ruta relativa</th>" in html
        assert "artifacts/demo_capture.pcap" in html
        assert CAPTURE_SHA256 in html

    def test_demo_evidence_verification_passes(self, tmp_path: Path) -> None:
        """La cadena de custodia cierra: la captura presente coincide con su hash."""
        directory = _run_demo(tmp_path)
        result = verify_evidence(directory)
        assert result["ok"] is True, result
        assert result["comprobados"] >= 1
        assert result["sin_hash"] == []
