"""Tests de borde del PDF del informe (G5.2, refuerzo de cobertura de report/pdf.py).

Imprimir exige un navegador real. Para no depender de uno, estos tests
sustituyen el binario y `subprocess.run` por stubs: cubren la deteccion
automatica, la variable mal fijada, el timeout, la salida que no es un PDF y el
camino feliz desde el contexto del informe. Ningun test ejecuta un navegador.
"""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from m5wireless.models import Active, Finding, Session
from m5wireless.report import build_context
from m5wireless.report import pdf as pdf_module
from m5wireless.report.pdf import (
    ENV_VAR,
    ChromiumNotFoundError,
    find_chromium,
    render_pdf,
    render_pdf_from_context,
    resolve_chromium,
)
from m5wireless.store import MemoryStore

NOW = datetime(2026, 11, 6, 10, 0, 0, tzinfo=UTC)


def _stub_chromium(tmp_path: Path) -> Path:
    """Un "navegador" de prueba: un fichero existente que nunca se ejecuta."""
    binary = tmp_path / "chrome-stub.exe"
    binary.write_text("stub", encoding="utf-8")
    return binary


def _destination_from_command(command: list[str]) -> Path:
    for token in command:
        if token.startswith("--print-to-pdf="):
            return Path(token.split("=", 1)[1])
    raise AssertionError("el comando no lleva --print-to-pdf")


def test_find_chromium_adds_the_path_lookup_result(tmp_path: Path, monkeypatch) -> None:
    """La deteccion automatica incluye lo que encuentra `shutil.which` (linea 52)."""
    binary = _stub_chromium(tmp_path)
    monkeypatch.setenv(ENV_VAR, "")
    monkeypatch.setattr(
        pdf_module.shutil, "which", lambda name: str(binary) if name == "chromium" else None
    )
    # La busqueda en PATH se anade a la lista de candidatos; el elegido puede ser
    # el Chrome del sistema, lo que se comprueba es que la ruta existe.
    assert str(binary) in pdf_module._candidate_paths()
    assert Path(find_chromium()).is_file()


def test_explicit_path_missing_is_an_instructive_error(monkeypatch, tmp_path: Path) -> None:
    """`M5W_CHROMIUM_PATH` mal fijada: None en la busqueda y error claro (60, 52-56)."""
    monkeypatch.setenv(ENV_VAR, str(tmp_path / "chrome-que-no-existe.exe"))
    assert find_chromium() is None
    with pytest.raises(ChromiumNotFoundError, match="ruta que no existe"):
        resolve_chromium()


def test_render_pdf_reports_a_timeout(tmp_path: Path, monkeypatch) -> None:
    """Si chromium no responde en el tiempo, el error dice que no genero el PDF."""
    binary = _stub_chromium(tmp_path)

    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 60))

    monkeypatch.setattr(pdf_module.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="no genero el PDF"):
        render_pdf(
            "<html><body>informe</body></html>",
            tmp_path / "informe.pdf",
            chromium=str(binary),
        )


def test_render_pdf_rejects_output_that_is_not_a_pdf(tmp_path: Path, monkeypatch) -> None:
    """Un binario que escribe otra cosa no colorea el flujo: se informa del fallo."""
    binary = _stub_chromium(tmp_path)

    class FakeCompleted:
        returncode = 0
        stderr = b"chromium ha fallado"
        stdout = b""

    def fake_run(command, **kwargs):
        destination = _destination_from_command(command)
        destination.write_bytes(b"<html>esto no es un PDF</html>")
        return FakeCompleted()

    monkeypatch.setattr(pdf_module.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="no genero un PDF valido"):
        render_pdf("<html>informe</html>", tmp_path / "informe.pdf", chromium=str(binary))


def test_render_pdf_from_context_writes_a_pdf(tmp_path: Path, monkeypatch) -> None:
    """Camino feliz: `render_pdf_from_context` usando la plantilla HTML del informe."""
    binary = _stub_chromium(tmp_path)

    class FakeCompleted:
        returncode = 0
        stderr = b""
        stdout = b""

    def fake_run(command, **kwargs):
        destination = _destination_from_command(command)
        destination.write_bytes(b"%PDF-1.5\nfake")
        return FakeCompleted()

    store = MemoryStore()
    session = Session(
        id="pdf-sesion",
        nombre="Sesion de PDF",
        cliente="Cliente",
        inicio=NOW,
        fin=NOW,
        estado="cerrada",
    )
    store.save_session(session)
    store.save_finding(
        Finding(
            id="f-pdf-1",
            session_id=session.id,
            rule_id="WIFI-OPEN",
            rule_version=1,
            severidad="alta",
            titulo="Red abierta",
            activo=Active(bssid="aa:bb:cc:dd:ee:01", ssid="Abierta"),
            evidencia={"security": "open"},
            recomendacion="Activar WPA2",
        )
    )
    ctx = build_context(store, session.id)
    monkeypatch.setattr(pdf_module, "find_chromium", lambda: str(binary))
    monkeypatch.setattr(pdf_module.subprocess, "run", fake_run)

    output = render_pdf_from_context(ctx, tmp_path / "informe.pdf")
    assert output.read_bytes()[:4] == b"%PDF"
