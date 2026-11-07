"""PDF del informe mediante chromium headless (T-F2-01, cierra D5).

No hay una segunda plantilla: se reutiliza el HTML autocontenido de
`report/html.py` (CSS embebido, sin CDN, sin JavaScript) y se imprime con el
navegador ya instalado en el sistema:

    chromium --headless=new --print-to-pdf=<salida> --no-pdf-header-footer

El binario se resuelve primero por la variable de entorno `M5W_CHROMIUM_PATH`
y, si no esta fijada, por las rutas habituales de Windows (Google Chrome;
Microsoft Edge como fallback documentado porque es Chromium y acepta las
mismas opciones). Si no aparece ninguno, se lanza `ChromiumNotFoundError` con
la solucion en el mensaje: no se intenta descargar nada ni se usa una
dependencia externa.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .context import ReportContext
from .html import render_html

ENV_VAR = "M5W_CHROMIUM_PATH"
TIMEOUT_SECONDS = 60


class ChromiumNotFoundError(RuntimeError):
    """No se ha encontrado un navegador Chromium/Edge para imprimir el informe."""


def _candidate_paths() -> list[str]:
    """Rutas donde suele estar el navegador en Windows (mas lo que haya en PATH)."""
    candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ]
    local_app_data = os.environ.get("LOCALAPPDATA", "")
    if local_app_data:
        candidates.append(
            os.path.join(local_app_data, "Google", "Chrome", "Application", "chrome.exe")
        )
    for name in ("chrome", "chromium", "chromium-browser", "google-chrome", "msedge"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    return candidates


def find_chromium() -> str | None:
    """Ruta del navegador para imprimir, o None si no hay ninguno."""
    explicit = os.environ.get(ENV_VAR, "").strip()
    if explicit:
        return explicit if Path(explicit).is_file() else None
    for candidate in _candidate_paths():
        if Path(candidate).is_file():
            return candidate
    return None


def resolve_chromium() -> str:
    """Binario a usar; error claro si no existe ninguno.

    Si `M5W_CHROMIUM_PATH` esta fijada pero apunta a un fichero inexistente, el
    mensaje lo dice expresamente: es un error de configuracion, no la ausencia
    de navegador.
    """
    explicit = os.environ.get(ENV_VAR, "").strip()
    if explicit and not Path(explicit).is_file():
        raise ChromiumNotFoundError(
            f"{ENV_VAR} esta fijada a una ruta que no existe: {explicit}. "
            "Corregila o quitala para usar la deteccion automatica."
        )
    binary = find_chromium()
    if binary is None:
        raise ChromiumNotFoundError(
            "no se encontro chromium: instala Google Chrome (o Microsoft Edge) "
            f"o fija la ruta del navegador en {ENV_VAR}"
        )
    return binary


def render_pdf(html_text: str, output: Path | str, chromium: str | None = None) -> Path:
    """Imprimir el HTML autocontenido a PDF con chromium headless.

    El HTML se escribe a un fichero temporal, se pasa al navegador como URL
    `file://` y se valida que la salida empiece por `%PDF`. El temporal se
    borra siempre.
    """
    binary = chromium or resolve_chromium()
    # Chromium resuelve las rutas relativas respecto a su propio directorio de
    # trabajo, no al del comando: se pasa siempre la ruta absoluta.
    destination = Path(output).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_dir = tempfile.mkdtemp(prefix="m5w-pdf-")
    try:
        source = Path(temp_dir) / "informe.html"
        source.write_text(html_text, encoding="utf-8")
        command = [
            binary,
            "--headless=new",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--print-to-pdf={destination}",
            source.as_uri(),
        ]
        try:
            completed = subprocess.run(
                command, capture_output=True, timeout=TIMEOUT_SECONDS, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"chromium no genero el PDF en {TIMEOUT_SECONDS} s ({binary})"
            ) from exc
        if not destination.is_file() or destination.read_bytes()[:4] != b"%PDF":
            detail = (completed.stderr or b"").decode("utf-8", "replace").strip()
            raise RuntimeError(
                f"chromium no genero un PDF valido ({binary}): "
                f"{detail or 'codigo de salida ' + str(completed.returncode)}"
            )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
    return destination


def render_pdf_from_context(ctx: ReportContext, output: Path | str) -> Path:
    """PDF desde el contexto del informe, usando la misma plantilla HTML."""
    return render_pdf(render_html(ctx), output)
