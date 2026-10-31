"""Regenerar apple-touch-icon.png (180x180) desde el emblema de la marca (T-F6-01, S1.1).

No se dibuja a mano ni se usa Pillow (no se anaden dependencias nuevas): se monta
un HTML temporal con el SVG de `m5wireless.brand.logo_html` sobre el fondo oscuro de
la marca y se captura con el navegador Chromium/Edge ya instalado en el sistema,
reutilizando la resolucion del binario de `m5wireless.report.pdf`
(`M5W_CHROMIUM_PATH` y rutas habituales de Windows):

    chromium --headless=new --screenshot=<png> --window-size=180,180 --hide-scrollbars

Uso:

    .venv\\Scripts\\python scripts\\build_icons.py
    .venv\\Scripts\\python scripts\\build_icons.py --size 180

Si no hay navegador, el script imprime un mensaje claro y NO toca el PNG existente.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from m5wireless.brand import brand_name, logo_html  # noqa: E402
from m5wireless.report.pdf import find_chromium  # noqa: E402

STATIC = REPO_ROOT / "src" / "m5wireless" / "web" / "static"
BACKGROUND = "#0a0e16"
TIMEOUT_SECONDS = 60


def _page_html(size: int) -> str:
    """HTML minimo autocontenido: fondo de marca, sin CSS externo, sin JavaScript."""
    return (
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">"
        f"<title>{brand_name()} icono</title>"
        f"<style>html,body{{margin:0;padding:0;background:{BACKGROUND};}}"
        f"body{{width:{size}px;height:{size}px;display:flex;align-items:center;"
        "justify-content:center}}</style></head>"
        f"<body>{logo_html(size)}</body></html>"
    )


def build_apple_touch_icon(size: int = 180) -> int:
    """Escribir apple-touch-icon.png capturando el emblema. Devuelve 0 o 1."""
    binary = find_chromium()
    if binary is None:
        print(
            "aviso: no se encontro Chromium/Edge (ni M5W_CHROMIUM_PATH). "
            "No se regenera apple-touch-icon.png: se deja el existente. "
            "Instala Google Chrome o Microsoft Edge y vuelve a lanzar este script.",
            file=sys.stderr,
        )
        return 1

    output = STATIC / "apple-touch-icon.png"
    with tempfile.TemporaryDirectory(prefix="spectra-icon-") as tmp:
        page = Path(tmp) / "icon.html"
        page.write_text(_page_html(size), encoding="utf-8")
        shot = Path(tmp) / "apple-touch-icon.png"
        cmd = [
            binary,
            "--headless=new",
            f"--screenshot={shot}",
            f"--window-size={size},{size}",
            "--hide-scrollbars",
            "--disable-gpu",
            f"file:///{page.as_posix()}",
        ]
        try:
            subprocess.run(cmd, check=True, timeout=TIMEOUT_SECONDS, capture_output=True)
        except (subprocess.SubprocessError, OSError) as exc:
            print(f"aviso: la captura con chromium fallo: {exc}", file=sys.stderr)
            return 1
        if not shot.is_file():
            print("aviso: chromium no escribio la captura; se deja el PNG existente", file=sys.stderr)
            return 1
        output.write_bytes(shot.read_bytes())

    print(f"escrito: {output} ({output.stat().st_size} bytes, {size}x{size})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Regenerar los iconos de la marca.")
    parser.add_argument("--size", type=int, default=180, help="Tamano del apple-touch-icon (defecto 180)")
    args = parser.parse_args()
    return build_apple_touch_icon(args.size)


if __name__ == "__main__":
    raise SystemExit(main())
