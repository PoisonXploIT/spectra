"""Marca visible del informe y de la interfaz (T-F2-02, renombrado T-F2-03).

Todo lo que identifica visualmente al informe y a la UI se cambia por
variables de entorno, sin tocar codigo:

- `M5W_BRAND_NAME`: nombre de la marca que aparece en la portada del informe y
  en la cabecera de la UI. Defecto: `Spectra`.
- `M5W_BRAND_TAGLINE`: frase de marca que se muestra bajo el nombre. Defecto:
  la tagline de Spectra.
- `M5W_BRAND_LOGO`: ruta a un fichero de imagen (png, jpg, jpeg, webp, gif o
  svg) o una data URI `data:image/...`. Si no se fija, o el fichero no existe,
  se usa el emblema SVG embebido (sobrio, sin dependencias externas).

El logo se incrusta como data URI: el informe HTML sigue autocontenido (sin
CDN ni recursos externos) y la UI carga la imagen desde la propia respuesta, lo
que cumple la CSP declarada en `web/security.py` (`img-src 'self' data:`).

Ningun valor se inventa: si la variable no esta fijada, se usa el defecto y la
portada lo refleja tal cual.
"""

from __future__ import annotations

import base64
import html
import os
from pathlib import Path

ENV_NAME = "M5W_BRAND_NAME"
ENV_LOGO = "M5W_BRAND_LOGO"
ENV_TAGLINE = "M5W_BRAND_TAGLINE"

# Marca visible (T-F2-03). `m5wireless` sigue siendo el identificador tecnico:
# modulo, comando de consola y schema de evidencia. No es la marca.
DEFAULT_BRAND_NAME = "Spectra"
DEFAULT_BRAND_TAGLINE = (
    "Spectra convierte una captura WiFi en un informe defendible con hallazgos, "
    "evidencia y cadena de custodia."
)

# Limite practico: un logo de portada no debe inflar el informe. Un SVG de
# varias decenas de KB cabe; un PNG de 500 KB ya es un aviso de configuracion.
MAX_LOGO_BYTES = 512_000

_MIME_BY_SUFFIX: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
}

# Emblema por defecto (T-F6-01, S1.1): prisma y abanico espectral. Un rayo entra
# por la cara izquierda del prisma (currentColor) y sale dispersado en tres haces
# de longitudes de onda distintas, con los colores fijos de la paleta Spectra
# (#58a6ff, #8b7cf5, #d07bf5). Sin fuentes, sin imágenes externas y sin JavaScript:
# se imprime tal cual en el PDF. El prisma y el rayo de entrada usan currentColor
# para adaptarse al texto circundante; los tres haces mantienen su color porque
# son la identidad del abanico espectral y, sobre los fondos oscuros de la UI y
# del informe, su contraste grafico es suficiente (trazo de 2 sobre #0a0e16).
# Si el emblema se usa sobre un fondo claro y el haz central pierde legibilidad,
# sustituir su stroke por currentColor.
_PRISM = "M7 7 14 14 7 21Z"
_BEAMS = (
    ("M14 14 24 9", "#58a6ff"),
    ("M14 14 26 14", "#8b7cf5"),
    ("M14 14 24 19", "#d07bf5"),
)
DEFAULT_LOGO_SVG = (
    '<svg class="brand-mark" width="{size}" height="{size}" viewBox="0 0 32 32" '
    'fill="none" aria-hidden="true">'
    '<path d="M3 14h4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>'
    f'<path d="{_PRISM}" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/>'
    + "".join(
        f'<path d="{d}" stroke="{c}" stroke-width="2" stroke-linecap="round"/>'
        for d, c in _BEAMS
    )
    + "</svg>"
)


def brand_name() -> str:
    """Nombre de la marca: `M5W_BRAND_NAME` o el defecto sobrio."""
    raw = os.environ.get(ENV_NAME, "").strip()
    return raw or DEFAULT_BRAND_NAME


def brand_tagline() -> str:
    """Frase de marca: `M5W_BRAND_TAGLINE` o la tagline de Spectra."""
    raw = os.environ.get(ENV_TAGLINE, "").strip()
    return raw or DEFAULT_BRAND_TAGLINE


def brand_logo_src() -> str | None:
    """Data URI del logo configurado, o None si no hay logo (se usa el emblema).

    Acepta una data URI ya formada o una ruta de fichero. Un fichero inexistente
    o de un tipo no admitido no rompe el informe: devuelve None y la portada
    cae al emblema por defecto.
    """
    raw = os.environ.get(ENV_LOGO, "").strip()
    if not raw:
        return None
    if raw.startswith("data:image/"):
        return raw
    path = Path(raw).expanduser()
    if not path.is_file():
        return None
    data = path.read_bytes()
    if not data or len(data) > MAX_LOGO_BYTES:
        return None
    mime = _MIME_BY_SUFFIX.get(path.suffix.lower())
    if mime is None:
        return None
    return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"


def logo_html(size: int = 44) -> str:
    """HTML del logo, ya escapado y listo para insertar en la portada o la UI.

    Con logo configurado: `<img>` con data URI. Sin logo: el emblema SVG
    embebido. En ambos casos el resultado es autocontenido.
    """
    src = brand_logo_src()
    name = html.escape(brand_name(), quote=True)
    if src is not None:
        return (
            f'<img class="brand-logo" src="{html.escape(src, quote=True)}" '
            f'alt="logo de {name}" width="{size}" height="{size}" />'
        )
    return DEFAULT_LOGO_SVG.format(size=size)


def brand_is_default() -> bool:
    """True si no se ha configurado ninguna marca (nombre y logo por defecto)."""
    return brand_name() == DEFAULT_BRAND_NAME and brand_logo_src() is None
