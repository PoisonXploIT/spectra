"""Graficos SVG inline del informe (T-F6-01, S3.1).

Python puro, sin dependencias externas (ni matplotlib ni plotly) y sin JavaScript:
el SVG se inserta tal cual en el HTML autocontenido del informe y chromium lo
imprime en el PDF sin ejecutar nada.

Reglas que cumplen todas las funciones:

- Deterministas: mismos datos, mismo SVG (no se usa `random`, `datetime` ni el
  reloj; el orden es fijo).
- Accesibles: `role="img"`, `aria-label` descriptivo y `<title>` dentro del SVG.
- Seguras: todo texto pasa por `html.escape`; no hay `<script>` ni recursos
  externos (no hay que tocar `img-src` ni `script-src` en la CSP del informe).
- Sin datos devuelven cadena vacia: el informe no dibuja graficos vacios.

`SEVERITY_COLORS` es el espejo exacto de las variables `--sev-*` de
`web/static/css/style.css` (bloque 4, S4.1): cambiar una sin cambiar la otra
rompe la coherencia de la paleta y lo detecta `tests/test_charts.py`.
"""

from __future__ import annotations

import html

from .context import SEVERITY_LABEL, ReportContext

# Espejo de --sev-critica, --sev-alta, --sev-media, --sev-baja y --sev-info.
SEVERITY_COLORS: dict[str, str] = {
    "critica": "#e5534b",
    "alta": "#d9822b",
    "media": "#d9a021",
    "baja": "#4c8dff",
    "info": "#8490a0",
}

SEVERITY_ORDER: tuple[str, ...] = ("critica", "alta", "media", "baja", "info")

# Dimensiones del lienzo: el informe se ve en A4 (ancho util ~170 mm) y en pantalla.
_WIDTH = 320
_HEIGHT = 130
_BAR_MAX_WIDTH = 240
_ROW_HEIGHT = 22
_LABEL_WIDTH = 70
_CHANNEL_WIDTH = 300
_CHANNEL_HEIGHT = 120


def _open_svg(aria_label: str, title: str, width: int, height: int) -> str:
    """Cabecera SVG comun: viewBox, role img, aria-label y title accesible."""
    return (
        f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'role="img" aria-label="{html.escape(aria_label, quote=True)}">'
        f"<title>{html.escape(title, quote=True)}</title>"
    )


def severity_bars(ctx: ReportContext) -> str:
    """Barras horizontales de hallazgos por severidad (orden fijo).

    Devuelve cadena vacia si no hay hallazgos. La longitud de cada barra es
    proporcional al conteo respecto al maximo; el numero se escribe siempre como
    texto, de modo que el grafico se entiende sin ver los colores.
    """
    grouped = ctx.by_severity()
    rows = [(sev, len(grouped[sev])) for sev in SEVERITY_ORDER if grouped[sev]]
    if not rows:
        return ""
    total = sum(count for _, count in rows)
    maximum = max(count for _, count in rows)
    height = len(rows) * _ROW_HEIGHT + 8
    parts = [
        _open_svg(
            f"Barras de hallazgos por severidad: {total} hallazgos en total",
            "Hallazgos por severidad",
            _WIDTH,
            height,
        )
    ]
    for index, (severity, count) in enumerate(rows):
        y = 6 + index * _ROW_HEIGHT
        bar_width = max(6, round(_BAR_MAX_WIDTH * count / maximum))
        color = SEVERITY_COLORS.get(severity, "#8490a0")
        parts.append(
            f"<text x='0' y='{y + 12}'>{html.escape(SEVERITY_LABEL[severity], quote=False)}</text>"
        )
        parts.append(
            f"<rect x='{_LABEL_WIDTH}' y='{y}' width='{bar_width}' height='14' "
            f"fill='{color}' rx='3' />"
        )
        parts.append(
            f"<text x='{_LABEL_WIDTH + bar_width + 6}' y='{y + 12}'>{count}</text>"
        )
    parts.append("</svg>")
    return "".join(parts)


def channel_histogram(ctx: ReportContext) -> str:
    """Histograma vertical de redes por canal.

    Solo se cuentan las redes con canal definido. Devuelve cadena vacia si ninguna
    red tiene canal (no se dibuja un grafico vacío). Las alturas son proporcionales
    al maximo, con division protegida (el maximo es >= 1 cuando hay filas).
    """
    counts: dict[int, int] = {}
    for network in ctx.networks:
        if network.channel is None:
            continue
        counts[network.channel] = counts.get(network.channel, 0) + 1
    if not counts:
        return ""
    channels = sorted(counts)
    maximum = max(counts.values())
    total = sum(counts.values())
    parts = [
        _open_svg(
            f"Histograma de redes por canal: {total} redes en {len(channels)} canales",
            "Redes por canal",
            _WIDTH,
            _CHANNEL_HEIGHT,
        )
    ]
    slot = _CHANNEL_WIDTH // max(1, len(channels))
    bar_width = max(6, slot - 8)
    for index, channel in enumerate(channels):
        count = counts[channel]
        height = max(6, round(90 * count / maximum))
        x = 10 + index * slot
        y = 100 - height
        parts.append(
            f"<rect x='{x}' y='{y}' width='{bar_width}' height='{height}' "
            f"fill='#4c8dff' rx='2' />"
        )
        parts.append(f"<text x='{x + bar_width // 2}' y='112'>{channel}</text>")
        parts.append(f"<text x='{x + bar_width // 2}' y='{y - 4}'>{count}</text>")
    parts.append("</svg>")
    return "".join(parts)


def findings_by_rule(ctx: ReportContext) -> str:
    """Barras de hallazgos por `rule_id`, en el orden del catalogo.

    Se deja probada y disponible; el informe la inserta solo si aporta (mas de una
    regla con hallazgos). Cadena vacia si no hay hallazgos.
    """
    counts: dict[str, int] = {}
    for finding in ctx.ordered_findings():
        counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
    if not counts:
        return ""
    rows = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    maximum = max(counts.values())
    height = len(rows) * _ROW_HEIGHT + 8
    parts = [
        _open_svg(
            f"Barras de hallazgos por regla: {sum(counts.values())} hallazgos en "
            f"{len(rows)} reglas",
            "Hallazgos por regla",
            _WIDTH,
            height,
        )
    ]
    for index, (rule_id, count) in enumerate(rows):
        y = 6 + index * _ROW_HEIGHT
        bar_width = max(6, round(_BAR_MAX_WIDTH * count / maximum))
        parts.append(f"<text x='0' y='{y + 12}'>{html.escape(rule_id, quote=False)}</text>")
        parts.append(
            f"<rect x='{_LABEL_WIDTH}' y='{y}' width='{bar_width}' height='14' "
            f"fill='#8490a0' rx='3' />"
        )
        parts.append(f"<text x='{_LABEL_WIDTH + bar_width + 6}' y='{y + 12}'>{count}</text>")
    parts.append("</svg>")
    return "".join(parts)
