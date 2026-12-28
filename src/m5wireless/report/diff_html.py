"""HTML del diff entre sesiones (G2.1).

Autocontenido, sin CDN y sin JavaScript, igual que el informe principal. Todo lo
procedente de los datos (SSID, BSSID, alcances) pasa por `html.escape`: un SSID
con `<script>` se muestra como texto.
"""

from __future__ import annotations

import html
from typing import Any

from ..brand import brand_name
from ..comparison import DiffResult, diff_to_dict

_CSS = """
:root {
  --ink: #1c1c1c;
  --muted: #5a5a5a;
  --line: #d6d6d6;
  --add: #2f6b4f;
  --remove: #8b1a1a;
  --change: #8a6d1a;
}
* { box-sizing: border-box; }
body {
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  color: var(--ink);
  margin: 0;
  padding: 24px;
  line-height: 1.45;
  max-width: 900px;
}
h1 { font-size: 1.5rem; margin-bottom: 4px; }
h2 { font-size: 1.1rem; margin-top: 24px; border-bottom: 1px solid var(--line); padding-bottom: 6px; }
p { font-size: 0.9rem; }
table { border-collapse: collapse; width: 100%; margin: 10px 0; font-size: 0.88rem; }
th, td { border: 1px solid var(--line); padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f4f4f4; }
code { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 0.85rem; }
.meta { color: var(--muted); font-size: 0.85rem; margin-bottom: 16px; }
.empty { color: var(--muted); font-size: 0.88rem; }
.add { color: var(--add); }
.remove { color: var(--remove); }
.warn { color: var(--change); font-size: 0.88rem; }
"""


def _network_rows(items: list[dict[str, Any]]) -> list[list[str]]:
    """Filas de red para las tablas de alta/baja de BSSID."""
    return [
        [
            str(item["bssid"]),
            str(item["ssid"] or "(sin SSID)"),
            "sin dato" if item["channel"] is None else str(item["channel"]),
            "sin dato" if item["security"] is None else str(item["security"]),
            str(item["n_clients"]),
        ]
        for item in items
    ]


def _table(headers: tuple[str, ...], rows: list[list[str]]) -> str:
    if not rows:
        return '<p class="empty">Sin cambios detectados.</p>'
    head = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(cell)}</td>" for cell in row) + "</tr>" for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def diff_to_html(diff: DiffResult) -> str:
    """Diff renderizado como HTML autocontenido."""
    payload = diff_to_dict(diff)
    parts: list[str] = [
        "<!doctype html>",
        "<html lang='es'>",
        "<head>",
        "<meta charset='utf-8'>",
        f"<title>Diff {html.escape(diff.session_a)} vs {html.escape(diff.session_b)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        f"<h1>Diff entre sesiones ({html.escape(brand_name())})</h1>",
        (
            "<p class='meta'>Sesion A: <code>"
            f"{html.escape(diff.session_a)}</code> | Sesion B: <code>"
            f"{html.escape(diff.session_b)}</code> | Cambios: {diff.total_changes()}</p>"
        ),
        (
            "<p class='meta'>Alcance A: "
            f"{html.escape(diff.alcance_a or 'no declarado')} | Alcance B: "
            f"{html.escape(diff.alcance_b or 'no declarado')}</p>"
        ),
    ]
    if not diff.same_scope:
        parts.append(
            "<p class='warn'>Aviso: las sesiones declaran alcances distintos; "
            "la comparacion puede cruzar sitios diferentes.</p>"
        )

    parts.append(f"<h2>BSSIDs nuevos ({len(diff.new_networks)})</h2>")
    parts.append(
        _table(
            ("BSSID", "SSID", "Canal", "Seguridad", "Clientes"),
            _network_rows(payload["new_networks"]),
        )
    )
    parts.append(f"<h2>BSSIDs desaparecidos ({len(diff.removed_networks)})</h2>")
    parts.append(
        _table(
            ("BSSID", "SSID", "Canal", "Seguridad", "Clientes"),
            _network_rows(payload["removed_networks"]),
        )
    )

    parts.append(f"<h2>Cambio de seguridad ({len(diff.security_changes)})</h2>")
    parts.append(
        _table(
            ("BSSID", "SSID", "Antes", "Después"),
            [[c["bssid"], c["ssid"], c["before"], c["after"]] for c in payload["security_changes"]],
        )
    )
    parts.append(f"<h2>Cambio de canal ({len(diff.channel_changes)})</h2>")
    parts.append(
        _table(
            ("BSSID", "SSID", "Canal antes", "Canal después"),
            [[c["bssid"], c["ssid"], c["before"], c["after"]] for c in payload["channel_changes"]],
        )
    )
    parts.append(f"<h2>Cambio en numero de clientes ({len(diff.client_changes)})</h2>")
    parts.append(
        _table(
            ("BSSID", "SSID", "Clientes antes", "Clientes después", "Delta"),
            [
                [c["bssid"], c["ssid"], str(c["before"]), str(c["after"]), f"{c['delta']:+d}"]
                for c in payload["client_changes"]
            ],
        )
    )
    parts.append(f"<h2>Cambio de SSID ({len(diff.ssid_changes)})</h2>")
    parts.append(
        _table(
            ("BSSID", "SSID antes", "SSID después"),
            [[c["bssid"], c["before"], c["after"]] for c in payload["ssid_changes"]],
        )
    )
    parts.append("</body></html>")
    return "\n".join(parts)
