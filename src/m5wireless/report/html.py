"""Informe en HTML autocontenido.

CSS embebido, sin CDN, sin JavaScript, sin fuentes externas. Todo el contenido
procedente de datos observados (SSID, MAC, nombres) pasa por `html.escape`, de
modo que un SSID como `<img onerror=...>` se muestra como texto y no se ejecuta.
"""

from __future__ import annotations

import html

from ..brand import brand_name, brand_tagline, logo_html
from ..models import Finding
from .charts import channel_histogram, findings_by_rule, severity_bars
from .context import (
    SEVERITY_LABEL,
    SEVERITY_ORDER,
    ReportContext,
    cited_assets,
    executive_narrative,
    observed_counts,
)
from .evidence import evidence_sha256
from .impact import SEVERITY_MEANING, impact_for

_CSS = """
:root {
  --ink: #1c1c1c;
  --muted: #5a5a5a;
  --line: #d6d6d6;
  --critica: #8b1a1a;
  --alta: #b02a2a;
  --media: #8a6d1a;
  --baja: #2f6b4f;
  --info: #33506b;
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
h2 { font-size: 1.15rem; margin-top: 28px; border-bottom: 1px solid var(--line); padding-bottom: 6px; }
h3 { font-size: 1rem; margin-top: 18px; }
p, li { font-size: 0.92rem; }
table { border-collapse: collapse; width: 100%; margin: 12px 0; font-size: 0.88rem; }
th, td { border: 1px solid var(--line); padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f4f4f4; }
code { font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 0.85rem; }
.meta { color: var(--muted); font-size: 0.85rem; margin-bottom: 18px; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 4px; color: #fff; font-size: 0.8rem; }
.badge-critica { background: var(--critica); }
.badge-alta { background: var(--alta); }
.badge-media { background: var(--media); }
.badge-baja { background: var(--baja); }
.badge-info { background: var(--info); }
.finding { border: 1px solid var(--line); border-radius: 6px; padding: 12px 14px; margin: 12px 0; }
.empty { color: var(--muted); }
.chart { margin: 14px 0; border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px; background: #fbfbfb; }
.chart svg { display: block; width: 100%; max-width: 320px; height: auto; }
.chart figcaption { font-size: 0.8rem; color: var(--muted); margin-top: 8px; }
.chart text { font-family: inherit; font-size: 11px; fill: var(--ink); }
.severity-meaning { font-size: 0.85rem; color: var(--muted); margin: 8px 0 0; }
.gap-note { background: #fff7e6; border: 1px solid var(--media); border-radius: 6px; padding: 10px 12px; color: #1f2933; }
.cover { border: 1px solid var(--line); border-radius: 8px; padding: 18px 20px; margin-bottom: 22px; background: #fbfbfb; }
.cover-brand { display: flex; align-items: center; gap: 12px; margin-bottom: 6px; }
.cover-brand h1 { font-size: 1.3rem; margin: 0; }
.cover-tagline { font-size: 0.85rem; margin: 0 0 8px; color: var(--muted); }
.cover-title { font-size: 1rem; margin: 0 0 10px; color: var(--ink); font-weight: 600; }
.cover-meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 8px 16px; margin-top: 10px; }
.cover-meta div { border-top: 1px solid var(--line); padding-top: 6px; }
.cover-meta dt { color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; }
.cover-meta dd { margin: 3px 0 0; font-size: 0.9rem; }
.integrity { margin-top: 14px; border-top: 1px solid var(--line); padding-top: 10px; font-size: 0.82rem; color: var(--muted); }
.integrity ul { margin: 6px 0 0; padding-left: 18px; }
.integrity code { font-size: 0.78rem; }
@media (max-width: 420px) { body { padding: 14px; } table { font-size: 0.8rem; } }
@media print { .cover { page-break-after: always; } }
"""


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _cover(ctx: ReportContext) -> list[str]:
    """Portada del informe: marca, operador, cliente, fecha, version e integridad.

    La marca viene de `M5W_BRAND_NAME` / `M5W_BRAND_LOGO` / `M5W_BRAND_TAGLINE`
    (ver `m5wireless.brand`):
    cambiar la variable cambia la portada sin tocar codigo. Los hashes son los de
    la evidencia y los artefactos de la sesion, calculados, no transcritos.
    """
    session = ctx.session
    out: list[str] = [
        "<div class='cover'>",
        f"<div class='cover-brand'>{logo_html(44)}<h1>{_esc(brand_name())}</h1></div>",
        f"<p class='cover-tagline'>{_esc(brand_tagline())}</p>",
        f"<p class='cover-title'>Informe de evaluacion WiFi: {_esc(session.nombre)}</p>",
        "<div class='cover-meta'>",
        f"<div><dt>Operador</dt><dd>{_esc(session.operador) or 'no declarado'}</dd></div>",
        f"<div><dt>Cliente</dt><dd>{_esc(session.cliente) or 'interno'}</dd></div>",
        f"<div><dt>Fecha</dt><dd>{_esc(ctx.generated_at.isoformat())}</dd></div>",
        (
            f"<div><dt>Version</dt><dd>{_esc(brand_name())} "
            f"{_esc(session.version_app) or 'sin version'}</dd></div>"
        ),
        f"<div><dt>Catalogo de reglas</dt><dd>v{ctx.catalog_version}</dd></div>",
        f"<div><dt>Sesion</dt><dd><code>{_esc(session.id)}</code></dd></div>",
        "</div>",
        "<div class='integrity'>",
        "<p><strong>Integridad de la evidencia</strong> (SHA-256 recalculado al generar el informe):</p>",
        f"<p>evidence.json (JSON canonico): <code>{_esc(evidence_sha256(ctx))}</code></p>",
    ]
    if session.artifacts:
        out.append("<ul>")
        for artifact in session.artifacts:
            out.append(
                f"<li>{_esc(artifact.nombre)} ({artifact.bytes} bytes) en "
                f"<code>{_esc(artifact.ruta)}</code>: "
                f"<code>{_esc(artifact.sha256)}</code></li>"
            )
        out.append("</ul>")
    else:
        out.append("<p>Sin artefactos asociados a la sesion: no hay hashes que mostrar.</p>")
    out.append("</div>")
    out.append("</div>")
    return out


def _activo_text(finding: Finding) -> str:
    partes = []
    if finding.activo.bssid:
        partes.append(f"BSSID {finding.activo.bssid}")
    if finding.activo.ssid:
        partes.append(f"SSID {finding.activo.ssid}")
    if finding.activo.client_mac:
        partes.append(f"cliente {finding.activo.client_mac}")
    if finding.activo.canal:
        partes.append(f"canal {finding.activo.canal}")
    return ", ".join(partes) or "-"


def render_html(ctx: ReportContext) -> str:
    session = ctx.session
    ordered = ctx.ordered_findings()
    grouped = ctx.by_severity()
    redes, clientes = observed_counts(ctx)
    out: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="es">',
        "<head>",
        "<meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        f"<title>Informe de evaluacion WiFi: {_esc(session.nombre)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
    ]
    out.extend(_cover(ctx))
    out.extend(
        [
            "<div class='meta'>",
            (
                f"Sesion {_esc(session.id)} | cliente {_esc(session.cliente) or 'interno'} | "
                f"operador {_esc(session.operador) or 'no declarado'} | "
                f"lugar {_esc(session.lugar) or 'no declarado'} | "
                f"dispositivo {_esc(session.dispositivo) or 'no declarado'} | "
                f"periodo {_esc(session.inicio.isoformat())} a "
                f"{_esc(session.fin.isoformat()) if session.fin else 'abierto'} | "
                f"aplicacion {_esc(brand_name())} "
                f"{_esc(session.version_app) or 'sin version'} | "
                f"catalogo de reglas v{ctx.catalog_version} | generado {ctx.generated_at.isoformat()}"
            ),
            "</div>",
            "<h2>Resumen ejecutivo</h2>",
        ]
    )

    for paragraph in executive_narrative(ctx):
        out.append(f"<p>{_esc(paragraph)}</p>")
    if ordered:
        out.append("<table><tr><th>Severidad</th><th>Hallazgos</th></tr>")
        for sev in SEVERITY_ORDER:
            if grouped[sev]:
                out.append(f"<tr><td>{SEVERITY_LABEL[sev]}</td><td>{len(grouped[sev])}</td></tr>")
        out.append("</table>")
        bars = severity_bars(ctx)
        if bars:
            out.append("<figure class='chart'>")
            out.append(bars)
            out.append(
                "<figcaption>Hallazgos por severidad: el mismo dato de la tabla anterior, "
                "en barras.</figcaption>"
            )
            out.append("</figure>")
        meanings = [
            SEVERITY_MEANING[sev] for sev in SEVERITY_ORDER if grouped[sev] and sev in SEVERITY_MEANING
        ]
        if meanings:
            out.append("<ul class='severity-meaning'>")
            for meaning in meanings:
                out.append(f"<li>{_esc(meaning)}</li>")
            out.append("</ul>")

    out.extend(
        [
            "<h2>Alcance y metodo</h2>",
            f"<p>Alcance declarado: {_esc(session.alcance) or 'no declarado'}</p>",
            (
                "<p>Autorizacion para pruebas activas: "
                f"{_esc(session.active_scan_status())}</p>"
            ),
            (
                f"<p>Redes observadas: {redes}. Clientes observados: {clientes}. "
                f"Observaciones: {len(ctx.observations)}.</p>"
            ),
            "<h2>Hallazgos</h2>",
        ]
    )
    if not ordered:
        out.append("<p class='empty'>Ninguno.</p>")
    else:
        out.append(
            "<table><tr><th>#</th><th>Severidad</th><th>Regla</th><th>Hallazgo</th><th>Estado</th></tr>"
        )
        for index, finding in enumerate(ordered, start=1):
            out.append(
                f"<tr><td>{index}</td>"
                f"<td><span class='badge badge-{finding.severidad}'>{SEVERITY_LABEL[finding.severidad]}</span></td>"
                f"<td><code>{_esc(finding.rule_id)}</code></td>"
                f"<td>{_esc(finding.titulo)}</td>"
                f"<td>{_esc(finding.estado)}</td></tr>"
            )
        out.append("</table>")

    out.append("<h2>Detalle de los hallazgos</h2>")
    if not ordered:
        out.append("<p class='empty'>Ninguno que detallar.</p>")
    for index, finding in enumerate(ordered, start=1):
        out.append("<div class='finding'>")
        out.append(
            f"<h3>{index}. {_esc(finding.rule_id)} "
            f"<span class='badge badge-{finding.severidad}'>{SEVERITY_LABEL[finding.severidad]}</span></h3>"
        )
        out.append(f"<p><strong>Titulo:</strong> {_esc(finding.titulo)}</p>")
        out.append(f"<p><strong>Activo:</strong> {_esc(_activo_text(finding))}</p>")
        out.append("<p><strong>Evidencia:</strong></p><ul>")
        if finding.evidencia:
            for key, value in finding.evidencia.items():
                out.append(f"<li>{_esc(key)}: {_esc(value)}</li>")
        else:
            out.append("<li>(sin evidencia adicional)</li>")
        out.append("</ul>")
        out.append(
            f"<p><strong>Recomendacion:</strong> {_esc(finding.recomendacion) or 'no definida'}</p>"
        )
        out.append(f"<p><strong>Impacto:</strong> {_esc(impact_for(finding))}</p>")
        out.append("</div>")

    out.append("<h2>Anexo tecnico</h2>")
    histogram = channel_histogram(ctx)
    if histogram:
        out.append("<figure class='chart'>")
        out.append(histogram)
        out.append("<figcaption>Redes observadas por canal.</figcaption>")
        out.append("</figure>")
    by_rule = findings_by_rule(ctx)
    if by_rule and len({finding.rule_id for finding in ordered}) > 1:
        out.append("<figure class='chart'>")
        out.append(by_rule)
        out.append("<figcaption>Hallazgos por regla aplicada.</figcaption>")
        out.append("</figure>")
    out.append("<h3>Redes observadas</h3>")
    if ctx.networks:
        out.append(
            "<table><tr><th>BSSID</th><th>SSID</th><th>Canal</th><th>RSSI</th><th>Seguridad</th></tr>"
        )
        for net in sorted(ctx.networks, key=lambda n: n.bssid):
            out.append(
                f"<tr><td><code>{_esc(net.bssid)}</code></td><td>{_esc(net.ssid) or '(oculto)'}</td>"
                f"<td>{_esc(net.channel)}</td><td>{_esc(net.rssi)}</td>"
                f"<td>{_esc(net.security) or 'no detectada'}</td></tr>"
            )
        out.append("</table>")
    else:
        bssids, _ = cited_assets(ctx)
        if bssids:
            out.append(
                "<p class='empty'>Sin datos observados: el store no registra redes, pero los "
                "hallazgos citan estos BSSID: "
                + ", ".join(f"<code>{_esc(bssid)}</code>" for bssid in bssids)
                + ". No se afirma que no hubiese redes: no se guardaron.</p>"
            )
        else:
            out.append("<p class='empty'>Sin redes registradas.</p>")

    out.append("<h3>Clientes observados</h3>")
    if ctx.clients:
        out.append("<table><tr><th>MAC</th><th>Red asociada</th></tr>")
        for client in sorted(ctx.clients, key=lambda c: c.mac):
            out.append(
                f"<tr><td><code>{_esc(client.mac)}</code></td><td><code>{_esc(client.bssid)}</code></td></tr>"
            )
        out.append("</table>")
    else:
        _, client_macs = cited_assets(ctx)
        if client_macs:
            out.append(
                "<p class='empty'>Sin datos observados: el store no registra clientes, pero los "
                "hallazgos citan estas MAC: "
                + ", ".join(f"<code>{_esc(mac)}</code>" for mac in client_macs)
                + ". No se afirma que no hubiese clientes: no se guardaron.</p>"
            )
        else:
            out.append("<p class='empty'>Sin clientes registrados.</p>")

    if ctx.gaps:
        out.append("<h2>Comprobaciones no evaluadas en esta sesion</h2>")
        out.append(
            "<p class='gap-note'>Las siguientes reglas del catalogo no se pudieron aplicar "
            "porque la sesion no aporta el dato necesario. <strong>No significa que la red "
            "cumpla</strong>: significa que no se ha podido comprobar.</p>"
        )
        out.append("<table><tr><th>Regla</th><th>Motivo</th></tr>")
        for gap in ctx.gaps:
            out.append(
                f"<tr><td><code>{_esc(gap['rule_id'])}</code></td>"
                f"<td>{_esc(gap['motivo'])}</td></tr>"
            )
        out.append("</table>")

    if ctx.metadata_gaps:
        out.append("<h2>Metadatos sin declarar</h2>")
        out.append(
            "<p class='gap-note'>Estos campos no se han declarado al crear la sesion. "
            "<strong>Restan defendibilidad al informe</strong>: sin ellos no se puede "
            "acreditar quien ha evaluado, donde, con que dispositivo y sobre que alcance.</p>"
        )
        out.append("<table><tr><th>Campo</th><th>Situacion</th></tr>")
        for gap in ctx.metadata_gaps:
            out.append(
                f"<tr><td><code>{_esc(gap['rule_id'])}</code></td>"
                f"<td>{_esc(gap['motivo'])}</td></tr>"
            )
        out.append("</table>")

    out.extend(
        [
            "<h2>Limitaciones</h2>",
            (
                "<p>La seguridad de cada red solo se evalua si la fuente de datos la aporta. "
                "Los logs de firmware no incluyen campo de seguridad, por lo que las reglas "
                "dependientes no disparan con logs puros.</p>"
            ),
            (
                "<p>No se realizan pruebas activas: el informe describe lo observado, "
                "no lo probado. No hay autorizacion escrita declarada, por lo que "
                "tampoco cabria realizarlas.</p>"
            )
            if not (session.active_scan_authorized or session.active_scan_auth_id.strip())
            else (
                "<p>Este pipeline no ejecuta pruebas activas: describe lo observado. "
                f"La autorizacion para hacerlas esta registrada "
                f"({_esc(session.active_scan_status())}); si se realizan, hay que "
                "documentarlas en otra sesion.</p>"
            ),
            "<h2>Integridad de la evidencia</h2>",
        ]
    )
    if session.artifacts:
        out.append(
            "<table><tr><th>Artefacto</th><th>Ruta relativa</th><th>Bytes</th><th>SHA-256</th></tr>"
        )
        for artifact in session.artifacts:
            out.append(
                f"<tr><td>{_esc(artifact.nombre)}</td>"
                f"<td><code>{_esc(artifact.ruta)}</code></td>"
                f"<td>{artifact.bytes}</td>"
                f"<td><code>{_esc(artifact.sha256)}</code></td></tr>"
            )
        out.append("</table>")
    else:
        out.append("<p class='empty'>Sin artefactos asociados a la sesion.</p>")

    out.extend(
        [
            "<h2>Autoria</h2>",
            (
                f"<p>Elaborado por {_esc(session.operador) or 'no declarado'}. "
                f"Fecha de generacion: {ctx.generated_at.isoformat()}.</p>"
            ),
            "</body>",
            "</html>",
        ]
    )
    return "\n".join(out) + "\n"
