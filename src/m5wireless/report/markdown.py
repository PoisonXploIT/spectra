"""Informe en Markdown.

Sin dependencias externas. Todo texto de origen no confiable (SSID, nombres de
cliente, recomendaciones) se escape para que un SSID con `#`, `|` o backticks no
rompa la tabla ni se convierta en markdown ejecutable al pegarse en otro sitio.
"""

from __future__ import annotations

from datetime import datetime

from ..brand import brand_name, brand_tagline
from ..models import Finding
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


def _dt(value: datetime | None) -> str:
    return value.isoformat() if value is not None else "-"


def _esc(value: object) -> str:
    """Neutralizar caracteres que romperian el Markdown o se convertirian en HTML.

    Los angulares se pasan a entidades HTML: Markdown los renderiza como texto
    literal, no como una etiqueta.
    """
    text = "" if value is None else str(value)
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    for char in ("\\", "`", "*", "_", "#", "|"):
        text = text.replace(char, f"\\{char}")
    return text


def _activo_text(finding: Finding) -> str:
    partes = []
    if finding.activo.bssid:
        partes.append(f"BSSID {finding.activo.bssid}")
    if finding.activo.ssid:
        partes.append(f"SSID {_esc(finding.activo.ssid)}")
    if finding.activo.client_mac:
        partes.append(f"cliente {finding.activo.client_mac}")
    if finding.activo.canal:
        partes.append(f"canal {finding.activo.canal}")
    return ", ".join(partes) or "-"


def render_markdown(ctx: ReportContext) -> str:
    session = ctx.session
    ordered = ctx.ordered_findings()
    lines: list[str] = []

    # Portada: marca, operador, cliente, fecha y version (T-F2-02).
    # La marca sale de M5W_BRAND_NAME; no se inventa nada.
    lines.append(f"# Informe de evaluacion WiFi: {_esc(session.nombre)}")
    lines.append("")
    lines.append(f"> {_esc(brand_tagline())}")
    lines.append("")
    lines.append(f"- Marca: {_esc(brand_name())}")
    lines.append(f"- Sesion: `{session.id}`")
    lines.append(f"- Cliente: {_esc(session.cliente) or 'interno'}")
    lines.append(f"- Operador: {_esc(session.operador) or 'no declarado'}")
    lines.append(f"- Lugar: {_esc(session.lugar) or 'no declarado'}")
    lines.append(f"- Dispositivo: {_esc(session.dispositivo) or 'no declarado'}")
    lines.append(f"- Fuente: {session.source}")
    lines.append(f"- Periodo: {_dt(session.inicio)} a {_dt(session.fin)}")
    lines.append(f"- Estado de la sesion: {session.estado}")
    lines.append(f"- Aplicacion: {brand_name()} {session.version_app or 'sin version'}")
    lines.append(f"- Catalogo de reglas: v{ctx.catalog_version}")
    lines.append(f"- Generado: {ctx.generated_at.isoformat()}")
    lines.append("")

    # Resumen ejecutivo
    grouped = ctx.by_severity()
    total = len(ordered)
    lines.append("## Resumen ejecutivo")
    lines.append("")
    for paragraph in executive_narrative(ctx):
        lines.append(_esc(paragraph))
        lines.append("")
    if total:
        lines.append("| Severidad | Hallazgos |")
        lines.append("|---|---|")
        for sev in SEVERITY_ORDER:
            if grouped[sev]:
                lines.append(f"| {SEVERITY_LABEL[sev]} | {len(grouped[sev])} |")
        lines.append("")
        # Que significa cada severidad presente (S3.3): solo las que tienen hallazgos.
        for sev in SEVERITY_ORDER:
            if grouped[sev] and sev in SEVERITY_MEANING:
                lines.append(f"- {SEVERITY_MEANING[sev]}")
        lines.append(
            "- Los graficos (barras por severidad y histograma de canales) estan en la "
            "version HTML/PDF del informe."
        )
    lines.append("")

    # Alcance y metodo
    lines.append("## Alcance y metodo")
    lines.append("")
    lines.append(f"- Alcance declarado: {_esc(session.alcance) or 'no declarado'}")
    # G4.1: la autorizacion de pruebas activas se declara, no se ejecuta. Si no
    # se declara, el informe lo dice explicitamente en lugar de callarlo.
    lines.append(
        f"- Autorizacion para pruebas activas: {_esc(session.active_scan_status())}"
    )
    lines.append(
        f"- Metodo: captura pasiva de redes y clientes mediante firmware de "
        f"auditoria; evaluacion con {len(SEVERITY_ORDER)} categorias de severidad "
        f"y un catalogo determinista de reglas (v{ctx.catalog_version})."
    )
    redes, clientes = observed_counts(ctx)
    lines.append(
        f"- Redes observadas: {redes}; clientes observados: {clientes}; "
        f"observaciones: {len(ctx.observations)}."
    )
    lines.append("")

    # Hallazgos
    lines.append("## Hallazgos")
    lines.append("")
    if not ordered:
        lines.append("Ninguno.")
    else:
        lines.append("| # | Severidad | Regla | Hallazgo | Estado |")
        lines.append("|---|---|---|---|---|")
        for index, finding in enumerate(ordered, start=1):
            lines.append(
                f"| {index} | {SEVERITY_LABEL[finding.severidad]} | `{finding.rule_id}` "
                f"| {_esc(finding.titulo)} | {finding.estado} |"
            )
    lines.append("")

    # Detalle
    lines.append("## Detalle de los hallazgos")
    lines.append("")
    if not ordered:
        lines.append("Ninguno que detallar.")
    for index, finding in enumerate(ordered, start=1):
        lines.append(f"### {index}. {finding.rule_id} ({SEVERITY_LABEL[finding.severidad]})")
        lines.append("")
        lines.append(f"- Titulo: {_esc(finding.titulo)}")
        lines.append(f"- Activo: {_activo_text(finding)}")
        lines.append(f"- Version de la regla: {finding.rule_version}")
        lines.append(f"- Estado de triaje: {finding.estado}")
        lines.append("- Evidencia:")
        if finding.evidencia:
            for key, value in finding.evidencia.items():
                lines.append(f"  - {key}: {_esc(value)}")
        else:
            lines.append("  - (sin evidencia adicional)")
        lines.append(f"- Recomendacion: {_esc(finding.recomendacion) or 'no definida'}")
        lines.append(f"- Impacto: {_esc(impact_for(finding))}")
        lines.append("")

    # Anexo tecnico
    lines.append("## Anexo tecnico")
    lines.append("")
    channel_counts: dict[int, int] = {}
    for net in ctx.networks:
        if net.channel is not None:
            channel_counts[net.channel] = channel_counts.get(net.channel, 0) + 1
    if channel_counts:
        lines.append("### Redes por canal")
        lines.append("")
        lines.append("| Canal | Redes |")
        lines.append("|---|---|")
        for channel in sorted(channel_counts):
            lines.append(f"| {channel} | {channel_counts[channel]} |")
        lines.append("")
    lines.append("### Redes observadas")
    lines.append("")
    if ctx.networks:
        lines.append("| BSSID | SSID | Canal | RSSI | Seguridad |")
        lines.append("|---|---|---|---|---|")
        for net in sorted(ctx.networks, key=lambda n: n.bssid):
            lines.append(
                f"| `{net.bssid}` | {_esc(net.ssid) or '(oculto)'} | {net.channel or '-'} "
                f"| {net.rssi if net.rssi is not None else '-'} | {net.security or 'no detectada'} |"
            )
    else:
        bssids, _ = cited_assets(ctx)
        if bssids:
            lines.append(
                f"Sin datos observados: el store no registra redes, pero los hallazgos citan "
                f"estos BSSID: {', '.join(f'`{bssid}`' for bssid in bssids)}. "
                "No se afirma que no hubiese redes: no se guardaron."
            )
        else:
            lines.append("Sin redes registradas.")
    lines.append("")
    lines.append("### Clientes observados")
    lines.append("")
    if ctx.clients:
        lines.append("| MAC | Red asociada |")
        lines.append("|---|---|")
        for client in sorted(ctx.clients, key=lambda c: c.mac):
            lines.append(f"| `{client.mac}` | `{client.bssid or '-'}` |")
    else:
        _, client_macs = cited_assets(ctx)
        if client_macs:
            lines.append(
                f"Sin datos observados: el store no registra clientes, pero los hallazgos citan "
                f"estas MAC: {', '.join(f'`{mac}`' for mac in client_macs)}. "
                "No se afirma que no hubiese clientes: no se guardaron."
            )
        else:
            lines.append("Sin clientes registrados.")
    lines.append("")

    # Comprobaciones no evaluadas (el cliente no debe leer "sin hallazgos" como "ok")
    if ctx.gaps:
        lines.append("## Comprobaciones no evaluadas en esta sesion")
        lines.append("")
        lines.append(
            "Las siguientes reglas del catalogo no se pudieron aplicar porque la sesion "
            "no aporta el dato necesario. **No significa que la red cumpla**: significa "
            "que no se ha podido comprobar."
        )
        lines.append("")
        lines.append("| Regla | Motivo |")
        lines.append("|---|---|")
        for gap in ctx.gaps:
            lines.append(f"| `{gap['rule_id']}` | {_esc(gap['motivo'])} |")
        lines.append("")

    # Metadatos sin declarar: el informe lo dice, no deja un hueco silencioso.
    if ctx.metadata_gaps:
        lines.append("## Metadatos sin declarar")
        lines.append("")
        lines.append(
            "Estos campos no se han declarado al crear la sesion. **Restan defendibilidad "
            "al informe**: sin ellos no se puede acreditar quien ha evaluado, donde, con "
            "que dispositivo y sobre que alcance."
        )
        lines.append("")
        lines.append("| Campo | Situacion |")
        lines.append("|---|---|")
        for gap in ctx.metadata_gaps:
            lines.append(f"| `{gap['rule_id']}` | {_esc(gap['motivo'])} |")
        lines.append("")

    # Limitaciones
    lines.append("## Limitaciones")
    lines.append("")
    lines.append(
        "- La seguridad de cada red solo se evalua si la fuente de datos la aporta. "
        "Los logs de firmware no incluyen campo de seguridad, por lo que las reglas "
        "dependientes (red abierta, WEP, gemelo malicioso) no disparan con logs puros."
    )
    if session.active_scan_authorized or session.active_scan_auth_id.strip():
        lines.append(
            "- Este pipeline no ejecuta pruebas activas: describe lo observado. La "
            f"autorizacion para hacerlas esta registrada ({_esc(session.active_scan_status())}); "
            "si se realizan, hay que documentarlas en otra sesion."
        )
    else:
        lines.append(
            "- No se realizan pruebas activas: el informe describe lo observado, no lo probado. "
            "No hay autorizacion escrita declarada, por lo que tampoco cabria realizarlas."
        )
    lines.append(
        "- Una red vista una sola vez no puede auditarse; queda como hallazgo informativo."
    )
    lines.append("")

    # Integridad
    lines.append("## Integridad de la evidencia")
    lines.append("")
    lines.append(f"- Hash de la evidencia (JSON canonico): `{evidence_sha256(ctx)}`")
    lines.append("")
    if session.artifacts:
        lines.append("| Artefacto | Ruta relativa | Bytes | SHA-256 |")
        lines.append("|---|---|---|---|")
        for artifact in session.artifacts:
            lines.append(
                f"| {_esc(artifact.nombre)} | `{artifact.ruta}` | {artifact.bytes} "
                f"| `{artifact.sha256}` |"
            )
    else:
        lines.append("Sin artefactos asociados a la sesion.")
    lines.append("")

    # Autoria
    lines.append("## Autoria")
    lines.append("")
    lines.append(f"- Elaborado por: {_esc(session.operador) or 'no declarado'}")
    lines.append(f"- Fecha de generacion: {ctx.generated_at.isoformat()}")
    lines.append("")

    return "\n".join(lines) + "\n"
