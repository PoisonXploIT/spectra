"""Tests de los graficos SVG del informe (T-F6-01, S3.4).

Criterios: conteos correctos, canales representados, cadena vacia sin datos,
SVG accesible (role img, title, aria-label) sin script ni recursos externos, y
coherencia de la paleta entre `report/charts.py` y `web/static/css/style.css`.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from m5wireless.findings.base import NetworkFact
from m5wireless.models import Active, Finding, Session
from m5wireless.report.charts import (
    SEVERITY_COLORS,
    channel_histogram,
    findings_by_rule,
    severity_bars,
)
from m5wireless.report.context import ReportContext

GENERATED = datetime(2026, 11, 1, 10, 0, 0, tzinfo=UTC)
T0 = datetime(2026, 11, 1, 9, 0, 0, tzinfo=UTC)
STYLE_CSS = Path("src/m5wireless/web/static/css/style.css")


def _session() -> Session:
    return Session(
        id="20261101-charts",
        nombre="Charts demo",
        cliente="Acme",
        operador="Sammi",
        lugar="Oficina",
        alcance="Laboratorio",
        dispositivo="marauder-m5stick-1",
        source="file",
        inicio=T0,
        fin=T0,
        estado="cerrada",
        version_app="4.0.0",
    )


def _finding(rule_id: str, severity: str) -> Finding:
    return Finding(
        id=f"{rule_id}-hash",
        session_id="20261101-charts",
        rule_id=rule_id,
        rule_version=1,
        severidad=severity,
        titulo=f"Hallazgo {rule_id}",
        activo=Active(bssid="aa:bb:cc:dd:ee:01"),
        evidencia={"canal": 6},
        recomendacion="Revisar",
        estado="abierto",
        creado=T0,
    )


def _context(findings: tuple[Finding, ...], networks: tuple[NetworkFact, ...]) -> ReportContext:
    return ReportContext(
        session=_session(),
        findings=findings,
        networks=networks,
        clients=(),
        observations=(),
        catalog_version=1,
        generated_at=GENERATED,
    )


def _networks(channels: list[int | None]) -> tuple[NetworkFact, ...]:
    return tuple(
        NetworkFact(
            bssid=f"aa:bb:cc:dd:ee:{index:02d}",
            ssid=f"Red {index}",
            channel=channel,
            rssi=-70,
            security="wpa2",
        )
        for index, channel in enumerate(channels, start=1)
    )


def test_severity_bars_reflects_counts() -> None:
    ctx = _context(
        (
            _finding("WIFI-OPEN", "alta"),
            _finding("WIFI-WEP", "alta"),
            _finding("WIFI-WPS", "critica"),
        ),
        _networks([1, 6, 11]),
    )
    svg = severity_bars(ctx)
    assert svg.startswith("<svg")
    assert svg.endswith("</svg>")
    # Una barra por severidad presente: critica y alta.
    assert svg.count("<rect") == 2
    assert "Critica" in svg and "Alta" in svg
    assert "Media" not in svg
    # Los conteos aparecen como texto: 1 critica, 2 alta.
    assert ">1</text>" in svg and ">2</text>" in svg
    assert SEVERITY_COLORS["critica"] in svg
    assert SEVERITY_COLORS["alta"] in svg


def test_severity_bars_empty_without_findings() -> None:
    assert severity_bars(_context((), _networks([1, 6]))) == ""


def test_channel_histogram_with_three_channels() -> None:
    ctx = _context((), _networks([1, 1, 6, 11]))
    svg = channel_histogram(ctx)
    assert svg.count("<rect") == 3
    for channel in (1, 6, 11):
        assert f">{channel}</text>" in svg
    # Alturas proporcionales: el canal 1 (2 redes) es el doble de alto que 6 o 11.
    heights = [int(m) for m in re.findall(r"height='(\d+)'", svg)]
    assert len(heights) == 3
    assert max(heights) == 2 * min(heights)
    assert "0 0 320 120" in svg


def test_channel_histogram_empty_when_no_channel() -> None:
    ctx = _context((), _networks([None, None]))
    assert channel_histogram(ctx) == ""
    assert channel_histogram(_context((), ())) == ""


def test_findings_by_rule_counts_and_is_deterministic() -> None:
    ctx = _context(
        (
            _finding("WIFI-OPEN", "alta"),
            _finding("WIFI-OPEN", "alta"),
            _finding("WIFI-WEP", "media"),
        ),
        _networks([6]),
    )
    svg = findings_by_rule(ctx)
    assert svg.count("<rect") == 2
    assert "WIFI-OPEN" in svg and "WIFI-WEP" in svg
    assert svg == findings_by_rule(ctx)  # determinista: dos llamadas, mismo SVG
    assert findings_by_rule(_context((), ())) == ""


def test_svgs_are_accessible_and_have_no_script_or_external_resources() -> None:
    ctx = _context(
        (
            _finding("WIFI-OPEN", "alta"),
            _finding("WIFI-WEP", "critica"),
        ),
        _networks([1, 6, 11]),
    )
    for svg in (severity_bars(ctx), channel_histogram(ctx), findings_by_rule(ctx)):
        assert 'role="img"' in svg
        assert "aria-label=" in svg
        assert "<title>" in svg
        assert "viewBox=" in svg
        assert "<script" not in svg
        assert "http://" not in svg.replace("http://www.w3.org/2000/svg", "")
        assert "https://" not in svg
        assert "<image" not in svg


def test_severity_colors_match_style_css_variables() -> None:
    """La paleta de los graficos es la misma que las variables --sev-* de la UI."""
    css = STYLE_CSS.read_text(encoding="utf-8")
    for severity, hex_color in SEVERITY_COLORS.items():
        pattern = f"--sev-{severity}: {hex_color};"
        assert pattern in css, f"{pattern} no esta en style.css"
    assert len(SEVERITY_COLORS) == 5
