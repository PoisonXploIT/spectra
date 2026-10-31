"""Informe de evaluacion (Fase A, paso 3).

Markdown y HTML autocontenido (CSS embebido, sin CDN, sin JS) + evidencia JSON
verificable con hashes. No se usa WeasyPrint ni ninguna dependencia externa: el
PDF se imprime con chromium headless (T-F2-01) y solo si se pide.
"""

from __future__ import annotations

from .context import ReportContext, build_context
from .evidence import build_evidence, evidence_sha256, verify_evidence, write_evidence
from .findings_csv import CSV_COLUMNS, findings_csv, write_findings_csv
from .html import render_html
from .markdown import render_markdown
from .pdf import ChromiumNotFoundError, find_chromium, render_pdf, render_pdf_from_context
from .writer import DEFAULT_FORMATS, FORMATS, write_report

__all__ = [
    "CSV_COLUMNS",
    "DEFAULT_FORMATS",
    "FORMATS",
    "ChromiumNotFoundError",
    "ReportContext",
    "build_context",
    "build_evidence",
    "evidence_sha256",
    "find_chromium",
    "findings_csv",
    "render_html",
    "render_markdown",
    "render_pdf",
    "render_pdf_from_context",
    "verify_evidence",
    "write_evidence",
    "write_findings_csv",
    "write_report",
]
