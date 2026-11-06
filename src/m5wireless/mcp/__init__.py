"""Servidor MCP de Spectra (G1.4).

Expone el store de sesiones y hallazgos a un cliente MCP por stdio. El modulo
`tools` contiene la logica (sin protocolo) y `server` la capa de transporte.
"""

from __future__ import annotations

from .server import main, run_stdio
from .tools import PROMPTS, TOOLS, SpectraTools

__all__ = ["PROMPTS", "TOOLS", "SpectraTools", "main", "run_stdio"]
