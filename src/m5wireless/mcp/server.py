"""Servidor MCP de Spectra por stdio (G1.4).

Transporte JSON-RPC 2.0 sobre stdin/stdout, un mensaje por linea (la
framing que usa el protocolo MCP). Se usa el SDK oficial `mcp` si esta
instalado; si no, la implementacion manual de abajo, que habla el mismo
protocolo (initialize, tools/list, tools/call, prompts/list, prompts/get).

Arranque:

    m5wireless mcp --db data/demo.db --root data/sessions
    python -m m5wireless.mcp.server --db data/demo.db

Sin autenticacion: es un servidor local que comparte el store de la CLI.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from .. import __version__
from ..store.base import AbstractStore
from ..store.memory_store import MemoryStore
from ..store.sqlite_store import SQLiteStore
from .tools import PROMPTS, TOOLS, SpectraTools

PROTOCOL_VERSION = "2025-06-30"
SERVER_NAME = "spectra-mcp"

# Metodo MCP -> funcion de SpectraTools.
TOOL_METHODS: dict[str, str] = {
    "spectra_sessions": "sessions",
    "spectra_findings": "findings",
    "spectra_report": "report",
    "spectra_close_session": "close",
}


def _ok(message_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def _error(message_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}}


def _text_block(payload: Any) -> list[dict[str, Any]]:
    return [
        {
            "type": "text",
            "text": json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        }
    ]


def _call_tool(tools: SpectraTools, arguments: dict[str, Any]) -> dict[str, Any]:
    name = str(arguments.get("name", ""))
    method = TOOL_METHODS.get(name)
    if method is None:
        return {
            "isError": True,
            "content": _text_block({"error": f"herramienta desconocida: {name}"}),
        }
    params = arguments.get("arguments") or {}
    if not isinstance(params, dict):
        return {
            "isError": True,
            "content": _text_block({"error": "arguments debe ser un objeto"}),
        }
    try:
        result = getattr(tools, method)(**params)
    except (KeyError, ValueError, TypeError) as exc:
        return {"isError": True, "content": _text_block({"error": str(exc)})}
    return {"content": _text_block(result), "structuredContent": result}


def _get_prompt(arguments: dict[str, Any]) -> dict[str, Any]:
    name = str(arguments.get("name", ""))
    if name != "spectra_triage":
        raise KeyError(f"prompt desconocido: {name}")
    session_id = str((arguments.get("arguments") or {}).get("session_id", ""))
    if not session_id:
        raise ValueError("el prompt spectra_triage necesita session_id")
    text = (
        "Triaje de la sesion "
        f"{session_id}: llama a spectra_findings con session_id={session_id} y ordena "
        "los hallazgos por severidad (critica, alta, media, baja, info). Para cada "
        "hallazgo indica si es falso_positivo o corregido, la recomendacion de la "
        "regla y si el informe (spectra_report) ya lo refleja."
    )
    return {
        "description": "Guia de triaje de los hallazgos de una sesion Spectra.",
        "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
    }


def handle_message(message: dict[str, Any], tools: SpectraTools) -> dict[str, Any] | None:
    """Responder un mensaje MCP. Devuelve None para notificaciones."""
    method = message.get("method")
    message_id = message.get("id")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return _error(message_id, -32600, "params debe ser un objeto")

    if method == "initialize":
        return _ok(
            message_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}, "prompts": {}},
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": __version__,
                    "title": "Spectra MCP (sesiones, hallazgos e informes)",
                },
            },
        )
    if method == "ping":
        return _ok(message_id, {})
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "tools/list":
        return _ok(message_id, {"tools": TOOLS})
    if method == "tools/call":
        return _ok(message_id, _call_tool(tools, params))
    if method == "prompts/list":
        return _ok(message_id, {"prompts": PROMPTS})
    if method == "prompts/get":
        try:
            return _ok(message_id, _get_prompt(params))
        except (KeyError, ValueError) as exc:
            return _error(message_id, -32602, str(exc))
    if message_id is None:
        return None
    return _error(message_id, -32601, f"metodo no soportado: {method}")


def run_stdio(
    tools: SpectraTools,
    stream_in: Any = None,
    stream_out: Any = None,
) -> int:
    """Bucle stdio: lee lineas JSON, responde lineas JSON."""
    stdin = stream_in if stream_in is not None else sys.stdin.buffer
    stdout = stream_out if stream_out is not None else sys.stdout.buffer
    for line in stdin:
        text = line.strip()
        if not text:
            continue
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            stdout.write(
                (json.dumps(_error(None, -32700, "mensaje no valido (no es JSON)")) + "\n").encode(
                    "utf-8"
                )
            )
            stdout.flush()
            continue
        if not isinstance(message, dict):
            stdout.write(
                (json.dumps(_error(None, -32600, "el mensaje debe ser un objeto")) + "\n").encode(
                    "utf-8"
                )
            )
            stdout.flush()
            continue
        response = handle_message(message, tools)
        if response is not None:
            stdout.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
            stdout.flush()
    return 0


def make_store(db: str | None) -> AbstractStore:
    """Store por defecto: SQLite (M5W_DB_PATH o m5wireless.db), o memoria."""
    path = db or os.environ.get("M5W_DB_PATH") or "m5wireless.db"
    if path in (":memory:", "memory"):
        return MemoryStore()
    return SQLiteStore(path)


def run_with_sdk(tools: SpectraTools) -> int | None:
    """Usar el SDK oficial `mcp` (FastMCP) si esta instalado. None si no hay SDK."""
    try:
        module = importlib.import_module("mcp.server.fastmcp")
    except ImportError:
        return None
    server = module.FastMCP(SERVER_NAME)

    def spectra_sessions(
        estado: str | None = None, cliente: str | None = None, limit: int = 20
    ) -> dict[str, Any]:
        return tools.sessions(estado=estado, cliente=cliente, limit=limit)

    def spectra_findings(
        session_id: str | None = None,
        severidad: str | None = None,
        estado: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return tools.findings(
            session_id=session_id, severidad=severidad, estado=estado, limit=limit
        )

    def spectra_report(session_id: str, generate: bool = False) -> dict[str, Any]:
        return tools.report(session_id=session_id, generate=generate)

    def spectra_close_session(session_id: str) -> dict[str, Any]:
        return tools.close(session_id=session_id)

    server.add_tool(spectra_sessions, description="Listar sesiones de evaluacion Spectra.")
    server.add_tool(spectra_findings, description="Listar hallazgos por sesion y severidad.")
    server.add_tool(spectra_report, description="Ruta del informe md/html/pdf de una sesion.")
    server.add_tool(spectra_close_session, description="Cerrar una sesion viva.")
    server.add_prompt(
        "spectra_triage",
        "Guia de triaje de los hallazgos de una sesion Spectra.",
        _get_prompt,
    )
    server.run()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="m5wireless mcp",
        description="Servidor MCP local de Spectra (stdio, sin autenticacion).",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="SQLite (por defecto M5W_DB_PATH o m5wireless.db); ':memory:' para memoria",
    )
    parser.add_argument("--root", default="data/sessions", help="carpeta de sesiones")
    parser.add_argument(
        "--manual",
        action="store_true",
        help="forzar la implementacion JSON-RPC manual aunque el SDK mcp este instalado",
    )
    args = parser.parse_args(argv)
    store = make_store(args.db)
    tools = SpectraTools(store, Path(args.root))
    try:
        if not args.manual:
            status = run_with_sdk(tools)
            if status is not None:
                return status
        return run_stdio(tools)
    finally:
        store.close()


if __name__ == "__main__":  # pragma: no cover - entrada de proceso
    raise SystemExit(main())
