"""Tests del servidor MCP de Spectra (G1.4).

Dos capas:

1. Logica de herramientas (`SpectraTools`) contra un store de memoria: filtros,
   severidades, rutas del informe y cierre de sesion.
2. Protocolo por stdio real: se lanza un proceso del venv con
   `python -m m5wireless.mcp.server`, se hablan los mensajes JSON-RPC y se
   comprueba que `initialize`, `tools/list`, `tools/call` y `prompts/get`
   responden, con una lista de sesiones no vacia tras la demo.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from m5wireless import cli
from m5wireless.mcp.server import PROTOCOL_VERSION, handle_message, run_stdio
from m5wireless.mcp.tools import TOOLS, SpectraTools
from m5wireless.models import Active, Finding
from m5wireless.session import create_session
from m5wireless.store import MemoryStore

REPO = Path(__file__).resolve().parent.parent
EXPECTED_TOOLS = (
    "spectra_sessions",
    "spectra_findings",
    "spectra_report",
    "spectra_close_session",
)


def _demo(tmp_path: Path) -> tuple[Path, Path]:
    """Ejecutar la demo y devolver (db, carpeta de sesiones)."""
    db = tmp_path / "mcp-demo.db"
    root = tmp_path / "sessions"
    assert cli.main(["demo", "--db", str(db), "--root", str(root)]) == 0
    return db, root


def _tools_with_findings(tmp_path: Path) -> tuple[SpectraTools, MemoryStore]:
    """Store de memoria con una sesion abierta y tres hallazgos sinteticos."""
    store = MemoryStore()
    session = create_session(store, "Sesion MCP", root=tmp_path, cliente="Cliente MCP")
    for index, severity in enumerate(("critica", "alta", "info"), start=1):
        store.save_finding(
            Finding(
                id=f"f{index}",
                session_id=session.id,
                rule_id=f"regla-{index}",
                rule_version=1,
                severidad=severity,
                titulo=f"Hallazgo {index}",
                activo=Active(bssid=f"aa:bb:cc:dd:ee:{index:02x}"),
                evidencia={"canal": str(index)},
                recomendacion="Recomendacion de prueba",
            )
        )
    return SpectraTools(store, tmp_path), store


class TestTools:
    def test_sessions_lists_and_filters(self, tmp_path: Path) -> None:
        tools, store = _tools_with_findings(tmp_path)
        create_session(store, "Sesion cerrada", root=tmp_path, cliente="Otro cliente")
        result = tools.sessions()
        assert result["total"] == 2
        assert result["sessions"][0]["id"]
        assert tools.sessions(estado="abierta")["total"] == 2
        assert tools.sessions(cliente="Cliente MCP")["total"] == 1
        assert tools.sessions(limit=1)["total"] == 2
        assert len(tools.sessions(limit=1)["sessions"]) == 1

    def test_sessions_rejects_unknown_estado(self, tmp_path: Path) -> None:
        tools, _ = _tools_with_findings(tmp_path)
        with pytest.raises(ValueError, match="estado desconocido"):
            tools.sessions(estado="noexiste")

    def test_findings_filters_by_severidad(self, tmp_path: Path) -> None:
        tools, _ = _tools_with_findings(tmp_path)
        all_findings = tools.findings()
        assert all_findings["total"] == 3
        assert all_findings["por_severidad"]["critica"] == 1
        # Orden por severidad: la critica primero.
        assert all_findings["findings"][0]["severidad"] == "critica"
        assert tools.findings(severidad="alta")["total"] == 1
        with pytest.raises(ValueError, match="severidad desconocida"):
            tools.findings(severidad="maxima")

    def test_findings_by_session(self, tmp_path: Path) -> None:
        tools, store = _tools_with_findings(tmp_path)
        session = store.list_sessions()[0]
        assert tools.findings(session_id=session.id)["total"] == 3
        assert tools.findings(session_id="inexistente")["total"] == 0

    def test_report_paths(self, tmp_path: Path) -> None:
        tools, store = _tools_with_findings(tmp_path)
        session = store.list_sessions()[0]
        report = tools.report(session_id=session.id)
        assert report["reports"]["md"] is None
        assert "md" in report["missing"]
        generated = tools.report(session_id=session.id, generate=True)
        for fmt in ("md", "html"):
            path = Path(generated["reports"][fmt] or "")
            assert path.is_file(), f"no se ha escrito {fmt}"
        assert "pdf" in generated["missing"]

    def test_report_unknown_session(self, tmp_path: Path) -> None:
        tools, _ = _tools_with_findings(tmp_path)
        with pytest.raises(KeyError, match="sesion no encontrada"):
            tools.report(session_id="no-existe")

    def test_close_session_writes_report(self, tmp_path: Path) -> None:
        tools, store = _tools_with_findings(tmp_path)
        session = store.list_sessions()[0]
        result = tools.close(session_id=session.id)
        assert result["already_closed"] is False
        assert result["session"]["estado"] == "cerrada"
        assert result["findings_total"] == 3
        assert Path(result["report"]["reports"]["md"] or "").is_file()
        # Cerrar dos veces no duplica ni rompe.
        again = tools.close(session_id=session.id)
        assert again["already_closed"] is True

    def test_tool_definitions_cover_the_four_tools(self) -> None:
        names = {tool["name"] for tool in TOOLS}
        assert names == set(EXPECTED_TOOLS)
        for tool in TOOLS:
            assert tool["inputSchema"]["type"] == "object"


class TestProtocolInProcess:
    def test_initialize(self, tmp_path: Path) -> None:
        tools, _ = _tools_with_findings(tmp_path)
        response = handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, tools
        )
        assert response is not None
        assert response["result"]["protocolVersion"] == PROTOCOL_VERSION
        assert "tools" in response["result"]["capabilities"]

    def test_unknown_method_is_an_error(self, tmp_path: Path) -> None:
        tools, _ = _tools_with_findings(tmp_path)
        response = handle_message({"jsonrpc": "2.0", "id": 2, "method": "resources/list"}, tools)
        assert response is not None and "error" in response

    def test_unknown_tool_is_a_tool_error(self, tmp_path: Path) -> None:
        tools, _ = _tools_with_findings(tmp_path)
        response = handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "no-existe"}},
            tools,
        )
        assert response is not None and response["result"]["isError"] is True

    def test_run_stdio_reads_stdin(self, tmp_path: Path) -> None:
        tools, store = _tools_with_findings(tmp_path)
        session = store.list_sessions()[0]
        lines = (
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'
            '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
            '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
            '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":'
            '{"name":"spectra_sessions","arguments":{}}}\n'
        )

        class In:
            def __iter__(self) -> Any:
                return iter(lines.splitlines(keepends=True))

        class Out:
            def __init__(self) -> None:
                self.chunks: list[str] = []

            def write(self, data: bytes) -> None:
                self.chunks.append(data.decode("utf-8"))

            def flush(self) -> None:
                pass

        out = Out()
        assert run_stdio(tools, In(), out) == 0
        responses = [json.loads(chunk) for chunk in out.chunks]
        assert responses[0]["result"]["serverInfo"]["name"] == "spectra-mcp"
        assert len(responses[1]["result"]["tools"]) == 4
        assert responses[2]["result"]["structuredContent"]["total"] == 1
        assert session.id in responses[2]["result"]["content"][0]["text"]


class TestStdioProcess:
    """Cliente MCP real: lanza el servidor en un proceso del venv por stdio."""

    @staticmethod
    def _notify(proc: subprocess.Popen[str], message: dict[str, Any]) -> None:
        """Enviar una notificacion: el servidor no responde a ella."""
        proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        proc.stdin.flush()

    @staticmethod
    def _send(proc: subprocess.Popen[str], message: dict[str, Any]) -> dict[str, Any]:
        proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("el servidor MCP ha cerrado la salida sin responder")
        return json.loads(line)

    def test_stdio_server_exposes_tools_and_sessions(self, tmp_path: Path) -> None:
        db, root = _demo(tmp_path)
        proc = subprocess.Popen(
            [sys.executable, "-m", "m5wireless.mcp.server", "--db", str(db), "--root", str(root)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=str(REPO),
        )
        try:
            init = self._send(
                proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            assert init["result"]["protocolVersion"] == PROTOCOL_VERSION
            self._notify(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            listing = self._send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            names = {tool["name"] for tool in listing["result"]["tools"]}
            assert names == set(EXPECTED_TOOLS)

            sessions = self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "spectra_sessions", "arguments": {}},
                },
            )
            payload = sessions["result"]["structuredContent"]
            assert payload["total"] >= 1, "la demo debe dejar al menos una sesion"
            session_id = payload["sessions"][0]["id"]

            findings = self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "spectra_findings", "arguments": {"session_id": session_id}},
                },
            )
            assert findings["result"]["structuredContent"]["total"] > 0

            report = self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "spectra_report", "arguments": {"session_id": session_id}},
                },
            )
            assert Path(report["result"]["structuredContent"]["reports"]["md"]).is_file()

            prompts = self._send(proc, {"jsonrpc": "2.0", "id": 6, "method": "prompts/list"})
            assert prompts["result"]["prompts"][0]["name"] == "spectra_triage"
            prompt = self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "prompts/get",
                    "params": {"name": "spectra_triage", "arguments": {"session_id": session_id}},
                },
            )
            assert "spectra_findings" in prompt["result"]["messages"][0]["content"]["text"]
        finally:
            proc.stdin.close()
            proc.wait(timeout=10)
        assert proc.returncode == 0

    def test_cli_subcommand_starts_and_responds(self, tmp_path: Path) -> None:
        db, root = _demo(tmp_path)
        proc = subprocess.Popen(
            [sys.executable, "-m", "m5wireless.cli", "mcp", "--db", str(db), "--root", str(root)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=str(REPO),
        )
        try:
            init = self._send(
                proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            call = self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "spectra_close_session",
                        "arguments": {"session_id": "no-existe"},
                    },
                },
            )
        finally:
            proc.stdin.close()
            proc.wait(timeout=10)
        assert init["result"]["serverInfo"]["name"] == "spectra-mcp"
        assert call["result"]["isError"] is True

    def test_close_session_through_stdio(self, tmp_path: Path) -> None:
        db, root = _demo(tmp_path)
        assert (
            cli.main(["session", "--nombre", "Viva MCP", "--db", str(db), "--root", str(root)]) == 0
        )
        proc = subprocess.Popen(
            [sys.executable, "-m", "m5wireless.mcp.server", "--db", str(db), "--root", str(root)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=str(REPO),
        )
        try:
            self._send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            listing = self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "spectra_sessions", "arguments": {"estado": "abierta"}},
                },
            )
            session_id = listing["result"]["structuredContent"]["sessions"][0]["id"]
            closed = self._send(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "spectra_close_session",
                        "arguments": {"session_id": session_id},
                    },
                },
            )
        finally:
            proc.stdin.close()
            proc.wait(timeout=15)
        result = closed["result"]["structuredContent"]
        assert result["already_closed"] is False
        assert result["session"]["estado"] == "cerrada"
        assert Path(result["report"]["reports"]["html"] or "").is_file()
