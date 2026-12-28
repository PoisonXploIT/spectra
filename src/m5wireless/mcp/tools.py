"""Herramientas del servidor MCP de Spectra (G1.4).

La logica esta separada del transporte: `SpectraTools` trabaja contra el store
ya existente (SQLite o memoria) y devuelve dicts serializables. El servidor
(`server.py`) solo convierte esas devoluciones en bloques de contenido MCP.

No hay autenticacion: el servidor es local y comparte el store de la CLI. Las
herramientas no inventan datos; leen lo que la demo, la CLI o la API han escrito.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from ..models import SEVERITIES, Finding, Session
from ..session import close_session, session_dir
from ..store.base import AbstractStore

DEFAULT_ROOT = Path("data/sessions")
REPORT_FILES: tuple[tuple[str, str], ...] = (
    ("md", "report.md"),
    ("html", "report.html"),
    ("pdf", "report.pdf"),
)
FINDING_STATUSES: tuple[str, ...] = ("abierto", "aceptado", "falso_positivo", "corregido")
SESSION_STATUSES: tuple[str, ...] = ("abierta", "cerrada")


def session_dict(session: Session) -> dict[str, Any]:
    """Version serializable de una sesion (fechas ISO, sin datetimes)."""
    payload = asdict(session)
    payload["inicio"] = session.inicio.isoformat()
    payload["fin"] = session.fin.isoformat() if session.fin is not None else None
    payload["artifacts"] = [asdict(artifact) for artifact in session.artifacts]
    return payload


def finding_dict(finding: Finding) -> dict[str, Any]:
    """Version serializable de un hallazgo."""
    return {
        "id": finding.id,
        "session_id": finding.session_id,
        "rule_id": finding.rule_id,
        "rule_version": finding.rule_version,
        "severidad": finding.severidad,
        "titulo": finding.titulo,
        "activo": {k: v for k, v in asdict(finding.activo).items() if v is not None},
        "evidencia": finding.evidencia,
        "recomendacion": finding.recomendacion,
        "estado": finding.estado,
        "creado": finding.creado.isoformat(),
    }


class SpectraTools:
    """Acciones de negocio que el servidor MCP expone como herramientas."""

    def __init__(self, store: AbstractStore, root: Path | str = DEFAULT_ROOT) -> None:
        self.store = store
        self.root = Path(root)

    # ---- spectra_sessions ----
    def sessions(
        self,
        *,
        estado: str | None = None,
        cliente: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Listar sesiones de evaluacion con filtros opcionales."""
        if estado and estado not in SESSION_STATUSES:
            raise ValueError(
                f"estado desconocido: {estado} (valores: {', '.join(SESSION_STATUSES)})"
            )
        sessions = self.store.list_sessions(estado=estado or None)
        if cliente:
            wanted = cliente.strip().lower()
            sessions = [s for s in sessions if s.cliente.strip().lower() == wanted]
        sessions = sorted(sessions, key=lambda s: (s.inicio, s.id), reverse=True)
        limit = max(1, min(int(limit), 200))
        return {
            "total": len(sessions),
            "limit": limit,
            "sessions": [session_dict(s) for s in sessions[:limit]],
        }

    # ---- spectra_findings ----
    def findings(
        self,
        *,
        session_id: str | None = None,
        severidad: str | None = None,
        estado: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Listar hallazgos por sesion, severidad o estado de triaje."""
        if severidad and severidad not in SEVERITIES:
            raise ValueError(
                f"severidad desconocida: {severidad} (valores: {', '.join(SEVERITIES)})"
            )
        if estado and estado not in FINDING_STATUSES:
            raise ValueError(
                f"estado desconocido: {estado} (valores: {', '.join(FINDING_STATUSES)})"
            )
        findings = self.store.list_findings(
            session_id=session_id or None,
            severidad=severidad or None,
            estado=estado or None,
        )
        order = {sev: index for index, sev in enumerate(SEVERITIES)}
        findings = sorted(findings, key=lambda f: (order[f.severidad], f.rule_id, f.id))
        limit = max(1, min(int(limit), 200))
        by_severidad: dict[str, int] = {}
        for finding in findings:
            by_severidad[finding.severidad] = by_severidad.get(finding.severidad, 0) + 1
        return {
            "total": len(findings),
            "limit": limit,
            "por_severidad": by_severidad,
            "findings": [finding_dict(f) for f in findings[:limit]],
        }

    # ---- spectra_report ----
    def report(self, *, session_id: str, generate: bool = False) -> dict[str, Any]:
        """Ruta del informe md/html/pdf de una sesion; lo genera si hace falta."""
        session = self.store.get_session(session_id)
        if session is None:
            raise KeyError(f"sesion no encontrada: {session_id}")
        directory = session_dir(self.root, session_id)
        if generate and not any((directory / name).is_file() for _, name in REPORT_FILES):
            self._write_report(session_id, directory)
        reports: dict[str, str | None] = {}
        for fmt, name in REPORT_FILES:
            path = directory / name
            reports[fmt] = str(path.resolve()) if path.is_file() else None
        return {
            "session_id": session_id,
            "directory": str(directory.resolve()),
            "reports": reports,
            "missing": [fmt for fmt, value in reports.items() if value is None],
            "generated": generate,
        }

    # ---- spectra_close_session ----
    def close(self, *, session_id: str) -> dict[str, Any]:
        """Cerrar una sesion viva: evaluar reglas, cerrar y escribir el informe."""
        session = self.store.get_session(session_id)
        if session is None:
            raise KeyError(f"sesion no encontrada: {session_id}")
        directory = session_dir(self.root, session_id)
        if session.estado == "cerrada":
            return {
                "session_id": session_id,
                "already_closed": True,
                "session": session_dict(session),
                "report": self.report(session_id=session_id),
            }
        self._write_report(session_id, directory)
        closed = close_session(self.store, session_id, root=self.root)
        findings = self.store.list_findings(session_id=session_id)
        return {
            "session_id": session_id,
            "already_closed": False,
            "session": session_dict(closed),
            "findings_total": len(findings),
            "report": self.report(session_id=session_id),
        }

    def _write_report(self, session_id: str, directory: Path) -> list[Path]:
        from ..findings.engine import context_from_store, evaluate_session
        from ..report import build_context, write_report

        evaluate_session(self.store, context_from_store(self.store, session_id))
        ctx = build_context(self.store, session_id)
        return write_report(directory, ctx, ("md", "html"))


def tool_definitions() -> list[dict[str, Any]]:
    """Schema MCP de las cuatro herramientas (JSON Schema minimal)."""
    return [
        {
            "name": "spectra_sessions",
            "description": (
                "Listar sesiones de evaluacion Spectra (filtros: estado, cliente, limite)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "estado": {"type": "string", "enum": list(SESSION_STATUSES)},
                    "cliente": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
                },
            },
        },
        {
            "name": "spectra_findings",
            "description": (
                "Listar hallazgos de una sesion filtrados por severidad o estado de triaje."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string"},
                    "severidad": {"type": "string", "enum": list(SEVERITIES)},
                    "estado": {
                        "type": "string",
                        "enum": list(FINDING_STATUSES),
                    },
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                },
            },
        },
        {
            "name": "spectra_report",
            "description": (
                "Devolver la ruta del informe (md, html, pdf) de una sesion; lo genera si falta."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {"type": "string"},
                    "generate": {"type": "boolean", "default": False},
                },
                "required": ["session_id"],
            },
        },
        {
            "name": "spectra_close_session",
            "description": (
                "Cerrar una sesion viva: evalua las reglas, escribe el informe y fija la evidencia."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {"session_id": {"type": "string"}},
                "required": ["session_id"],
            },
        },
    ]


TOOLS: list[dict[str, Any]] = tool_definitions()

PROMPTS: list[dict[str, Any]] = [
    {
        "name": "spectra_triage",
        "description": (
            "Guia de triaje de los hallazgos de una sesion Spectra, ordenados por severidad."
        ),
        "arguments": [
            {"name": "session_id", "description": "Id de la sesion, p. ej. 20261106-demo"},
        ],
    }
]
