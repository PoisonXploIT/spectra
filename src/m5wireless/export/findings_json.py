"""Hallazgos a JSON normalizado (G1.1): contrato estable para SIEM/TIP.

Salida: un array JSON, un objeto por hallazgo, con las claves de `FINDING_KEYS`
en ese orden. Se exporta solo lo que existe en `Finding`; ninguna clave lleva
dato inventado:

- `severity`, `title`, `state`, `opened_at` son las traducciones de `severidad`,
  `titulo`, `estado` y `creado`. Las claves son en ingles porque el consumidor
  es un SIEM internacional; los *valores* (severidad y estado) se mantienen en
  espanol, tal y como los genera el catalogo.
- `rule_name`: `Finding` no tiene nombre de regla, solo `rule_id`. Se replica
  `rule_id` para no fabricar un dato que no existe. Cuando el catalogo exponga
  nombres reales, aqui llegara ese nombre sin cambiar el contrato.
- `closed_at`: `Finding` no guarda fecha de cierre (el triaje solo cambia
  `estado`), por lo que siempre es `null`. La clave se deja reservada para
  cuando el store registre el cierre; un consumidor puede depender de que este.
- `active`: proyeccion del `Active` del hallazgo (`bssid`, `ssid`, `client_mac`,
  `canal`), sin las claves que no aplican.

Orden determinista: por severidad, luego `rule_id`, luego `id`, igual que el
informe, de modo que dos exportaciones sobre los mismos datos son identicas.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ..models import Finding
from ..report.context import SEVERITY_ORDER

SCHEMA_VERSION = "1.0"

FINDING_KEYS: tuple[str, ...] = (
    "id",
    "rule_id",
    "rule_name",
    "severity",
    "title",
    "active",
    "evidence",
    "recommendation",
    "state",
    "opened_at",
    "closed_at",
    "session_id",
)


def _finding_key(finding: Finding) -> tuple[int, str, str]:
    return (SEVERITY_ORDER.index(finding.severidad), finding.rule_id, finding.id)


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    """Un hallazgo como dict JSON-ready, con las claves fijas del contrato."""
    activo = asdict(finding.activo)
    return {
        "id": finding.id,
        "rule_id": finding.rule_id,
        "rule_name": finding.rule_id,
        "severity": finding.severidad,
        "title": finding.titulo,
        "active": {key: value for key, value in activo.items() if value is not None},
        "evidence": dict(finding.evidencia),
        "recommendation": finding.recomendacion,
        "state": finding.estado,
        "opened_at": finding.creado.isoformat(),
        "closed_at": None,
        "session_id": finding.session_id,
    }


def findings_json(findings: Iterable[Finding], *, indent: int = 2) -> str:
    """Serie de hallazgos como un array JSON determinista."""
    ordered = sorted(findings, key=_finding_key)
    return json.dumps(
        [finding_to_dict(finding) for finding in ordered],
        ensure_ascii=False,
        indent=indent,
    )


def write_findings_json(path: Path | str, findings: Iterable[Finding]) -> Path:
    """Escribir el JSON en `path` (crea los directorios) y devolver la ruta."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(findings_json(findings), encoding="utf-8", newline="")
    return target
