"""Exportacion de hallazgos a formatos normalizados para sistemas externos (G1.1).

No hay que confundirlo con `m5wireless.exporter`: ese paquete *envia* (Splunk HEC,
webhook). Este paquete *produce el dato*: JSON estable que un SIEM o un TIP puede
ingerir sin tocar la UI.
"""

from __future__ import annotations

from .findings_json import (
    FINDING_KEYS,
    SCHEMA_VERSION,
    finding_to_dict,
    findings_json,
    write_findings_json,
)

__all__ = [
    "FINDING_KEYS",
    "SCHEMA_VERSION",
    "finding_to_dict",
    "findings_json",
    "write_findings_json",
]
