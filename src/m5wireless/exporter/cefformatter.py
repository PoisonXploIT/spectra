"""Formato CEF (Common Event Format) para SIEM: G1.2.

Un evento CEF es una linea:

    CEF:<version>|<deviceVendor>|<deviceProduct>|<deviceVersion>|<signatureId>|<name>|<severity>|<deviceExternalId>|<extension>

La extension son pares `clave=valor` separados por espacios. Los valores con
espacios se conservan: el parser de aqui cierra un valor cuando encuentra un
espacio seguido de otra clave valida, que es lo que hace un SIEM real.

Mapeo de severidad (la catalogacion del proyecto es cualitativa; CEF pide un
entero 0-10, y ArcSight interpreta 0-3 como informativo, 4-6 bajo, 7-8 medio
y 9-10 alto):

    info -> 1, baja -> 4, media -> 6, alta -> 8, critica -> 10

Un hallazgo = un evento CEF. El `deviceExternalId` es el BSSID del activo
(cuando la regla apunta a una red) o, si no lo hay, el id de la sesion.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..models import Finding, Session

CEF_VERSION = "0"
DEVICE_VENDOR = "Spectra"
DEVICE_PRODUCT = "wifi-assessment"

# Severidad CEF 0-10. El valor 0 se reserva para severidades no catalogadas.
CEF_SEVERITY: dict[str, int] = {
    "info": 1,
    "baja": 4,
    "media": 6,
    "alta": 8,
    "critica": 10,
}

# Escapes exigidos por la especificacion CEF en campos y extensiones.
_ESCAPE_MAP = {"\\": "\\\\", "=": "\\=", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_UNESCAPE_MAP = {value: key for key, value in _ESCAPE_MAP.items() if len(value) == 2}
# Los campos del encabezado van delimitados por '|': no admiten ni barras ni
# saltos de linea.
_HEADER_BAD_RE = re.compile(r"[|\n\r\t]+")
_KEY_START_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
MAX_EXTENSION_CHARS = 4000
MAX_NAME_CHARS = 256


def severity_to_cef(severidad: str) -> int:
    """Devolver la severidad CEF (0-10) de una severidad del catalogo."""
    value = CEF_SEVERITY.get((severidad or "").strip().lower(), 0)
    return max(0, min(10, value))


def escape_cef(value: str) -> str:
    """Escapar un valor conforme a CEF (barra invertida, '=', saltos y tab)."""
    return "".join(_ESCAPE_MAP.get(char, char) for char in str(value))


def unescape_cef(value: str) -> str:
    """Deshacer los escapes CEF de un valor ya parseado."""
    out: list[str] = []
    i = 0
    while i < len(value):
        char = value[i]
        if char == "\\" and i + 1 < len(value):
            out.append(_UNESCAPE_MAP.get(value[i + 1], value[i + 1]))
            i += 2
        else:
            out.append(char)
            i += 1
    return "".join(out)


def _header_field(value: Any) -> str:
    """Sanear un campo del encabezado (sin '|', sin saltos, espacios colapsados)."""
    cleaned = re.sub(r"\s+", " ", _HEADER_BAD_RE.sub(" ", str(value))).strip()
    return cleaned or "-"


def _external_id(finding: Finding, session: Session) -> str:
    """BSSID del activo; si la regla no apunta a una red, la sesion."""
    return finding.activo.bssid or session.id


def _extension_fields(finding: Finding, event: str) -> dict[str, str]:
    """Claves de la extension, en un orden estable y legible."""
    activo = {
        key: value
        for key, value in (
            ("ssid", finding.activo.ssid),
            ("client_mac", finding.activo.client_mac),
            ("canal", finding.activo.canal),
        )
        if value
    }
    fields: dict[str, str] = {
        "event": event,
        "rule_version": str(finding.rule_version),
        "severity_label": finding.severidad,
        "status": finding.estado,
        "finding_id": finding.id,
    }
    fields.update(activo)
    if finding.evidencia:
        evidence = json.dumps(finding.evidencia, ensure_ascii=False, sort_keys=True)
        fields["evidence"] = evidence[:MAX_EXTENSION_CHARS]
    if finding.recomendacion:
        fields["message"] = finding.recomendacion[:MAX_EXTENSION_CHARS]
    return fields


def finding_to_cef(
    finding: Finding,
    session: Session,
    event: str = "finding.created",
    version: str | None = None,
) -> str:
    """Convertir un hallazgo en una linea CEF."""
    extension = " ".join(
        f"{key}={escape_cef(value)}" for key, value in _extension_fields(finding, event).items()
    )
    return "|".join(
        (
            f"CEF:{CEF_VERSION}",
            _header_field(DEVICE_VENDOR),
            _header_field(DEVICE_PRODUCT),
            _header_field(version if version is not None else _app_version()),
            _header_field(finding.rule_id),
            _header_field(finding.titulo)[:MAX_NAME_CHARS],
            str(severity_to_cef(finding.severidad)),
            _header_field(_external_id(finding, session)),
            extension,
        )
    )


def build_cef_events(
    event: str,
    session: Session,
    findings: list[Finding],
    catalog_version: int = 1,
    version: str | None = None,
) -> list[str]:
    """Una linea CEF por hallazgo, ordenada por severidad y regla.

    `catalog_version` se anota como comentario del dispositivo si no se da una
    version explicita de la aplicacion.
    """
    resolved = version if version is not None else _app_version()
    order = {"critica": 0, "alta": 1, "media": 2, "baja": 3, "info": 4}
    ordered = sorted(
        findings,
        key=lambda finding: (order.get(finding.severidad, 9), finding.rule_id, finding.id),
    )
    return [
        finding_to_cef(
            finding, session, event=event, version=f"{resolved} catalog{catalog_version}"
        )
        for finding in ordered
    ]


def parse_cef(line: str) -> dict[str, Any]:
    """Parsear una linea CEF de referencia (para tests y listeners).

    Devuelve las claves del encabezado y la extension como dict. La severidad
    se normaliza a int.
    """
    text = line.strip()
    if not text.startswith("CEF:"):
        raise ValueError(f"no es una linea CEF: {line[:40]!r}")
    parts = text.split("|")
    if len(parts) < 8:
        raise ValueError(f"CEF incompleto: faltan campos de encabezado ({len(parts)} partes)")
    header, extension = parts[0], "|".join(parts[8:])
    severity_raw = parts[6]
    return {
        "cef_version": header[4:],
        "deviceVendor": unescape_cef(parts[1]),
        "deviceProduct": unescape_cef(parts[2]),
        "deviceVersion": unescape_cef(parts[3]),
        "signatureId": unescape_cef(parts[4]),
        "name": unescape_cef(parts[5]),
        "severity": int(severity_raw) if severity_raw.isdigit() else None,
        "deviceExternalId": unescape_cef(parts[7]),
        "extension": _split_extension(extension),
    }


def _split_extension(extension: str) -> dict[str, str]:
    """Separar la extension CEF en pares clave=valor conservando espacios."""
    fields: dict[str, str] = {}
    i = 0
    n = len(extension)
    while i < n:
        start = i
        while i < n and extension[i] != "=":
            if extension[i] == "\\":
                i += 2
            else:
                i += 1
        if i >= n:
            break
        key = unescape_cef(extension[start:i])
        i += 1
        value_chars: list[str] = []
        while i < n:
            char = extension[i]
            if char == "\\" and i + 1 < n:
                value_chars.append(_UNESCAPE_MAP.get(extension[i + 1], extension[i + 1]))
                i += 2
                continue
            if char == " " and _KEY_START_RE.match(extension, i + 1):
                i += 1
                break
            value_chars.append(char)
            i += 1
        fields[key] = "".join(value_chars)
    return fields


def _app_version() -> str:
    """Version de la aplicacion, sin importar el paquete en el nombre."""
    from .. import __version__

    return __version__
