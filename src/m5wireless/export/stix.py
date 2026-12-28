"""Export STIX 2.1 (G1.3): bundle STIX a partir de una sesion y sus hallazgos.

El bundle se construye con la libreria estandar (no hace falta `stix2`), de forma
determinista: los ids son UUIDv5 derivados del id de la sesion y del id del
hallazgo, asi que dos exportaciones sobre los mismos datos dan el mismo JSON.
`stix2` solo se usa, si esta instalada, para validar el resultado
(`validate_with_stix2`).

Que se genera:

- `identity`: la marca Spectra (nombre, tagline y referencia al producto).
- `observed-data`: uno por sesion, con `object_refs` a los observables (SCOs)
  de la sesion. Cada BSSID y cada MAC de cliente es un observable `mac-addr`.
  STIX 2.1 no tiene observable de red WiFi ni de SSID, asi que el SSID, el
  canal y el rol viajan en una extension propia (`ext-spectra-wifi-1`): es
  legal en el esquema, pero un TIP puede ignorarla.
- `indicator`: uno por hallazgo, con `pattern` siempre que se pueda expresar:
  - si el hallazgo tiene BSSID o MAC de cliente, el patron es
    `[mac-addr:value = 'aa:bb:cc:dd:ee:ff']` (observable nativo de STIX);
  - si solo tiene SSID, se usa el patron de extension
    `[observed-data:extensions.'ext-spectra-wifi-1'.ssid = '...']`, que
    `stix2-patterns` acepta pero que no todos los TIPs saben evaluar;
  - si no hay ningun activo, el indicador apunta a la observacion de la sesion.
- `course-of-action`: la recomendacion del hallazgo.
- `relationship`: enlaza cada indicador con la observacion en la que se apoya y
  cada accion con su indicador (`based-on`).

Limitacion honesta de `stix2`: en STIX 2.1 el `observed-data` se escribe con
`content` (observables en linea), pero el parser de la libreria instalada
exige `object_refs` y objetos separados. Se emiten `object_refs`, que es lo que
entiende la libreria y lo que consume un TIP (MISP, OpenCTI). El bundle declara
`version: "2.1"` a nivel de bundle, que es la forma correcta de STIX 2.1.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

from ..brand import brand_name, brand_tagline
from ..models import Client, Finding, Network, Session
from ..report.context import SEVERITY_ORDER

try:  # la validacion con stix2 es opcional
    import stix2 as _stix2  # type: ignore[import-untyped]
except ImportError:  # stix2 no esta instalado: vale la validacion estructural
    _stix2 = None

STIX_NAMESPACE = UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
EXTENSION_NAME = "ext-spectra-wifi-1"
STIX_VERSION = "2.1"
SCHEMA_VERSION = "1.0"

_STIX_ID_RE = re.compile(
    r"^[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")

#: Propiedades exigidas por tipo de objeto para la validacion sin `stix2`.
_REQUIRED: dict[str, tuple[str, ...]] = {
    "identity": ("name",),
    "observed-data": ("first_observed", "last_observed", "number_observed"),
    "indicator": ("pattern", "pattern_type"),
    "course-of-action": ("name",),
    "relationship": ("source_ref", "target_ref", "relationship_type"),
    "mac-addr": ("value",),
}

#: Tipos que deben aparecer en un bundle de una sesion con hallazgos.
EXPECTED_TYPES: tuple[str, ...] = (
    "identity",
    "observed-data",
    "indicator",
    "course-of-action",
    "relationship",
)


def _stix_id(object_type: str, key: str) -> str:
    """Id STIX determinista: `<tipo>--<UUIDv5>` a partir de una clave dada."""
    return f"{object_type}--{uuid5(STIX_NAMESPACE, key)}"


def _iso(dt: datetime) -> str:
    """Fecha ISO-8601 en UTC con 'Z', sin microsegundos (salida estable)."""
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _ordered_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Orden determinista: severidad, regla, id (igual que el informe y el JSON)."""
    return sorted(
        findings,
        key=lambda finding: (SEVERITY_ORDER.index(finding.severidad), finding.rule_id, finding.id),
    )


def _quote(value: str) -> str:
    """Valor de un patron STIX entre comillas simples, escapando comillas y barras."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _is_mac(value: str | None) -> bool:
    return bool(value) and bool(_MAC_RE.match(value or ""))


def _pattern_for(finding: Finding, observed_id: str) -> tuple[str, str]:
    """Pattern del indicador y de donde sale.

    `mac-addr` es observable nativo de STIX 2.1; el SSID solo se puede expresar
    via extension propia, y si no hay activo, el pattern apunta a la observacion
    de la sesion.
    """
    activo = finding.activo
    clauses: list[str] = []
    if _is_mac(activo.bssid):
        clauses.append(f"mac-addr:value = '{_quote(activo.bssid or '')}'")
    if _is_mac(activo.client_mac):
        clauses.append(f"mac-addr:value = '{_quote(activo.client_mac or '')}'")
    if clauses:
        return "[" + " AND ".join(clauses) + "]", "mac-addr"
    if activo.ssid:
        return (
            f"[observed-data:extensions.'{EXTENSION_NAME}'.ssid = '{_quote(activo.ssid)}']",
            "extension-ssid",
        )
    return f"[observed-data:id = '{observed_id}']", "session-observations"


def build_observables(
    findings: Iterable[Finding],
    networks: Iterable[Network] | None = None,
    clients: Iterable[Client] | None = None,
) -> list[dict[str, Any]]:
    """SCOs `mac-addr` de la sesion: uno por BSSID y uno por MAC de cliente.

    Un mismo BSSID visto por varias reglas no se duplica: las propiedades de la
    extension se fusionan. El SSID, el canal y el rol van en la extension
    `ext-spectra-wifi-1` porque STIX 2.1 no tiene observable de red WiFi.
    """
    observables: dict[str, dict[str, Any]] = {}

    def add(value: str, key: str, role: str, ssid: str | None, canal: int | None) -> None:
        entry = observables.setdefault(
            key,
            {
                "type": "mac-addr",
                "spec_version": STIX_VERSION,
                "id": _stix_id("mac-addr", key),
                "value": value,
                "extensions": {EXTENSION_NAME: {"role": role}},
            },
        )
        extension = entry["extensions"][EXTENSION_NAME]
        if ssid:
            extension.setdefault("ssid", ssid)
        if canal is not None:
            extension.setdefault("channel", canal)

    for network in networks or ():
        if _is_mac(network.bssid):
            add(
                network.bssid,
                f"bssid:{network.bssid}",
                "access-point",
                network.ssid,
                network.channel,
            )
    for client in clients or ():
        if _is_mac(client.mac):
            add(client.mac, f"client:{client.mac}", "client", None, None)
            if _is_mac(client.bssid):
                observables[f"bssid:{client.bssid}"]["extensions"][EXTENSION_NAME].setdefault(
                    "role", "access-point"
                )

    for finding in _ordered_findings(findings):
        activo = finding.activo
        if _is_mac(activo.bssid):
            canal = int(activo.canal) if activo.canal and activo.canal.isdigit() else None
            add(
                activo.bssid or "",
                f"bssid:{activo.bssid}",
                "access-point",
                activo.ssid,
                canal,
            )
        if _is_mac(activo.client_mac):
            add(activo.client_mac or "", f"client:{activo.client_mac}", "client", None, None)

    return list(observables.values())


def build_bundle(
    session: Session,
    findings: Iterable[Finding],
    *,
    networks: Iterable[Network] | None = None,
    clients: Iterable[Client] | None = None,
    identity_name: str | None = None,
) -> dict[str, Any]:
    """Bundle STIX 2.1 de una sesion: identity, observed-data, indicadores y COA."""
    ordered = _ordered_findings(findings)
    observables = build_observables(ordered, networks, clients)

    identity_id = _stix_id("identity", "spectra")
    observed_id = _stix_id("observed-data", f"session:{session.id}")
    created = _iso(session.inicio)
    last_seen = session.fin or max((finding.creado for finding in ordered), default=session.inicio)
    modified = _iso(last_seen)

    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": STIX_VERSION,
            "id": identity_id,
            "created": created,
            "modified": modified,
            "name": identity_name or brand_name(),
            "description": brand_tagline(),
            "identity_class": "organization",
            "external_references": [
                {
                    "source_name": "m5stick-wireless-viewer",
                    "description": "producto que genero este bundle",
                }
            ],
        }
    ]
    objects.extend(observables)
    objects.append(
        {
            "type": "observed-data",
            "spec_version": STIX_VERSION,
            "id": observed_id,
            "created": created,
            "modified": modified,
            "first_observed": created,
            "last_observed": _iso(last_seen),
            "number_observed": 1,
            "object_refs": [observable["id"] for observable in observables],
        }
    )

    for finding in ordered:
        indicator_id = _stix_id("indicator", finding.id)
        coa_id = _stix_id("course-of-action", finding.id)
        pattern, source = _pattern_for(finding, observed_id)
        stamp = _iso(finding.creado)
        objects.append(
            {
                "type": "indicator",
                "spec_version": STIX_VERSION,
                "id": indicator_id,
                "created": stamp,
                "modified": stamp,
                "name": finding.titulo,
                "description": f"regla {finding.rule_id} (v{finding.rule_version})",
                "pattern": pattern,
                "pattern_type": "stix",
                "pattern_version": STIX_VERSION,
                "valid_from": stamp,
                "indicator_types": ["indicator"],
                "labels": [finding.severidad, finding.rule_id],
                "created_by_ref": identity_id,
                "extensions": {EXTENSION_NAME: {"pattern_source": source}},
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": STIX_VERSION,
                "id": _stix_id("relationship", f"indicator:{finding.id}"),
                "created": stamp,
                "modified": stamp,
                "source_ref": indicator_id,
                "target_ref": observed_id,
                "relationship_type": "based-on",
            }
        )
        if finding.recomendacion:
            objects.append(
                {
                    "type": "course-of-action",
                    "spec_version": STIX_VERSION,
                    "id": coa_id,
                    "created": stamp,
                    "modified": stamp,
                    "name": f"Recomendacion {finding.rule_id}",
                    "description": finding.recomendacion,
                    "created_by_ref": identity_id,
                }
            )
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": STIX_VERSION,
                    "id": _stix_id("relationship", f"coa:{finding.id}"),
                    "created": stamp,
                    "modified": stamp,
                    "source_ref": coa_id,
                    "target_ref": indicator_id,
                    "relationship_type": "based-on",
                }
            )

    return {
        "type": "bundle",
        "id": _stix_id("bundle", f"session:{session.id}"),
        "version": STIX_VERSION,
        "objects": objects,
    }


def stix_bundle(
    session: Session,
    findings: Iterable[Finding],
    *,
    networks: Iterable[Network] | None = None,
    clients: Iterable[Client] | None = None,
    identity_name: str | None = None,
) -> str:
    """Bundle STIX 2.1 como texto JSON (indentado, sin escapar los acentos)."""
    return json.dumps(
        build_bundle(
            session, findings, networks=networks, clients=clients, identity_name=identity_name
        ),
        ensure_ascii=False,
        indent=2,
    )


def write_stix_bundle(
    path: Path | str,
    session: Session,
    findings: Iterable[Finding],
    *,
    networks: Iterable[Network] | None = None,
    clients: Iterable[Client] | None = None,
    identity_name: str | None = None,
) -> Path:
    """Escribir el bundle en `path` (crea los directorios) y devolver la ruta."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        stix_bundle(
            session, findings, networks=networks, clients=clients, identity_name=identity_name
        ),
        encoding="utf-8",
        newline="",
    )
    return target


def validate_bundle(bundle: Any) -> list[str]:
    """Validacion estructural sin `stix2`: ids, tipos, refs y patrones.

    Devuelve la lista de problemas (vacía = bundle correcto). Es la alternativa
    usada cuando `stix2` no esta instalada.
    """
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return ["el bundle no es un objeto JSON"]
    if bundle.get("type") != "bundle":
        errors.append("el type del bundle debe ser 'bundle'")
    if bundle.get("version") != STIX_VERSION:
        errors.append("el bundle debe declarar version 2.1")
    bundle_id = bundle.get("id")
    if not isinstance(bundle_id, str) or not _STIX_ID_RE.match(bundle_id):
        errors.append(f"id del bundle invalido: {bundle_id!r}")
    objects = bundle.get("objects")
    if not isinstance(objects, list) or not objects:
        return errors + ["el bundle necesita 'objects' no vacio"]

    ids: set[str] = set()
    counts: dict[str, int] = {}
    for obj in objects:
        if not isinstance(obj, dict):
            errors.append("cada objeto del bundle debe ser un dict")
            continue
        obj_type = obj.get("type")
        obj_id = obj.get("id")
        if not isinstance(obj_type, str):
            errors.append(f"objeto sin type: {obj_id!r}")
            continue
        if not isinstance(obj_id, str):
            errors.append(f"objeto {obj_type} sin id")
            continue
        if not _STIX_ID_RE.match(obj_id):
            errors.append(f"id invalido para {obj_type}: {obj_id!r}")
        elif not obj_id.startswith(f"{obj_type}--"):
            errors.append(f"id {obj_id!r} no empieza por {obj_type!r}")
        if obj_id in ids:
            errors.append(f"id duplicado: {obj_id!r}")
        ids.add(obj_id)
        counts[obj_type] = counts.get(obj_type, 0) + 1
        if obj.get("spec_version") != STIX_VERSION:
            errors.append(f"{obj_type} sin spec_version 2.1")
        for key in _REQUIRED.get(obj_type, ()):
            if key not in obj:
                errors.append(f"{obj_type} {obj_id!r} exige la propiedad {key!r}")
        if obj_type == "mac-addr" and not _MAC_RE.match(str(obj.get("value", ""))):
            errors.append(f"observable mac-addr con valor no valido: {obj.get('value')!r}")
        elif obj_type == "observed-data":
            refs = obj.get("object_refs")
            if not isinstance(refs, list):
                errors.append("observed-data necesita object_refs")
            else:
                for ref in refs:
                    if ref not in ids:
                        errors.append(f"object_refs apunta a un id inexistente: {ref!r}")
        elif obj_type == "indicator":
            pattern = str(obj.get("pattern", ""))
            if not pattern.startswith("[") or not pattern.endswith("]"):
                errors.append(f"pattern invalido en {obj_id!r}: {pattern!r}")
            for mac in re.findall(r"mac-addr:value = '([^']*)'", pattern):
                if not _MAC_RE.match(mac.replace("\\'", "'")):
                    errors.append(f"pattern con MAC no valida: {mac!r}")
        elif obj_type == "relationship":
            for key in ("source_ref", "target_ref"):
                if obj.get(key) not in ids:
                    errors.append(f"relationship {obj_id!r} referencia a un id inexistente")

    for expected in EXPECTED_TYPES:
        if counts.get(expected, 0) == 0:
            errors.append(f"el bundle no contiene ningun objeto {expected}")
    return errors


def validate_with_stix2(bundle: Any) -> tuple[bool, str]:
    """Validar con `stix2` si esta disponible.

    Devuelve (ok, detalle). Sin la libreria, el detalle indica que se aplicó la
    validacion estructural propia.
    """
    if _stix2 is None:
        problems = validate_bundle(bundle)
        return not problems, "stix2 no instalado: " + (
            "; ".join(problems) if problems else "validacion estructural superada"
        )
    try:
        parsed = _stix2.parse(json.dumps(bundle), allow_custom=True)
    except (ValueError, _stix2.exceptions.STIXError) as exc:  # validacion de stix2
        return False, f"{type(exc).__name__}: {exc}"
    if not isinstance(parsed, _stix2.Bundle):
        return False, "stix2 no devolvio un Bundle"
    version = getattr(parsed, "version", STIX_VERSION)
    return True, f"Bundle STIX {version} con {len(parsed.objects)} objetos"


__all__ = [
    "EXTENSION_NAME",
    "SCHEMA_VERSION",
    "STIX_VERSION",
    "build_bundle",
    "build_observables",
    "stix_bundle",
    "validate_bundle",
    "validate_with_stix2",
    "write_stix_bundle",
]
