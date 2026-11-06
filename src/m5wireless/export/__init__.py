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
from .geojson import (
    GEOJSON_TYPE,
    GEOJSON_VERSION,
    geojson,
    geojson_payload,
    validate_geojson,
    write_geojson,
)
from .kml import (
    KML_NAMESPACE,
    KML_VERSION,
    kml,
    placemark_count,
    write_kml,
)
from .stix import (
    STIX_VERSION,
    build_bundle,
    stix_bundle,
    validate_bundle,
    validate_with_stix2,
    write_stix_bundle,
)

__all__ = [
    "FINDING_KEYS",
    "GEOJSON_TYPE",
    "GEOJSON_VERSION",
    "KML_NAMESPACE",
    "KML_VERSION",
    "SCHEMA_VERSION",
    "STIX_VERSION",
    "build_bundle",
    "finding_to_dict",
    "findings_json",
    "geojson",
    "geojson_payload",
    "kml",
    "placemark_count",
    "stix_bundle",
    "validate_bundle",
    "validate_geojson",
    "validate_with_stix2",
    "write_findings_json",
    "write_geojson",
    "write_kml",
    "write_stix_bundle",
]
