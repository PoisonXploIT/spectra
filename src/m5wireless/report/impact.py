"""Explicacion determinista del impacto de cada hallazgo (T-F6-01, S3.3).

Sin IA ni consultas externas: son mapas fijos de texto. La frase se compone a
partir de la severidad y de la regla que genero el hallazgo, de modo que el
informe explica *que significa* el hallazgo y *que pasa si no se corrige*, en
lugar de dejar el lector con el titulo y la recomendacion.

Regla de mantenimiento: si se anade una regla a `findings/registry.py`, hay que
anadir aqui su frase. `tests/test_report.py` falla si `RULE_IDS` tiene una regla
sin entrada en `RULE_IMPACT`, para que el mapa no se quede atras.
"""

from __future__ import annotations

from ..models import Finding

# Que significa cada severidad (no el riesgo: el significado de la etiqueta).
SEVERITY_MEANING: dict[str, str] = {
    "critica": "critica: compromiso activo confirmado",
    "alta": "alta: riesgo inmediato",
    "media": "media: requiere correccion planificada",
    "baja": "baja: higiene de configuracion",
    "info": "info: contexto relevante",
}

# Que ocurre si no se corrige.
SEVERITY_IMPACT: dict[str, str] = {
    "critica": "Sin correccion, el compromiso sigue en curso: hay que actuar hoy.",
    "alta": "Sin correccion, la ventana de abuso sigue abierta y es explotable ya.",
    "media": "Sin correccion, el problema se acumula y se corrige tarde, con mas coste.",
    "baja": "Sin correccion, degrada la postura de seguridad aunque no sea urgente.",
    "info": "Sin seguimiento, se pierde contexto util para la auditoria posterior.",
}

# Una frase por regla. Coincide con RULE_IDS de `findings/registry.py`.
RULE_IMPACT: dict[str, str] = {
    "WIFI-OPEN": (
        "Una red abierta se puede usar sin contraseña: trafico y dispositivos "
        "quedan al alcance de cualquiera que esté en el rango."
    ),
    "WIFI-WEP": (
        "WEP se rompe en minutos con herramientas comunes: la red parece protegida "
        "pero no lo es, y el acceso se obtiene sin esfuerzo."
    ),
    "WIFI-WPS": (
        "WPS permite recuperar la clave por fuerza bruta de PIN o por ataque PIN-less: "
        "la contraseña deja de ser el control de acceso."
    ),
    "WIFI-HIDDEN": (
        "Ocultar el SSID no protege: el nombre sigue apareciendo en los beacones y "
        "da una falsa sensación de seguridad que retrasa las correcciones reales."
    ),
    "WIFI-EVILTWIN": (
        "Un clon de la red legítima intercepta el tráfico de los clientes conectados "
        "a él: credenciales y datos pasan por el atacante."
    ),
    "WIFI-CLIENT-OPEN": (
        "Un cliente con la red abierta expone su tráfico aunque la red esté bien "
        "configurada: el eslabón débil está en el dispositivo."
    ),
    "WIFI-OUI-INFRA": (
        "Identificar el fabricante del punto de acceso permite elegir el exploit "
        "concreto: la infraestructura deja de ser un activo desconocido."
    ),
    "WIFI-CHANNEL-CONGESTION": (
        "Un canal saturado degrada el servicio y empuja a los usuarios a buscar "
        "alternativas menos seguras; el problema se percibe como 'WiFi lento'."
    ),
    "WIFI-TRANSIENT": (
        "Una red que aparece y desaparece no se puede evaluar: la ausencia de datos "
        "impide afirmar que sea segura, y oculta posibles puntos de acceso provisionales."
    ),
    "WIFI-CONFIG-DRIFT": (
        "La deriva de configuración entre sesiones indica que algo cambió sin "
        "registro: se pierde la trazabilidad y el control de cambios."
    ),
}

GENERIC_IMPACT = (
    "No hay una descripción de impacto registrada para esta regla: revisar la "
    "recomendación del hallazgo y su evidencia."
)


def impact_for(finding: Finding) -> str:
    """Frase de impacto de un hallazgo: severidad + regla, determinista.

    Se compone con los mapas fijos; si la severidad o la regla no están
    registradas, se usa el fallback genérico y no se inventa nada.
    """
    meaning = SEVERITY_MEANING.get(finding.severidad)
    rule_impact = RULE_IMPACT.get(finding.rule_id, GENERIC_IMPACT)
    if meaning is None:
        return rule_impact
    return f"{meaning}. {rule_impact}"
