# Catalogo de reglas de hallazgos

> Spectra convierte una captura WiFi en un informe defendible con hallazgos, evidencia y cadena de custodia.

Index del catalogo. Cada regla tiene `rule_id`, severidad, entrada, logica,
recomendacion y un fixture de prueba con su caso negativo. La logica detallada
vive en el codigo (`src/m5wireless/findings/rules/`); esta tabla es la
referencia para el lector del informe.

Regla de oro: **si el dato no existe en el pipeline, la regla no se escribe**.
No se infiere lo que el firmware no entrega.

| rule_id | Sev | Entrada | Logica (resumen) | Estado |
|---|---|---|---|---|
| WIFI-OPEN | alta | Network | seguridad `open`/`none` | implementada |
| WIFI-WEP | alta | Network | seguridad `wep` | implementada |
| WIFI-WPS | media | Network | flag `wps` si el parser lo aporta | registrada; solo dispara si la fuente aporta el flag (ningun parser de log lo da hoy) |
| WIFI-HIDDEN | info | Network | SSID vacio con BSSID visible | implementada |
| WIFI-EVILTWIN | alta | Network | mismo SSID, BSSID distinto y (seguridad o canal distinto) | implementada |
| WIFI-CLIENT-OPEN | alta | Network + Client | cliente asociado a una red abierta | implementada |
| WIFI-OUI-INFRA | media | Network + OUI | BSSID con OUI de movil/virtual en red de infraestructura | implementada |
| WIFI-CHANNEL-CONGESTION | baja | Network | >= 6 redes en el mismo canal | implementada |
| WIFI-TRANSIENT | info | historial | red vista una sola vez y no vuelve | implementada |
| WIFI-CONFIG-DRIFT | alta | 2 sesiones del mismo alcance | mismo BSSID cambia seguridad o canal respecto a la sesion cerrada anterior | implementada |

`rule_version` sube cuando cambia la logica de una regla; el `id` del hallazgo
es `rule_id + hash(activo)` y se mantiene estable entre ejecuciones.

## Que pasa con los hallazgos

Al cerrar la sesion (`m5wireless close --session <id>`) se ejecutan las 10 reglas y
cada hallazgo se guarda con su severidad, su recomendacion y su estado de triaje:
`abierto`, `aceptado`, `falso positivo` o `corregido`. El triaje sobrevive a
reevaluaciones de la misma sesion.

Desde aqui se puede exportar la tabla a CSV para Splunk o Excel
(`m5wireless findings --session <id> --output hallazgos.csv`), comprobar la
integridad de la evidencia (`m5wireless verify <carpeta>`) y entregar el informe al
cliente (`m5wireless deliver --session <id> --dest ...`). Sin hardware, el flujo completo
se ve con la demo: `m5wireless demo` carga el fixture sintetico, cierra la sesion, aplica
estas 10 reglas y deja el informe; luego `verify` y `deliver`. El detalle esta en
[uso.md](uso.md) y las integraciones externas en [integraciones.md](integraciones.md).
