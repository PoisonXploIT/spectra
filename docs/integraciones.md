# Integraciones (hub)

> Spectra convierte una captura WiFi en un informe defendible con hallazgos,
> evidencia y cadena de custodia. Este documento es el mapa: la explicacion
> detallada de cada salida esta en su propia ficha.

Las integraciones externas se activan por variables de entorno o argumentos, nunca
por valores hardcoded. El flujo de trabajo (demo, cierre, triaje, informe, entrega)
esta en [uso.md](uso.md).

| Ficha | Que cubre |
|---|---|
| [siem.md](siem.md) | Webhooks de cierre (generic, Discord, CEF), CSV para SIEM, Splunk HEC en vivo y bundle STIX 2.1 |
| [mcp.md](mcp.md) | Servidor MCP local por stdio: sesiones, hallazgos, informe y cierre de sesion |
| [wardriving.md](wardriving.md) | Captura en movimiento: fuentes `wlan` y `pcap-live`, posicion GPS por red, GeoJSON y KML |
| [pcap-live.md](pcap-live.md) | Instalacion (scapy + npcap), interfaces disponibles y limitaciones de la fuente `pcap-live` |
| [roadmap-hardware.md](roadmap-hardware.md) | Adapters de hardware y la regla de gating (no se escribe codigo sin fixture real) |

## Resumen de las cuatro salidas

1. **Webhook de cierre** (`M5W_WEBHOOK_URL`, `M5W_DISCORD_WEBHOOK` o `--webhook`):
   evento `session.closed` en JSON generic, embeds de Discord o lineas CEF.
   `http://` solo para loopback; `https://` con allowlist opcional
   (`M5W_WEBHOOK_ALLOWED_HOSTS`). Un fallo de envio no rompe el cierre.
2. **CSV de hallazgos** (`close --csv`, `findings --output` o
   `GET /api/sessions/{id}/findings.csv`): una fila por hallazgo, con la evidencia
   como JSON compacto en una columna. Es lo que entra en Splunk o Excel sin tocar
   codigo.
3. **Splunk HEC en vivo** (`M5W_SPLUNK_HEC_URL` + `M5W_SPLUNK_HEC_TOKEN`, o la
   seccion `[splunk]` del toml): el colector reenvia cada observacion por lotes, con
   cola, spool a disco y circuit breaker.
4. **STIX 2.1** (`m5wireless export --session <id> --fmt stix`): bundle determinista
   con identity, observed-data, indicadores, cursos de accion y relaciones, para
   MISP u OpenCTI.

## Entrega y cadena de custodia

El cierre de la sesion deja la evidencia lista para verificar y entregar sin tocar
codigo:

```bash
m5wireless verify data/sessions/20261024-demo
m5wireless deliver --session 20261024-demo --cliente Acme --dest C:\Auditorias-WiFi
```

`verify` devuelve `0` si los SHA-256 de `hashes.json` coinciden con los artefactos y
`1` si algo falla; `deliver` solo copia una sesion **cerrada** cuya evidencia verifica,
a `<dest>/<cliente>/<fecha>/`, y no sobrescribe sin `--force`. La raiz de entregables
se puede fijar con `M5W_DELIVER_DIR`. El entregable incluye `report.md`, `report.html`,
`report.pdf`, `evidence.json`, `hashes.json`, `findings.csv`, `findings.json`,
`session.json` y `artifacts/`.

## Demo con Docker

```bash
docker compose up
```

Levanta `http://localhost:8000` con una sesion ya cerrada: el fixture sintetico
(`src/m5wireless/data/assessment_demo.json`) genera 5 hallazgos, su informe
Markdown/HTML y `findings.csv`. En 60 segundos hay sesion, hallazgos e informe
descargable.

Estado: **sin verificar en esta maquina** (no hay motor Docker instalado; razon
concreta y fecha en [instalacion.md](instalacion.md)). Sin Docker, la misma demo es
local: `m5wireless demo --serve`.

El middleware solo admite hosts de loopback; si accedes desde otra maquina, declara
`M5W_ALLOWED_HOSTS=mi-host`.

## Documentacion archivada

Lo que ya no aplica al producto actual vive en [legacy/](legacy/): el aviso de
fusion del repo `wifi-marauder-viewer` y el README antiguo del visor. No se borra:
sirve para reconstruir de donde viene el proyecto.
