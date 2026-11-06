# Integracion con SIEM y TIP (webhooks, CEF, STIX y Splunk HEC)

> Spectra convierte una captura WiFi en un informe defendible. Este documento
> describe las cuatro salidas que conectan la herramienta con la SIEM o la
> plataforma de inteligencia de amenazas, y cuales no requieren hardware.

Todo se activa por variables de entorno, fichero `m5wireless.toml` o argumentos;
nunca por valores hardcoded. Las claves (token de HEC, URL de webhook) se
declaran en el entorno, no en el repositorio.

Verificado el 2026-11-06 con `m5wireless 4.0.0` (Python 3.12) sobre la demo
sintetica: 5 hallazgos, webhook CEF de 2847 bytes, bundle STIX 2.1 de 29 objetos
y GeoJSON/KML de 6 features.

## Las cuatro salidas

| Salida | Que envia | Cuando | Formato |
|---|---|---|---|
| Webhook de cierre | Los hallazgos de una sesion cerrada | `m5wireless close` o **Cerrar y evaluar** | JSON generic, embed de Discord o lineas CEF |
| CSV de hallazgos | Una fila por hallazgo | `close --csv`, `findings` o `GET /api/sessions/{id}/findings.csv` | CSV con evidencia JSON en una columna |
| Splunk HEC | Observaciones de red y clientes en vivo | `run` con HEC configurado | JSON por evento, por lotes |
| STIX 2.1 | Indicadores, observables y acciones | `m5wireless export --session <id> --fmt stix` | Bundle STIX (MISP, OpenCTI) |

## Webhooks de evaluacion

Configuracion (prioridad: argumento `--webhook`, luego entorno):

| Variable | Que hace |
|---|---|
| `M5W_WEBHOOK_URL` | URL del webhook |
| `M5W_DISCORD_WEBHOOK` | URL de Discord, si no hay `M5W_WEBHOOK_URL` |
| `M5W_WEBHOOK_KIND` | `generic`, `discord` o `cef` (se autodetecta para Discord) |
| `M5W_WEBHOOK_ALLOWED_HOSTS` | Allowlist de hosts para `https://` (separados por comas) |

Reglas de seguridad, aplicadas en `src/m5wireless/exporter/webhook.py`:

- `http://` solo se admite para `127.0.0.1`, `localhost` o `::1`. Un webhook en
  claro fuera de la maquina se rechaza.
- `https://` se admite; si se declara allowlist, el host debe estar en ella.
- El fallo de envio no rompe el cierre de la sesion: se registra como aviso y,
  en la CLI, devuelve codigo 1.
- El formato se elige por `--webhook-kind` o por la URL: una URL con
  `kind=cef`, `format=cef` o una ruta que contenga `cef` manda CEF.

### Formato generic (JSON)

```json
{
  "event": "session.closed",
  "source": "m5wireless",
  "catalog_version": 1,
  "session": {"id": "20261106-demo-de-evaluacion", "nombre": "Demo de evaluacion", "cliente": "Acme", "estado": "cerrada"},
  "findings": [{"id": "WIFI-OPEN-...", "rule_id": "WIFI-OPEN", "severidad": "alta", "activo": {"bssid": "a8:bb:cc:dd:ee:01"}}],
  "counts": {"total": 5, "alta": 4, "media": 0, "baja": 0, "info": 1}
}
```

Content-Type: `application/json`. Es el formato mas facil de inventar una
regra en la SIEM y de triar en un ticket.

### Formato CEF (Common Event Format)

Una linea por hallazgo, lista para ArcSight, Splunk o QRadar con el add-on CEF:

```text
CEF:0|Spectra|wifi-assessment|4.0.0 catalog1|WIFI-OPEN|Red abierta: Oficina-A|8|a8:bb:cc:dd:ee:01|event=session.closed rule_version=1 severity_label=alta status=abierto finding_id=WIFI-OPEN-d90f297ead25 ssid=Oficina-A evidence={"canal": 1, "seguridad": "open", "rssi": -55} message=Activar WPA2/WPA3 en la red o eliminar la red abierta.
```

Content-Type: `text/plain; charset=utf-8`. Mapeo de severidad (la catalogacion
del proyecto es cualitativa; CEF exige un entero 0-10):

| Severidad del catalogo | CEF |
|---|---|
| info | 1 |
| baja | 4 |
| media | 6 |
| alta | 8 |
| critica | 10 |

El `deviceExternalId` es el BSSID del activo; si la regla no apunta a una red,
es el id de la sesion. Los valores con espacios, `=` o saltos de linea se
escapan conforme a la especificacion. La extension admite claves `ssid`,
`client_mac`, `canal`, `evidence` (JSON compacto, cortado a 4000 caracteres) y
`message` (la recomendacion).

Para parsear una linea de referencia en un listener propio esta
`cefformatter.parse_cef`, que devuelve el encabezado y la extension como dict:

```python
from m5wireless.exporter.cefformatter import parse_cef
hit = parse_cef(linea_cef)
print(hit["signatureId"], hit["severity"], hit["extension"]["rule_version"])
```

### Discord

Con una URL de `discord.com/api/webhooks/...` el payload es
`{"content": ..., "embeds": [...]}`: un embed por hallazgo, ordenado por
severidad, con color por severidad y campos Regla, Severidad, Estado, Activo y
Recomendacion. Se respetan los limites de Discord (2000 caracteres de
`content`, 4000 de descripcion, 25 embeds).

```powershell
setx M5W_DISCORD_WEBHOOK "https://discord.com/api/webhooks/<id>/<token>"
m5wireless close --session 20261106-demo --webhook "$env:M5W_DISCORD_WEBHOOK"
```

### Comprobar el webhook sin SIEM delante

No hace falta tener una SIEM para validar el formato: un listener local basta.
Con `http.server` en 127.0.0.1:8871 (solo loopback, permitido por la regla de
claro):

```bash
m5wireless close --session 20261106-demo --webhook "http://127.0.0.1:8871/ingest?kind=cef"
```

Salida real obtenida el 2026-11-06:

```text
webhook: enviado ({"ok": true, "bytes": 2847})
integridad: verificada (4 artefactos)
```

El listener responde 200, imprime el Content-Type y las 5 lineas CEF. Si el
destino no escucha, la CLI avisa y la sesion sigue cerrada (el cierre no se
revierte por un fallo de red).

## CSV para Splunk, Excel o la SIEM que quieras

Una fila por hallazgo:

```text
session_id,rule_id,rule_version,severidad,titulo,bssid,ssid,client_mac,channel,evidencia,recomendacion,estado,creado
```

```bash
m5wireless findings --session 20261106-demo --output hallazgos.csv
m5wireless close --session 20261106-demo --csv hallazgos.csv
```

Por API: `GET /api/sessions/{id}/findings.csv` con filtros `severidad` y
`estado`. La evidencia va como JSON compacto en una columna, de modo que se
puede indexar sin perder el dato original.

## Splunk HEC en vivo

Con `M5W_SPLUNK_HEC_URL` y `M5W_SPLUNK_HEC_TOKEN` (o la seccion `[splunk]` del
toml) el colector reenvia cada observacion sin accion manual:

```bash
m5wireless run --source serial --port COM3
```

Comportamiento del exporter (`src/m5wireless/exporter/splunk_hec.py`):

- Envio por lotes (`batch_size`, defecto 100) con cola en memoria thread-safe.
- Cola llena: si hay `spool_path`, el desbordamiento se escribe a disco como
  JSONL y se recarga al arrancar; sin spool, se descarta y se cuenta en
  `stats()["dropped"]`.
- Circuit breaker: tras 5 fallos consecutivos (defecto) se pausan los envios
  30 segundos y la cola no se pierde.
- `verify=True` por defecto. Desactivar la verificacion TLS es una decision
  explicita de configuracion, nunca un default.
- Los `StatusEvent` (ciclo de vida del firmware) no se envian: HEC consume
  observaciones de red y clientes.

Desde la interfaz, el dialogo de export consulta el estado y prueba la
conexion sin exponer el token:

| Ruta | Que hace |
|---|---|
| `GET /api/export/splunk/status` | Dice si esta configurado y con que URL; el token nunca se devuelve |
| `POST /api/export/splunk/test` | Prueba de conexion; siempre responde 200 con `ok: true/false` |
| `POST /api/export/splunk` | Envia las observaciones del alcance elegido (2000 eventos como maximo) |

## STIX 2.1 para la plataforma de inteligencia

```bash
m5wireless export --session 20261106-demo --fmt stix --output sesion.stix.json
```

El bundle se genera con la libreria estandar (no hace falta `stix2`); `stix2`
solo se usa para validarlo si esta instalada (`pip install ".[stix]"`). Los ids
son UUIDv5 derivados de la sesion y del hallazgo, asi que dos exportaciones de
los mismos datos dan el mismo JSON: es un export determinista, verificable.

Que contiene (salida real de la demo, 2026-11-06, 29 objetos):

| Objeto | Cantidad | Contenido |
|---|---|---|
| `identity` | 1 | La marca, con tagline y referencia al producto |
| `observed-data` | 1 | La sesion, con `object_refs` a los observables |
| `mac-addr` | 7 | Un observable por BSSID y por MAC de cliente |
| `indicator` | 5 | Uno por hallazgo, con `pattern` cuando se puede expresar |
| `course-of-action` | 5 | La recomendacion del hallazgo |
| `relationship` | 10 | Indicador observado en la sesion; accion basada en el indicador |

Limitacion honesta: STIX 2.1 no tiene observable de red WiFi ni de SSID. El
SSID, el canal y el rol viajan en una extension propia (`ext-spectra-wifi-1`),
legal en el esquema pero que un TIP puede ignorar. Cuando el hallazgo solo tiene
SSID, el patron usa esa extension; los TIPs que no la evaluan no lo interpretan.

## Que no se envia jamas

- Coordenadas GPS en los webhook o en HEC: la posicion solo sale en GeoJSON y
  KML, y solo si el operador la declaro.
- Tokens, claves ni URLs de webhook en los informes: se leen del entorno.
- Nombres reales de clientes, SSID o MAC en el repositorio: la evidencia vive en
  `data/sessions/<id>/`, fuera de git.

## Orden recomendado de integracion

1. CSV de hallazgos para cargar en la SIEM y hacer reporting (lo mas simple).
2. CEF por webhook si la SIEM trabaja con eventos normalizados.
3. HEC en vivo si se quiere telemetria continua de las observaciones.
4. STIX si la organizacion consume MISP u OpenCTI.

Docs relacionadas: [integraciones.md](integraciones.md) (hub), [mcp.md](mcp.md)
(servidor MCP) y [wardriving.md](wardriving.md) (captura en movimiento y
export geoespacial).
