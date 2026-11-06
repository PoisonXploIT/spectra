# Uso

> Spectra convierte una captura WiFi en un informe defendible con hallazgos, evidencia y cadena de custodia.

La marca visible es **Spectra**; el comando `m5wireless`, el modulo y el schema
`m5wireless/evidence/1` son identificadores tecnicos (T-F2-03). Este documento
describe el flujo completo, de la captura al entregable, tanto en la consola web como
en la CLI. Todo lo que sigue esta verificado el 2026-11-06 con `m5wireless 4.0.0`
(Python 3.12); las secciones de flujo de cierre y entrega se comprobaron originalmente
el 2026-10-31 con 3.5.0 y siguen vigentes.

## Flujo de trabajo: siete pasos

| Paso | Que se hace | En la CLI | En la consola web |
|---|---|---|---|
| 1 | Conectar el dispositivo (Marauder, Evil-M5Project, Bruce) o importar un log | `m5wireless run --source serial --port COM3` | boton **Importar** en `/` |
| 2 | Crear la sesion de evaluacion con sus metadatos | `m5wireless session --nombre ... --cliente ... --operador ...` | bloque **Sesion** de `/evaluacion` |
| 3 | Acumular observaciones (si no se crea sesion, se usa la sesion viva implicita) | `m5wireless run ...` | tabla de redes en `/` |
| 4 | Cerrar la sesion: se evaluan las 10 reglas y se generan informe y evidencia | `m5wireless close --session <id> --csv hallazgos.csv` | **Cerrar y evaluar** |
| 5 | Triar cada hallazgo: abierto, aceptado, falso positivo o corregido | `PATCH /api/findings/{id}` | bloque **Hallazgos** |
| 6 | Generar y descargar el informe (md, html, pdf) y la evidencia | `m5wireless report --session <id> --fmt md,html,pdf` | bloque **Informe** |
| 7 | Verificar la integridad y entregar al cliente | `m5wireless verify <carpeta>` y `m5wireless deliver --session <id> --dest ...` | linea de integridad del informe |

Los pasos 4 a 7 se detallan abajo con comandos y salida real.

### Paso 4. Cerrar la sesion

`close` evalua el catalogo de reglas (ver [reglas.md](reglas.md)), escribe los
artefactos y, si hay webhook configurado, envia el evento `session.closed`. El
formato se elige con `--webhook-kind`: `generic` (JSON), `discord` (embeds) o
`cef` (una linea CEF por hallazgo); para Discord se autodetecta. Detalle y ejemplos
en [siem.md](siem.md).

```bash
m5wireless session --nombre "Auditoria WiFi" --cliente Acme --operador Sammi \
  --lugar "Planta 2" --alcance "Redes del piso 2" --dispositivo "M5StickC Plus2" \
  --active-scan-authorized --active-scan-auth-id Aut-123
m5wireless close --session 20261024-demo --csv hallazgos.csv
```

`--active-scan-authorized` (con `--no-active-scan-authorized` para retirarla) y
`--active-scan-auth-id` registran la autorizacion escrita para pruebas activas:
se declara su existencia y su referencia documental, no se ejecuta ninguna prueba.
El informe refleja el estado en "Alcance y metodo" (con el ID, "Autorizada sin
referencia documental" si solo se marca la casilla, o "No declarada" si no se
declara nada).

En `data/sessions/<id>/` quedan `session.json`, `findings.json`, `findings.csv`,
`report.md`, `report.html`, `report.pdf`, `evidence.json`, `hashes.json` y
`artifacts/`. El `report.pdf` se imprime con chromium headless desde el mismo HTML;
si no hay navegador, se genera el aviso y el cierre sigue siendo valido con md y html.

Los metadatos de defendibilidad (operador, lugar, alcance, dispositivo) se pueden
fijar tambien en `close`; si se dejan vacios, el informe los escribe como "no
declarado" y avisa de que restan solidez a la evaluacion.

### Paso 5. Triaje de hallazgos

Cada hallazgo tiene un estado: `abierto`, `aceptado`, `falso positivo` o `corregido`.
El triaje sobrevive a reevaluaciones posteriores de la misma sesion: al volver a
cerrar, el hallazgo conserva el estado y la nota del analista.

```bash
# desde la API, con el token de sesion
curl -X PATCH -H "X-M5W-Token: $(cat data/.ui_token)" \
  -H "Content-Type: application/json" \
  -d '{"estado": "falso positivo", "nota": "AP de la imprenta, autorizado"}' \
  http://localhost:8000/api/findings/<id>
```

En la consola, el bloque **Hallazgos** permite filtrar por severidad o estado y
cambiar el estado con un clic. El informe final separa los hallazgos por severidad y
muestra el estado de cada uno, de modo que un falso positivo no aparece como riesgo.

### Paso 6. Informe y evidencia

```bash
m5wireless report --session 20261024-demo --fmt md,html,pdf
```

El informe lleva portada de marca (nombre, operador, cliente, fecha, version,
version del catalogo de reglas), resumen ejecutivo, hallazgos por severidad,
recomendaciones y una seccion de "comprobaciones no evaluadas" para que la ausencia
de hallazgo no se lea como cumplimiento. La evidencia es el JSON canonico del schema
`m5wireless/evidence/1`, con el SHA-256 calculado sobre los artefactos reales.

Descarga directa: `GET /api/sessions/{id}/report?fmt=md|html` y
`GET /api/sessions/{id}/evidence`. Un ejemplo real generado por la demo esta en
[ejemplo-informe/](ejemplo-informe/).

### Paso 7. Verificar y entregar

```bash
m5wireless verify data/sessions/20261024-demo
m5wireless deliver --session 20261024-demo --cliente Acme --dest C:\Auditorias-WiFi
```

`verify` comprueba el SHA-256 de cada artefacto listado en `hashes.json` y la
coherencia con `evidence.json`; devuelve `0` si verifica y `1` si hay hashes que no
coinciden, ficheros faltantes o artefactos sin registrar. `deliver` copia la carpeta
de la sesion a `<dest>/<cliente>/<fecha>/` solo si la sesion esta **cerrada** y la
evidencia verifica; no sobrescribe sin `--force`. La raiz de entregables puede fijarse
con `M5W_DELIVER_DIR`.

## Salidas a SIEM, TIP y mapa (2026-11-06)

Ademas del informe, una sesion cerrada puede salir por cuatro vias, todas por
configuracion y sin claves en el repo:

| Via | Comando o variable | Formato |
|---|---|---|
| Webhook | `--webhook` / `M5W_WEBHOOK_URL` / `M5W_WEBHOOK_KIND` | JSON generic, embed Discord o CEF |
| CSV | `close --csv`, `findings --output` | una fila por hallazgo |
| Splunk HEC | `M5W_SPLUNK_HEC_URL` y `M5W_SPLUNK_HEC_TOKEN` | JSON por observacion, en vivo |
| STIX 2.1 | `m5wireless export --session <id> --fmt stix` | bundle para MISP u OpenCTI |

El mapa se exporta con `export --fmt geojson|kml` o desde
`GET /api/sessions/{id}/geojson` y `GET /api/sessions/{id}/kml`. La guia de campo
(fuente `wlan`, fuente `pcap-live`, posicion por red y protocolo de salida) esta en
[wardriving.md](wardriving.md); las integraciones, en [siem.md](siem.md).

## Consola de evaluacion (`/evaluacion`)

Abre `http://127.0.0.1:8000/evaluacion` tras `m5wireless run`. La pagina tiene
cuatro bloques: **Sesion**, **Contadores**, **Hallazgos** e **Informe**.

Flujo de triaje (menos de 5 minutos en una sesion de laboratorio):

1. Rellenar nombre, cliente, operador, lugar, alcance y dispositivo; pulsar
   **Crear sesion**. Los cuatro metadatos (operador, lugar, alcance, dispositivo) son
   de defendibilidad: si se dejan vacios, el informe los escribe como "no declarado"
   y avisa de que restan solidez a la evaluacion.
2. Ver observaciones en `/` (Redes) o importar un pcap con **Importar**.
3. Pulsar **Cerrar y evaluar**: se ejecutan las 10 reglas del catalogo, se escriben
   `report.md`, `report.html` y `evidence.json`.
4. En **Hallazgos**, filtrar por severidad o estado y marcar cada hallazgo como
   `abierto`, `aceptado`, `falso positivo` o `corregido`. El triaje sobrevive a
   reevaluaciones posteriores de la misma sesion.
5. En **Informe**, pulsar **Generar informe** y descargar Markdown o HTML. La
   linea de integridad confirma que los hashes de `hashes.json` (artefactos crudos y
   los propios informes) coinciden.

El selector de sesion permite volver a una sesion cerrada anterior para revisar
su triaje sin perder el trabajo.

## Panel tecnico del dashboard

En `/`, los contadores (redes, clientes, fuente, pipeline) y la distribucion por
canal estan dentro de **Panel tecnico**, plegado por defecto. La tabla de redes
es lo primero que se ve; el detalle se consulta bajo demanda.

## CLI

```bash
m5wireless session --nombre "Auditoria WiFi" --cliente Acme --operador Sammi \
  --lugar "Planta 2" --alcance "Redes del piso 2" --dispositivo "M5StickC Plus2"
m5wireless report --session 20261024-demo --fmt md,html
m5wireless close --session 20261024-demo --csv hallazgos.csv
m5wireless findings --session 20261024-demo --output hallazgos.csv
m5wireless deliver --session 20261024-demo --cliente Acme --dest C:\Auditorias-WiFi
m5wireless verify data/sessions/20261024-demo
m5wireless demo --serve
```

Subcomandos disponibles: `run`, `bruce`, `ports`, `pcap-interfaces`, `export`,
`snapshot`, `session`, `report`, `close`, `findings`, `diff`, `demo`, `deliver`,
`verify`, `wifi` y `mcp`. La CLI escribe en
`data/sessions/<id>/` y devuelve `0` si la integridad de la evidencia se verifica y
`1` si hay problemas (hashes que no coinciden, ficheros faltantes o artefactos sin
registrar).

### Flujo de punta a punta sin UI: `demo` -> `verify` -> `deliver`

Los tres subcomandos encadenados, sin abrir el dashboard. Comprobado el 2026-10-31
con `m5wireless 3.5.0` sobre una carpeta temporal; los tres terminan con `exit 0`.
Si el paquete no esta instalado, sustituye `m5wireless` por
`python -m m5wireless.cli` desde la raiz del repo.

Precondiciones:

- `demo`: ninguna. Usa el fixture sintetico `src/m5wireless/data/assessment_demo.json`.
- `verify`: la carpeta de la sesion existe y tiene `hashes.json` (lo escribe el cierre).
- `deliver`: sesion **cerrada**, carpeta de sesion existente, evidencia verificada y
  destino no ocupado (o `--force`).

```bash
set TMP=C:\Temp\spectra-f3

# 1. demo: fixture -> sesion -> cierre -> informe y evidencia
m5wireless demo --db %TMP%\demo.db --root %TMP%\sesiones \
  --cliente Acme --operador Sammi --lugar "Planta 2" \
  --alcance "Redes del piso 2" --dispositivo "M5StickC Plus2"

# 2. verify: SHA-256 de los artefactos de hashes.json y coherencia con evidence.json
m5wireless verify %TMP%\sesiones\20261031-demo-de-evaluacion

# 3. deliver: copia el entregable al directorio del cliente
m5wireless deliver --session 20261031-demo-de-evaluacion \
  --db %TMP%\demo.db --root %TMP%\sesiones --dest %TMP%\entregables
```

Salida esperada (el id de sesion lleva la fecha del dia, `AAAAMMDD-demo-de-evaluacion`):

```text
escrito: C:\Temp\spectra-f3\sesiones\20261031-demo-de-evaluacion\report.md
escrito: C:\Temp\spectra-f3\sesiones\20261031-demo-de-evaluacion\report.html
escrito: C:\Temp\spectra-f3\sesiones\20261031-demo-de-evaluacion\report.pdf
escrito: C:\Temp\spectra-f3\sesiones\20261031-demo-de-evaluacion\evidence.json
escrito: C:\Temp\spectra-f3\sesiones\20261031-demo-de-evaluacion\findings.csv
sesion: 20261031-demo-de-evaluacion
hallazgos: 5
artefacto de ejemplo: ...\artifacts\demo_capture.pcap
artefactos hasheados: 1

verificación de evidencia: C:\Temp\spectra-f3\sesiones\20261031-demo-de-evaluacion
artefactos comprobados: 4
resultado: OK, la evidencia verifica

entregable: C:\Temp\spectra-f3\entregables\Acme\2026-10-31
hallazgos: 5; integridad: verificada (4 artefactos)
```

El `report.pdf` se imprime con chromium headless desde el mismo HTML. Si no hay
navegador instalado, la demo avisa (`aviso: no se genero report.pdf (...)`) y se
queda con `report.md` y `report.html`; entonces `verify` reporta 3 artefactos.

En el entregable quedan `report.md`, `report.html`, `report.pdf`, `evidence.json`,
`findings.csv`, `findings.json`, `hashes.json`, `session.json` y `artifacts/` (la
captura de ejemplo).
`verify` sobre la carpeta entregada también da `OK`: la copia conserva los hashes.

Codigos de salida y errores reales observados:

| Caso | Exit | Mensaje |
|---|---|---|
| `deliver` normal | 0 | `entregable: <dest>\<cliente>\<fecha>` |
| `deliver` repetido sin `--force` | 1 | `error: <dest>\... ya existe; usa --force para sobrescribir` |
| `deliver` de una sesion abierta | 1 | `error: la sesion no esta cerrada; no se puede entregar` |
| `deliver` de una sesion inexistente | 1 | `error: sesion no encontrada: <id>` |
| `verify` con un hash alterado | 1 | `resultado: FALLA, la evidencia no verifica` |

`--cliente` sanea el nombre para la carpeta (sin separadores ni puntos suspensivos;
los espacios se convierten en guiones). Sin `--cliente` se usa el cliente de la sesion,
y si no hay, `interno`.

## Gate de accesibilidad y responsive (axe + 390 px)

La consola se sostiene sobre dos comprobaciones automatizadas, enlazadas en CI
(`.github/workflows/ci.yml`) y reproducibles con un solo comando desde la raiz del
repo. Comprobado el 2026-10-31: sale con `exit 0`.

```bash
# desde la raiz del repo, con el entorno activado
python scripts/a11y_gate.py
```

Que hace, en un solo paso:

1. Monta un **estado limpio propio** en una carpeta temporal: la demo sintetica
   (`m5wireless demo`) crea una sesion cerrada con 5 hallazgos. No se usa
   `data/axe_demo` ni las sesiones del usuario, y la carpeta se borra al acabar.
2. Levanta el dashboard en un puerto efimero (por defecto `8123`).
3. Arranca su propio Chrome/Chromium headless en el puerto CDP `9333` (no
   interfiere con el navegador de desarrollo en `9222`).
4. Pasa **axe-core** (`scripts/axe_check.js`) y la medicion de desbordamiento
   horizontal (`scripts/responsive_check.js`) por `/` y por `/evaluacion`.

Criterios del gate y codigos de salida:

| Criterio | Umbral |
|---|---|
| Violaciones axe de impacto `serious` o `critical` | 0 (las `moderate`/`minor` se listan, no bloquean) |
| Desbordamiento horizontal a 390 px en `/` y `/evaluacion` | `scrollWidth <= 390` y 0 elementos fuera del viewport |

| Exit | Significado |
|---|---|
| 0 | Gate verde |
| 1 | Hay violaciones blocking o desbordamiento |
| 2 | Faltan requisitos (Node, `axe-core` o un Chrome/Chromium) |

Opciones utiles:

```bash
python scripts/a11y_gate.py --width 390 --port 8123 --paths /,/evaluacion
M5W_CHROME_BIN="/usr/bin/chromium" python scripts/a11y_gate.py
```

Requisitos: Node 18+ (usa el `WebSocket` global), `axe-core` en `node_modules`
(`npm install --no-save axe-core`) y un Chrome o Chromium. El binario se puede
fijar con `M5W_CHROME_BIN` y el endpoint CDP con `--cdp`.

En GitHub Actions el paso se llama **gate a11y (axe-core + 390 px en / y
/evaluacion)**: instala `axe-core` y `chromium` si no estan, y ejecuta el mismo
script. Si el gate falla, el workflow falla.

Los dos fixes que hicieron verde el gate quedan en el codigo: `#console` de `/`
con `role="region"`, `aria-label` y `tabindex="0"` (axe reportaba
`scrollable-region-focusable`, impacto `serious`), y `.finding` con
`min-width: 0` y `overflow-wrap: anywhere` (a 390 px la evidencia en mono
ensanchaba la pagina: `scrollWidth` 446 con 38 elementos fuera).

## API

| Metodo | Ruta | Que hace |
|---|---|---|
| GET | `/api/sessions` | Lista sesiones y la sesion viva |
| POST | `/api/sessions` | Crea una sesion |
| GET | `/api/sessions/{id}` | Detalle de una sesion |
| PATCH | `/api/sessions/{id}` | Edita metadatos |
| POST | `/api/sessions/{id}/close` | Evalua reglas, cierra y genera informe |
| GET | `/api/sessions/{id}/findings` | Hallazgos de la sesion (filtros `severidad`, `estado`) |
| GET | `/api/findings` | Hallazgos de todas las sesiones |
| PATCH | `/api/findings/{id}` | Triaje |
| POST | `/api/sessions/{id}/report?fmt=md,html` | Genera el informe y verifica integridad |
| GET | `/api/sessions/{id}/report?fmt=md\|html` | Descarga el informe |
| GET | `/api/sessions/{id}/evidence` | Evidencia JSON, hashes y verificacion |
| GET | `/api/sessions/{id}/findings.csv` | Hallazgos en CSV (filtros `severidad`, `estado`) |
| GET | `/api/sessions/{id}/geojson` | Export GeoJSON de la sesion |
| GET | `/api/sessions/{id}/kml` | Export KML de la sesion |
| GET | `/api/sessions/diff` | Comparacion entre dos sesiones (G2.1/G2.2) |
| POST | `/api/sessions/{id}/import/pcap` | Importar un pcap (G3.1) |
| GET | `/api/export/splunk/status` | Estado del HEC; el token nunca se devuelve |
| POST | `/api/export/splunk/test` | Prueba de conexion al HEC |
| POST | `/api/export/splunk` | Enviar observaciones al HEC (max 2000 eventos) |

Todas las rutas `/api/*` exigen la cookie de sesion `m5w_ui` (se siembra al
visitar `/` o `/evaluacion`) o la cabecera `X-M5W-Token`.

## Documentacion legacy

El aviso para el repo antiguo `wifi-marauder-viewer` esta archivado en
[legacy/legacy-wifi-marauder-viewer-README.md](legacy/legacy-wifi-marauder-viewer-README.md).
Se conserva porque sigue siendo el texto que hay que pegar en ese repo antes de
archivarlo en GitHub; no es documentacion de Spectra.
