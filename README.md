# Spectra

Spectra lee la salida de un firmware de auditoria WiFi (Marauder, Evil-M5Project, Bruce, ...) y convierte esa captura en un informe de evaluacion con hallazgos triados, evidencia hasheada y cadena de custodia.

**Marca y identificadores tecnicos.** La marca visible es Spectra. `m5wireless` (comando de consola y modulo), `m5stick-wireless-viewer` (paquete de PyPI) y `m5wireless/evidence/1` (schema de la evidencia) son identificadores tecnicos y no cambian (T-F2-03).

## Pantallas

Capturas reales de la interfaz, regeneradas el 2026-10-31 con Chrome (CDP) sobre la demo sintetica
(`m5wireless demo --serve`, `scripts/ui_shot.js`). Los SSID y BSSID que se ven son inventados
(`Movistar_1A2B`, `GuestNet-5G` y un registro sin SSID; BSSID `aa:bb:cc:dd:ee:01`,
`11:22:33:44:55:66`, `de:ad:be:ef:00:99`): no hay datos de terceros en las imagenes.

| Consola de redes, 1440 px | Evaluacion de hallazgos, 1440 px |
| --- | --- |
| ![Consola de redes a 1440 px](docs/img/home-1440.png) | ![Evaluacion de hallazgos a 1440 px](docs/img/evaluacion-1440.png) |

| Consola de redes, vista movil 390 px | Evaluacion de hallazgos, vista movil 390 px |
| --- | --- |
| ![Consola de redes a 390 px](docs/img/home-390.png) | ![Evaluacion de hallazgos a 390 px](docs/img/evaluacion-390.png) |

## Prueba en 5 minutos

```bash
git clone https://github.com/PoisonXploIT/m5wireless.git
cd m5wireless
pip install .
m5wireless demo
```

La demo no necesita hardware: carga un fixture sintetico, cierra la sesion, aplica el catalogo de
reglas y escribe el informe. Salida real verificada el 2026-10-31 (Python 3.12, repo en 4.0.0 tras el bump de T-F5-05):

```text
escrito: data/sessions/20261031-demo-de-evaluacion/report.md
escrito: data/sessions/20261031-demo-de-evaluacion/report.html
escrito: data/sessions/20261031-demo-de-evaluacion/report.pdf
escrito: data/sessions/20261031-demo-de-evaluacion/evidence.json
escrito: data/sessions/20261031-demo-de-evaluacion/findings.csv
sesion: 20261031-demo-de-evaluacion
hallazgos: 5
artefacto de ejemplo: .../artifacts/demo_capture.pcap
artefactos hasheados: 1
```

Abrir el informe: `report.md` o `report.html` en esa carpeta. Para comprobar la integridad de la
evidencia (SHA-256 de la captura y de los artefactos):

```bash
m5wireless verify data/sessions/20261031-demo-de-evaluacion
# resultado: OK, la evidencia verifica
```

Para ver la consola de evaluacion (crear sesion, triar hallazgos, descargar el informe) tras la
demo, instala el extra web y sirve:

```bash
pip install ".[web]"
m5wireless demo --serve          # http://localhost:8000/evaluacion
```

Flujo real con dispositivo o con un log grabado:

```bash
m5wireless run --source serial --port COM3      # captura en vivo + interfaz web en :8000
# en /evaluacion: crear sesion (nombre, cliente, operador, lugar, alcance, dispositivo) y
# pulsar "Cerrar y evaluar": se aplica el catalogo, se generan los hallazgos y el informe.
# Cada hallazgo se tria (abierto / aceptado / falso positivo / corregido) y se descarga
# en Markdown o HTML.
```

Sin interfaz:

```bash
m5wireless session --nombre "Auditoria WiFi" --operador Sammi --lugar "Planta 2" \
  --alcance "Redes del piso 2" --dispositivo "M5StickC Plus2"
m5wireless close --session 20261024-demo --csv hallazgos.csv
m5wireless report --session 20261024-demo --fmt md,html
m5wireless findings --session 20261024-demo --output hallazgos.csv
m5wireless deliver --session 20261024-demo --cliente Acme --dest C:\Auditorias-WiFi
```

Cada sesion deja en `data/sessions/<id>/`: `session.json`, `findings.json`, `report.md`,
`report.html`, `evidence.json`, `hashes.json` y `artifacts/`.

## Que hace, en concreto

- **Lee** la salida serial, un log, una SD montada o la WebUI del dispositivo, y la normaliza a
  redes, clientes y observaciones.
- **Evalua** la captura con un catalogo determinista de 10 reglas (version del catalogo registrada
  en el informe).
- **Informa**: Markdown, HTML y PDF con portada de marca, resumen ejecutivo, hallazgos por
  severidad, recomendaciones y una seccion de "comprobaciones no evaluadas" para que la ausencia
  de hallazgo no se lea como cumplimiento.
- **Custodia**: evidencia JSON canonica, SHA-256 de la evidencia y de cada artefacto, export CSV y
  entrega a cliente con `m5wireless deliver`.

## Catalogo de reglas (v1, 10 reglas)

Verificado contra `src/m5wireless/findings/registry.py` y los ficheros de
`src/m5wireless/findings/rules/` el 2026-10-31. Detalle en [docs/reglas.md](docs/reglas.md).

| Regla | Severidad | Que detecta | Estado |
|---|---|---|---|
| `WIFI-OPEN` | alta | Red sin autenticacion (seguridad `open`/`none`) | implementada |
| `WIFI-WEP` | alta | Red con WEP | implementada |
| `WIFI-WPS` | media | WPS activado, solo si la fuente aporta el flag | registrada; ningun parser de log lo aporta hoy |
| `WIFI-HIDDEN` | info | SSID vacio con BSSID visible | implementada |
| `WIFI-EVILTWIN` | alta | Mismo SSID, BSSID distinto y seguridad o canal distinto | implementada |
| `WIFI-CLIENT-OPEN` | alta | Cliente asociado a una red abierta | implementada |
| `WIFI-OUI-INFRA` | media | BSSID con OUI de movil o virtual en una red de infraestructura | implementada |
| `WIFI-CHANNEL-CONGESTION` | baja | Seis o mas redes en el mismo canal | implementada |
| `WIFI-TRANSIENT` | info | Red vista una sola vez que no vuelve | implementada |
| `WIFI-CONFIG-DRIFT` | media | Un mismo BSSID cambia de seguridad o de canal entre dos sesiones | implementada |

Regla de oro: **si el firmware no entrega el dato, la regla no se escribe**. No se infiere lo que la
captura no contiene.

## Limites honestos

- **No es un capturer.** La captura la hace el firmware del dispositivo. Para escanear el aire con
  mayor sensibilidad, cobertura o canales, Kismet o airodump-ng son mejores herramientas; Spectra
  trabaja sobre lo que esas fuentes (o el stick) producen.
- **No hace pruebas activas.** No inyecta trafico, no ataca APs, no fuerza autenticaciones, no
  descifra nada. Solo lee y evalua lo capturado. Cualquier prueba activa requiere autorizacion
  escrita del titular de la red; este proyecto no la ejecuta ni la facilita. Lo que si registra
  es esa autorizacion: `--active-scan-authorized` y `--active-scan-auth-id Aut-123` (o la casilla
  y el campo en `/evaluacion`) dejan constancia del consentimiento en la sesion, y el informe
  lo refleja en "Alcance y metodo" como "Autorizacion para pruebas activas: Aut-123", "Autorizada
  sin referencia documental" o "No declarada".
- **La seguridad de la red solo se evalua si la fuente la aporta.** Una red sin hallazgo no es una
  red segura: puede ser una red que el firmware no reporto (seguridad, canal o clientes ausentes en
  el log). El informe lista expresamente las comprobaciones no evaluadas por falta de dato.
- **Depende del firmware.** Los firmwares WiFi Duck, Hash Monster y PacketMonitor estan como stubs
  documentados, sin fixtures reales que los confirmen.
- **El PDF requiere chromium** instalado en la maquina; sin el, la demo y el informe siguen
  funcionando en Markdown y HTML.

## Estado de PyPI y Docker

- **PyPI: verificado (2026-10-31).** `pip index versions m5stick-wireless-viewer` devuelve
  `LATEST: 3.4.0` (disponibles 3.4.0, 3.3.0, 3.2.3, 3.2.2, 3.2.1, 3.2.0, 3.0.2, 3.0.1, 3.0.0).
  El repo esta en **4.1.1** (bump local del 2026-11-06; los tags `v4.1.0` y `v4.1.1` y su release estan pendientes
  del OK del usuario. Orden de cierre
  y bloque de PyPI en `docs/COMANDOS-RELEASE-v4.1.0.md`. La ultima release publicada en GitHub es `v4.0.0`
  (tag y release del 2026-10-31, con wheel y sdist; Correccion 2026-12-28: este README decia que el bump 4.0.0
  tampoco se publico y que la ultima era la `v3.5.0`; el tag `v4.0.0` existe y su release esta publicada,
  comprobado con `git ls-remote --tags origin` y la API de releases) y en
  PyPI **no** hay nada mas alla de la 3.4.0: el job de publicación falla con `invalid-publisher`
  (el publisher OIDC del repo no esta registrado en PyPI). Consecuencia practica:
  `pip install m5stick-wireless-viewer` instala la 3.4.0, que **no** incluye la consola de
  evaluacion ni las sesiones. Instala desde el repo.
- **Docker: pendiente de verificacion (2026-10-31).** `Dockerfile` y `docker-compose.yml` existen y
  el CMD es `m5wireless demo --serve`, pero el contenedor **no se ha ejecutado**: razon concreta,
  no hay motor Docker en la maquina de desarrollo (`docker` no esta en el PATH y no existe
  `C:\Program Files\Docker`, comprobado el 2026-10-31). Habra que construirlo y probarlo en una
  maquina con Docker antes de dar la imagen por buena. La demo local si esta verificada
  (seccion anterior).

## Conectar tu dispositivo

El firmware (Marauder, Evil-M5Project, ...) corre en la M5Stick; este proyecto lee su **salida
serial** por USB. No hay que instalar nada en el stick mas alla del firmware habitual.

```bash
# 1. Conecta la M5Stick por USB y verifica que aparece (pista de placa):
m5wireless ports

# 2. Arranca captura + interfaz web (http://localhost:8000).
#    --port es opcional: sin el, autodeteccion (prefiere M5Stick/ESP32).
m5wireless run --source serial --port COM3
```

Al arrancar se imprime la conexion resuelta:
`m5wireless: serial COM3 @ 115200 (USB Serial (COM3)) [posible M5Stick (M5Stack)]`.
Si no hay ningun puerto, el error lista los encontrados y sugiere `--port`. La interfaz muestra en la
barra superior puerto, baudrate, firmware y estado (conectado / reconectando / esperando).

Sin hardware: `m5wireless run --demo` reproduce un log de ejemplo y deja la interfaz lista. Si ya
tienes un log grabado: `m5wireless run --source file --log-path scan.log`.

## Bruce (M5Stick)

Bruce no emite un log continuo: se lee su almacenamiento. Dos fuentes:

```bash
# Serial: CLI de Bruce + poller de `storage list/read` (requiere el extra [serial]).
m5wireless run --source bruce --port COM7

# WebUI HTTP: sin serial, lista y descarga pcaps por la web del dispositivo.
m5wireless run --source bruce-web --url http://172.0.0.1 --user admin --password bruce

# Si el dispositivo no tiene tarjeta SD, los pcaps viven en LittleFS:
m5wireless run --source bruce-web --url http://172.0.0.1 \
    --user admin --password bruce --fs LittleFS
```

Control remoto minimo (mismo `--url/--user/--password`):

```bash
m5wireless bruce info                 # version y uso de almacenamiento
m5wireless bruce reboot              # reinicia el dispositivo
m5wireless bruce cmd "power reboot"   # shell serial remota
```

Aviso: con el sniffer activo la WebUI bloquea la shell; `bruce reboot` es la unica salida limpia.
Los pcaps descargados por HTTP son byte-identicos a los extraidos por serial.

## Tarjeta SD montada en el PC (Bruce, Marauder, Flipper, Hound)

El denominador comun de estos firmwares es el fichero de captura en la SD. Con un lector USB, la
tarjeta se monta como un directorio del PC y la fuente `sdcard` escanea las capturas nuevas
(`.pcap`/`.cap`) hacia el mismo parser, sin depender del dispositivo encendido:

```bash
# E:/ es la SD montada; escaneo recursivo con dedup por size+mtime.
m5wireless run --source sdcard --sdcard-dir E:/

# Guardar copia de cada captura procesada:
m5wireless run --source sdcard --sdcard-dir E:/ --artifacts-dir data/artifacts
```

El directorio tambien se puede fijar con `M5W_SDCARD_DIR` o `m5wireless.toml` (`[run] sdcard_dir`).
Los eventos se etiquetan como `sdcard` en la interfaz y en los exportes.

### Tarjeta USB WiFi en modo promiscuo (monitor) sin dispositivo

Si no hay ESP32 y se quiere capturar el aire directamente, una tarjeta USB WiFi externa
(Alfa, RTL8811AU/AW, RT2500...) puesta en modo monitor alimenta la fuente `pcap-live`.
Scapy es un **extra opcional** (`pip install m5wireless[pcap-live]`) y en Windows exige
npcap y permisos de administrador:

```bash
m5wireless pcap-interfaces                                  # que interfaces puede abrir Scapy
m5wireless run --source pcap-live --interface "Wi-Fi USB"  # captura en vivo
m5wireless run --source pcap-live --interface "Wi-Fi USB" --pcap-duration 60 --pcap-max-frames 5000 \
    --artifacts-dir data/artifacts
```

Linux: `sudo iw <iface> set type monitor` antes de arrancar. Solo se procesan **beacon** y
**probe response** (frames de gestion): la fuente es pasiva, no inyecta ningun paquete ni
ejecuta pruebas activas. Cada frame se acumula ademas en un pcap (linktype 105) en
`data/artifacts/pcap_live_<interface>.pcap`, reevaluable con el parser de pcaps.
Sin Scapy, sin npcap o sin permisos, el comando sale con **exit 1** y un mensaje
instructivo; no derriba la app y `--source wlan` (netsh en Windows, iw/nmcli en Linux) sigue funcionando.

### Importar pcaps desde la interfaz web

Si el servidor ya esta en marcha con otra fuente (serial, demo...), el boton **Importar** del pie de
la pantalla abre un navegador de ficheros: eliges un `.pcap`/`.cap` o una carpeta completa (la SD
montada, capturas sueltas) y sus eventos entran en vivo en la tabla, la consola y los exportes. Solo
procesa ficheros nuevos: el store absorbe las repeticiones, asi que reimportar una carpeta es barato.

Solo es navegable desde el propio equipo (localhost): el servidor escucha en `0.0.0.0` por defecto
para el acceso movil, y el filesystem del anfitrion no se expone a la red.

### Sesion de la WebUI (Host validado + token)

Desde la P0.1 de seguridad, la superficie web tiene dos controles:

- **`Host`**: solo se admiten `localhost`, `127.0.0.1` y `::1`. Un `Host` ajeno responde `403`, lo
  que cierra el DNS rebinding (una pagina externa que resuelva su dominio a 127.0.0.1 no puede
  hablar con el puerto local). Para acceder por una IP o un nombre de LAN, declaralo:
  `M5W_ALLOWED_HOSTS` (separado por comas) o `create_app(allowed_hosts=[...])`.
- **Token de sesion**: `/api/*` (incluido el SSE `/api/events`) exige el token, en la cookie
  `m5w_ui` (`HttpOnly`, `SameSite=Strict`, emitida al entrar en `/` o `/network`) o en la cabecera
  `X-M5W-Token` para clientes de script. El token sale de `M5W_UI_TOKEN` o de `<data_dir>/.ui_token`
  (creado con permisos 0600; `data_dir` es el directorio de la SQLite, o `data/`). Sin sesion, la
  API responde `401`.

```bash
m5wireless serve --source serial --port COM3   # sesion: token en .ui_token
m5wireless serve --source file --log_path scan.log
# curl -H "X-M5W-Token: $(cat data/.ui_token)" http://localhost:8000/api/networks
```

### Seguridad antes de usar la WebUI de Bruce en campo

Los defaults de fabrica del firmware Bruce son publicos:

- AP: SSID `BruceNet`, password `brucenet`, IP fija `172.0.0.1/24` sin DHCP (el cliente necesita IP
  estatica, p. ej. `172.0.0.2`).
- WebUI: usuario `admin`, password `bruce`.
- El sniffer emite con SSID oculto `BruceSniffer`.

Un dispositivo en modo sniffer + AP con credenciales publicas es accesible para cualquiera en la red:
cambia el user/pwd de la WebUI y la password del AP antes de llevarlo a campo (configuracion desde la
shell de Bruce).

## Integraciones (SIEM, MCP y TIP)

Spectra tiene cuatro salidas externas, todas configurables por entorno o argumento
(sin claves en el repositorio). Detalle y ejemplos probados en
[docs/siem.md](docs/siem.md) y [docs/mcp.md](docs/mcp.md):

| Salida | Como se activa | Formato |
|---|---|---|
| Webhook de cierre | `M5W_WEBHOOK_URL`, `M5W_DISCORD_WEBHOOK` o `--webhook` | JSON generic, embed de Discord o lineas CEF (`--webhook-kind cef`) |
| CSV de hallazgos | `close --csv`, `findings --output` o `GET /api/sessions/{id}/findings.csv` | CSV una fila por hallazgo, listo para Splunk o Excel |
| Splunk HEC en vivo | `M5W_SPLUNK_HEC_URL` + `M5W_SPLUNK_HEC_TOKEN` (ver seccion abajo) | JSON por observacion, por lotes |
| STIX 2.1 | `m5wireless export --session <id> --fmt stix` | Bundle STIX para MISP u OpenCTI |
| Servidor MCP | `m5wireless mcp --db data/demo.db` | JSON-RPC por stdio: sesiones, hallazgos, informe y cierre |

Regla de seguridad de los webhooks: `http://` solo para loopback; `https://` admitido
y, si se declara `M5W_WEBHOOK_ALLOWED_HOSTS`, el host debe estar en la allowlist. Un
fallo de envio no rompe el cierre de la sesion.

## Splunk HEC

Se activa automaticamente cuando hay URL y token configurados (`M5W_SPLUNK_HEC_URL` y
`M5W_SPLUNK_HEC_TOKEN`, o la seccion `[splunk]` del toml); el colector reenvia cada evento sin accion
manual. Robustez: envio por lotes, cola en memoria con spool a disco opcional
(`max_queue_size`/`spool_path`) y circuit breaker tras fallos consecutivos. `verify=True` por defecto;
desactivar la verificacion TLS es solo via configuracion explicita (`verify_ssl = false`).

## Marca del informe y de la interfaz

La portada del informe (HTML y PDF, que se imprime del mismo HTML) y la cabecera de la UI se
configan por variables de entorno, sin tocar codigo:

| Variable | Que hace | Defecto |
|---|---|---|
| `M5W_BRAND_NAME` | Nombre de la marca en la portada y en la cabecera | `Spectra` |
| `M5W_BRAND_TAGLINE` | Frase de marca bajo el nombre | tagline de Spectra |
| `M5W_BRAND_LOGO` | Ruta a un PNG/JPG/WebP/GIF/SVG, o una `data:image/...` | emblema SVG embebido |

La portada muestra marca, operador, cliente, fecha de generacion, version de la aplicacion, version
del catalogo de reglas, id de sesion y un bloque de integridad: el SHA-256 de la evidencia (JSON
canonico) y los hashes de los artefactos de la sesion. Ningun hash se inventa: se calcula al generar
el informe. Un logo inexistente o de un tipo no admitido no rompe nada: cae al emblema por defecto.
El logo se incrusta como data URI, de modo que el informe sigue autocontenido (sin CDN) y la CSP de
la UI (`img-src 'self' data:`) se cumple.

```bash
M5W_BRAND_NAME="Acme Security Labs" m5wireless report --session <id> --fmt html,pdf
```

## Docker

```bash
docker compose up                 # demo: sesion cerrada con 5 hallazgos en :8000
docker compose up -d m5wireless   # evaluacion sobre ./data/scan.log
docker compose --profile splunk up -d
```

Estado: **pendiente de verificacion** (razon concreta en la seccion "Estado de PyPI y Docker"). La captura serial en vivo se
recomienda como host nativo (USB); el log lo aporta el volumen `./data`.

## Configuracion

CLI > variables de entorno `M5W_*` > fichero `m5wireless.toml` (./ o ~/.config/m5wireless/).

```toml
[run]
source = "file"
log_path = "scan.log"
firmware = "auto"
web_port = 8000

[splunk]
url = "https://splunk:8088/services/collector/event"
token = "..."
verify_ssl = true
```

Otros subcomandos: `m5wireless export csv|json --input scan.log --firmware marauder --output out.csv`
(conversion offline sin servidor) y `m5wireless snapshot --url http://localhost:8000 --interval 60
--dir snapshots` (guardar la interfaz HTML periodicamente, legacy `auto_save_html`).
Subcomandos añadidos en 4.0.0: `wifi`, `diff`, `mcp` y `pcap-interfaces`.

## Posicion de la evaluacion y export geoespacial (G4.2)

La coordenada es **opcional**. Se puede fijar a mano o dejar que la CLI la detecte:

```bash
# Coordenadas fijadas por el operador (la via mas defendible)
m5wireless run --source wlan --lat 40.4 --lon -3.7
m5wireless demo --lat 40.4 --lon -3.7

# Deteccion automatica: GPS serie NMEA y, si no, la API de localizacion de Windows
m5wireless run --gps --gps-port COM3 --gps-baudrate 9600
```

Orden de prioridad: `--lat/--lon` > `M5W_LAT`/`M5W_LON` > GPS serie (pyserial, sentencias
GGA/GLL/RMI) > API de localizacion de Windows (requiere `pywinrt`, no es dependencia). Si
ninguna via funciona, la sesion se queda sin coordenadas y el export lo declara: no se escribe
un `0,0` que fingiría una ubicación.

Export de una sesion cerrada o abierta:

```bash
m5wireless export --session 20261106-demo-de-evaluacion --fmt geojson --output redes.geojson
m5wireless export --session 20261106-demo-de-evaluacion --fmt kml --output redes.kml
```

GeoJSON (RFC 8223): un feature por BSSID observado, con `channel`, `rssi`, `security`,
`wps`, `n_clients` y `first_seen`/`last_seen`, mas un feature con el punto de escaneo.
Geometria en WGS84 y orden `[longitud, latitud]`. Sin coordenadas, `geometry: null` y
`metadata.positioned: false`. KML 2.2: un `<Placemark>` por red, apto para Google Earth;
sin coordenadas el placemark se lista pero no se dibuja. Endpoints equivalentes:
`GET /api/sessions/{id}/geojson` y `GET /api/sessions/{id}/kml`.

Nota de honestidad: la coordenada es **la del escaneo**, no la del router. Desde G4.3
cada red guarda la posicion en la que se observo (`lat`, `lon`, `gps_source` por BSSID);
si una red no la tiene, el export usa la de la sesion y lo dice en `position_note`.

## Modo de campo (wardriving)

Para recorrer una zona recogiendo redes de forma pasiva, sin navegador ni hardware
externo, la guia completa esta en [docs/wardriving.md](docs/wardriving.md):

```bash
# una pasada de la antena del PC, sin levantar la web, con base en disco
m5wireless wifi --lat 40.42 --lon -3.70 --json
m5wireless run --source wlan --max-scans 40 --no-web --db-path data/wardriving.db

# captura en vivo con una tarjeta USB en modo promiscuo (extra pcap-live)
m5wireless pcap-interfaces
m5wireless run --source pcap-live --interface "Wi-Fi" --max-frames 5000
```

El panel **Nuevas redes wifi** del dashboard muestra las redes que llegan de `wlan` o de
`pcap-live` desde que se abre la pagina, con su badge de posicion. El wardriving es
pasivo: cualquier prueba activa se declara aparte con `--active-scan-authorized` y su
referencia documental.

## Firmwares soportados

| Firmware | Estado |
|----------|--------|
| WiFi Marauder (M5StickC/ESP32) | Implementado |
| Evil-M5Project (M5Stick Plus 2) | Implementado |
| Bruce (M5Stick) | Implementado (serial y WebUI) |
| WiFi Duck, Hash Monster, PacketMonitor | Stubs documentados, pendiente de fixtures reales |

## Estado

v4.1.1: H1.1-H1.3 (degradado azul en paneles, contraste medido sobre el degradado y gate a11y
a 390 px) y H2.1-H2.3 (scapy/npcap, `docs/pcap-live.md`, cadena `pcap-live` validada y modo
monitor BLOQUEADO por hardware) sobre las G1-G5 de la 4.1.0. Bump local y guia de release;
tag, release GitHub y PyPI pendientes del OK del usuario.
v4.1.0: G1-G5 cerradas (JSON/CEF/STIX/MCP, `diff` y `WIFI-CONFIG-DRIFT`, import pcap por UI,
TTL de `WlanSource`, fuente `pcap-live`, consentimiento de pruebas activas, GPS y wardriving,
docs de SIEM/MCP/wardriving y e2e de integraciones). Bump local y guia de release; tag,
release GitHub y PyPI pendientes del OK del usuario.
v4.0.0: preparacion de la release (bump, CHANGELOG, gates de cobertura y accesibilidad en CI,
validacion del ciclo completo sobre una captura real propia). Tag y publicacion pendientes del
OK del usuario. (Correccion 2026-12-28: el tag `v4.0.0` si se cerro y su release de GitHub esta
publicada con wheel y sdist; en PyPI sigue sin haber nada de la 4.x, el tope sigue siendo la 3.4.0.)
v3.5.0: consola de evaluacion (`/evaluacion`) con sesiones, hallazgos, triaje, informe
Markdown/HTML/PDF autocontenido, evidencia con hashes, export CSV y webhooks (Discord/generic).
v3.4.0: importador de capturas desde la interfaz web. v3.0.1: claridad de conexion
(`m5wireless ports`, salida explicita al arrancar, widget de estado, modo `--demo`). v3.0.0:
modelos, parsers, stores, fuentes, colector, interfaz web en vivo (SSE), export CSV/JSON, CLI
unificada y Docker. Seguimiento de fases en `SEGUIMIENTO.md`.

## Desarrollo

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"   # Windows
# o: source .venv/bin/activate && pip install -e ".[dev]"  # Linux/macOS

.venv/Scripts/python -m pytest
.venv/Scripts/python -m ruff check src tests
.venv/Scripts/python -m mypy src/m5wireless --strict
```

## Licencia

MIT. Ver `AUTHORS.md` para creditos de los proyectos originales.

---

## Contacto

- Pagina: [sammideblas.com](https://sammideblas.com)
- Email: analista@sammideblas.com
