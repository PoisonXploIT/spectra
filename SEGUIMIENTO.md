# SEGUIMIENTO — Spectra (repo `PoisonXploIT/m5wireless`; paquete PyPI `m5stick-wireless-viewer`)

Documento de seguimiento para vaciar contexto sin perder el hilo. Cada fase/cambio
lleva su **mini prompt**: bloques copy-paste para situar a un agente en sesión nueva
tras overflow de contexto, sin necesidad de compactar.

Última actualización: 2026-11-06 — G1.1 a G1.4, G2.1, G2.2, G2.3, G3.1, G3.2, G4.1,
G3.3, G4.2, G4.3, G5.1 (documentacion de SIEM, MCP y wardriving), G5.2 (tests e2e de
integraciones), G5.3 (bump a 4.1.0 y guia de release, sin tag ni publicacion), H1.1-H1.3,
H2.1, H2.2 y H2.3 (modo monitor y cadena `pcap-live`: secciones nuevas en
`docs/pcap-live.md`, bloqueadas por hardware y con tres defectos corregidos en `pcap-live`)
**y H3.1** (bump a **4.1.1**, entrada de CHANGELOG con H1-H2 y nueva ficha
`docs/COMANDOS-RELEASE-v4.1.1.md`) **y H3.2** (tests e2e de `pcap-live`: captura real
intentada con `pytest.skip` honesto si no hay modo monitor) cerradas
(JSON normalizado,
webhook CEF, export STIX 2.1, servidor MCP, `diff`
entre sesiones, regla `WIFI-CONFIG-DRIFT`, pestana **Historial** en
`/evaluacion`, importacion de pcap, estabilidad de `WlanSource` ante fluctuacion
de BSSID, consentimiento documentado de pruebas activas y captura 802.11 en vivo
con Scapy/npcap); fases T-F1 a T-F5
ya estaban cerradas en `main`.
Última release publicada en GitHub: v3.5.0. Última publicada en PyPI: v3.4.0. El repo esta
en **4.1.1** (bump local del 2026-11-06; los tags `v4.1.0` y `v4.1.1` y sus releases estan
pendientes del OK del usuario; comandos en `docs/COMANDOS-RELEASE-v4.1.1.md` y, para la
4.1.0, en `docs/COMANDOS-RELEASE-v4.1.0.md`). Plan y decisiones en el vault
`40-IA\PROYECTOS\m5wireless\` (indice `000_m5wireless.md`).
Roadmap actual: seccion 'Continuar' — unificacion de fuentes; quedan los
items 2 (Marauder WebUI) y 3 (IQ HackRF), ambos gated por
hardware/muestra real. El gate y la evidencia de G3.3 estan en
`docs/roadmap-hardware.md` (2026-11-06).
Repo renombrado a `PoisonXploIT/m5wireless` (2026-09-10); la URL vieja
redirige con 301. El paquete de PyPI sigue siendo `m5stick-wireless-viewer`
deliberadamente (ver changelog).

---

## Frase canonica de posicionamiento (T-F4-01, fijada 2026-10-31)

Frase unica y literal, sin variantes. Es la que se usa en `pyproject.toml`, en
`README.md`, en `docs/`, en la portada del informe y en la pagina `/` (servida por
`brand_tagline()` de `src/m5wireless/brand.py`):

Spectra convierte una captura WiFi en un informe defendible con hallazgos, evidencia y cadena de custodia.

Las tareas T-F4-02, T-F4-03 y T-F4-04 citan esta frase tal cual; no se admite ninguna
otra redaccion de la tagline.

## PROMPT DE RETOMADA (copiar en sesión nueva)

ÚNICA copia vigente del prompt: se actualiza aquí tras cada cierre de fase.
No duplicar en otras secciones (motivo: el prompt duplicado de la seccion
'Continuar' derivó y quedó obsoleto apuntando a v3.1).

```text
Continúa Spectra (repo github.com/PoisonXploIT/m5wireless; el comando y el
modulo siguen siendo `m5wireless`; el paquete de PyPI sigue siendo
m5stick-wireless-viewer) en C:\Users\usuario\m5stick-wireless-viewer
(rama main; v3.4.0 publicada en PyPI con importador de capturas;
394 tests passed + 2 skipped; ruff + mypy --strict limpios; la suite esta hoy (2026-11-06) en
766 passed + 3 skipped tras G1.1-G1.4, G2.1, G2.2, G2.3, G3.1, G3.2, G4.1, G3.3
(`pcap-live`), G4.2 (posicion GPS opcional + export GeoJSON/KML), G4.3
(coordenada por red, wardriving) y G5.2 (tests e2e de integraciones: 17 tests en
`tests/test_e2e_integrations.py` + 14 unitarios de refuerzo; cobertura 90% global,
`findings/` 98% y `report/` 99%). Lee SEGUIMIENTO.md
(changelog v3.4.0). G2.3 cerrada (2026-11-06): pestana Historial en `/evaluacion` con sesiones
cerradas del mismo alcance/cliente, conteos por severidad y boton de comparacion que
llama a `GET /api/sessions/diff` (equivalente a `m5wireless diff --session-a ... --session-b ...`).
G3.1 cerrada (2026-11-06): `/evaluacion` permite subir un pcap desde el panel
**Importar pcap** (`POST /api/sessions/{id}/import/pcap`, cuerpo raw octet-stream,
sin python-multipart); la sesion cerrada responde 409.
Correccion (2026-11-06, G3.2 follow-up): el panel "Nuevas redes wifi" seguia
visualmente desencajado porque estaba fuera de `<main class="grid">`. Se movio
el `<section class="panel new-wifi">` dentro de `<main class="grid">` justo
antes del panel de la tabla de redes, y se quito el `margin-top: 14px` propio
que lo separaba del resto. Calidad verificada: pytest 637 passed, 2 skipped;
ruff y mypy --strict limpios.

G3.2 cerrada (2026-11-06): la fluctuacion de escaneos de netsh no elimina redes.
`WlanSource` mantiene un baseline en memoria de BSSIDs vistos (`baseline_bssids()`,
`visible_bssids()`) y el store calcula la antiguedad con `last_seen`: `ttl_sec()`,
`is_stale()`, `get_active_networks()`, `get_stale_networks()` en `AbstractStore`;
TTL configurable con `M5W_WLAN_TTL_SEC` (defecto 300 s), `--wifi-ttl` en `run` y
`--ttl` en `wifi`. Evidencia: `tests/test_wlan_ttl.py` (5 tests: 2 BSSID -> 1 BSSID
-> 0 BSSID; la red que no reaparece queda 'old' pero sigue en el store) y
`m5wireless wifi` sigue funcionando.
G4.1 cerrada (2026-11-06): consentimiento declarado para pruebas activas sin
ejecutarlas. `Session` gana `active_scan_authorized: bool` y
`active_scan_auth_id: str`; `create_session`/`get_live_session` los aceptan; CLI
`demo`/`session`/`run`/`close` reciben `--active-scan-authorized` y
`--active-scan-auth-id`; `/evaluacion` anade checkbox + input de ID; `report/markdown.py`
y `report/html.py` muestran la autorizacion (ID, "Autorizada sin referencia documental"
o "No declarada"). Tests en `tests/test_session_active_auth.py`.
G3.3 cerrada (2026-11-06, fuente `pcap-live`): `PcapLiveSource` captura 802.11 en
vivo de una interfaz USB en modo monitor/promiscuo con Scapy (extra opcional
`[pcap-live]`, npcap+admin en Windows), solo beacon (subtipo 8) y probe response
(subtipo 5), sin inyectar nada. Emite lineas `[pcap-live] beacon bssid=... ssid="..."
canal=... security=... wps=...` que parsea `parser/pcap_live.py` (`firmware_id`
`pcap_live`), y acumula un pcap linktype 105 reevaluable por `PcapParser` (helpers
publicos `frame_to_network`, `strip_radiotap`, `pcap_stream_header`, `pcap_record`
en `parser/pcap.py`). CLI `run --source pcap-live --interface ... --pcap-batch
--pcap-duration --pcap-max-frames`, subcomando `pcap-interfaces`, env
`M5W_PCAP_INTERFACE`, selector `pcap-live` en `/evaluacion`. Sin scapy: exit 1 con
mensaje instructivo y estado `sin_dependencia`, sin traceback. Evidencia:
`tests/test_pcap_live_source.py` (10 tests con mock). Sin tarjeta USB monitor real:
la deteccion de interfaz se apoya en Scapy (`list_interfaces()`) y en la linea de
estado; no se inventa RSSI ni canal cuando la fuente no los aporta.
G4.2 cerrada (2026-11-06): posicion opcional de la sesion. `Session` tiene
`lat`/`lon`/`gps_source` validados por `models.validate_coordinates` (rango WGS84,
par obligatorio, `0.0` es coordenada real); SQLite migra con ALTER; `session.json`
los escribe. `src/m5wireless/location.py`: `detect_position` con prioridad
`--lat/--lon` > `M5W_LAT`/`M5W_LON` > NMEA serie (pyserial, GGA/GLL/RMI) > API de
localizacion de Windows (pywinrt, best effort); sin lectura, None con aviso y sin
inventar 0,0. CLI `--lat --lon --gps/--no-gps --gps-port --gps-baudrate --gps-source`
en `run`, `session`, `report`, `close`, `demo`; `m5wireless export --session <id>
--fmt geojson|kml [--output]`. `export/geojson.py` (FeatureCollection WGS84, orden
[lon,lat], `geometry: null` sin coordenadas, `validate_geojson`) y `export/kml.py`
(KML 2.2 escapado, `placemark_count`). Endpoints `/api/sessions/{id}/geojson` y
`/kml`. Evidencia: `m5wireless demo --lat 40.4 --lon -3.7` (session.json con lat/lon,
6 features geojson validos, 6 placemarks KML parseables); `tests/test_location.py`
(23) y `tests/test_export_geo.py` (26). Sin hardware NMEA real ni pywinrt instalado:
no se afirma que el GPS funcione, solo que la degradacion es limpia.
G4.3 cerrada (2026-11-06): wardriving, la coordenada vive en cada red. `Network` y
`NetworkSeen` llevan `lat`/`lon`/`gps_source` (validadas por `validate_coordinates`);
`Collector` acepta `position_provider` y estampa cada `NetworkSeen` sin coordenada
(`collector.positioned_events` lo cuenta); `MemoryStore` y `SQLiteStore` la guardan y un
escaneo sin GPS no la borra (COALESCE en SQLite, guardas en memoria). SQLite migra
`networks` (lat, lon, gps_source) y `observations` (lat, lon) con ALTER. `/api/networks`
y el SSE exponen lat/lon/gps_source por red; el panel **Nuevas redes wifi** muestra el
mini badge de posicion (`.new-wifi-pos`). GeoJSON usa la coordenada de la red y degrada
al punto de la sesion (`position_source`, `metadata.positioned_networks`); KML escribe
`<Point>` por placemark con esa coordenada. CLI: `run --max-scans`, `run --no-web`
(headless) y `wifi --lat/--lon/--gps`. Evidencia: `m5wireless run --source wlan --lat 40.0
--lon -3.0 --max-scans 1 --no-web --db-path data/wardriving-check.db` (1/1 redes con
coordenada) y `export --session 20261106-viva --fmt geojson|kml` (features con Point,
2 placemarks). `tests/test_wardriving.py` (21 tests con mocks de ubicacion). Suite:
717 passed, 2 skipped (re-verificado 2026-11-06); ruff y mypy --strict limpios.
G5.1 cerrada (2026-11-06): docs de integraciones y guia de campo. Nuevas fichas
`docs/siem.md` (9333 B: webhook generic/CEF, CSV, Splunk HEC, STIX 2.1) y
`docs/wardriving.md` (8371 B: fuentes `wlan` y `pcap-live`, posicion por red,
GeoJSON/KML, protocolo de campo). `docs/mcp.md` revisada (4655 B, sigue vigente).
`docs/integraciones.md` reescrito como hub (3575 B). README gana las secciones
**Integraciones (SIEM, MCP y TIP)** y **Modo de campo (wardriving)**. La mini-nota
del panel **Nuevas redes wifi** (`src/m5wireless/web/templates/index.html`) ya
dice que las redes llegan de `wlan` o de `pcap-live`. Evidencia: webhook CEF
capturado en un listener local 127.0.0.1:8871 (2847 bytes, 5 lineas CEF), bundle
STIX de 29 objetos, GeoJSON de 6 features y KML de 6 placemarks; `grep -rn
'Pendiente de redactar' docs/` vacio; suite 717 passed, 2 skipped; ruff y
mypy --strict limpios.
G5.2 cerrada (2026-11-06, tests e2e de integraciones): nuevo `tests/test_e2e_integrations.py`
(17 tests) que encadena el flujo real: fuente `pcap-live` mock -> sesion en SQLite ->
subida de pcap por la UI (`/api/sessions/{id}/import/pcap`, 200 y 409 si esta cerrada) ->
hallazgos -> export JSON coincidente entre CLI, API y MCP -> cierre con webhook CEF a un
listener HTTP local (numero de lineas == numero de hallazgos, severidad CEF ordenada) ->
diff de dos sesiones por CLI y por `/api/sessions/diff` (red nueva, cambio wpa2->open,
cambio de clientes, sin desapariciones inventadas) -> servidor MCP por stdio sobre esa
misma BD. Refuerzo unitario: `tests/test_findings_engine_edges.py` (9 tests) y
`tests/test_report_pdf_edges.py` (5 tests, chromium stub). Evidencia comprobada el
2026-11-06: `pytest --cov=m5wireless --cov-report=term-missing -q` **748 passed, 2 skipped**
en 71 s (re-contado el 2026-11-06 a las 18:34); cobertura TOTAL 90% (antes 89%); `findings/` 98%
(engine.py 100%, antes 89%);
`report/` 99% (pdf.py 100%, antes 88%); `mcp/server.py` 81% (antes 51%);
`ruff check src tests` All checks passed; `mypy --strict src/m5wireless` sin issues en
80 source files. Sin `git push` ni release.
G5.3 cerrada (2026-11-06, bump y release preparada): `pyproject.toml` pasa a
`version = "4.1.0"`; CHANGELOG.md abre con la seccion `4.1.0 - 2026-11-06 (preparada,
pendiente de publicar)` que resume G1-G5 con sus comandos de comprobacion; nueva ficha
`docs/COMANDOS-RELEASE-v4.1.0.md` (orden de cierre, bloque de PyPI y Docker). NO se taguea,
NO se hace push, NO se publica en PyPI: ASK_USER. Evidencia: `git tag -l` sigue sin `v4.1.0`
(ultimo tag `v4.0.0`); suite 748 passed + 2 skipped; ruff y mypy --strict limpios; `m5wireless
--version` responde 4.1.0 (hay que refrescar la metadata editable del venv tras el bump:
`pip install -e .`, o sin red renombrar el `dist-info` a `...-4.1.0.dist-info`).
H1.1 cerrada (2026-11-06, fondo uniforme de paneles): `:root` de
`src/m5wireless/web/static/css/style.css` (lineas 42-47) define
`--panel-gradient-start: #214ea7` y
`--panel-gradient: linear-gradient(180deg, var(--panel-gradient-start), var(--panel))`.
Se aplica `background: var(--panel-gradient)` a `.panel` (linea 544), `.stat` (307),
`.console-panel` (897) y `.tech-panel` (2450, regla nueva). `--panel` (#10151f),
`--panel-2` (#141a26) y `--panel-3` siguen vigentes para variantes claras; el fondo
viejo para rollback es `linear-gradient(180deg, var(--panel-2), var(--panel))` (queda
documentado en el comentario de `:root`). Evidencia comprobada el 2026-11-06:
`grep -n '214ea7' src/m5wireless/web/static/css/style.css` devuelve UNA linea (46, dentro
de `:root`); test nuevo `test_panels_share_the_blue_gradient` en `tests/test_web_ui.py`
blindan la variable, su aplicacion a los cuatro selectores, la ausencia del hex fuera de
`:root` y el contraste 6.65:1 de `--text` sobre el arranque del degradado; suite
**749 passed, 2 skipped** (748 + el test nuevo), `ruff check src tests` All checks passed,
`mypy --strict src/m5wireless` sin issues en 80 ficheros y `scripts/a11y_gate.py --width 390`
con 0 violaciones serious/critical y 0 desbordamiento (scrollWidth 375). Mitigacion de
contraste incluida: `.tech-panel summary` pasa de `--text-dim` a `--text` porque en la
banda alta del degradado `--text-dim` bajar a 2.65:1 sobre `#214ea7` (medido con el helper
de contraste de `tests/test_web_ui.py`). Queda para H1.2 auditar badges, chips y textos
dim dentro de la banda alta.
H1.2 cerrada (2026-11-06, coherencia de bordes, sombras y estados en paneles degradados):
el medidor propio de contraste con fondo efectivo (CDP, mostrando el degradado muestreado
en la posicion del elemento; `scripts/contrast_check.js` y axe no lo capturan porque usan
el color solido del ancestro) dio en `/` un minimo de **3,24:1** antes del cambio. Ajustes
en `src/m5wireless/web/static/css/style.css`:
- `--panel-gradient` cierra en `--panel` al **70%** de la altura (`linear-gradient(180deg,
  var(--panel-gradient-start) 0%, var(--panel) 70%)`): la banda azul se concentra en la
  cabecera y el cuerpo queda en la superficie oscura.
- nueva variable `--text-on-band: #c9d1d9` (5,21:1 sobre el arranque del degradado) para
  etiquetas, separadores y notas dentro del degradado: `.stat-label` y `.stat-icon` (a
  `--text`), `.stat-sep`, `.stat-sub`, `.new-wifi-empty`, `.new-wifi .mini`,
  `.field label`, `.metadata-hint`, `.session-meta`, `.integrity` y `.finding-filters label`
  (antes `--text-dim`/`--text-faint`, 2,4-4,1:1 sobre la banda).
- `.badge` y `.new-wifi-pos`: superficie solida (`--panel-2`/`--panel-3`) con `box-shadow:
  var(--shadow-sm)`; el matiz de severidad queda en el texto y el borde (los fondos
  translucidos mezclaban con el azul: 2,96:1 el amber y 1,87:1 el rojo).
- `.btn-ghost`: superficie `--panel-2` y borde `--border` (antes transparente, 2,65:1).
- `.new-wifi-item`: superficie solida y el matiz de marca en el borde
  (`rgba(76,141,255,0.35)`).
- `.tech-panel .stat`: `--panel-2` solido, evita degradado encima de degradado.
- `#clients-table`/`#history-table`: celdas con `background: var(--panel)` y cabecera
  `--panel-2`, igual que `#networks-table`; las tablas siguen sin degradado propio.
Evidencia (2026-11-06): test nuevo `test_chrome_inside_gradient_panels_stays_legible` en
`tests/test_web_ui.py`; re-measure con el medidor de degradado: `/` minimo **4,88:1** y 0
offenders (179 elementos), `/evaluacion` minimo **4,70:1** y 0 offenders (58 elementos),
tambien a 390 px. Suite **750 passed, 2 skipped**; `ruff check src tests` All checks passed;
`mypy --strict src/m5wireless` sin issues (80 ficheros); `scripts/a11y_gate.py --width 390`
0 violaciones serious/critical y 0 desbordamiento (scrollWidth 375).
H1.3 cerrada (2026-11-06, accesibilidad y responsive tras el cambio visual):
`scripts/a11y_gate.py --width 390` da **GATE A11Y OK** en `/` y `/evaluacion`: 0
violaciones axe (0 serious/critical) y 0 elementos desbordados, scrollWidth **375 px**.
El gate pasaba pero media la plantilla vacia: `src/m5wireless/web/static/js/assessment.js`
tenia un **SyntaxError en la linea 148** (dos literales de string seguidos sin `+` en el
aviso de la autorizacion de pruebas activas, introducido hoy en `cf9867e1` a las 16:12).
Con el JS roto no se renderizaba ningun `.finding`, axe y el responsive median una pagina
sin contenido y el resultado era un falso positivo (hallazgos: 0, sesiones: 1). Correcciones:
- `assessment.js`: concatenacion explicita con `+`; `node --check` OK en assessment.js,
  dashboard.js y network.js.
- `scripts/axe_check.js` y `scripts/responsive_check.js` devuelven `renderizado` y fallan
  si la pagina tiene sesion seleccionada y no pinta hallazgos; `scripts/a11y_gate.py` lo
  registra como FALLA. Con el estado demo real (5 hallazgos en `/evaluacion`) el gate
  vuelve a dar OK: scrollWidth 375, 0 desbordados.
- Tests nuevos en `tests/test_web_ui.py` (regla proclive a regresion):
  `test_static_js_no_une_litales_de_string_adjacentes` (guarda Python contra el patrón
  `"..." "..."` sin `+`), `test_static_js_parsea_con_node` (`node --check` de cada JS,
  skip si no hay Node) y `test_gate_informa_si_la_pagina_renderizo_hallazgos`.
- Capturas de evidencia a 390 px (2026-11-06, carpeta de la tarea): `captura-390-raiz.png`
  y `captura-390-evaluacion.png`, sin scroll horizontal.
Suite **753 passed, 2 skipped**; `ruff check src tests` All checks passed;
`mypy --strict src/m5wireless` sin issues (80 ficheros).
H2.1 cerrada (2026-11-06, dependencias opcionales y listado de interfaces): scapy 2.8.0
instalado en el venv del repo (`pip install scapy`, resuelto desde PyPI) y npcap presente
en `C:\Program Files\Npcap` (npcap.sys, npcap.cat, NPFInstall.exe). `m5wireless
pcap-interfaces` (2026-11-06) sale **0** y lista **7** interfaces `\Device\NPF_...`
(Wi-Fi Realtek 8852CE WiFi 6E PCI-E, Ethernet Realtek, Npcap Loopback, 2 VMware,
Tailscale y PAN Bluetooth). **Bloque documentado**: no hay ninguna tarjeta WiFi USB
pinchada en esta maquina; el Wi-Fi es interno y no admite monitor en Windows, asi que la
captura real contra una USB queda para H2.2/H2.3. Cambios: `docs/captura-monitor.md`
renombrada a `docs/pcap-live.md` con seccion **Instalacion** (paso a paso + evidencia);
`pyproject.toml` amplía el comentario del extra `[pcap-live]` (scapy>=2.5, npcap no es un
paquete pip: driver de https://npcap.com + permisos de administrador) y anade `scapy>=2.5`
a `dev`; en `source/pcap_live_source.py` la deteccion de npcap pasa a
`_npcap_detected()` (conf `use_pcap` o nombres `\Device\NPF_`) y
`explain_requirements()` ya no dice "no disponible" cuando `ok` es True (Corrección
(2026-11-06): con
scapy instalado imprimaba "dependencias o permisos insuficientes"). Sin scapy el comando
sigue sin reventar: salida **1** y mensaje instructivo (verificado simulando la ausencia:
`m5wireless: fuente pcap-live no disponible` + `motivo: scapy no esta instalado` +
`ayuda: pip install 'm5wireless[pcap-live]'`). Evidencia: `tests/test_pcap_live_source.py`
pasa de 11 a 18 tests (7 nuevos: listado con scapy, sin scapy, sin interfaces -> 2,
honestidad de `explain_requirements`, deteccion de npcap con fake scapy y su caso
defensivo). Suite del 2026-11-06: **759 passed, 3 skipped** (762 total; el skipped nuevo
es el test de "sin scapy", que salta porque scapy ya esta instalado); `ruff check src
tests` All checks passed; `mypy --strict src/m5wireless` sin issues (80 ficheros).
H2.2 cerrada con BLOQUEO de hardware (2026-11-06, modo monitor): SO Windows 11 Education
build 26300; la unica tarjeta USB WiFi pinchada es una **VIA USB2.0 WLAN**
(`USB\VID_040D&PID_3801\12345`) **sin driver** y en `Status = Error`, y no aparece en
`Get-NetAdapter` ni en `netsh wlan show interfaces`; el Wi-Fi utilisable es el interno
Realtek 8852CE WiFi 6E PCI-E (oem48.inf 6001.16.172.0), que no admite monitor en Windows.
npcap instalado y en ejecucion; scapy 2.8.0. Prueba real de 15 s sobre
`\Device\NPF_{5E5577BF-...}`: **598 paquetes, 0 con capa Dot11**, linktype 2048 (Ethernet):
npcap no entrega frames 802.11 crudos. WSL no instalado, asi que la via Linux
(`iw <iface> set type monitor`) queda documentada pero **no ejecutada**. Nuevas secciones
`## Modo monitor` (Windows probado, Linux referencial, `### BLOQUEADO`) en
`docs/pcap-live.md`. Tres defectos corregidos con evidencia: (1) `cli_keys` de
`_resolve_run_config` no aplicaba `--interface`, `--pcap-batch`, `--pcap-duration` ni
`--pcap-max-frames` (la CLI decia "necesita --interface" aunque se pasara); (2)
`scapy.sniff(interface=...)` peta con `TypeError: L2pcapListenSocket.__init__() got an
unexpected keyword argument 'interface'` en Scapy 2.8.0, corregido a `iface=`; (3) los
paquetes Ethernet de npcap se leian como subtipo 5 y fabricaban `probe response` falsos
(70 registros en 12 s): ahora `_looks_like_80211()` los descarta, `status()` informa de
`non_dot11_frames` y la linea de cierre avisa que el adaptador no esta en modo monitor;
`artifact_name()` sanea el GUID (el pcap caia en carpetas anidadas). Tests: 4 nuevos en
`tests/test_pcap_live_source.py` (flags de CLI, firma de `sniff`, filtro Ethernet y
nombre del artifact). Suite del cierre: **765 passed, 3 skipped**; `ruff check src tests`
All checks passed; `mypy --strict src/m5wireless` sin issues (80 ficheros).
H2.3 cerrada con BLOQUEO de hardware (2026-11-06, captura real `pcap-live`): se ejecuta
`m5wireless run --source pcap-live --interface "\Device\NPF_{5E5577BF-...}"
--pcap-duration 25 --no-web --artifacts-dir <temporal>` con exit **0** y sin traceback:
**396 paquetes** recibidos, **0** frames 802.11, `non_dot11_frames = 396`, **0** redes y
artifact de **24 bytes** (solo cabecera). Servidor real levantado con esa fuente en
`127.0.0.1:8577`: `GET /api/networks` responde **200** con `{"networks":[]}`. Causa: el
adaptador (Realtek 8852CE interno) no admite modo monitor bajo Windows/npcap y el dongle
USB (VIA, VID_040D PID_3801) sigue sin driver; es el mismo bloqueo de H2.2. La **cadena**
si esta validada con frames inyectados: 5 frames de gestion -> 4 eventos `NetworkSeen` ->
3 redes en el store -> 6 hallazgos (`WIFI-OPEN` x2, `WIFI-HIDDEN`, `WIFI-TRANSIENT` x2,
`WIFI-WPS`) -> `report.md` y `report.html` escritos con `WIFI-OPEN`. Test nuevo
`test_pcap_live_chain_reaches_session_report_with_wifi_open`. Saneado de datos reales en
fixtures (regla dura del repo): SSID `Red-Test-A`, BSSID `12:34:56:78:9a:bc` y MAC
`12:34:56:78:9a:bd` de esta maquina sustituidos por valores inventados en
`tests/test_pcap_live_source.py`, `tests/test_wardriving.py`, `tests/test_wlan_source.py`,
`tests/test_e2e_integrations.py`, `src/m5wireless/parser/pcap_live.py` y
`src/m5wireless/parser/wlan_scan.py`. Suite del cierre: **766 passed, 3 skipped**;
`ruff check src tests` All checks passed; `mypy --strict src/m5wireless` sin issues
(80 ficheros). Pendiente: `data/bruce_HS_E051630EB6EA_MiFibra-B6E8.pcap` (nombre y
contenido con SSID de terceros) y `data/ejemplo-sessions*` no se han tocado.
H2.3-drivers cerrada con BLOQUEO (2026-11-06, chip y driver de la VIA USB2.0 WLAN): la
instancia `USB\VID_040D&PID_3801\12345` da `CM_PROB_FAILED_INSTALL` (Code 28, "The drivers for
this device are not installed"), `Status = Error`, `Manufacturer` vacio y `CompatibleIds`
`USB\Class_FF&SubClass_00&Prot_00` (clase vendor-specific: Windows no tiene con que emparejarla).
Chip identificado con fuente primaria: **Atheros AR9271** — la tabla `ath9k_hif_usb_ids[]` de
`drivers/net/wireless/ath/ath9k/hif_usb.c` del kernel mainline contiene
`{ USB_DEVICE(0x040D, 0x3801) }, /* VIA */`; LKDDb (linux-hardware.org `?id=usb:040d-3801`)
confirma soporte desde 2.6.36 con `CONFIG_ATH9K_HTC`. Descartado Ralink: `rt2800usb.c`
(mainline) no lista ningun `0x040d`. Driver Windows oficial en el Catalogo de Update
("Atheros Communications Inc. - Network - Atheros AR9271 Wireless Network Adapter", "Windows 7,
Windows 8, Windows 8.1 and later drivers", 19/05/2010, 1,6 MB); `pnputil -e` no tiene ningun
paquete Atheros/VIA en el store local. La sesion del agente **no es administradora**
(`net session` -> "Error de sistema 5. Acceso denegado"), no hay WSL (`wsl --list`), no hay
`usbipd` ni `docker`, y `VBoxManage.exe` no esta instalado pese a las VMs Kali en
`C:\Users\usuario\VirtualBox VMs`: no se puede instalar el driver ni arrancar Linux. Verificado
el 2026-11-06 que `m5wireless pcap-interfaces` sigue listando 10 interfaces y ninguna
corresponde a la tarjeta USB. Nuevas secciones en `docs/pcap-live.md`: `### Que chip es la
"VIA USB2.0 WLAN"`, `### Ruta Windows: se puede instalar el driver, pero no hay modo monitor`,
`### Ruta Linux (WSL2 + usbipd)`, `### Por que se bloquea la ejecucion (error exacto)` y el
`### BLOQUEADO` cerrado con la causa real (privilegios + WSL/usbipd, no incognita del hardware).
Test nuevo `test_e2e_usb_card_chip_and_driver_are_documented` en `tests/test_pcap_live_e2e.py`
(exige AR9271, `ath9k_htc`, `pnputil`, `usbipd` y `QCM1031` en la doc). **No se ha capturado
ningun frame 802.11 de esta tarjeta**: no se inventan capturas.
H3.1 cerrada (2026-11-06, bump a 4.1.1 y documentacion de release): `pyproject.toml` pasa de
`4.1.0` a `4.1.1`; la metadata del editable se refresca renombrando
`.venv\Lib\site-packages\m5stick_wireless_viewer-4.1.0.dist-info` a
`m5stick_wireless_viewer-4.1.1.dist-info` y poniendo `Version: 4.1.1` en su `METADATA`
(sin red y sin hatchling en el venv no se puede `pip install -e .`; comprobado el 2026-11-06,
no hay hatchling instalado). Evidencia: `grep -n 'version = ' pyproject.toml` da
`version = "4.1.1"`; `m5wireless --version` responde **4.1.1**; `pytest -q` **766 passed,
3 skipped** (68,17 s); `ruff check src tests` All checks passed; `mypy --strict src/m5wireless`
sin issues (80 ficheros); CHANGELOG.md abre con `4.1.1 - 2026-11-06 (preparada, pendiente de
publicar)` resumiendo H1.1-H1.3 y H2.1-H2.3 con sus comprobaciones; ficha nueva
`docs/COMANDOS-RELEASE-v4.1.1.md` (orden de cierre, bloqueo de PyPI y Docker). **NO** se
taguea, **NO** se hace push, **NO** se publica en PyPI: ASK_USER. `git tag -l` sigue sin
`v4.1.1` (ultimo tag `v4.0.0`).
H3.2 cerrada (2026-11-06, tests e2e de `pcap-live`): test nuevo `tests/test_pcap_live_e2e.py`
con dos carriles. (1) `test_e2e_real_capture_short_if_monitor_capable` INTENTA una captura
real de 3 s (scapy + npcap, maximo 3 interfaces, 120 frames), para la fuente, y si la
interfaz entrega frames 802.11 exige al menos 1 red, reler el pcap acumulado con `PcapParser`
(uso del pcap real) y cerrar la cadena colector -> SQLite -> hallazgos -> informe; si no
entrega frames 802.11 se SITA (`pytest.skip`) imprimiendo la evidencia medida, sin inventar
captura. (2) Tests condicionales/documentales que corren siempre: cadena e2e con frames
802.11 sinteticos (SSID/BSSID inventados a proposito), cierre con 0 redes y 0 hallazgos
cuando la sniffer entrega paquetes `Ether` (la fuente avisa "no esta en modo monitor"), y
`test_e2e_monitor_block_is_documented`, que exige que el bloqueo de H2.2/H2.3 siga escrito
en `docs/pcap-live.md` y en este fichero. Evidencia real medida el 2026-11-06: 8 interfaces
NPF, la Wi-Fi de esta maquina da 50 paquetes en 3 s y 0 frames 802.11, asi que el carril
real se SITA y la suite no falla. Seccion nueva `## Tests e2e de captura en vivo
(H3.2, 2026-11-06)` en `docs/pcap-live.md` con la tabla de tests y como activar la captura
real (`M5W_PCAP_E2E_INTERFACE`). Suite del cierre (2026-11-06): **770 passed, 4 skipped** en 75,13 s (los 5 tests de
`test_pcap_live_e2e.py`: 4 pasan y 1 se SITA por falta de modo monitor); `ruff check src
tests` All checks passed; `mypy --strict src/m5wireless` sin issues (80 ficheros).
Trabajo ulterior NO gated: solo los items 2 (adapter WebUI de
Marauder reutilizando BruceWebClient) y 3 (parser IQ de HackRF) de la
seccion 'Continuar', ambos gated por hardware/muestra real — sin
dispositivo o fixture NO se escriben parsers (regla del proyecto).
Restricciones frontend: sin build step ni CDN/webfonts, vanilla JS/CSS.
Commits en español, sin emojis; push/tag solo con confirmacion explicita
del usuario en ese turno. Nota capturas: chrome --headless=old (sin
virtual-time-budget, el SSE cuelga el screenshot). Infra de smoke CDP en
C:\tmp_smoke\ (cdp_smoke.py, cdp_debug.py, cdp_hitoC.py, cdp_import.py;
requiere websocket-client en el venv). Nota venv: si `pip install -e .`
falla con .exe bloqueado, es el servidor demo corriendo — matarlo antes.
```

Cierre (2026-11-06, G1.1): exportacion JSON normalizada de hallazgos para SIEM/TIP
sin tocar la UI. Nuevos ficheros: `src/m5wireless/export/__init__.py` y
`src/m5wireless/export/findings_json.py` (`finding_to_dict`, `findings_json`,
`write_findings_json`, contrato `FINDING_KEYS` y `SCHEMA_VERSION = "1.0"`).
Claves por hallazgo, en este orden: `id`, `rule_id`, `rule_name`, `severity`,
`title`, `active`, `evidence`, `recommendation`, `state`, `opened_at`, `closed_at`,
`session_id`. Nada inventado: `rule_name` replica `rule_id` porque `Finding` no tiene
nombre de regla, y `closed_at` es siempre `null` porque `Finding` no guarda fecha de
cierre (el triaje solo cambia `estado`). Claves en ingles, valores (`severity` y
`state`) en espanol como los genera el catalogo. Orden determinista (severidad,
`rule_id`, `id`), igual que el informe.
Endpoint: `GET /api/sessions/{session_id}/findings.json` en `src/m5wireless/web/api.py`
(filtros `severidad` y `estado`, 404 si la sesion no existe, `Content-Type:
application/json`). CLI: `m5wireless findings --session <id> --fmt json` (sin
`--output` imprime a stdout; `--fmt csv` sigue igual y exige `--output`, ahora con
codigo 2 y aviso en stderr). Evidencia comprobada el 2026-11-06:
`findings --session 20261031-demo-de-evaluacion --fmt json --db data/demo.db`
sale a stdout con exit 0 y 5 objetos con las 12 claves; el endpoint devuelve 200 con
`application/json`; `pytest tests/test_export_json.py -q` 10 passed; `pytest -q`
537 passed y 2 skipped; `ruff check src tests` exit 0; `mypy --strict src/m5wireless`
exit 0 (68 source files).

Cierre (2026-11-06, G1.2): webhook CEF para SIEM, sin tocar la UI. Nuevo fichero
`src/m5wireless/exporter/cefformatter.py`: `finding_to_cef`, `build_cef_events`,
`parse_cef` (parser de referencia), `severity_to_cef`, `escape_cef`/`unescape_cef`
y constantes `DEVICE_VENDOR = "Spectra"`, `DEVICE_PRODUCT = "wifi-assessment"`,
`CEF_SEVERITY = {"info": 1, "baja": 4, "media": 6, "alta": 8, "critica": 10}`.
Una linea CEF por hallazgo: `deviceVendor=Spectra`, `deviceProduct=wifi-assessment`,
`deviceVersion` = version de la app (el demo manda `4.0.0 catalog1`; se sanea sin
`|` ni saltos), `signatureId` = `rule_id`, `name` = titulo, `severity` 0-10,
`deviceExternalId` = BSSID del activo (si no lo hay, el id de la sesion) y la
extension lleva `event`, `rule_version`, `severity_label`, `status`, `finding_id`,
`ssid`, `client_mac`, `canal`, `evidence` (JSON ordenado) y `message` con la
recomendacion. Escapes CEF en los valores (`\=`, `\\`, `\n`, `\r`, `\t`); el parser
cierra un valor en el espacio seguido de otra clave, así que "Activar WPA3 = on
(canal 6)" sobrevive al round trip.
`webhook.py`: `KINDS = ("generic", "discord", "cef")`, `detect_kind` reconoce `/cef`
o `?kind=cef`/`?format=cef` (la declaracion explicita manda) y el notifier envia CEF
como `text/plain; charset=utf-8` (los JSON siguen con `application/json`). CLI:
`--webhook-kind cef` aceptada en `close` y en `demo`. Evidencia comprobada el
2026-11-06: `pytest tests/test_webhook.py -q` 22 passed (9 nuevos: mapeo de
severidad, encabezado, escape y round trip, orden por severidad, caida a
`session_id` sin BSSID, deteccion de kind y un listener real con `http.server` en
127.0.0.1 con puerto efimero que recibe 2 lineas CEF con severity 8 y 1);
`pytest -q` 545 passed y 2 skipped; `ruff check src tests` exit 0;
`mypy --strict src/m5wireless` exit 0 (69 source files); el demo con
`--webhook http://127.0.0.1:23518/cef --webhook-kind cef` sale exit 0, imprime
`webhook: enviado (ok)` y el listener recibe 2847 bytes con 5 eventos CEF
parseables (severidades observadas 1 y 8).

Cierre (2026-11-06, G1.3): export STIX 2.1 de una sesion, sin `stix2` obligatorio.
Nuevo fichero `src/m5wireless/export/stix.py`: `build_bundle`, `build_observables`,
`stix_bundle`, `write_stix_bundle`, `validate_bundle` (validacion estructural con la
libreria estandar: ids `<tipo>--<UUID>`, `spec_version` por objeto, refs resueltos,
MACs validas en los patrones) y `validate_with_stix2` (usa `stix2` si esta
instalada; si no, informa de que se aplico la validacion propia). El bundle lleva:
`identity` (marca Spectra via `brand_name()`/`brand_tagline()`), un `observed-data`
por sesion con `object_refs` a los observables, un `indicator` por hallazgo, un
`course-of-action` por recomendacion y `relationship` `based-on` entre indicador y
observacion, y entre accion e indicador. Ids deterministas (UUIDv5 sobre el id de
sesion/hallazgo): dos exportaciones del mismo dato dan el mismo JSON. Los BSSID y las
MAC de cliente son observables `mac-addr`; el SSID, el canal y el rol van en la
extension `ext-spectra-wifi-1` porque STIX 2.1 no tiene observable de red WiFi. Patron
del indicador: `[mac-addr:value = '...']` cuando el activo tiene BSSID o MAC; si solo
hay SSID, `[observed-data:extensions.'ext-spectra-wifi-1'.ssid = '...']` (gramatica
aceptada por `stix2-patterns`, no todos los TIPs la evaluan); sin activo, el patron
apunta a la observacion de la sesion. Limitacion documentada: el `observed-data` se
emite con `object_refs` (lo que entiende el parser instalado) en lugar de `content`
en linea, y el bundle declara `version: "2.1"`.
CLI: `m5wireless export --session <id> --fmt stix [--output f] [--severidad] [--estado] [--db]`;
`export csv|json` sobre un log sigue igual (los subparsers pasan a `required=False`).
Endpoint opcional: `GET /api/sessions/{session_id}/stix` con `Content-Disposition`
de descarga. Dependencia: `stix2>=2.1` como extra `[stix]` y dentro de `[dev]` para
los tests. Evidencia comprobada el 2026-11-06:
`export --session 20261031-demo-de-evaluacion --fmt stix --output ... --db data/demo.db`
sale exit 0, `validacion: Bundle STIX 2.1 con 29 objetos` (1 identity, 1 observed-data,
7 mac-addr, 5 indicator, 5 course-of-action, 10 relationship, patron de BSSID en cada
indicador); `pip install stix2` instala stix2 3.0.2 + stix2-patterns 2.1.2;
`pytest tests/test_export_stix.py -q` 15 passed; `pytest -q` 560 passed y 2 skipped;
`ruff check src tests` exit 0; `mypy --strict src/m5wireless` exit 0 (70 source files).

Cierre (2026-11-06, G1.4): servidor MCP local por stdio, sin red ni autenticacion.
Nuevos ficheros: `src/m5wireless/mcp/__init__.py`, `src/m5wireless/mcp/tools.py`
(`SpectraTools` con `sessions`, `findings`, `report` y `close`; `TOOLS` con el JSON
Schema de las cuatro herramientas; `PROMPTS` con `spectra_triage`; validadores de
`estado` y `severidad`) y `src/m5wireless/mcp/server.py` (JSON-RPC 2.0 por lineas:
`initialize` con `protocolVersion` `2025-06-30` y `serverInfo` `spectra-mcp`, `ping`,
`tools/list`, `tools/call`, `prompts/list`, `prompts/get`; las notificaciones no
responden; metodos desconocidos -> error `-32601`; errores de herramienta ->
`isError: true`). El SDK oficial `mcp` no esta en el venv, asi que la capa manual es
la activa; `run_with_sdk()` usa `FastMCP` si el SDK aparece algun dia (`--manual`
fuerza la manual). Herramientas: `spectra_sessions` (filtros estado/cliente/limit),
`spectra_findings` (sesion, severidad, estado de triaje), `spectra_report` (ruta
absoluta de report.md/html/pdf y `missing`, con `generate: true` para escribirlos),
`spectra_close_session` (evalua reglas, cierra y escribe el informe). Se reusa el
store existente (`SQLiteStore`, `MemoryStore`); no se toca la UI.
CLI: `m5wireless mcp --db <sqlite> --root data/sessions [--manual]`, y tambien
`python -m m5wireless.mcp.server`. Documentado en `docs/mcp.md` (arranque, tabla de
herramientas, protocolo, config de cliente, limitaciones y tests).
Evidencia comprobada el 2026-11-06: `printf '{initialize, tools/list, tools/call spectra_sessions, tools/call spectra_report}' | .venv/Scripts/python.exe -m m5wireless.cli mcp --db data/demo.db` responde con `protocolVersion 2025-06-30`, las 4 herramientas, `total: 3` sesiones y las rutas `report.md`, `report.html` y `report.pdf` de `20261031-demo-de-evaluacion`; `pytest tests/test_mcp.py -q` 15 passed (12 en proceso + 3 lanzando el servidor como subprocess del venv); `pytest -q` 575 passed y 2 skipped; `ruff check src tests` All checks passed; `mypy --strict src/m5wireless` sin issues en 73 source files.

Cierre (2026-11-06, G2.1): comando `diff` entre dos sesiones del mismo alcance, sin
tocar la UI. Nuevos ficheros: `src/m5wireless/comparison.py` (instantaneas
`NetworkSnapshot`/`SessionSnapshot`, cambios `SecurityChange`, `ChannelChange`,
`ClientChange`, `SsidChange`, `DiffResult` con `total_changes()`/`has_changes()`;
`compare_snapshots` y `compare_sessions` son puros, `load_session_snapshot` lee
`<root>/<id>/evidence.json` y cae a `networks.json` si no existe; `normalize_security`
unifica sinonimos (`WPA2` -> `wpa2`, `None`/`no` -> `open`, vacio -> `sin dato`) y
`normalize_channel`; `diff_to_dict` y `diff_to_markdown`) y
`src/m5wireless/report/diff_html.py` (`diff_to_html`, HTML autocontenido sin CDN ni JS,
todo pasado por `html.escape`). Los BSSID se normalizan con `normalize_mac`, asi que
`AA:BB:CC:DD:EE:01` y `aa-bb-cc-dd-ee-01` se deduplican como la misma red (ultima
aparicion gana). Fixtures sinteticos consecutivos: `tests/fixtures/diff/demo1` y
`tests/fixtures/diff/demo2`, mismo alcance `oficina-norte`: 1 BSSID nuevo
(`cd:de:f0:11:22:33` Lab-Test), 1 desaparecido (`aa:bb:cc:dd:ee:01` OldAP), Oficina-A
pasa de `wpa2` a `open` y de 2 a 4 clientes, Guest-Printer pasa de canal 11 a 12.
CLI: `m5wireless diff --session-a <id> --session-b <id> --root <dir> --fmt md|html|json
[--output fichero]`. Evidencia comprobada el 2026-11-06:
`.venv/Scripts/python.exe -m m5wireless.cli diff --session-a demo1 --session-b demo2
--root tests/fixtures/diff --fmt md` sale exit 0 y imprime las seis secciones con
`Cambios totales: 5 (nuevas 1, desaparecidas 1, seguridad 1, canal 1, clientes 1, SSID 0;
sin cambios 1)`; con sesiones reales (`--session-a 20261024-demo --session-b
20261031-demo-de-evaluacion`) avisa de alcances distintos y detecta 5 cambios de
seguridad; `pytest tests/test_diff.py -q` 14 passed; `pytest -q` 589 passed y 2 skipped;
`ruff check src tests` All checks passed; `mypy --strict src/m5wireless` sin issues en
75 source files. Pendiente para G2.2: la regla `WIFI-CONFIG-DRIFT` puede reutilizar
`compare_snapshots`.

Cierre (2026-11-06, G2.2 regla WIFI-CONFIG-DRIFT entre sesiones): la regla vive en
`src/m5wireless/findings/rules/config_drift.py` (`RULE_ID = WIFI-CONFIG-DRIFT`,
`RULE_VERSION = 2`, severidad **alta**), registrada en `findings/registry.py`.
`RuleContext` gana `previous_session_id` y `previous_networks`; en
`findings/engine.py` se añaden `previous_closed_session` (sesion cerrada mas
reciente del mismo alcance, iniciada antes que la actual; alcance normalizado,
con tolerancia si alguno no esta declarado), `previous_network_facts` (lee la
instantanea de esa sesion con `load_session_snapshot` de G2.1, es decir
`<root>/<id>/evidence.json`, y convierte cada `NetworkSnapshot` en `NetworkFact`
con `normalize_security`) y `session_context(store, id, root=...)`, que es lo que
llaman `cli close`, `cli report` y `POST /api/sessions/{id}/close`. El hallazgo
lleva en la evidencia `bssid`, `ssid`, `sesion_anterior` y `cambios` con
`antes`/`ahora` para seguridad y canal. Ejecucion real con dos sesiones
consecutivas (SQLite + carpeta de sesiones en `AppData\Local\Temp\bt`):
sesion `20261105-sesion-a-base` (Oficina-A `wpa2`, canal 6, cerrada sin deriva)
y `20261106-sesion-b-revalidacion` (misma red, `open`) cierra con exit 0 y
`m5wireless findings --session 20261106-sesion-b-revalidacion --fmt json --severidad alta`
devuelve `WIFI-CONFIG-DRIFT-07f20a99b07c`, severidad alta, con
`"sesion_anterior": "20261105-sesion-a-base"` y
`"cambios": {"seguridad": {"antes": "wpa2", "ahora": "open"}}`. Sin sesion anterior
no se emite nada (test `test_first_session_has_no_previous_and_emits_nothing`) y una
sesion de otro alcance no se usa como historial.
Evidencia de calidad: `pytest tests/test_findings_config_drift.py -q` 9 passed;
`pytest -q` 595 passed y 2 skipped; `ruff check src tests` All checks passed;
`mypy --strict src/m5wireless` sin issues en 75 source files. `docs/reglas.md`
actualiza la fila de la regla a severidad alta.

Cierre (2026-11-06, G2.3 panel de tendencias en /evaluacion): la consola gana una
pestana **Historial** junto a la de Evaluacion (`<div class="tabs" role="tablist">`
con `#tab-evaluacion` y `#tab-historial`, paneles `#panel-evaluacion` y
`#panel-historial`, con `aria-selected`/`aria-controls` y `tabindex` gestionado por
`setTab()` en `static/js/assessment.js`). El panel lista sesiones **cerradas**
filtrando por alcance o cliente (`#history-alcance`, `#history-cliente`,
`#history-refresh`) con sus conteos por severidad (critica, alta, media, baja,
info, total) en `#closed-sessions-table`; cada fila trae un boton que abre esa
sesion en la vista de Evaluacion. La comparacion usa `#diff-a`, `#diff-b` y
`#diff-run`, y renderiza `#diff-table` (Cambio, Red, BSSID, Antes, Ahora).
API (`src/m5wireless/web/api.py`): `GET /api/sessions` acepta ahora `cliente` y
`alcance` (substring, sin mayusculas) ademas de `estado`, y devuelve
`severidad_counts` (mapa `session_id -> {severidad: conteo}`); nuevo
`GET /api/sessions/diff?session_a=<id1>&session_b=<id2>`, registrado **antes** de
`/api/sessions/{session_id}` para que `diff` no se tome como un id, que reusa
`compare_sessions`/`diff_to_dict` de G2.1 (no se lanza la CLI desde la web) y
anade la clave `command` con la invocacion exacta
`m5wireless diff --session-a <id1> --session-b <id2>`; 404 si la carpeta de la
sesion no existe. En `schemas.py`, `SessionListResponse` gana
`severidad_counts: dict[str, dict[str, int]]`.
CSS: `.tabs`/`.tab`/`.tab.is-active`, `#closed-sessions-table` y `#diff-table`
(cebra, `td.num` a la derecha, colores `--sev-*`) y `#panel-evaluacion,
#panel-historial { min-width: 0 }`: sin esa linea la tabla de 10 columnas estiraba
la grid de `.assessment` y desbordaba a 390 px.
Tests nuevos en `tests/test_sessions_history.py` (7): filtros de alcance/cliente,
conteos por severidad, diff con los fixtures `demo1`/`demo2` (5 cambios y
`command` exacta), 404 sin evidencia y presencia de pestanas/tablas/JS/CSS.
Evidencia real (2026-11-06): servidor de smoke en el puerto libre **8091** con
SQLite y sesiones en `C:\Users\usuario\AppData\Local\Temp\bt\_t03f2fb92_g23` (no se
tocan las sesiones del usuario), dos sesiones cerradas del mismo alcance
`oficina-norte` y cliente `Acme`: `20261106-demo` y `20261106-demo2`. Chrome
headless + CDP (`_t03f2fb92_smoke_g23.py`): `tabs: 2`, `history_rows: 2`,
`aria_selected: "true"`, panel visible, conteos `[[0,3,2,0,1,6],[0,2,2,0,3,7]]`,
`diff_rows: 4` y resumen `m5wireless diff --session-a 20261106-demo --session-b
20261106-demo2 - 4 cambios - nuevas 0 - desaparecidas 0 - seguridad 1 - canal 1 -
clientes 2`, con **0 excepciones JS**; captura en
`C:\Users\usuario\AppData\Local\Temp\bt\_t03f2fb92_g23\historial_8091.png`.
`scripts/a11y_gate.py`: 0 violaciones serious/critical y 0 desbordamientos a 390 px
en `/` y `/evaluacion`; comprobacion propia del Historial activo a 390 px
(`_t03f2fb92_responsive_g23.py`): `scrollWidth 375`, 0 elementos desbordados.
Gates: `pytest -q` 602 passed y 2 skipped; `ruff check src tests` All checks passed;
`mypy --strict src/m5wireless` sin issues en 75 source files.

Cierre (2026-11-06, G3.1 importacion de pcap desde /evaluacion): la consola deja de
depender de que el pcap este ya en una carpeta navegable. Nuevo panel en
`src/m5wireless/web/templates/assessment.html` (`#pcap-form`, `#pcap-file` con
`type="file" accept=".pcap,.cap"`, boton `#pcap-import` y `#pcap-result`) y handler
`importPcap()` en `static/js/assessment.js`; el boton se habilita solo con fichero y
sesion seleccionada (`updatePcapButton()`). CSS: `.pcap-form` (grid con `min-width: 0`)
y `.pcap-form input[type="file"]`.
Endpoint `POST /api/sessions/{session_id}/import/pcap` en `web/api.py`: **cuerpo raw**
(`application/octet-stream`) y nombre por `?filename=`, porque `python-multipart` no
es dependencia del proyecto y con `UploadFile` la app reventaria en cualquier
instalacion minima. Lee el cuerpo con `request.stream()` encadenando trozos y corta
con 413 al pasar de 20 MiB (`_UPLOAD_MAX_PCAP_BYTES`). Codigos: 404 sesion inexistente,
**409 sesion cerrada** (su evidencia ya esta firmada), 400 cuerpo vacio, 422 extension
no `.pcap`/`.cap` o pcap ilegible, 413 tamano. El nombre se sanea con `_artifact_name`
(basename, charset `A-Za-z0-9._-`; `C:\Users\operador\Downloads\captura.pcap` acaba en
`captura.pcap`) y `_unique_artifact_path` evita sobrescribir (`cap.pcap`, `cap-2.pcap`).
El pcap **se parsea antes de escribirse**: un fichero inviable no entra en
`artifacts/`. Luego `PcapParser().parse(data, source="file", received_at=utc_now())`,
`store.apply(event)` para cada `NetworkSeen`/`ClientAssociated`, `register_artifact_hashes`
(rename de `register_report_hashes` en `report/writer.py`, alias mantenido) para que el
artefacto quede en `hashes.json` y no salga como `sin_hash` en `verify_evidence`,
`evaluate_session(store, session_context(...))` y `write_report(..., ("md", "html"))`.
Respuesta `PcapImportResponse` (schemas.py): `artifact`, `ruta`, `sha256`, `bytes`,
`events`, `networks`, `clients`, `observations`, `findings`, `catalog_version`, `report`.
Evidencia real (2026-11-06): `pytest tests/test_web_import_pcap.py -q` **13 passed**
(pcap sintetico construido byte a byte en el propio test: magic `d4c3b2a1`, linktype
105, beacon con SSID y capabilities 0 = abierta, frame EAPOL). Smoke en vivo con
`m5wireless run --demo --web-port 8093` y SQLite en
`C:\Users\usuario\AppData\Local\Temp\bt\_tac4a5444_smoke`: `GET /evaluacion` 200 con
`type="file"` y 'Importar pcap'; `POST .../import/pcap` 200 con
`{artifact: smoke.pcap, bytes: 152, events: 2, networks: 4, clients: 1, observations: 18}`
(3 -> 4 redes); hallazgos evaluados `WIFI-OPEN`, `WIFI-CLIENT-OPEN`, `WIFI-HIDDEN`,
`WIFI-OUI-INFRA`, `WIFI-TRANSIENT`; tras `close` (200) el mismo import devuelve **409**
("la sesion ... esta cerrada"); `artifacts/smoke.pcap` presente y `report.md` generado.
Gates: `pytest -q` **615 passed y 2 skipped**; `ruff check src tests` exit 0;
`mypy --strict src/m5wireless` exit 0 (75 source files); `ruff format --check` limpio en
los ficheros tocados.

Correccion (2026-10-31, T-F0-01): la suite ya esta verde con la fecha real
del dia. `tests/test_sessions_api.py:70` comparaba el slug de sesion contra el
literal `20261024-auditoria-oficina-b` mientras la API lo genera con la fecha
real (`make_session_id(nombre, utc_now())` en `session.py`). La asercion es ahora
dinamica: `make_session_id("Auditoria oficina B", utc_now())`. Conteo real tras el
fix: 394 passed, 2 skipped; ruff y mypy --strict limpios. Las demas fechas fijas en
tests son datos de fixture (con `inicio=NOW` o un `session_id` explicito), no
aserciones contra el dia de hoy: no hay que tocarlas.

Correccion (2026-10-31, T-F0-02): barrido completo `grep -rn "2026102|2026103"
tests/` (26 apariciones en texto, mas 5 `.pyc` de `__pycache__`). Ninguna asercion
depende ya del calendario: las fechas literales dentro de un `assert` se derivan de
la constante sintetica del propio test (`NOW`, `T0`) o de un identificador nombrado,
y `grep -rn "assert.*202610" tests/` no devuelve lineas.

Verificacion (2026-10-31, T-F0-03): los tres comandos de calidad salen con exit 0 en el
venv del repo (`C:\Users\usuario\m5stick-wireless-viewer\.venv\Scripts\python.exe`), con la
fecha real del dia confirmada por `date` (sab., 31 de oct. de 2026, 13:30):
- `python -m pytest -q` -> 394 passed, 2 skipped in 16.79 s (exit 0).
- `python -m ruff check src tests` -> All checks passed! (exit 0).
- `python -m mypy --strict src/m5wireless` -> Success: no issues found in 60 source files
  (exit 0).
Conteo anotado = conteo real de la salida. Nada que arreglar: la suite ya estaba verde tras
T-F0-01 y T-F0-02.

Gate de CI (2026-10-31, T-F0-04): se anade a `.github/workflows/ci.yml` (job `test`, matriz
3.11/3.12) un paso `demo end-to-end (sin servidor web)` que ejecuta
`python -m m5wireless.cli demo --db "$tmp/demo.db" --root "$tmp/sessions"` con `mktemp -d`,
en el entorno del workflow (`pip install -e ".[dev]"`), sin `--serve`. El bloque lleva
`set -euo pipefail` y falla si el comando devuelve codigo distinto de 0, si no aparecen
`report.md` y `report.html` en la carpeta de la sesion, o si el contador no es 5 hallazgos.
Comprobado en disco el 2026-10-31: el demo real da exit 0 y `hallazgos: 5` (session
`20261031-demo-de-evaluacion`, informes en la carpeta de sesion); el YAML pasa
`yaml.safe_load` (8 pasos en el job `test`) y la logica del paso, replicada en un script
bash, da exit 1 en los tres casos rotos (4 hallazgos, informes ausentes, comando que
exit 1) y exit 0 con el demo real. pytest 394 passed / 2 skipped, ruff y mypy --strict sin
cambios (solo se toca el YAML).

Cierre (2026-10-31, T-F1-01, cierra D3): el store pasa a ser la unica fuente de verdad
de la demo. `models.Network` anade `security: str | None = None` y `wps: bool = False`;
`findings/engine.py:network_facts` pasa `security=n.security` y `wps=n.wps` (antes
`None`/`False` fijos) y se reescriben los docstrings que afirmaban que la seguridad no
existe; `MemoryStore.upsert_network` y `SQLiteStore.upsert_network` conservan la
seguridad (COALESCE) y hacen WPS acumulativo (MAX); la schema de SQLite anade
`security TEXT` y `wps INTEGER NOT NULL DEFAULT 0` con un ALTER de migracion para bases
creadas antes. `cli.py:_cmd_demo` parsea el fixture una sola vez con
`context_from_fixture`, siembra el store con `_persist_fixture` (reproduce las 37
observaciones en orden cronologico: `store.apply(NetworkSeen(...))` por red y
`store.upsert_client(Client(...), at=...)` por cliente) y evalua con
`evaluate_session(store, context_from_store(store, session.id))`; `build_context(store,
session.id)` alimenta el informe. `context_from_fixture` se conserva intacto (lo usan
los tests de reglas). Comprobado en disco el 2026-10-31: `m5wireless demo --db %TEMP%\f1.db
--root %TEMP%\f1sessions` da `Redes observadas: 5; clientes observados: 2; observaciones: 37`,
cinco filas de hallazgos y el anexo tecnico lista las cinco redes (11:22:33:44:55:01,
11:22:33:44:55:02, 22:33:44:55:66:77, 99:88:77:66:55:44, a8:bb:cc:dd:ee:01) que citan esos
hallazgos; ya no aparece "Sin redes registradas". Suite: 396 passed, 2 skipped (2 tests
nuevos: merge de security/wps en ambos stores y anexo del informe de la demo); ruff y
mypy --strict con exit 0.

Cierre (2026-10-31, T-F1-02, cierra D4): se anota la version real de la aplicacion en
toda sesion. `grep -rn "create_session(" src/` da cuatro rutas de creacion: `cli.py:389`
(`_cmd_demo`), `session.py:85` (`create_session`) y `session.py:192` (`get_live_session`),
mas `web/api.py:718` (POST `/api/sessions`, ya pasaba `version_app=__version__`). Cambios:
`cli.py:_cmd_demo` pasa `version_app=__version__`; `web/api.py` importa `__version__` arriba
y lo pasa a `get_live_session(store, root=root, version_app=__version__)`; `session.py`
`create_session` usa `version_app or __version__` como respaldo, de forma que ninguna ruta
( tests, worker, scripts) deja el campo vacio por omision. Comprobado en disco el 2026-10-31:
`python -m m5wireless.cli demo --db %TEMP%\f1bchecksessions2.db --root %TEMP%\f1bchecksessions2`
escribe `- Aplicacion: m5wireless 3.5.0` en `report.md` (antes decia "sin version") y
`session.json` guarda `"version_app": "3.5.0"`. Suite: 398 passed, 2 skipped (2 tests nuevos:
`test_session_records_app_version_when_not_passed` y la asercion de la version en el informe
de la demo); ruff y mypy --strict exit 0. Commit 4145f20.

Cierre (2026-10-31, T-F1-03): los metadatos de defendibilidad se piden al crear la
sesion y el informe no deja huecos silenciosos. `cli.py` anade el helper
`_add_session_metadata_args` (`--operador`, `--lugar`, `--alcance`, `--dispositivo`) a
`demo`, `report`, `close` y al nuevo subcomando `session` (`m5wireless session --nombre ...
--cliente ... --operador ... --lugar ... --alcance ... --dispositivo ... --source ...`);
`_declare_metadata` escribe los metadatos en el store y en `session.json` de la carpeta de
la sesion (un argumento vacio no borra lo ya declarado) y `_warn_missing_metadata` avisa en
stderr de los campos sin declarar. `report/context.py` anade `metadata_gaps` al
`ReportContext` con `_metadata_gaps(session)`; `report/markdown.py` y `report/html.py`
renderizan la seccion "Metadatos sin declarar" con el aviso de que restan defendibilidad y
escriben "no declarado" (antes "no indicado") en los campos vacios. En la UI, el formulario
de `/evaluacion` gana el campo **Dispositivo** y una nota visible sobre los cuatro metadatos;
`assessment.js` envia `dispositivo`, muestra lugar y dispositivo en la meta de la sesion y
avisa por toast si falta alguno; `style.css` define `.metadata-hint`. Comprobado en disco el
2026-10-31: `pytest tests/test_web_assessment.py tests/test_sessions_api.py tests/test_cli.py
tests/test_report.py -q` = 73 passed; suite completa 408 passed, 2 skipped; ruff y
mypy --strict exit 0. Tests nuevos: demo con metadatos (el informe refleja los valores),
demo sin metadatos (aviso en stderr y seccion de metadatos en el informe), subcomando
`session`, `close` con metadatos, huecos META-* en el informe y ausencia de aviso cuando
estan declarados, alta por API con los cuatro campos y campo Dispositivo en la plantilla.

Cierre (2026-10-31, T-F1-04, cierra D6): el Resumen ejecutivo gana narrativa
determinista. `report/context.py` añade `executive_narrative(ctx)`, que devuelve dos
párrafos generados solo con datos del `ReportContext`: (1) contexto — sesión, cliente,
lugar, dispositivo, periodo, fuente, número de redes y clientes observados con los nombres
reales deduplicados (un mismo SSID con dos BSSID se menciona una vez, el conteo de redes
sigue siendo el real); (2) riesgos — conteo por severidad, los tres hallazgos de mayor
severidad y la conclusión accionable con la recomendación del hallazgo prioritario, más el
aviso de las comprobaciones no evaluadas (`gaps`). No hay IA ni datos inventados: lo que no
está declarado se escribe como «no declarado». `report/markdown.py` y `report/html.py`
renderizan los dos párrafos escapados (`_esc`) y mantienen la tabla por severidad debajo.
Comprobado en disco el 2026-10-31: `pytest tests/test_report.py -q` = 20 passed (4 tests
nuevos: dos párrafos antes de la tabla en md y html, coherencia con los datos y ausencia de
invención, caso de cero hallazgos, SSID malicioso escapado); suite completa 411 passed,
2 skipped; `ruff check src tests` y `mypy --strict src/m5wireless` con exit 0. La demo
(`m5wireless demo --db ... --root ...`) deja en `report.md` y `report.html` los dos párrafos
antes de la tabla: 5 redes y 2 clientes citados, 5 hallazgos (4 alta, 1 informativo) y
prioridad WIFI-CLIENT-OPEN con su recomendación; sin HTML roto.

Cierre (2026-10-31, T-F1-05, opcion A): el parser de pcap saca la seguridad de los
beacons. `parser/pcap.py` añade `subtype = (frame_control >> 4) & 0x0F` al dataclass
`_Frame` y la funcion `_extract_security(body, subtype)`, que solo evalua beacon (8) y
probe response (5): Capability Info en little-endian, bit Privacy (0x0010) y los IEs
id/longitud/datos. Orden de decision: RSN (id 48) -> `wpa3` si la lista AKM trae SAE
(00:0F:AC:08) u OWE (00:0F:AC:09), si no `wpa2`; WPA vendor (id 221, OUI 00:50:f2:01) ->
`wpa`; bit Privacy sin RSN ni vendor -> `wep`; en caso contrario `open`. El OUI
00:50:f2:04 del mismo IE vendor marca `wps=True`, independiente de la seguridad. Como el
captureo real de Bruce mete un artefacto de 8 bytes entre la cabecera y los IEs (las
capabilities caen en `body[10:12]` y los IEs arrancan en `body[12:]`), `_pick_alignment`
prueba las dos alineaciones y se queda con la que reconoce mas IEs; si el cuerpo es en
realidad LLC/SNAP + EAPOL (otro artefacto de Bruce) la seguridad queda `None`, no `open`,
para no inventar. `_management_event` pasa `security` y `wps` al `Network`, y el merge del
store (T-F1-01) los conserva: una lectura posterior sin el campo no borra lo medido. No se
usa el pcap real en los tests (MACs reales, no commiteado). Comprobado en disco el
2026-10-31: `pytest tests/test_pcap_parser.py -q` = 29 passed (12 tests nuevos de
seguridad: open, WEP por bit Privacy, WPA vendor, RSN wpa2, RSN con SAE y con OWE = wpa3,
WPS, RSN gana al bit Privacy, probe response, probe request sin seguridad, alineacion con
artefato Bruce, cuerpo EAPOL = desconocido, merge del store y disparo de WIFI-OPEN y
WIFI-WEP desde beacons parseados); suite completa 426 passed, 2 skipped; `ruff check src
tests` y `mypy --strict src/m5wireless` con exit 0. Sobre el captureo real de casa (no
commiteado) el beacon de MiFibra-B6E8 ahora reporta `security=wpa2` y `wps=True`.

Cierre (2026-10-31, T-F1-06): los cuatro tests de coherencia del informe. `report/context.py`
añade `cited_assets(ctx)` (BSSID y MAC que citan los hallazgos) y `observed_counts(ctx)`, que
devuelve el conteo de redes y clientes: un `0` solo se escribe si no hay hallazgos que citen
activos; si el store está vacío pero los hallazgos citan BSSID o MAC, se escribe
«sin datos observados» (constante `NO_DATA`) y la narrativa del resumen ejecutivo lo dice
también. `report/markdown.py` y `report/html.py` usan esos contadores en «Redes observadas /
Clientes observados» y, en el anexo técnico, listan los BSSID o MAC citados en lugar de
«Sin redes registradas». El HTML incorpora la versión de la aplicación en la meta (solo el
Markdown la llevaba). Tests nuevos con `tmp_path` (nunca `data/` compartido):
`test_report_annex_lists_the_fixture_networks_and_clients` (5 redes y 2 clientes en el anexo),
`test_report_says_sin_datos_observados_when_the_store_is_empty` (store vacío con hallazgos que
citan activos: nunca «Redes observadas: 0»), `test_report_with_empty_store_and_no_findings_reports_zero`
(el 0 es honesto sin hallazgos), `test_report_version_app_matches_the_package_version`
(`version_app` == `m5wireless.__version__` en md y html) y, en `tests/test_cli.py`,
`test_demo_report_is_internally_coherent` (el demo regenera un informe donde resumen, tabla de
severidad, tabla de hallazgos, detalle y anexo coinciden: 5 redes, 2 clientes, 5 hallazgos).
Comprobado en disco el 2026-10-31: `pytest tests/test_report.py tests/test_cli.py -q` = 50
passed; suite completa 431 passed, 2 skipped; `ruff check src tests` y `mypy --strict
src/m5wireless` con exit 0. Prueba de mutación: al sustituir `observed_counts` por
`str(len(ctx.networks))` (la contradicción de «0 redes» con hallazgos que citan redes) vuelve a
fallar `test_report_says_sin_datos_observados_when_the_store_is_empty`; el código se restauró.
Commit e8c7bba.

Cierre (2026-10-31, T-F2-01, cierra D5): el informe se imprime a PDF con chromium headless,
sin nueva plantilla ni dependencias. Fichero nuevo `src/m5wireless/report/pdf.py`:
`find_chromium()` resuelve el binario por `M5W_CHROMIUM_PATH` y, si no está, por las rutas
habituales de Windows (`C:\Program Files\Google\Chrome\Application\chrome.exe`, la variante
x86, `Microsoft\Edge\Application\msedge.exe` como fallback documentado — Edge es Chromium y
acepta las mismas opciones — y lo que haya en el PATH); `resolve_chromium()` lanza
`ChromiumNotFoundError` con la solución en el mensaje («no se encontró chromium: instala
Google Chrome (o Microsoft Edge) o fija la ruta del navegador en M5W_CHROMIUM_PATH») y, si la
variable está fijada a una ruta inexistente, lo dice expresamente. `render_pdf(html_text,
output)` escribe el HTML a un directorio temporal, lo pasa como URL `file://` y ejecuta
`--headless=new --disable-gpu --no-pdf-header-footer --print-to-pdf=<absoluta>` con timeout de
60 s; valida la cabecera `%PDF` y borra el temporal. Detalle encontrado en disco: con la ruta
relativa Chrome fallaba («Failed to write file data\sessions\...\report.pdf (0x3)»), por eso
se resuelve la salida a absoluta. `writer.py` añade `pdf` a `FORMATS` y `DEFAULT_FORMATS =
("md", "html")` (el PDF no se genera por defecto porque exige navegador); `cli.py --fmt` acepta
`pdf` y captura el error claro con exit 1; `web/api.py` (POST `/api/sessions/{id}/report`)
también. Comprobado en disco el 2026-10-31: `python -m m5wireless.cli report --session
20261024-demo --fmt md,html,pdf` escribe `report.pdf` (124.966 bytes, cabecera `%PDF-1.4`,
integridad verificada con 3 artefactos) y el PDF se abre y reproduce el mismo contenido que el
HTML. Tests nuevos en `tests/test_report.py`: dos de error sin navegador (sin candidatas y con
`M5W_CHROMIUM_PATH` inválida), uno de write_report que deja md y html escritos sin PDF roto,
uno de formato desconocido y `test_report_pdf_se_genera_con_chromium_headless`, que hace
`pytest.skip("no hay chromium/edge en el sistema: instala Google Chrome o fija
M5W_CHROMIUM_PATH para generar el PDF")` si no hay binario. Suite: 437 passed, 2 skipped;
`ruff check src tests` y `mypy --strict src/m5wireless` con exit 0. Commit 58609e3.

Cierre (2026-10-31, T-F2-02): portada y branding configurable. Fichero nuevo
`src/m5wireless/brand.py`: `brand_name()` lee `M5W_BRAND_NAME` (defecto
`m5wireless`), `brand_logo_src()` lee `M5W_BRAND_LOGO` (ruta a PNG/JPG/WebP/GIF/SVG
o una `data:image/...`) y lo incrusta como data URI; si la variable no está o el
fichero no existe, `logo_html()` devuelve el emblema SVG embebido (el mismo de la
UI, sin dependencias externas). `report/html.py` abre el documento con
`_cover(ctx)`: logo, marca, operador, cliente, fecha de generación, versión de la
aplicación, versión del catálogo, id de sesión y un bloque de integridad con el
SHA-256 de la evidencia y los hashes de los artefactos de la sesión; el CSS añade
`.cover`, `.cover-meta` e `.integrity`, y `@media print { .cover { page-break-after:
always; } }` separa la portada en el PDF. `report/evidence.py` publica
`canonical_evidence_json()` y `evidence_sha256()` (el hash se calcula sobre el JSON
normalizado, no se transcribe). `report/markdown.py` lleva la misma portada en texto.
En la UI, `web/app.py` sustituye `{{brand_name}}` y `{{brand_logo}}` al servir
`index.html`, `assessment.html` y `network.html` (antes el nombre estaba literal en
el `<title>` y en el `<h1>`), y `style.css` gana `.brand-logo`. Comprobado en disco
el 2026-10-31: `pytest tests/test_report.py tests/test_web_ui.py -q` = 64 passed;
suite completa 447 passed, 2 skipped; `ruff check src tests` y `mypy --strict
src/m5wireless` con exit 0. Informe real con marca distinta: con
`M5W_BRAND_NAME="Acme Security Labs"` y `m5wireless demo` + `report --fmt pdf`, el
HTML contiene `<h1>Acme Security Labs</h1>`, `class='cover'` y el hash
`925cce88024a8d492b88e5cbc5cf1fb1dcc2389a63fd28ffb70e0295ea90d149`, y la búsqueda
sobre el PDF generado (160.639 bytes) devuelve la marca en la página 1
(`p1 [103.5, 65.7 142.0×20.7]`). Cambiar la variable cambia la portada sin tocar
código.

Cierre (2026-10-31, T-F2-03): la marca visible pasa a ser **Spectra**. `brand.py`
cambia el defecto de `M5W_BRAND_NAME` a `Spectra` y añade `M5W_BRAND_TAGLINE` +
`brand_tagline()` con la frase canonica de marca (registrada en la seccion
'Frase canonica de posicionamiento' de este fichero). `report/markdown.py`
y `report/html.py` sacan de `brand_name()` la línea `Aplicacion:`/`Version` (antes
literal `m5wireless`) y muestran la tagline en la portada (CSS `.cover-tagline`).
`web/app.py` sustituye también `{{brand_tagline}}` al servir las plantillas; la
cabecera de `index.html` y `assessment.html` lleva `<span class="brand-tagline">`
y la meta description cita la marca; `network.js` ya no hardcodea el título
(`document.title` deriva de la marca servida) y `cli.py` pone el operador de la
demo en `Spectra (demo)` (aparecía `m5wireless` como marca en el informe). README
y docs (`uso.md`, `instalacion.md`, `docs/ejemplo-informe/*` regenerados) presentan
Spectra y dejan `m5stick-wireless-viewer` (paquete), `m5wireless` (módulo y
comando) y `m5wireless/evidence/1` (schema) como identificadores técnicos,
intactos: `pyproject.toml`, el módulo y el schema no se tocan (rompería `verify`).
Comprobado en disco el 2026-10-31: `grep -rni "m5" src/m5wireless/web/templates
README.md docs/` devuelve solo nombres de hardware/firmware (M5StickC Plus2,
Evil-M5Project, M5Stack), variables `M5W_*`, el comando `m5wireless`, coordenadas
SVG (`M5 12.5`) y la nota explícita de identificadores técnicos; ningún título,
cabecera ni portada muestra M5 como marca. Suite: 449 passed, 2 skipped; `ruff
check src tests` y `mypy --strict src/m5wireless` con exit 0. Queda ASK_USER: el
nombre del paquete de PyPI (publicar `spectra` y deprecar `m5stick-wireless-viewer`,
o mantener el técnico) no se decide aquí.

Cierre (2026-10-31, T-F2-04): el PDF entra en la cadena de custodia. No hace falta tocar
`writer.py`: `register_report_hashes(directory, paths)` (línea ~30) ya recibe TODOS los
formatos escritos por `write_report`, y `FORMATS = ("md", "html", "pdf")` hace que el
`report.pdf` entre por el mismo camino que md y html — SHA-256, bytes y ruta relativa
POSIX (`Path(...).relative_to(directory).as_posix()`); `hashes.json` no se hashea a sí
mismo (referencia circular). Lo que faltaba era la cobertura de tests: se añaden en
`tests/test_report.py` `_chromium_or_skip()`, `test_pdf_registered_with_real_hash_and_bytes`
(el hash registrado coincide con el SHA-256 real del fichero y `bytes` con su tamaño; la
portada se verifica con `verify_evidence` y `comprobados == 3`),
`test_pdf_paths_are_relative_posix_and_self_hash_is_absent` (rutas relativas, sin barra
invertida, sin `hashes.json` entre los artefactos) y
`test_pdf_regenerated_updates_the_hash_and_verify_stays_coherent` (regenerar actualiza el
hash y no duplica la entrada; manipular el PDF después lo detecta `verify_evidence` como
`diferentes`). Comprobado en disco el 2026-10-31: `python -m m5wireless.cli report --session
20261031-demo-de-evaluacion --fmt md,html,pdf --db data/ejemplo.db --root data/ejemplo-sessions`
escribe `report.pdf` (160.247 bytes) y `hashes.json` queda con las tres entradas, la del PDF
con sha256 `3f43e696897f8c77f33a65e28a7571d19542996db8fffff3667b460b25472729`; el cierre imprime
`integridad: verificada (3 artefactos)`. Suite: 452 passed, 2 skipped; `ruff check src tests`
y `mypy --strict src/m5wireless` con exit 0.

Higiene de datos (2026-10-31, T-F0-05): comprobado en disco con `git ls-files data`
(vacío) y `git status --short` (limpio): no había `.db`, `data/sessions/` ni carpetas de
sesiones trackeadas, así que no hace falta `git rm --cached`. Se endurece `.gitignore`
(commit 33daaee) con `data/*.db`, `data/sessions/`, `data/*-sessions/`, `*.sqlite` y
`*.sqlite3` para cubrir artefactos a cualquier nivel (los de `C:\Users\usuario\m5stick-wireless-viewer\data\`
— demo.db, e2e_test.db, ejemplo.db, ejemplo-sessions/, sessions/ — ya caían en `/data/`).
Los `.log` que siguen en el indice son intencionales y se conservan:
`src/m5wireless/data/demo_scan.log` (demo empaquetado) y `tests/fixtures/*.log`
(fixtures sin datos reales). pytest 394 passed / 2 skipped, ruff y mypy --strict exit 0.

Listado revisado (26 apariciones, 5 ficheros de test):

- `tests/fixtures/assessment/sesion_demo.json:2` (`"id": "20261024-demo"`): DATO de
  fixture, se conserva tal cual.
- `tests/test_sessions.py`: `NOW` y `LATER` son constantes sinteticas (se conservan
  como dato); los `assert` de slug e ids (`20261024-auditoria-wifi-oficina-b`,
  `20261024-sesion`, `20261024-auditoria-oficina-b`, `20261024-b`) se calculan ahora
  con `STAMP = NOW.strftime("%Y%m%d")`; el `session_id` de los hallazgos y el
  directorio de artefactos usan `DEMO_SESSION` y `f"{STAMP}-x"`.
- `tests/test_findings_engine.py`: tres `session_id="20261024-demo"` y el `assert all(f.session_id == ...)` pasan a `DEMO_SESSION` (dato, no asercion temporal).
- `tests/test_report.py`: `GENERATED` y `T0` son constantes de fixture (se conservan);
  el `"id"`, los `session_id`, el `--session` del CLI y las tres rutas `root/.../report.md|html|evidence.json` usan `DEMO_SESSION` e `INTEGRITY_SESSION`.
- `tests/test_e2e_assessment.py`: `"20261024-sin-seguridad"` (3 usos, uno en un
  `assert`) pasa a la constante `NO_SEC_SESSION`.
- `tests/test_webhook.py`: `id`, `session_id` y el `assert payload["session"]["id"]` usan `DEMO_SESSION`.

No se ha introducido ninguna fecha fija nueva: las unicas literales que quedan son
`NOW`/`T0`/`GENERATED` (fixture) y los identificadores nombrados. Conteo real tras
el cambio: 394 passed, 2 skipped; ruff y mypy --strict con exit 0.

Cierre (2026-10-31, T-F3-01, cierra D8): la demo deja un artefacto real hasheado.
Ficheros nuevos: `scripts/build_demo_capture.py` (builder determinista) y
`src/m5wireless/data/demo_capture.pcap` (384 B, magic LE `d4c3b2a1`, linktype 105,
5 frames: 3 beacons + 1 probe response + 1 EAPOL). Todo sintético: SSID
`Spectra-Demo-WPA2`, `Spectra-Demo-Abierta` y uno oculto; BSSID/MAC
`02:aa:bb:cc:dd:01`, `02:cc:dd:ee:ff:02`, `02:11:22:33:44:03`, `02:5e:1d:a6:e0:51`
(primer octeto 02 = locally administered, sin OUI de fabricante); timestamps fijos
(2026-05-28 00:26:40 UTC). `cli.py` añade `_seed_demo_artifacts(directory)` y
`_cmd_demo` lo llama **antes** de `close_session`, con `directory = session_dir(root,
session.id)` adelantado, para que `session.py:hash_artifacts` registre la captura como
`Artifact` (nombre, ruta relativa POSIX, sha256, bytes) en `hashes.json`; el cierre
imprime `artefactos hasheados: 1`. No hace falta tocar `pyproject.toml`: hatchling
empaqueta todo `src/m5wireless`, y se comprueba con la wheel ya existente
(`dist/m5stick_wireless_viewer-3.0.1-py3-none-any.whl` incluye
`m5wireless/data/demo_scan.log`); el test `test_capture_is_packaged` verifica la
presencia dentro del paquete instalado. Comprobado en disco el 2026-10-31:
`python -m m5wireless.cli demo --db %TEMP%\f3.db --root %TEMP%\f3sessions` deja
`artifacts/demo_capture.pcap` y en `hashes.json` la entrada
`artifacts/demo_capture.pcap` con sha256
`2847dcfdf8abd7f326a9cb1ca80c3961257ad5e42a3a14255af2c642bf56c07f` y 384 bytes; el
informe (md y html) ya no contiene "Sin artefactos asociados" y `verify_evidence` da
`ok: true`. Docs regenerados: `docs/ejemplo-informe/informe-ejemplo.md` y `.html`
(tabla de artefactos con la captura). Suite: 459 passed, 2 skipped (7 tests nuevos en
`tests/test_demo_artifacts.py`: empaquetado, determinismo del hash, parseo 802.11,
identificadores sintéticos, hash+bytes en `hashes.json`, informe y `verify_evidence`);
`ruff check src tests`, `ruff format --check` en los ficheros nuevos y
`mypy --strict src/m5wireless` con exit 0.

Cierre (2026-10-31, T-F3-02): la verificación de integridad se expone como
subcomando. `cli.py` añade `_cmd_verify` y el parser `verify <carpeta de sesión>
[--json]`: llama a `report/evidence.py:verify_evidence` (recalcula el SHA-256 de
cada entrada de `hashes.json`: comprobados, faltan, diferentes, sin_hash) y, si
existe `evidence.json`, comprueba además que los artefactos que declara coinciden
con disco (JSON inválido, artefacto sin ruta, fichero ausente o hash distinto).
Imprime el resultado legible (`artefactos comprobados: N`, `faltan:`, `diferentes:`,
`sin hash registrado:`, `resultado: OK/FALLA`) y devuelve exit 1 si `ok` es False;
`--json` saca el dictado para máquinas. La carpeta inexistente también da exit 1.
Comprobado en disco el 2026-10-31 sobre la sesión de la demo
(`%TEMP%\f3sessions\20261031-demo-de-evaluacion`): con evidencia intacta
`verify` sale con exit 0 y `artefactos comprobados: 3`; al añadir un byte a
`report.md` sale exit 1 con `diferentes: report.md`; al añadir un byte a
`artifacts/demo_capture.pcap` sale exit 1 y además `evidence.json: hash distinto en
artifacts/demo_capture.pcap`; al cambiar el sha256 dentro de `evidence.json`
sale exit 1 aunque los ficheros estén intactos. Suite: 465 passed, 2 skipped
(6 tests nuevos en `tests/test_cli.py`: intacta, informe alterado, artefacto
alterado, `evidence.json` alterado, artefacto sin hash, `--json` y carpeta
inexistente); `ruff check src tests` y `mypy --strict src/m5wireless` con exit 0.

Cierre (2026-10-31, T-F3-03): la cadena demo -> verify -> deliver se ejercita de punta
a punta sin UI y queda documentada. Comprobado en disco el 2026-10-31 con
`m5wireless 3.5.0` sobre `C:\Users\usuario\AppData\Local\Temp\f3-t111dcc36`: `demo
--db <tmp>\demo.db --root <tmp>\sesiones --cliente Acme ...` sale exit 0 (sesión
`20261031-demo-de-evaluacion`, 5 hallazgos, `artifacts/demo_capture.pcap`, 1 artefacto
hasheado); `verify <tmp>\sesiones\20261031-demo-de-evaluacion` sale exit 0 con
`artefactos comprobados: 3`; `deliver --session 20261031-demo-de-evaluacion --db <tmp>\demo.db
--root <tmp>\sesiones --dest <tmp>\entregables` sale exit 0 y deja
`<tmp>\entregables\Acme\2026-10-31` con report.md, report.html, evidence.json,
findings.csv, findings.json, hashes.json, session.json y artifacts/; `verify` sobre la
copia entregada también da OK. Casos límite verificados (precondiciones, no bugs):
el segundo `deliver` sin `--force` exit 1 (`ya existe; usa --force`), con `--force` exit 0,
sesión abierta exit 1 (`la sesion no esta cerrada`). No se corrige código: `_cmd_deliver`
no falla por un motivo real. Se redacta en `docs/uso.md` la sección "Flujo de punta a
punta sin UI" con los tres comandos, precondiciones, salida esperada y tabla de códigos
de salida. Suite: 465 passed, 2 skipped; `ruff check src tests` y
`mypy --strict src/m5wireless` con exit 0 (solo cambia la documentación).

Cierre (2026-10-31, T-F3-04): la tabla de artefactos del informe lista ruta relativa,
bytes y SHA-256, y la demo nunca la deja vacía. `report/markdown.py` cambia la
cabecera a `| Artefacto | Ruta relativa | Bytes | SHA-256 |` y cada fila imprime
`artifact.ruta` entre backticks; `report/html.py` añade la columna `Ruta relativa` en
la tabla de *Integridad de la evidencia* y la ruta en la lista de la portada. No hay
plantilla propia de PDF: `report/pdf.py` imprime el mismo HTML, así que la tabla viaja
al PDF. La demo escribía solo md y html: `_cmd_demo` pide ahora `("md", "html", "pdf")`
y, si no hay chromium/edge, avisa (`aviso: no se genero report.pdf (...)`) y se queda
con md y html sin fallar. Comprobado en disco el 2026-10-31 con `m5wireless 3.5.0` sobre
`C:\Users\usuario\AppData\Local\Temp\bt\_t363544e5_f3`: la demo deja `report.md`,
`report.html` y `report.pdf` (166 KB, cabecera `%PDF`) con la fila
`demo_capture.pcap | artifacts/demo_capture.pcap | 384 | 2847dcfd...bf56c07f`; el texto
del PDF (extraído con LiteParse) muestra `Artefacto / Ruta relativa / Bytes / SHA-256`
con esa fila; `verify` sale exit 0 con `artefactos comprobados: 4` (report.md,
report.html, report.pdf y evidence.json) y `deliver` copia el PDF al entregable
(`integridad: verificada (4 artefactos)`). Tests nuevos: 2 en `tests/test_report.py`
(columnas de la tabla en md/html y PDF impreso desde ese HTML) y 1 en
`tests/test_demo_artifacts.py` (la demo deja el PDF con la tabla); dos tests de
`tests/test_cli.py` pasan a contar 4 artefactos cuando existe `report.pdf`. Suite:
468 passed, 2 skipped; `ruff check src tests` y `mypy --strict src/m5wireless` con exit 0.

Cierre (2026-10-31, T-F3-05): la cadena de custodia queda atada con tests. Se añaden
cuatro tests en `tests/test_cli.py`, todos con store y carpetas en `tmp_path` (nunca en
`data/`): `test_demo_leaves_at_least_one_artifact_hashed_in_hashes_json` exige al menos un
artefacto registrado y comprueba en disco que su SHA-256 y sus bytes coinciden con el
fichero; `test_verify_passes_with_intact_demo_evidence_in_tmp_path` confirma que `verify`
sale exit 0 con `resultado: OK` y que la sesión queda bajo `tmp_path`, sin crear nada en
`data/sessions`; `test_verify_fails_when_a_single_byte_of_an_artifact_is_flipped` altera un
byte del interior de `artifacts/demo_capture.pcap` (mismo tamaño, solo cambia el hash) y
exige exit 1 con `diferentes: artifacts/demo_capture.pcap` y `FALLA`; y
`test_hashes_json_paths_are_relative_and_posix` rechaza rutas absolutas, con barra
invertida, con unidad de disco o con `..`, y exige que cada `ruta` coincida con la ruta
real relativa normalizada en POSIX. Corrección (2026-10-31): los 4 artefactos que verifica
la demo son report.md, report.html, report.pdf y `artifacts/demo_capture.pcap`; `evidence.json`
no entra en `hashes.json` (su hash va en la portada). Comprobado en disco: `pytest
tests/test_cli.py -q -k "artifact or verify or demo"` da 13 passed, 23 deselected; suite
completa 472 passed, 2 skipped; `ruff check src tests` y `mypy --strict src/m5wireless`
con exit 0. Solo cambian tests: no se toca el código de producción.

Cierre (2026-10-31, T-F4-01): la frase de posicionamiento queda fijada como texto
canonico en una sola linea de este fichero (seccion 'Frase canonica de posicionamiento',
mas arriba) y se replica literal en `pyproject.toml` (`description`), `README.md`,
`docs/uso.md`, `docs/instalacion.md`, el ejemplo de informe (`docs/ejemplo-informe/*`)
y la pagina `/` y la portada del informe, que la sacan de `brand_tagline()` (su defecto
es esa misma frase). Comprobado en disco el 2026-10-31: el grep de control sobre
SEGUIMIENTO.md (la frase canonica, que solo aparece en la linea 28) devuelve exactamente
1 linea; `README.md`, `docs/uso.md`,
`docs/instalacion.md` y `docs/ejemplo-informe/informe-ejemplo.md` y `.html` citan la frase
en una sola linea, sin saltos; `pyproject.toml` la usa como `description`. Tests nuevos
que blindan la frase: `test_canonical_tagline_is_the_single_registered_phrase` (el defecto
de `brand_tagline()` coincide character a character),
`test_pyproject_description_is_the_canonical_tagline` y
`test_root_page_shows_the_canonical_tagline` (el span `brand-tagline` de `/` reproduce la
frase literal). Suite: 475 passed, 2 skipped; `ruff check src tests` y
`mypy --strict src/m5wireless` con exit 0.

Cierre (2026-10-31, T-F4-02): la `description` de `pyproject.toml` (linea 8) es la frase
canonica de T-F4-01, literal y sin variantes; ya no aparece "Dashboard" ni "pipeline".
`name = "m5stick-wireless-viewer"` permanece intacto (el renombrado se decide en F5,
ASK_USER). Comprobado en disco el 2026-10-31: `grep -n "^description" pyproject.toml` da la
frase canonica y `pytest tests/test_packaging.py -q` da 4 passed.

Cierre (2026-10-31, T-F4-03): el `<title>` de `src/m5wireless/web/templates/index.html`
(linea 11) pasa de `{{brand_name}} — dashboard` a `{{brand_name}} — consola de evaluacion
con hallazgos e informe`, y su `meta name="description"` (linea 9) deja de decir
"dashboard de monitorizacion WiFi en tiempo real": ahora anuncia la consola de evaluacion
con hallazgos, evidencia e informe defendible, manteniendo la marca (`{{brand_name}}`,
Spectra por defecto) y los formatos de captura (Bruce, Marauder, Evil-M5Project). La meta
se sirve desde la plantilla, no desde Python: `app.py` solo sustituye los placeholders de
marca (`_BRAND_PLACEHOLDER_NAME`), no escribe el `description`. Test nuevo que lo blinda:
`test_root_head_positioning_is_assessment_not_dashboard` en `tests/test_web_ui.py` (el
`<head>` de `/` no contiene "dashboard" ni "monitorizacion en tiempo real" y si contiene
"consola de evaluacion", "hallazgos", "informe" y "Spectra"). Comprobado en disco el
2026-10-31: `pytest tests/test_web_ui.py -q` da 28 passed; suite completa 476 passed,
2 skipped; `ruff check src tests` y `mypy --strict src/m5wireless` con exit 0.

Cierre (2026-10-31, T-F4-04): `README.md` reescrito con la primera frase descriptiva del
producto real (lee la salida del firmware y la convierte en informe con hallazgos triados,
evidencia hasheada y cadena de custodia), un bloque "Prueba en 5 minutos" (instalar, `m5wireless
demo`, abrir `report.md`/`report.html` y `m5wireless verify <carpeta>`), una tabla de catalogo con
las 10 reglas y su severidad tomada de `src/m5wireless/findings/registry.py` y de los ficheros de
`src/m5wireless/findings/rules/` (coincidentes con `docs/reglas.md`), una seccion "Limites honestos"
(no es un capturer: Kismet y airodump-ng capturan mejor; no hace pruebas activas, solo lee lo
capturado; la seguridad de la red solo se evalua si la fuente aporta el dato) y una seccion "Estado
de PyPI y Docker" verificada en disco el 2026-10-31: PyPI **verificado** con
`.venv/Scripts/python.exe -m pip index versions m5stick-wireless-viewer` (LATEST 3.4.0, repo en
3.5.0, la consola de evaluacion no esta en PyPI por el `invalid-publisher` OIDC) y Docker **no
verificado** (`which docker` y `docker --version`: no instalado en esta maquina; el contenedor nunca
se ha levantado). La demo se ejecuto de verdad: sesion `20261031-demo-de-evaluacion`, 5 hallazgos
(4 alta, 1 informativo), report.md/html/pdf, evidence.json, findings.csv y 1 artefacto hasheado;
`m5wireless verify` sobre esa carpeta da "OK, la evidencia verifica". Comprobado en disco:
`grep -in dashboard README.md` sin resultados (16 menciones eliminadas, sustituidas por "interfaz
web" / "consola de evaluacion") y `grep -c "^| \`WIFI" README.md` = 10 filas. Gates: 476 passed,
2 skipped; `ruff check src tests` y `mypy --strict src/m5wireless` con exit 0.

Cierre (2026-10-31, T-F4-05): los cuatro docs de `docs/` quedan con la marca Spectra, la
frase canonica de T-F4-01 y el flujo `demo -> verify -> deliver` con comandos exactos.
`docs/uso.md` sustituye la nota "Pendiente de redactar" por el flujo de siete pasos (tabla
paso / comando / pantalla) y el detalle real de los pasos 4-7: cierre (`close`, artefactos
que se escriben, metadatos de defendibilidad), triaje (estados `abierto`, `aceptado`,
`falso positivo`, `corregido`, ejemplo de `PATCH /api/findings/{id}`), informe y evidencia
(`report --fmt md,html,pdf`, rutas de descarga) y verificacion y entrega (`verify` y
`deliver`, con su condicion de sesion cerrada y `M5W_DELIVER_DIR`). `docs/instalacion.md`
suma "Primeros 5 minutos: demo, verify, deliver" y el index de docs; `docs/reglas.md` gana
la tagline y una seccion "Que pasa con los hallazgos"; `docs/integraciones.md` gana la
tagline y una seccion "Entrega y cadena de custodia". La documentacion legacy no se
retira: `docs/legacy-wifi-marauder-viewer-README.md` se mueve a
`docs/legacy/legacy-wifi-marauder-viewer-README.md` (git mv, contenido intacto) con un
`docs/legacy/README.md` que explica que es y por qué se conserva. Bug corregido de paso:
`m5wireless verify --help` lanzaba `ValueError: unsupported format character 'T'` por el
`%TEMP%` de la ayuda en `src/m5wireless/cli.py:1238` (argparse interpreta el `%`); la ayuda
usa ahora un ejemplo de ruta literal. Comprobado en disco el 2026-10-31:
`grep -rn "Pendiente de redactar" docs/` sin resultados; `pytest -q` 476 passed, 2 skipped;
`ruff check src tests` y `mypy --strict src/m5wireless` con exit 0; el flujo real vuelve a
ejecutarse en `C:\Temp\spectra-f4` (demo exit 0, verify exit 0 con 4 artefactos, deliver
exit 0 y deliver repetido exit 1 con "usa --force").

Cierre (2026-10-31, T-F4-06): cuatro capturas reales de la interfaz en `docs/img/`
(`home-1440.png` 1440x900, `evaluacion-1440.png` 1440x900, `home-390.png` 390x844,
`evaluacion-390.png` 390x844), tomadas con Chrome CDP (puerto 9222) sobre la demo
sintetica servida en `127.0.0.1:8012` (`m5wireless demo --serve`, sesion
`20261031-demo-de-evaluacion`, 5 hallazgos). Referenciadas en el README en la seccion
"Pantallas". Verificado en disco: las imagenes muestran SSID y BSSID inventados del
fixture (`Oficina-A`, `Legacy-IOT`, `Guest-Printer`, `Cafe-Gratis`; BSSID
`11:22:33:44:55:01`, `a8:bb:cc:dd:ee:01`, `99:88:77:66:55:44`, `22:33:44:55:66:77`,
`bb:bb:bb:bb:bb:02`, `aa:aa:aa:aa:aa:01`); en `/evaluacion` no aparece ninguna MAC.
Nota tecnica: crear la pestana con `/json/new?url=...` no rendera el documento (el
`innerText` queda vacio); hay que abrir una pestana en blanco y hacer `Page.navigate`.

Cierre (2026-10-31, T-F4-07): repaso de la marca visible en toda la superficie que lee
una persona. Comprobado en disco el 2026-10-31 con
`grep -rni "m5wireless\|M5 " src/m5wireless/web/templates README.md docs/ SEGUIMIENTO.md`
(212 lineas revisadas): los tres templates usan `{{brand_name}}`/`{{brand_tagline}}` y no
contienen ninguna marca hardcoded; la portada del informe HTML y la del PDF salen de
`brand_name()` (verificado en el PDF real
`data/ejemplo-sessions/20261031-demo-de-evaluacion/report.pdf`, pag. 1: `Spectra`,
`Spectra (demo)`, `Spectra 3.5.0`). Lo que queda de `m5wireless` son identificadores
tecnicos: comando de consola, modulo `src/m5wireless`, schema `m5wireless/evidence/1`,
URL del repo y servicio de `docker-compose.yml`. Cambios: `src/m5wireless/web/app.py`
pasa el `title` de FastAPI a `brand_name()` (antes `m5wireless`; se ve en `/docs` y
`/openapi.json`); el titulo de `SEGUIMIENTO.md` y su PROMPT DE RETOMADA arrancan con
Spectra y aclaran el identificador tecnico; el README gana la nota "Marca e
identificadores tecnicos"; el aviso de fusion legacy (`docs/legacy/`) menciona Spectra.
Gates: `pytest -q` 476 passed y 2 skipped, `ruff check src tests` exit 0,
`mypy --strict src/m5wireless` exit 0. Ningun identificador tecnico tocado.

Cierre (2026-10-31, T-F5-01): `tests/test_e2e_assessment.py` recorre el ciclo completo
sin tocar la UI: fixture sintetico -> store en `tmp_path` -> sesion por la API -> cierre
-> triaje -> informe `md`/`html`/`pdf` -> evidencia -> CSV -> `verify` -> `deliver`. Añade
fixtures `db_path` y `sessions_root` (cada test, SQLite y `data_dir` propios; nunca el
`data/` del repo) y cinco tests nuevos: el PDF se escribe, se registra en `hashes.json`
con SHA-256 y bytes y se conserva al regenerarlo; sin navegador `_chromium_or_skip()` salta
con el requisito documentado y la API devuelve 500 con el mensaje de `M5W_CHROMIUM_PATH`
sin dejar `report.pdf` a medias; `verify --json` da `ok: true` y detecta la manipulacion
(`diferentes: ["report.md"]`, exit 1); `deliver` copia el paquete verificado a
`<dest>/<cliente>/<fecha>`, no sobrescribe sin `--force`, y se niega si la sesion no esta
cerrada o la evidencia no verifica. Gates comprobados en disco el 2026-10-31:
`pytest tests/test_e2e_assessment.py -q` 10 passed (con Chrome en
`C:\Program Files\Google\Chrome\Application\chrome.exe`); con `M5W_CHROMIUM_PATH` apuntando
a una ruta inexistente, 9 passed y 1 skipped (el paso de PDF) mostrando el motivo con `-rs`;
`pytest -q` 483 passed y 2 skipped (los dos skips son de symlinks de Windows, ajenos a esta
tarea); `ruff check src tests` exit 0; `mypy --strict src/m5wireless` exit 0.

Cierre (2026-10-31, T-F5-02): la matriz de `.github/workflows/ci.yml` ya cubre 3.11 y
3.12 con `ruff check`, `ruff format --check`, `mypy --strict` y `pytest --cov`; se añaden
dos pasos de gate de cobertura, uno por paquete, con `coverage report --fail-under=90
--include="*/m5wireless/findings/*"` y `--include="*/m5wireless/report/*"`, que reutilizan
los datos de la corrida de pytest (no vuelve a ejecutar la suite). El gate del demo de
T-F0-04 queda intacto. Comprobado en disco el 2026-10-31 con el `.venv` del repo:
`pytest --cov=m5wireless --cov-report=term-missing -q` 483 passed y 2 skipped, TOTAL 91 %;
`coverage report --fail-under=90` exit 0; por separado findings/ 96 % y report/ 98 %;
con `--umbral 99` el gate sale con exit 1 (el gate falla de verdad, no es decorativo).
Tambien se incorpora `scripts/coverage_gate.py`, que reproduce ambos umbrales en local.
Aviso: `ruff format --check src tests` fallaba (10 ficheros sin formatear), por eso CI no
estaba verde; se ejecuta `ruff format src tests` (solo formato, sin cambio de logica) y
`ruff format --check` da exit 0. Gates: `pytest -q` 483 passed y 2 skipped, `ruff check
src tests` exit 0, `mypy --strict src/m5wireless` exit 0.

Cierre (2026-10-31, T-F5-03): el gate de accesibilidad y responsive pasa a ser un comando
unico y propio: `python scripts/a11y_gate.py`. Monta estado limpio en una carpeta temporal
(demo sintetica, sin `data/axe_demo`), levanta el dashboard en un puerto efimero, arranca su
propio Chrome headless en el CDP 9333 y ejecuta `scripts/axe_check.js` (0 violaciones
`serious`/`critical`) y `scripts/responsive_check.js` (0 desbordamiento a 390 px) en `/` y
`/evaluacion`. Exit 0/1/2 (verde / falla / faltan requisitos). Enlazado en CI como paso
`gate a11y (axe-core + 390 px en / y /evaluacion)` y documentado con el comando exacto en
`docs/uso.md` y `docs/instalacion.md`. Fixes que hacen que el gate de verde: `#console` con
`role="region"`, `aria-label` y `tabindex="0"` (axe reportaba `scrollable-region-focusable`,
impacto serious) y `.finding` con `min-width: 0` + `overflow-wrap: anywhere` (a 390 px la
evidencia en mono dava `scrollWidth` 446 con 38 elementos fuera). Comprobado en disco el
2026-10-31: `python scripts/a11y_gate.py` -> "GATE A11Y OK: 0 violaciones serious/critical y
0 desbordamiento a 390 px", exit 0. Gates: `pytest -q` 486 passed y 2 skipped (4 nuevos en
`tests/test_a11y_gate.py`), `ruff check src tests` exit 0, `mypy --strict src/m5wireless`
exit 0. Detalle tecnico: el servidor del gate se lanza con stdout a DEVNULL; con `PIPE` sin
leer, el logging de uvicorn saturaba el pipe y el CDP colgaba a la tercera comprobacion.

Cierre (2026-10-31, T-F5-04): validacion del ciclo completo sobre una captura real propia,
no sintetica: `data/bruce_HS_E051630EB6EA_MiFibra-B6E8.pcap` (526 B, handshake 802.11
linktype 105, fuera de git porque `/data/` esta gitignored) y su log de consola
`data/bruce_capture.log`, ingesta con `PcapParser` en una SQLite dedicada
(`data/sesion-real-20261031.db`) y sesion `20261031-validacion-con-captura-real-bruce-mifibra-b6e8`
cerrada con `close`, informe `md`+`html`+`pdf` (`report --fmt md,html,pdf`, Chrome headless),
`verify` exit 0 con 5 artefactos hasheados y `deliver` a
`C:\OpervantaDatos\proyectos\tdb50c3b3\entregables\Sammi\2026-10-31`. La captura aporta 1 red
(MiFibra-B6E8, wpa2, WPS activado) y 0 clientes: 1 hallazgo (WIFI-WPS, media) y la seccion
"Comprobaciones no evaluadas" refleja los huecos reales, no un cero comodo. Dos correcciones de
coherencia en `src/m5wireless/report/context.py` (commit `8ee169c`): concordancia de numero en
el resumen (decia "1 sigue abiertos" y "1 comprobacion no se han podido evaluar") y hueco nuevo
para `WIFI-CLIENT-OPEN` cuando la captura no registra clientes, aunque la seguridad si este
presente. Gates comprobados en disco el 2026-10-31: `pytest -q` 489 passed y 2 skipped (2 tests
nuevos en `tests/test_report.py`), `ruff check src tests` exit 0, `ruff format --check src tests`
exit 0, `mypy --strict src/m5wireless` exit 0.

Cierre (2026-10-31, T-F5-05): preparacion de la release 4.0.0 sin acciones externas. Bump local
en `pyproject.toml` (`3.5.0` -> `4.0.0`), creado `CHANGELOG.md` (no existia) y redactado el
estado de PyPI y Docker en `README.md` y `docs/instalacion.md` sin la formula "no verificado"
(criterio de la tarea: `grep -n "no verificado" README.md docs/*.md` sin resultados, comprobado
el 2026-10-31). `git tag --list "v4*"` sigue vacio y `git ls-remote --tags origin` confirma que
en GitHub no hay ningun tag v4*: no se ha hecho push, no se ha creado el tag y no se ha
publicado en PyPI, por el gate ASK_USER. Notas de release y comandos exactos en la carpeta
del buzon: `C:\OpervantaDatos\proyectos\te39354a3\NOTAS-RELEASE-v4.0.0.md` y
`COMANDOS-RELEASE-v4.0.0.md`. Docker marcado pendiente con razon concreta (no hay motor
Docker en la maquina). Gates de nuevo tras el bump: `pytest -q` 489 passed y 2 skipped,
`ruff check` exit 0, `ruff format --check` exit 0, `mypy --strict` exit 0.

Bloque 0 (2026-10-31, T-F6-01 S0.1-S0.2): backup previo verificado — `git bundle verify`
`C:\OpervantaDatos\_backups\spectra-f6-20261031-194435\repo-f6-20261031-194435.bundle` dice
"The bundle records a complete history" y su HEAD es `2a325dc05b634c4182710aa9f0d193a4dc4cdc1c`;
`git status --short` vacio antes del primer cambio. Puerto de prueba elegido: **8091** (bind
comprobado libre); el 8000 del dashboard del usuario no se toca. Baseline de la tripleta:
`pytest -q` 489 passed, 2 skipped, 1 failed (fallo preexistente de entorno en
`tests/test_cli.py::test_verify_passes_with_intact_demo_evidence_in_tmp_path`, que compara el slug
de la demo con `data/sessions/` y choca con la sesion demo creada hoy 19:22 por el dashboard del
usuario; no es un defecto de codigo y no se borra evidencia del usuario).

Bloque 1 (2026-10-31, T-F6-01 S1.1-S1.3): emblema prisma + abanico espectral en
`brand.DEFAULT_LOGO_SVG` (rayo `M3 14h4`, prisma `M7 7 14 14 7 21Z`, haces a `24 9`/`26 14`/`24 19`
en `#58a6ff`/`#8b7cf5`/`#d07bf5`), sin los arcos WiFi antiguos en `brand.py`, `favicon.svg`
(rect `rx 7`, `#0a0e16`) ni `mask-icon.svg` (monocromo); `apple-touch-icon.png` regenerado a 180x180
con `scripts/build_icons.py` (chromium headless, sin Pillow). Space Grotesk 500/600/700 en WOFF2
local (`web/static/fonts/`, 3 ficheros, `OFL.txt`), tres `@font-face`, `--brand` en `:root` aplicada a
`.topbar h1` y a `.panel h2`/`.panel-head h2`; CSP con `font-src 'self'`. Tagline fuera del topbar de
`/` y `/evaluacion`, y en el pie con la version (`{{app_version}}` -> `v4.0.0`). Gates: `pytest -q`
490 passed, 2 skipped, 1 failed (el mismo fallo de entorno preexistente); `ruff check src tests`
exit 0; `mypy --strict src/m5wireless` exit 0 (62 ficheros). Test nuevo:
`test_tagline_moves_from_topbar_to_footer_with_version`.

Bloque 2 (2026-10-31, T-F6-01 S2.1-S2.4): consola serial interactiva. `send_line(text)` en
`AbstractSource` (lanza `NotImplementedError`), handle guardado con `threading.Lock` en
`SerialSource._handle` y limpiado en el `finally` de `_reader`; escribe `texto\r\n` (CRLF, nunca
solo `\n`) y lanza `RuntimeError` sin conexion. `Collector.source` expone la fuente. Nuevo
`POST /api/serial/send` sincrono (`SerialSendRequest` con `max_length=200`, saneado de controles
salvo `\r`/`\n`, 409 sin fuente serial, 503 sin conexion, 400 comando vacio, eco `{"ok": true,
"echo": ...}`); la autenticacion 401/403 la sigue dando el middleware de `web/security.py`. En la
UI, `#serial-form` con `#serial-input` (maxlength 200) y `#serial-send` deshabilitados por defecto,
habilitados solo si `/api/status` reporta `source === "serial"`; el eco se pinta como
`.console-cmd` con prefijo `> ` y los errores se pintan en la consola sin cortar el `EventSource`.
Tests nuevos: 6 en `test_serial_source.py` (CRLF, sin conexion, handle a None tras stop, fallo de
escritura, fuente no serial) y 7 en `test_api.py` (200/409/503/400/422/401/403 y endpoint no async),
1 en `test_web_ui.py`. Gates: `pytest -q` 503 passed y 2 skipped; `ruff check src tests` exit 0;
`mypy --strict src/m5wireless` exit 0.

Bloque 3 (2026-10-31, T-F6-01 S3.1-S3.4): graficos y impacto en el informe. Nuevo
`report/charts.py` con `severity_bars`, `channel_histogram` y `findings_by_rule` (SVG inline,
`role="img"`, `aria-label`, `title`, `viewBox`, sin script ni recursos externos, `html.escape`,
determinista y vacio sin datos) y `SEVERITY_COLORS` (critica `#e5534b`, alta `#d9822b`, media
`#d9a021`, baja `#4c8dff`, info `#8490a0`), espejo de `--sev-*` de `style.css`. `report/html.py`
inserta los `figure.chart` con `figcaption` en Resumen ejecutivo y Anexo tecnico; `report/markdown.py`
publica tablas equivalentes (sin SVG). Nuevo `report/impact.py` determinista con `SEVERITY_MEANING`,
`SEVERITY_IMPACT` y `RULE_IMPACT` para las 10 `rule_id` del catalogo mas fallback, y la linea
`Impacto:` en cada hallazgo de HTML y Markdown. Demo: 4 `<svg>` en `report.html`, 0 en `report.md`,
5 lineas `Impacto:`; `docs/ejemplo-informe` regenerado. Tests nuevos en `tests/test_charts.py`.
Gates: `pytest -q` 515 passed y 2 skipped; ruff y mypy --strict exit 0.

Bloque 4 (2026-10-31, T-F6-01 S4.1-S4.4): refinamiento oscuro. `--sev-*` definidas en `:root` y
usadas en contadores y bordes de hallazgos de `/evaluacion`; cero hex literales fuera de `:root`
(comprobado con test nuevo, comentarios excluidos). Cabecera: marca a la izquierda, chips de estado
(`#conn-status`, `#sse-status`, `#session-status`, `#detail-state`) junto a ella y navegacion a la
derecha (`margin-left: auto`), conservando ids y `aria-live`. Tablas: `td.num` a la derecha con
`tabular-nums`, cebra en redes/evidencia/detalle y foco visible en `.sort-btn`. Tarjetas, contadores
y hallazgos comparten la escala de radios y sombras; `h1` de cabecera y `h2` de panel usan
`--brand`. Se anade el contador `critica` (antes no existia) y se alinea la columna de bytes de la
evidencia. Gates: `pytest -q` 519 passed y 2 skipped; ruff y mypy --strict exit 0; `scripts/a11y_gate.py`
0 violaciones `serious`/`critical` en `/` y `/evaluacion` y 0 desbordamientos a 390 px (scrollWidth 375).

S5 (2026-10-31, T-F6-01 S5.1): prueba de humo en el puerto libre 8091 (el 8000 del usuario sigue
dando 200 y no se toca). `/` responde 200 con title `Spectra`, `brand-mark` en la cabecera, tagline
solo en el pie con `v4.0.0` y cero referencias a dominios de fuentes; `/evaluacion` 200 con
`#serial-input` y `#serial-send` deshabilitados (fuente demo); `@font-face` = 3. Informe de la demo
sintetica en carpeta temporal: 4 `<svg>` en `report.html`, 0 en `report.md`, 5 `Impacto:` y 33 filas
de tabla en Markdown; `report.pdf` generado (178 KB). Proceso cerrado al terminar.

---

## Estado actual

| Item | Estado |
|------|--------|
| Fase 0 (preparación) | **Completa** — repo remoto `PoisonXploIT/m5wireless` (creado como Visualizacion_extendida, luego `m5stick-wireless-viewer` y renombrado a `m5wireless` el 2026-09-10; historia vieja en rama `legacy-visualizacion-v2`) |
| Fase 1 (modelos + parsers) | **Completa** — commit `61e1d20` |
| Fase 2 (stores + sources + collector) | **Completa** — commit `09baa37` |
| Fase 3 (backend web FastAPI + SSE) | **Completa** — commit `3590475` |
| Fase 4 (frontend dashboard HTML/CSS/JS + SSE) | **Completa** — commit `87f8097` |
| Fase 5 (exporters + CLI unificada) | **Completa** — commit `a418dc5` |
| Fase 6 (CI/CD) | **Completa** — CI verde 3.11/3.12, releases automáticas con trusted publishing |
| Fase 7 (release + deprecación) | **Completa** — v3.0.0 publicada; `wifi-marauder-viewer` archivado con aviso de fusión |

Releases publicadas (GitHub + PyPI): **v3.0.0** (fusión), **v3.0.1** +
**v3.0.2** (claridad de conexión / fix demo), **v3.2.0** (Bruce serial),
**v3.2.1** (Bruce WebUI, validada en hardware), **v3.2.3** (rediseño visual
del dashboard + version unica desde metadata; v3.2.2 se salto: la wheel
publicada llevaba `__version__` hardcodeada 3.2.1, no se puede re-subir a
PyPI). La serie 3.1.x se saltó: los
ítems v3.1 (vista de detalle de red, Chart.js) quedaron desplazados por Bruce;
decidir en la sesión de unificación si se recuperan (p. ej. como 3.3.0) o se
descartan.

Tests: 187 pasando. Lint: ruff limpio. Tipos: mypy --strict limpio (sobre `src/m5wireless`).

### v3.3.0-dev — SdCardSource: SD montada en el PC (unificacion, item 1)

Primer adapter del roadmap de unificacion: la SD del dispositivo (Bruce,
Marauder, Flipper, Hound) se lee montada como directorio del anfitrion, sin
hardware nuevo que tocar.

- `source/sd_card_source.py`: poller recursivo (`.pcap`/`.cap`; `.pcapng`
  ignorado a proposito — `PcapParser` solo soporta pcap clasico linktype 105).
  Dedup por `(ruta, size, mtime_ns)`: el filesystem local da bytes y mtime
  exactos, a diferencia del listado HTTP de la WebUI. Un pcap que crece se
  re-lee entero; el store absorbe los eventos repetidos. Errores de lectura
  (tarjeta extraida) no matan la fuente: se cuentan y se reintentan.
  Canal de lineas sin uso (la SD no tiene consola), mismo contrato
  `observe_files` que las fuentes Bruce.
- CLI: `run --source sdcard --sdcard-dir <ruta>` (+ `M5W_SDCARD_DIR`,
  `m5wireless.toml` [run] sdcard_dir). Handler de pcaps extraido a
  `_pcap_file_handler` (antes duplicado en bruce/bruce-web).
- `SourceType` gana `"sdcard"`: los eventos y `/api/status` lo etiquetan
  como tal (antes caia en `"file"`, enganoso en el widget del dashboard).
- **Vista de detalle de red** (`/network?bssid=`): info general, clientes
  asociados, historico (tope 200 filas, mas reciente primero) y grafica de
  evolucion RSSI en SVG propio sin dependencias (mismo criterio que las
  barras de canal: sin CDN ni build step, tiene que funcionar en campo sin
  internet; el item "Chart.js" del backlog queda descartado por eso).
  Tiempos relativos ("hace 2 min") con hora exacta en title. Polling 5 s
  sobre `/api/networks/{bssid}` (ya existente); el BSSID de la tabla del
  indice enlaza a la pagina. Decisión: SVG propio en vez de Chart.js.
- Validacion e2e: SD falsa con pcap sintetico → `/api/networks` con la red,
  `/api/status` = `sdcard/conectado`, artifact guardado, CSV export con
  `source=sdcard`. 7 tests nuevos (dedup, recursividad, fichero ilegible,
  root ausente, e2e a store).
- Pendiente de release (bump 3.3.0 cuando se cierre el bloque de
  unificacion o antes si se quiere publicar ya).

### v3.0.1 — claridad de conexion (publicada en v3.0.1 y v3.0.2)

- `m5wireless ports`: lista puertos serie con VID/PID y pista de placa (M5Stick
  por VID 2E8A, ESP32 CDC/JTAG, CP210x, CH34x). Commits `d83d823`, `ccbd91b`.
- `run --source serial` resuelve el puerto antes de arrancar e imprime
  `serial COM3 @ 115200 (desc) [hint]`; sin puertos, lista los encontrados,
  sugiere `--port` y sale con exit 2.
- `GET /api/status` + widget en la barra superior del dashboard (puerto,
  baudrate, firmware, estado conectado/reconectando/esperando/reproduciendo/
  terminado), polling 5s. Fuentes exponen `status()`; `Collector.status()`
  agrega el firmware_id.
- `run --demo`: reproduce el log de ejemplo incluido en el paquete
  (`src/m5wireless/data/demo_scan.log`, `follow=False`) sin hardware.
- README: seccion "Conectar tu dispositivo" al inicio. Version 3.0.1.
Venv: `.venv/` (paquete instalado editable v3.0.0 con entry point `m5wireless`; extras
serial/web/splunk + types-pyserial; fastapi/uvicorn/httpx instalados).

---

### Bruce (M5Stick) — hallazgos y ruta de integracion (2026-09-02)

Hardware en la mesa:

- **M5Stick + Bruce** en `COM7` @ 115200 (puente CH9102). SIN tarjeta SD: los
  ficheros van a LittleFS y funciona igual (Bruce cae a LittleFS sin SD).
- **ESP32 V6 + Marauder** con SD: fuente en vivo por serial (parser ya existe);
  para sacar sus ficheros, su web UI o extraer la SD.

Serial de Bruce = CLI tipo Flipper (115200 8N1), no stream continuo:

- Escribe eventos: `Selected: X`, `Sniffer started!`, errores (`SDCARD NOT
  mounted...`), rutas. Los scans vuelcan resultados sobre todo a pantalla; en
  sniffer la consola calla.
- Comandos probados (solo lectura, no detienen el ataque):
  - `storage list [dir]` → listado con tamanos; dirs: `BrucePCAP/`,
    `BrucePCAP/handshakes/`, `BruceRFID/`.
  - `storage read <path>` → echo `COMMAND: ...\r\n` (longitud variable) + bytes
    crudos. Validado extrayendo un handshake real:
    `BrucePCAP/handshakes/HS_E051630EB6EA_MiFibra-B6E8.pcap` (444 B, magic
    `d4c3b2a1`, linktype 105 = IEEE 802.11).
- Fixtures locales (NO commitear: datos reales de casa): `data/bruce_capture.log`
  y `data/bruce_HS_*.pcap`. `data/` esta en .gitignore.

Ruta de integracion (v3.2, detalle en PLAN.md §6.4 y §7.3):

1. `BruceConsoleParser` con el fixture local (eventos de ciclo de vida).
   **Hecho**: patterns `Selected: X`, `Sniffer started!`, `SDCARD NOT mounted`,
   errores ESP-IDF `[N][E]...`; emite `StatusEvent` (nuevo en models; el store
   lo ignora, Splunk lo salta, SSE lo serializa).
2. `PcapParser` para pcaps 802.11: handshake → `NetworkSeen` +
   `ClientAssociated`. **Hecho**: magic LE/BE, linktype 105, frames de gestion
   (SSID por tag IE) → `NetworkSeen`; frames de datos con LLC/SNAP 0x888E
   (EAPOL) → `ClientAssociated`; dedup por BSSID con upgrade de SSID.
   El fixture real (1 beacon + 1 frame EAPOL en mgmt, RA corrupto) produce
   2 `NetworkSeen` (con/sin SSID) y 0 `ClientAssociated`: la MAC del cliente
   no es fiable en esa captura, el caso EAPOL queda cubierto con frames
   sinteticos correctos.
3. `BruceStorageSource`: poller `storage list` → diff tamanios → `storage read`
   → parsers; worker thread propio (el handle serial vive ahi), callback de
   lineas para la consola + callback de ficheros para el pcap.
   **Hecho**, con inyeccion `_open_port` y test con transporte falso.
   VALIDADO CONTRA COM7 REAL (2026-09-03): el listado trae NOMBRES RELATIVOS
   al directorio con TAB como separador, subdirectorios como
   `<nombre>\t<DIR>`, echo `COMMAND: ...\r\r\n` y prompt `# `; `storage read`
   exige ruta COMPLETA (solo basename no devuelve bytes). Fix aplicado:
   `_poll_directory` mapea a `{dir}/{nombre}` + guarda anti-colgazo por
   lecturas vacias. Formato replicado en FakeSerial (tests).
   Nota para capturas nuevas: si aparecen EAPOL sanos en data frames, el
   path `ClientAssociated` ya esta cubierto con frames sinteticos; anotar
   aqui cualquier desviacion del fixture actual (RA corrupto).
4. Evolucin: WebUI Bruce (`bruce.local`, admin/bruce) para control remoto.
   **Pendiente** (v3.2.1).

Reconocimiento WebUI Bruce (2026-09-03, contra dispositivo real v1.15):

- La WebUI es un proyecto aparte (`lshaf/bruce-web-interface`) que corre DENTRO
  del firmware; se arranca con `webui` por serial (o Files -> WebUI en la UI).
  Modo AP: SSID `BruceNet`, password `brucenet` (verificado en el fuente,
  `config.h`: `wifiAp = {"BruceNet", "brucenet"}`), gateway `172.0.0.1`,
  canal 6, beacon visible pero INTERMITENTE (a veces no sale en el escaneo;
  conectar por SSID directo funciona igual). Credenciales web por defecto
  `admin`/`bruce` (cambiadas desde Settings de la WebUI).
- API mapeada y validada en vivo (login POST /login, sesion por cookie):
  - `GET /systeminfo` -> JSON `{BRUCE_VERSION, SD, LittleFS}` con usage.
  - `GET /listfiles?fs=LittleFS&folder=/` -> lineas `pa:<path>:0`,
    `Fo:<dir>:<size>`, `Fi:<file>:<size>` (texto simple, no JSON).
  - `GET /file?fs=&name=&action=download|edit|image|delete|createfile`
    -> download VALIDADO: bytes IDENTICOS al pcap extraido por serial
    (cmp limpio, 444 B).
  - `POST /upload` (multipart: folder, fs + fichero), `POST /edit
    {fs,name,content}`, `POST /rename {fs,filePath,fileName}`.
  - `POST /cm {cmnd}` -> **ejecuta comandos de la shell serial**
    (respuesta `command <x> queued`): control remoto total, incluye parar el
    sniffer (`power reboot` o `/reboot`). Resuelve el hallazgo 1 (sniffer sin
    stop).
  - `GET /getscreen` -> imagen de la pantalla TFT del dispositivo.
  - `GET /wifi?usr=&pwd=` -> guarda credenciales WiFi en el dispositivo.
  - `GET /reboot` -> reinicia el dispositivo (validado: curl cae y el
    equipo vuelve al prompt; es la forma limpia de terminar webui, que
    bloquea la shell serial y NO se termina con ESC ni Ctrl-C).
- Decision de diseno v3.2.1: `BruceWebSource` como fuente PARALELA a
  `BruceStorageSource`, compartiendo `PcapParser` (el download HTTP ya da
  bytes identicos, asi que el pipeline es el mismo). El serial source sigue
  para entornos sin WiFi/AP; la WebUI gana en control (`/cm`, `/reboot`) y
  evita el guard anti-colgazo (que solo existe por el echo de `storage read`).
- Seguridad: AP `BruceNet`/`brucenet` + web `admin`/`bruce` son defaults
  publicos; documentar cambiarlos en README cuando se use la WebUI.
- Referencias locales (data/, no commiteado): `webui_index.js` (JS de la
  WebUI, origen del mapeo) y `firmware-main/` (fuente BruceDevices/firmware,
  para consultas de formato).

Corrida end-to-end con sniffer real (2026-09-03, COM7):

- `m5wireless run --source bruce --port COM7 --artifacts-dir data/artifacts_e2e
  --web-port 8000` con el sniffer corriendo en Bruce: poller detecto y leyo
  `HS_E051630EB6EA_MiFibra-B6E8.pcap` (444 B) y `deauth_0.pcap` (24 B, solo header,
  sin frames; el parser no emite nada para este, comportamiento correcto).
- PcapParser emito 2 `NetworkSeen` (ssid=None y upgrade a `MiFibra-B6E8`,
  BSSID e0:51:63:0e:b6:ea); `/api/networks` y el dashboard lo muestran;
  artifacts guardados en disco. Sin EAPOL sanos en esta captura: el path
  `ClientAssociated` sigue cubierto solo con frames sinteticos (sin cambios).
- Hallazgos de la CLI Bruce v1.15 (`help`):
  - `sniffer` arranca el raw sniffer (escribe a LittleFS sin SD, igual que con
    SD). NO es toggle: no existe comando de stop y Ctrl-C no se intercepta
    (`ERROR: Command not found at ''`). Para parar el sniffer hay que hacer
    `power reboot` por serial.
  - Bruce trae su PROPIO web server: `webui - WebUI Webserver start`. Esto
    cambia el alcance del item pendiente: v3.2.1 puede ser "integrar/usar la
    WebUI de Bruce" (bruce.local, admin/bruce) en vez de construir control
    remoto desde cero; decidir al abrir la sesion.
- Limitacion de datos RESUELTA (fix local, pendiente de release): los
timestamps del pcap de Bruce salen sin reloj sincronizado (epoch ~0), asi
que `first_seen`/`last_seen` quedaban en 1970. Fix: `PcapParser.parse()`
admite `received_at` (default `utc_now()`) y `_sanitize_ts()` ancla al
momento de recepcion si el ts del frame es implausible (año < 2000 o futuro
mas alla de 24 h); lo plausible se conserva. Tests: reloj sin sincronizar,
reloj futuro, ts plausible intacto y fixture real anclado.

Mini prompt para la sesion de validacion Bruce (v3.2.1):

```text
Arranca la validacion de v3.2 Bruce de m5stick-wireless-viewer en
C:/Users/Sammi/m5stick-wireless-viewer (rama main; v3.2.0 publicada; 158 tests,
ruff + mypy --strict limpios; fix de timestamps Bruce local sin release).
Lee SEGUIMIENTO.md (seccion 'Bruce (M5Stick)') y PLAN.md §6.4/§7.3
(C:/Users/Sammi/m5stick-wireless-viewer-plan).
Hardware: M5Stick+Bruce en COM7 @ 115200 sin SD (LittleFS OK); ESP32 V6+Marauder
separado para el stream en vivo.
Objetivo v3.2.1: `BruceWebSource` (fuente HTTP paralela a BruceStorageSource,
compartiendo PcapParser) + control remoto via `/cm` y `/reboot`. Reconocimiento
completo de la API ya esta hecho (ver seccion 'Reconocimiento WebUI Bruce'
arriba): endpoints, formato listfiles, download validado byte-a-byte.
Credenciales: AP BruceNet/brucenet, web admin/bruce (defaults; cambiar).
E2E serial ya esta hecha (fix de timestamps 1970 incluido, pending de
release); anotar aqui si aparecen EAPOL sanos.
Reglas: ruff + mypy --strict limpios sobre src/m5wireless, commits en espanol sin
emojis, NO commitear data/ (datos reales), SEGUIMIENTO.md actualizado al cerrar.
```

---

## Decisiones clave (con justificación)

1. **Base del plan**: `m5stick-wireless-viewer-plan/PLAN.md` (fuente de verdad de fases y arquitectura).
2. **Fusión por copia manual**, sin git filter-repo: créditos en `AUTHORS.md`; repos originales quedan como referencia histórica.
3. **Modelos**: union discriminada `NetworkSeen | ClientAssociated`. La base `Observation` NO lleva campos por defecto (dataclass no permite campo sin default en subclase tras uno con default). Todo datetime aware UTC; helper `utc_now()`.
4. **Registro de parsers almacena CLASES**, no instancias: `get_parser()` instancia fresca (parsers stateful como EvilM5Project no comparten estado entre ejecuciones/tests).
5. **`CompositeParser` hereda de `AbstractParser`** (`firmware_id = "composite"`), para que `get_parser("auto")` tenga tipo uniforme.
6. **MarauderParser mejora al original**: regex del repo usaba `ESSID:\s*(.+?)` y descartaba redes ocultas; ahora `(.*?)` y SSID vacío -> `ssid=None`.
7. **EvilM5ProjectParser stateful**: las líneas de cliente `[ts] - MAC` heredan el último BSSID visto; si no hay red previa, `bssid=None`. Timestamps `[ts]` de la línea se anclan a la fecha de `received_at` (formatos `%H:%M:%S`, ISO).
8. **Stubs** (`wifi_duck`, `hash_monster`, `packet_monitor`): NO registrados; `can_parse -> False`, `parse` lanza `NotImplementedError`. Se implementarán solo con fixture real.
9. **Docker = modo secundario**: captura serial en vivo se documenta como host nativo (Windows + USB es fricción).
10. **Timeline**: 3-4 semanas a tiempo parcial; vista de detalle de red posiblemente en v3.1.
11. **`n_clients`/clientes se calculan en lectura**: `networks.n_clients` y `clients` salen de la tabla `clients` (PK mac) al consultar; no se mantiene contador denormalizado en `networks`.
12. **Timestamps SQLite = texto ISO-8601 UTC**: el orden lexicografico coincide con el cronologico; sin convertir a epoch.
13. **FK `clients.bssid -> networks(bssid)` declarada pero NO forzada** (sin `PRAGMA foreign_keys=ON`): un cliente puede referenciar una red aun no vista como linea de red.
14. **pyserial es extra opcional `[serial]`**: el paquete se importa y funciona sin el; `types-pyserial` va en dev solo para mypy --strict.
15. **mypy --strict sobre `src/m5wireless`** (no sobre `tests/`, que da error de py.typed; es la convencion del proyecto).
16. **fastapi/uvicorn = extra opcional `[web]`** (como pyserial en [serial]): el core sigue sin dependencias obligatorias; dev incluye fastapi + httpx para los tests.
17. **EventHub (opcion B del plan)**: pub-sub con un `asyncio.Queue` por cliente SSE; `publish_sync()` es thread-safe (fuera del hilo del loop usa `call_soon_threadsafe`, porque `asyncio.Queue` NO es thread-safe). El colector alimenta el hub via `Collector.observe(hub.publish_sync)`.
18. **TestClient de esta version de starlette (1.x) no soporta streaming**: `_TestClientTransport.handle_request` bloquea hasta que la app ASGI termina y bufferiza en BytesIO, asi que `client.stream()` se cuelga con SSE. Los tests SSE (`test_sse.py::_run_sse`) manejan la app ASGI a mano (lifespan + request) con asyncio puro.
19. **Store: metodos aditivos de Fase 3** — `get_network(bssid)`, `get_client(mac)` y `iter_observations(since, until)` (Iterator, para export CSV sin cargar todo en memoria). Sin cambios en la API existente de Fase 2.
20. **Collector: `observe(callback)` + property `source_type`** — el callback se invoca tras cada `apply` exitoso desde el hilo que procesa la linea; un fallo del observador NO para la pipeline (se cuenta en stats.errors y se loguea).
21. **`/` devuelve JSON minimo** `{"status": "ok", "phase": 3, "endpoints": [...]}`; `web/templates/index.html` es placeholder hasta Fase 4 (dashboard real con SSE).
22. **CLI = argparse, no typer**: cero dependencias nuevas para el core; subparsers `run` / `export csv|json` / `snapshot`. Entry point `m5wireless = "m5wireless.cli:main"` en pyproject.
23. **Splunk HEC se activa solo con URL y token** (`M5W_SPLUNK_HEC_URL` + `M5W_SPLUNK_HEC_TOKEN`, o `[splunk]` en toml): no es accion manual; el colector lo dispara via `Collector.observe(exporter.submit)`. `observe()` ahora admite VARIOS observadores (aditivo; antes era uno solo).
24. **HEC: fallos contados, no reenviados**: un evento cuyo POST falla se cuenta en `stats.failed` y no se reintenta (documentado); lo que SI se conserva sin perder es la cola pendiente durante caídas. Desborde de cola: spool JSONL a disco si hay `spool_path`, si no, drop contado.
25. **Version 3.0.0 + requires-python >=3.11** (tomllib para el toml de config). Consecuencia: ruff target py311 activo UP017/UP035 -> fixes mecanicos en ficheros antiguos (datetime.UTC, collections.abc.Callable).
26. **`m5wireless snapshot` = legacy `auto_save_html.py`**: polling con stdlib urllib (sin httpx), guarda HTML con timestamp; `--max N` para pruebas.
27. **Ciclo de vida del exporter en el lifespan** de `create_app(..., exporter=...)`: start/stop junto al collector; el cliente httpx se crea/cierra dentro (o se inyecta en tests).

---

## Estructura actual del repo

```text
m5stick-wireless-viewer/
├── .gitattributes, .gitignore, AUTHORS.md, README.md, SEGUIMIENTO.md
├── Dockerfile              # python:3.11-slim, modo file por defecto (Fase 5)
├── docker-compose.yml      # m5wireless + splunk opcional (profile "splunk")
├── pyproject.toml          # hatchling v3.0.0, >=3.11, scripts m5wireless, extras serial/web/splunk/dev
├── src/m5wireless/
│   ├── __init__.py         # __version__ = "3.0.0"
│   ├── cli.py              # CLI unificada: run / export csv|json / snapshot (argparse)
│   ├── exporter/
│   │   ├── __init__.py     # importable sin httpx
│   │   └── splunk_hec.py   # SplunkHecConfig + SplunkHecExporter (cola, breaker, spool)
│   ├── models.py           # Network, Client, Observation, NetworkSeen, ClientAssociated, normalize_mac, utc_now
│   ├── parser/
│       ├── __init__.py     # importa marauder + evil_m5project (dispara registro)
│       ├── base.py         # AbstractParser, CompositeParser
│       ├── registry.py     # ParserRegistry (almacena clases), register_parser, get_parser("auto" -> composite)
│       ├── marauder.py     # LINE_RE: Ch/RSSI/BSSID/ESSID
│       ├── evil_m5project.py  # NETWORK_RE + CLIENT_RE, _last_bssid, _line_timestamp
│       └── wifi_duck.py / hash_monster.py / packet_monitor.py  # stubs
│   ├── source/
│   │   ├── base.py         # AbstractSource (async start/stop), LineCallback
│   │   ├── file_source.py  # tail -f / reproduccion unica (fixtures/offline)
│   │   └── serial_source.py  # pyserial en hilo + cola asyncio, reconexion/backoff, passthrough
│   ├── store/
│   │   ├── base.py         # AbstractStore.apply(event), ObservationRow, event_to_observation_row
│   │   ├── memory_store.py # estado en dicts + historico append-only
│   │   └── sqlite_store.py # schema §8.2, indexes timestamp/last_seen, ISO-UTC
│   ├── web/
│   │   ├── __init__.py     # export create_app, EventHub
│   │   ├── app.py          # factory FastAPI + lifespan (arranca/detiene Collector)
│   │   ├── api.py          # endpoints REST; get_store() como dependencia FastAPI
│   │   ├── sse.py          # EventHub (pub-sub thread-safe) + GET /api/events
│   │   ├── schemas.py      # Pydantic: NetworkRead/ClientRead/HistoryRow/Health... + event_to_json
│   │   ├── static/         # css/js del dashboard (Fase 4)
│   │   └── templates/index.html  # dashboard (Fase 4)
│   └── worker/
│       └── collector.py    # source -> parser -> store, stats, reloj inyectable, observe() (multi)
└── tests/
    ├── conftest.py         # FIXTURES path, NOW = 2026-01-15T10:00:00Z (determinista)
    ├── fixtures/           # marauder_scan.log, evil_m5project_scan.log, malformed_lines.log
    ├── test_parsers.py       # parsers (Fase 1)
    ├── test_store.py         # stores parametrizado memoria/SQLite
    ├── test_serial_source.py # SerialSource con transporte falso (sin hardware)
    ├── test_integration.py   # end-to-end source -> parser -> store
    ├── test_api.py           # API REST con TestClient + MemoryStore (fixture seeded_store)
    ├── test_sse.py           # SSE con app ASGI a mano + hub unitario + wiring collector
    ├── test_web_ui.py        # dashboard HTML/assets + /api/console (Fase 4)
    ├── test_splunk_hec.py    # HEC: auth/sourcetype, breaker, spool, thread-safe (Fase 5)
    ├── test_cli.py           # CLI: version, export offline, snapshot, config precedence (Fase 5)
    └── test_packaging.py     # metadata/entry point v3.0.0 (Fase 5)
```

---

## Changelog (cada entrada con su mini prompt)

### 2026-10-24 — Plan de mejora P0/P1/P2 (7 tareas, sin release)

Auditoria previa en el vault (`40-IA\PROYECTOS\m5wireless\PLAN-MEJORA-2026-10-23.md`)
y ejecucion en siete tareas programadas. Sin cambio de version ni publicacion en
PyPI: todo queda en `main`.

Seguridad:

- **Host + token de sesion** (`web/security.py`): solo `localhost`/`127.0.0.1`
  (403 si el `Host` es ajeno) y token en `/api/*` y `/api/events` (cookie
  `m5w_ui` `HttpOnly; SameSite=Strict` o cabecera `X-M5W-Token`). El token sale
  de `M5W_UI_TOKEN` o de `<data_dir>/.ui_token` (0600, ignorado por git).
- **Raices permitidas** (`M5W_BROWSE_ROOTS`) en `/api/fs/browse` y `/api/import`:
  `resolve()` + `is_relative_to`, 403 fuera de raiz, 400 en traversal, tope de
  200 ficheros y un import concurrente.
- **Cabeceras**: CSP (`default-src 'self'`, `script-src 'self'`, `frame-ancestors
  'none'`), `nosniff`, `no-referrer`, `X-Frame-Options: DENY`.
- **Sin XSS en chips**: `renderChips` construye con `textContent` y `<b>` por DOM;
  `network.js` limpia el tooltip con `textContent`. `innerHTML` queda solo para
  los SVG estaticos.
- `/api/status` ya no publica rutas absolutas (la cabecera muestra `file:demo_scan.log`).

UI/UX:

- **Responsive**: `.grid` con `minmax(0,1fr)` y `min-width: 0` en hijos;
  a 390 px `scrollWidth === 390` en `/` y `/network`.
- **Accesibilidad**: timestamps de consola a `--text-dim`, `--text-faint`
  aclarado, `h1` en `/network`, `skip link`, `:focus-visible`, favicon real
  (`static/favicon.svg`, `apple-touch-icon.png`, `mask-icon.svg`).
- **Consola**: boton "Seguir" (auto-scroll) y busqueda con resaltado.
- **Filtros persistentes** en la URL (`?ssid=`, `?ch=`, `?rssi=`, `?clients=1`)
  y en `localStorage`; la URL manda sobre lo guardado.
- **Importador** con progreso NDJSON por fichero (`/api/import` start/file/done),
  cancelacion (`/api/import/cancel`), resumen por archivo y "Importar de nuevo".
- **Exportar** con dialogo: CSV/JSON, alcance filtrado o todo, `/api/export/count`,
  estado y prueba de Splunk HEC, filtros server-side en los exports.

Verificacion: 269 tests (2 skipped), `ruff` limpio, `mypy --strict` limpio;
comprobado en vivo con instancia aparte (401 sin cookie, 403 con `Host` ajeno,
CSP, raices, movil 390). Pendiente conocido: contraste del boton "Seguir"
(corregido en el commit siguiente).

Mini prompt para retomar:

```text
Continua m5wireless en C:\Users\usuario\m5stick-wireless-viewer (main; tras el plan
de mejora del 2026-10-24: Host+token, raices permitidas, CSP, responsive 390,
consola con seguir/busqueda, filtros en URL, importador con progreso y export con
dialogo; 269 tests, ruff y mypy --strict limpios; sin release nueva).
Lee SEGUIMIENTO.md y la nota del vault 40-IA\PROYECTOS\m5wireless\PLAN-MEJORA-2026-10-23.md.
Trabajo no gated: roadmap de unificacion (items 2 y 3 siguen gated por hardware).
```

### Rename del repo a m5wireless + descripcion actualizada (2026-09-10)

- Repo renombrado: `PoisonXploIT/m5stick-wireless-viewer` -> `PoisonXploIT/m5wireless`
  (`gh repo rename`). La URL vieja redirige con 301; no se rompe ningun enlace
  externo (home del blog, READMEs, docs).
- Descripcion del repo actualizada en ingles (pipeline + dashboard WiFi M5Stick,
  FastAPI + SSE, SQLite, Splunk HEC, CLI, Docker, PyPI).
- README: titulo `# m5wireless`.
- **El paquete de PyPI NO se renombra**: sigue siendo `m5stick-wireless-viewer`
  (`pip install m5stick-wireless-viewer[serial,web,splunk]`). Renombrarlo
  huérfanaria el nombre viejo y rompería instalaciones existentes; el trusted
  publishing de PyPI se liga por ID del repo (no por nombre), así que las
  releases siguen funcionando sin cambios. Si algún día se cambia el paquete,
  es un proyecto aparte: publicar `m5wireless` en PyPI y dejar el antiguo como
  alias de transicion.
- Home del blog (`content/index.md`): enlace directo a `github.com/PoisonXploIT/m5wireless`.
- La carpeta local sigue siendo `C:\Users\usuario\m5stick-wireless-viewer` (no renombrada;
  el remote ya apunta al nuevo nombre).

### v3.5.0 — consola de evaluacion WiFi (fase A; pendiente de tag/release)

Cambios:
- **Sesiones**: `Session`/`SessionStatus` en el store (SQLite + memoria),
  `create_session`/`close_session`/`get_live_session`, carpetas
  `data/sessions/<id>/` con `session.json`, `findings.json`, `report.md`,
  `report.html`, `evidence.json`, `hashes.json` y `artifacts/`.
- **Catalogo de reglas (v1)**: 10 reglas puras (`WIFI-OPEN`, `WIFI-WEP`,
  `WIFI-WPS`, `WIFI-HIDDEN`, `WIFI-EVILTWIN`, `WIFI-CLIENT-OPEN`,
  `WIFI-OUI-INFRA`, `WIFI-CHANNEL-CONGESTION`, `WIFI-TRANSIENT`,
  `WIFI-CONFIG-DRIFT`) con deduplicacion determinista por
  `(rule_id, sesion, activo)` y caso negativo en cada fixture.
- **Informes**: Markdown y HTML autocontenido (sin CDN ni JS, HTML escapado),
  orden por severidad, evidencia con SHA-256 y `verify_evidence()`.
- **API**: sesiones, hallazgos, triaje, informe y evidencia
  (`/api/sessions*`, `/api/findings*`, `/api/sessions/{id}/report`,
  `/api/sessions/{id}/evidence`, `/api/sessions/{id}/findings.csv`).
- **UI**: `/evaluacion` con alta de sesion, cierre con evaluacion, contadores,
  triaje (abierto/aceptado/falso positivo/corregido), descarga del informe y
  tabla de hashes. axe-core: 0 violaciones; sin desbordamiento a 390 px.
- **Integraciones**: webhooks `session.closed` (Discord y generic, allowlist,
  `http` solo loopback), CSV de hallazgos y demo Docker
  (`docker compose up` → sesion cerrada con 5 hallazgos).
- **CLI**: `close`, `findings`, `demo [--serve]` y `report` con verificacion de
  integridad.
- Bugs corregidos: `SQLiteStore` thread-safe para el threadpool de FastAPI;
  `make_finding_id` incluye la sesion; el activo de `WIFI-EVILTWIN` se clavea
  por SSID + BSSID minimo para que la misma pareja de APs no genere dos
  hallazgos segun el contexto.
- Tests: 385 passed, 2 skipped (33 nuevos sobre sesiones, reglas, informes,
  API, UI, webhooks, CSV y e2e).

### v3.4.0 — importador de capturas desde el dashboard (publicada en PyPI)

Cambios:
- `GET /api/fs/browse`: navegador de ficheros (raiz = unidades en Windows).
  Dirs + `.pcap`/`.cap` con size; tope 1000 entradas; ocultos ignorados.
- `POST /api/import`: parsea un pcap o carpeta con `PcapParser` (source=
  `sdcard`) y vierte los eventos por `collector.submit_events` -> store +
  SSE en vivo (tabla, consola, exportes). `def` (threadpool de FastAPI)
  porque el parseo es CPU-bound. Tope 64 MiB por fichero; errores por
  fichero contados y devueltos en `messages` (tope 20).
- Seguridad: ambos endpoints solo para clientes loopback (el servidor
  escucha en 0.0.0.0 por el movil; el filesystem no se expone a la red).
  `testclient` incluido en la lista para TestClient.
- Frontend: boton "Importar" en el footer + modal (breadcrumb con subir,
  lista dirs/pcaps, "Importar" por fichero y "Importar carpeta"); ESC y
  clic fuera cierran; toast con el resultado. CSS del modal en style.css.
- Tests: `tests/test_import_api.py` (9) — browse raiz/dir/404, import
  fichero/dir-con-errores/422/404/409, gate loopback. Builders de pcap
  reutilizados de `test_pcap_parser` (import entre modulos de test).
- Validacion e2e: smoke CDP con el pcap REAL de Bruce
  (`data/bruce_HS_*.pcap`, no commiteado): toast "Importados 2 eventos",
  tabla 3->4 filas, consola con las lineas `mgmt ... ssid='MiFibra-B6E8'`.
  Script: `C:\tmp_smoke\cdp_import.py` (ojo: el boton Subir llega
  deshabilitado en la raiz; el script lo habilita para navegar directo).
- README: seccion "Importar pcaps desde el dashboard".

Mini prompt para retomar: el bloque 'PROMPT DE RETOMADA' del INICIO.

### Fase 1 — commit `61e1d20` (Fase 1 completa)

Cambios:
- `models.py`: modelos normalizados + union discriminada.
- `parser/`: AbstractParser, ParserRegistry, CompositeParser, MarauderParser, EvilM5ProjectParser, 3 stubs.
- Tests con fixtures; pyproject.toml; README; AUTHORS; .gitattributes (LF).

Mini prompt para retomar DESPUÉS de esta fase:

```text
Continúa m5stick-wireless-viewer en C:/Users/Sammi/m5stick-wireless-viewer
(Fase 1 hecha, commit 61e1d20). Lee SEGUIMIENTO.md y PLAN.md. Implementa la Fase 2:
store/base.py + memory_store.py + sqlite_store.py (esquema del plan §8: clients = estado
actual PK(mac), observations = histórico completo; indexes en observations.timestamp y
networks.last_seen), source/base.py + serial_source.py (pyserial, reconexión con backoff)
+ file_source.py (tail -f), worker/collector.py que orquesta source -> parser -> store
usando get_parser() de m5wireless.parser. Async. Tests: test_store.py y test_integration.py
con fixtures existentes. Mantén ruff + mypy --strict limpios y añade tests nuevos.
```

### Fase 2 — commit `09baa37` (Fase 2 completa)

Cambios:
- `store/`: `AbstractStore` con `apply(event)` como punto unico de entrada, `MemoryStore` y `SQLiteStore`.
- `source/`: `AbstractSource` (async start/stop), `FileSource` (tail -f / reproduccion unica) y `SerialSource` (pyserial en hilo + cola asyncio, autodeteccion, reconexion con backoff exponencial, passthrough a archivo).
- `worker/collector.py`: orquesta source -> parser -> store; stats (lines/events/errors); reloj inyectable para tests.
- Tests: `test_store.py` (parametrizado memoria/SQLite), `test_integration.py` (end-to-end con fixtures + composite), `test_serial_source.py` (transporte falso, sin hardware).
- `pyproject.toml`: extra `[serial]` (pyserial opcional) y `types-pyserial` en dev para mypy.

Mini prompt para retomar DESPUÉS de esta fase:

```text
Continúa m5stick-wireless-viewer en C:/Users/Sammi/m5stick-wireless-viewer
(Fase 2 hecha, commit 09baa37; 52 tests, ruff + mypy --strict limpios sobre src).
Lee SEGUIMIENTO.md y PLAN.md. Implementa la Fase 3 (Backend web, plan §9): crea
web/app.py (factory FastAPI), web/api.py con los endpoints del §9.1 leyendo de un
AbstractStore (get_networks/get_clients/get_channel_distribution/get_network_history),
web/sse.py con Server-Sent Events en /api/events que emita cada ObservationEvent nuevo,
y esquemas Pydantic (§9.3). Inyecta el store por dependencias para testear con MemoryStore.
Añade tests/test_api.py (TestClient) y mantén ruff + mypy --strict limpios.
```

### Fase 3 — commit `3590475` (Fase 3 completa)

Cambios:
- `web/app.py`: `create_app(store, collector=None)`; lifespan liga el EventHub al loop y arranca/detiene el Collector como task (stop + reap con timeout).
- `web/api.py`: endpoints REST del §9.1 (`/api/health`, `/api/networks` con filtros since/until/min_rssi/channel/ssid/firmware, `/api/networks/{bssid}`, `/api/clients[?bssid]`, `/api/clients/{mac}`, `/api/export/csv` (streaming por lotes), `/api/export/json`, `/api/stats/channels`). Store via `Depends(get_store)`; sin instancia global mutable.
- `web/sse.py`: `EventHub` (un `asyncio.Queue` por suscriptor; `publish_sync` thread-safe con `call_soon_threadsafe`) + `GET /api/events` (frames `data: {json}`, keep-alive 15 s, unsubscribe en finally).
- `web/schemas.py`: Pydantic v2 (NetworkRead, ClientRead, HistoryRow, NetworkDetail, HealthResponse...) + `event_to_json()` para SSE. Datetimes aware.
- Store (aditivo): `get_network`, `get_client`, `iter_observations` en MemoryStore y SQLiteStore.
- Collector: `observe(callback)` + property `source_type`; el observer no derriba la pipeline.
- Tests: `test_api.py` (TestClient + MemoryStore, fixture `seeded_store` en conftest) y `test_sse.py` (SSE manejando la app ASGI a mano porque el TestClient de starlette 1.x no soporta streaming; fan-out; keep-alive; publish desde hilo ajeno; lifespan con FileSource).
- `pyproject.toml`: extra `[web]` (fastapi, uvicorn); dev += fastapi + httpx; ruff ignora B008 (idioma FastAPI).

Mini prompt para retomar DESPUÉS de esta fase:

```text
Continúa m5stick-wireless-viewer en C:/Users/Sammi/m5stick-wireless-viewer
(Fase 3 hecha, commit 3590475; 75 tests, ruff + mypy --strict limpios sobre src).
Lee SEGUIMIENTO.md y PLAN.md. Implementa la Fase 4 (Frontend): dashboard en
web/templates/index.html que consuma GET /api/events (SSE) y los endpoints REST
(/api/networks con filtros, /api/networks/{bssid}, /api/clients, /api/stats/channels);
tabla de redes en vivo, filtros, graficas de distribucion por canal y vista de
detalle de red. Servir static/templates desde FastAPI (app.py). Mantén ruff +
mypy --strict limpios sobre src/m5wireless y los tests existentes pasando.
```

### Fase 4 — commit `87f8097` (Fase 4 completa)

Cambios:
- `web/templates/index.html`: dashboard con contadores (redes/clientes/fuente), tabla de redes (SSID, BSSID, canal, RSSI, clientes, ultima vista), panel de consola serial, distribucion por canal y enlaces a export CSV/JSON.
- `web/static/js/dashboard.js` (vanilla JS, sin frameworks): EventSource a `/api/events` con reconexion controlada (close explicito + timer de 3 s, indicador de estado); carga inicial via `/api/networks`, `/api/clients`, `/api/console?limit=200` y `/api/health`; actualizacion incremental (parchea solo la fila afectada; render completo solo para red nueva que pasa el filtro o cambio de filtro/ordenacion); filtros en cliente (texto SSID/BSSID, canal, RSSI minimo); ordenacion por columna (nulls siempre al final; default desc para RSSI y ultima vista); coloracion RSSI (>= -60 verde, -80..-60 naranja, < -80 rojo); consola con tope de 500 lineas y scroll automatico si el usuario esta cerca del fondo.
- `web/static/css/style.css`: tema oscuro, mobile-first; grid apilado en movil (< 768px) y dos columnas en escritorio; sin frameworks CSS.
- `app.py`: `/` sirve `templates/index.html` (adios al JSON placeholder de Fase 3); `/static` monta `web/static` con StaticFiles. Sin nuevas dependencias.
- `api.py`: nuevo `GET /api/console?limit` (1..1000, default 100) — ultimas N lineas del historico con `raw_line`, en orden cronologico. Alimenta el panel de consola.
- `schemas.py`: `ConsoleLine`/`ConsoleResponse` + `console_line()`. **Aditivo**: `event_to_json()` incluye ahora `raw_line` (los frames SSE llevan la linea raw y la consola se actualiza en vivo).
- Store: `get_recent_observations(limit)` en AbstractStore, MemoryStore y SQLiteStore (orden cronologico, de la mas antigua a la mas reciente; limit <= 0 -> vacio).
- Tests: `test_web_ui.py` (6 tests: `/` sirve el dashboard HTML, assets estaticos con content-type correcto, `/api/console` con limit/422) + `test_store.py` parametrizado para `get_recent_observations`; `test_api.test_root` actualizado a esperar HTML.

Decisiones (segun recomendaciones del prompt de Fase 4):
- Sin Chart.js en v3.0: la distribucion por canal es una lista con barras CSS; graficas de evolucion de RSSI y vista de detalle de red van a v3.1.
- Filtros en cliente sobre el estado ya cargado (rapidisimo, sin peticiones); consultas historicas via `/api/networks?since=...`.
- Actualizacion incremental de la tabla, no render total por evento.

Validacion en navegador real (CDP/Chrome): carga inicial, filtros de texto/canal/RSSI,
ordenacion asc/desc, y eventos SSE en vivo con parche incremental + insercion de red nueva.
El smoke test en navegador encontro 3 bugs que los tests unitarios no cubrian:
(1) `/api/clients` no se cargaba en init (contador de clientes a 0 hasta el primer evento
SSE), (2) `NetworkRead` trae `last_seen`, no `timestamp`, asi que la carga inicial dejaba
`last_seen` undefined y la ordenacion por ultima vista caia al tie-break por BSSID,
(3) una red nueva no creaba fila (solo se parchaban las existentes). Leccion: el frontend
siempre necesita un pase de navegador, no solo tests del backend.

Estado final: 82 tests pasando, ruff limpio, mypy --strict limpio (25 ficheros),
cobertura web/ 97%.

Mini prompt para retomar DESPUÉS de esta fase:

```text
Continúa m5stick-wireless-viewer en C:/Users/Sammi/m5stick-wireless-viewer
(Fase 4 hecha, commit 87f8097; 82 tests, ruff + mypy --strict limpios sobre src).
Lee SEGUIMIENTO.md y PLAN.md. Pendiente de la Fase 4 pospuesto a v3.1: vista de
detalle de red (GET /api/networks/{bssid} ya existe: estado + clientes + historico)
y graficas Chart.js opcionales. Alternativamente, Fase 5 del plan (Exporters y CLI):
Splunk HEC robusto + CLI unificado (CSV/JSON streaming ya esta en web/api.py).
Reglas: ruff + mypy --strict limpios sobre src/m5wireless, commits en espanol sin
emojis, smoke test de navegador con CDP para cualquier cambio de frontend.
```

### Fase 5 — commit `a418dc5` (Fase 5 completa, v3.0.0 funcional)

Cambios:
- `exporter/splunk_hec.py`: `SplunkHecConfig` + `SplunkHecExporter` con httpx async; `verify=True` por defecto (False solo via config explicita); envio por lotes (`batch_size`); cola en memoria thread-safe (`submit()` callable desde el hilo del colector) con spool JSONL a disco en desborde (`max_queue_size`/`spool_path`, se recarga al arrancar) y drop contado si no hay spool; circuit breaker (N fallos consecutivos -> pausa T s, cola intacta); `event_to_payload()` plano por evento. Ciclo de vida: `start()`/`stop(drain_timeout)` con drenado best-effort.
- `worker/collector.py`: `observe()` ahora admite VARIOS observadores (aditivo; el hub SSE y el exporter HEC conviven).
- `web/app.py`: `create_app(..., exporter=...)` opcional: lifespan arranca/detiene el exporter y cablea `collector.observe(exporter.submit)`. Version 3.0.0 en la app FastAPI.
- `cli.py` (CLI unificada, argparse, cero deps nuevas): `m5wireless run` (serial|file + web; store memoria o SQLite con `--db-path`; Splunk HEC auto si hay URL+token), `export csv|json` (offline, mismo esquema de columnas que `/api/export/*`), `snapshot` (legacy auto_save_html: polling urllib a la URL, guarda HTML con timestamp, `--max N`). Config: CLI > env `M5W_*` > `m5wireless.toml` (./ o ~/.config/m5wireless/; secciones [run]/[splunk]).
- `pyproject.toml`: version 3.0.0, requires-python >=3.11 (tomllib), `[project.scripts] m5wireless = "m5wireless.cli:main"`, extras `[serial]`/`[web]`/`[splunk]`(httpx)/`[dev]`(+uvicorn). hatchling empaqueta static/templates sin cambios.
- `Dockerfile` (python:3.11-slim, instala `. [serial,web,splunk]`, CMD modo file con `/data/scan.log`) y `docker-compose.yml` (m5wireless + splunk opcional en profile `splunk`).
- Tests: `test_splunk_hec.py` (9), `test_cli.py` (7), `test_packaging.py` (3). Fixes mecanicos ruff py311 (UP017/UP035) en ficheros antiguos + `fromisoformat` sin replace Z en test_api.

Validacion: 103 tests, ruff limpio, mypy --strict limpio (28 ficheros). Instalacion limpia no-editable en venv temporal con `. [serial,web,splunk]`: `m5wireless --version` -> 3.0.0; `run --source file` sirve `/` (HTML dashboard) + static + API desde el wheel; `export csv` offline correcto.

Decisiones: argparse (no typer) para no engordar el core; HEC activado solo con URL+token config y disparado por el colector (no manual); eventos con fallo POST se cuentan y NO se reenvian (la cola pendiente si se conserva); snapshot = subcomando legacy.

Mini prompt para retomar DESPUÉS de esta fase:

```text
Continúa m5stick-wireless-viewer en C:/Users/Sammi/m5stick-wireless-viewer
(Fase 5 hecha, commit a418dc5; v3.0.0 funcional; 103 tests, ruff + mypy --strict
limpios sobre src). Lee SEGUIMIENTO.md y PLAN.md. Pendiente: Fase 6/7 del plan —
CI (lint+test+typecheck), tag v3.0.0, archivar wifi-marauder-viewer con README de
redireccion, repo remoto (Fase 0 pendiente del usuario). v3.1: vista de detalle de
red (GET /api/networks/{bssid} ya existe) + graficas Chart.js + parsers stubs con
fixtures reales. Reglas: ruff + mypy --strict limpios sobre src/m5wireless, commits
en espanol sin emojis, smoke test de navegador con CDP para cambios de frontend.
```

### Fase 6/7 (release engineering) - prep local completada, acciones remotas pendientes del usuario

Cambios:
- `.github/workflows/ci.yml`: matriz Python 3.11/3.12; `ruff check`, `ruff format --check`, `mypy --strict src/m5wireless`, `pytest --cov=m5wireless`.
- `.github/workflows/release.yml`: trigger en tag `v*`; build sdist+wheel, GitHub Release con artifacts (softprops/action-gh-release); job `pypi` con trusted publishing (OIDC, sin token manual) que solo corre si la variable de repo `PUBLISH_TO_PYPI=true`.
- `ruff format` aplicado a src/tests (11 ficheros; mypy --strict y 103 tests siguen limpios).
- `.gitignore`: añadidos `*.db`, `*.log`, `snapshots/`.
- `pyproject.toml`: `pytest-cov>=5` en extra `[dev]` (lo usa CI).
- `docs/legacy-wifi-marauder-viewer-README.md`: borrador del aviso de fusion para el README de wifi-marauder-viewer antes de archivarlo. Correccion (2026-10-31, T-F4-05): el fichero esta ahora en `docs/legacy/legacy-wifi-marauder-viewer-README.md`; se conservo, no se borro.

Cierre de Fase 6/7 (ejecutado):
- Repo renombrado a `PoisonXploIT/m5stick-wireless-viewer`; historia vieja de Visualizacion_extendida conservada en la rama `legacy-visualizacion-v2` (+ tag `version2`) antes del force-push de `main`.
- `main` empujado, CI verde (3.11/3.12).
- PyPI: cuenta con 2FA, trusted publisher PENDIENTE registrado (GitHub, repo m5stick-wireless-viewer, workflow `release.yml`, sin entorno); variable de repo `PUBLISH_TO_PYPI=true`.
- Tag `v3.0.0` empujado: GitHub Release con wheel + sdist y publicacion en PyPI via OIDC (job `pypi` success).
- `wifi-marauder-viewer`: aviso de fusion en README (borrador en `docs/legacy/legacy-wifi-marauder-viewer-README.md`, movido a `docs/legacy/` el 2026-10-31) y repo archivado.
- Nota: el pending publisher NO reserva el nombre; si el primer upload no hubiera creado el proyecto, otro usuario podia tomarlo. Se resolvio creando el proyecto mediante el propio tag v3.0.0.

### Estado actual (kickoff v3.1)

- Demo en localhost: `m5wireless run --source file --log-path data/demo_scan.log` (modo file = tail -f; para ver redes en vivo hay que appendear lineas al log, p. ej. las "Found network" del fixture marauder).
- Nota de continuidad tambien en el vault: `PROYECTOS/m5wireless/m5wireless - estado y kickoff v3.1.md`.
- Orden v3.1: (1) vista de detalle de red (endpoint `GET /api/networks/{bssid}` ya existe; falta pagina HTML + link desde la tabla), (2) Chart.js con evolucion RSSI/actividad, (3) parsers stubs SOLO con fixtures reales.

Mini prompt para retomar:

```text
Continúa m5stick-wireless-viewer en C:/Users/Sammi/m5stick-wireless-viewer
(rama main; v3.0.0 publicada en GitHub y PyPI; 103 tests, ruff + mypy --strict limpios).
Lee SEGUIMIENTO.md (repo) y PLAN.md (C:\Users\usuario\m5stick-wireless-viewer-plan).
Objetivo: v3.1 — (1) vista de detalle de red: GET /api/networks/{bssid} ya existe, falta pagina
HTML + link desde la tabla de index.html; (2) Chart.js con evolucion RSSI/actividad temporal;
(3) parsers stubs WiFi Duck / Hash Monster / PacketMonitor SOLO con fixtures reales.
Reglas: ruff + mypy --strict limpios sobre src/m5wireless, commits en espanol sin emojis,
smoke test de navegador (CDP) para cambios de frontend, SEGUIMIENTO.md actualizado al cerrar.
```

### v3.2.1 — WebUI Bruce: BruceWebSource + control remoto (code completo; validacion M5Stick pendiente)

- `BruceWebClient` (`src/m5wireless/bruce_api.py`): cliente HTTP de la WebUI,
  confirmado contra la fuente del firmware (`data/firmware-main/src/core/wifi/webInterface.cpp`).
  - **Auth obligatoria en todos los endpoints**: cookie `BRUCESESSION` via
    `POST /login` (form username/password, 302 + Set-Cookie; fallo = 302 a
    `/failed` sin cookie). Defaults de fabrica: `admin`/`bruce`. El jar de
    cookies de httpx gestiona la sesion.
  - Endpoints: `/systeminfo` (JSON), `/listfiles?fs=&folder=` (lineas
    `pa:<carpeta>:0`, `Fo:<nombre>:0`, `Fi:<nombre>:<tamano legible>` — el
    tamano es `humanReadableSize`, NO bytes), `/file?...action=download`
    (bytes), `POST /cm` (form `cmnd`), `GET /reboot` (`ESP.restart()` SIN
    respuesta: corte de transporte tolerado; 401/4xx se propagan).
- `BruceWebSource` (`src/m5wireless/source/bruce_web_source.py`): paralela a
  `BruceStorageSource`, mismo contrato, sin serial.
  - Poller `/listfiles` por directorio (defaults `/BrucePCAP/handshakes`,
    `/BrucePCAP`; rutas absolutas como el JS del firmware).
  - Dedup por `(ruta, size_text)`: el listado no trae mtime ni bytes; un pcap
    que crece se re-descarga entero cuando cambia el tamano visible (limitacion
    documentada y fijada en test).
  - Comparte `PcapParser` tal cual (download HTTP byte-identico al serial,
    validado con `cmp` en la sesion de reconocimiento).
  - El canal de lineas de `AbstractSource` queda sin uso (la WebUI no expone
    consola en vivo; shell solo via `/cm`).
- CLI: `run --source bruce-web --url U --user u --password p` (env
  `M5W_URL`/`M5W_BRUCE_USER`/`M5W_BRUCE_PASSWORD`, toml `[run] url/...`) y
  subcomando minimo `m5wireless bruce info|reboot|cmd "<shell>"` (URL por
  defecto `http://172.0.0.1`; `cmd` imprime aviso de que la shell queda
  bloqueada hasta reboot con el sniffer activo).
- pyproject: **httpx pasa a dependencia base** (ligera, ya transitiva de
  [splunk]/[dev]); version 3.2.1; extra `[splunk]` queda vacio por compatibilidad.
- README: seccion "Bruce (M5Stick)" + aviso de seguridad de defaults publicos
  (AP `BruceNet`/`brucenet`, WebUI `admin`/`bruce`, SSID oculto
  `BruceSniffer`) — cambiar credenciales antes de usar en campo.
- Tests: 177. Nuevos `tests/test_bruce_api.py` y `tests/test_bruce_web_source.py`
  (todo contra `httpx.MockTransport`, sin fake server ni hardware); sumas a
  `test_cli.py`; packaging fija 3.2.1. ruff + mypy --strict limpios.
- Nota: en la sesion de reconocimiento los endpoints respondieron; si el M5Stick
  real pide login (401), usar `--user admin --password bruce` o las
  credenciales que tenga configuradas.

### Validacion final con hardware (completada)

- El WebUI no es un item del menu principal: va en **File → WebUI** y ofrece
  "my Network" (STA, alcanzable por mDNS `bruce.local`) o "AP mode"
  (SoftAP `BruceNet` + servidor). Tras arrancar hay que elegir
  "Run in background".
- Correcion importante: el softAP de este build (v1.15) fija **172.0.0.1/24**
  (`_setupAP()`, wifi_common.cpp), NO 192.168.4.1 (esa IP es de otros
  modulos: reverseShell, evil portal). El softAP **no da DHCP**
  (`autoAssignIP=false`): el cliente necesita IP estatica (p. ej.
  `172.0.0.2/24`). Corregido `BRUCE_WEB_DEFAULT_URL` y README.
- Cambios de la sesion: opcion `--fs SD|LittleFS` en `run` (env
  `M5W_BRUCE_FS`; el dispositivo de prueba no lleva tarjeta SD y los pcaps
  viven en LittleFS).
- Resultado E2E real:
  - `m5wireless bruce info --url http://172.0.0.1` → v1.15, SD ausente,
    LittleFS 3 MB.
  - `run --source bruce-web --fs LittleFS --artifacts-dir data/artifacts_e2e`
    descargo los dos pcaps del dispositivo (`HS_*.pcap` 444 B y
    `deauth_0.pcap` 24 B); sin errores en el log.
  - `PcapParser` sobre el pcap descargado: 2 eventos `NetworkSeen` (handshake
    real, SSID MiFibra-B6E8). `deauth_0.pcap` (24 B) da 0 eventos, esperado:
    el parser emite eventos de red, no de deauth.
- `/reboot` validado en hardware: `m5wireless bruce reboot` → rc=0 con corte
  de transporte tolerado (el firmware hace `ESP.restart()` sin responder);
  el dispositivo reaparecio en ~90 s y la WebUI se relanzo sola como app de
  arranque en modo AP (172.0.0.1; `bruce.local` resuelve por mDNS dentro del
  subred del AP).
- `cmp` byte-a-byte HTTP vs serial: COMPLETADO. Con el M5Stick por USB
  (COM7, CH9102) y la WebUI activa (la CLI serial responde igual),
  `BruceStorageSource` extraio los dos pcaps de LittleFS; son IDENTICOS a
  los descargados por HTTP (`cmp` + sha256): `deauth_0.pcap` 24 B y
  `HS_E051630EB6EA_MiFibra-B6E8.pcap` 444 B. Script de reproduccion:
  `scripts_e2e/serial_extract.py <COM>` (guarda en `data/artifacts_serial`).

### Rediseño visual del dashboard (pendiente de release, working tree)

Cambios:
- `style.css` reescrito: paleta oscura con profundidad (gradientes
  radiales sutiles, sombras suaves, tarjetas con borde de acento
  superior), topbar sticky con blur, badges tipo pildora para
  canal/RSSI, barras de canal con gradiente y transicion de anchura,
  consola con scrollbar estilizada, favicon SVG inline, meta
  theme-color/description, max-width 1440px, responsive movil
  (stats 2+full-width, topbar con wrap, pills de estado truncadas con
  ellipsis) y media query `prefers-reduced-motion`.
- `index.html`: marca con icono de ondas junto al titulo.
- `dashboard.js`: `badgeCell()` (pildora en span dentro del td),
  `flashRow()` (flash al actualizar/insertar fila en vivo) y
  `syncEmptyState()` (fila "sin redes visibles" cuando la tabla queda
  vacia; tambien al quitar la ultima fila por filtro SSE).
- `ruff format` sobre 5 ficheros Python (drift del formateador con
  ruff 0.16.5; CI exige `ruff format --check`). Sin cambios de
  comportamiento.

Dos bugs reales encontrados con capturas headless
(`chrome --headless --screenshot` contra `run --demo`) y corregidos:
1. `animation: rise ... both` + delay en `.panel` dejaba el panel de
   canales en `opacity:0` cuando la animacion no llegaba a arrancar
   (headless, impresion, capturas). Leccion: el contenido NUNCA debe
   depender de una animacion para ser visible; entrada de paneles
   eliminada (se conservan flash de filas y transiciones, que son
   aditivas).
2. `.badge` (`display:inline-block`) aplicado directamente sobre `<td>`
   rompia el layout de la tabla (celdas apiladas, filas altas); la
   pildora ahora vive en un span dentro de la celda.

Validacion: 179 tests, `ruff check`, `ruff format --check` y
`mypy --strict` limpios; capturas headless escritorio (1440px) y
movil (390px) verificadas visualmente. Pendiente antes del release:
smoke test CDP en navegador real (regla del proyecto para cambios de
frontend) y bump de version (sugerido: 3.2.2).

Siguientes pasos de mejora (UI), por orden de valor/efort:
1. **Smoke test CDP** del rediseño + vista detalle (carga, SSE en vivo,
   flash, filtros, ordenacion, link al detalle, grafica) — regla del
   proyecto; bloquea el release 3.3.0.
2. ~~**Vista de detalle de red**~~ **HECHA** (ver changelog 'v3.3.0-dev'):
   `/network?bssid=` con info, clientes, historico (tope 200 filas) y
   grafica RSSI en SVG sin dependencias; el BSSID de la tabla enlaza.
3. **Tiempos relativos** en "ultima vista" del INDICE (ya estan en la
   vista detalle via `timeAgo()`) — pure JS, sin backend.
4. **Selector de fuente en el dashboard**: requiere endpoint
   `/api/ports` (listar COM con pistas) y, para SD, el `SdCardSource`
   del roadmap de unificacion; el puerto/SD se fijan al arrancar `run`,
   asi que el selector implicaria reiniciar la fuente en caliente
   (alcance mayor del que parece).
5. ~~**Chart.js**~~ descartado: la grafica de detalle es SVG propio
   (mismo criterio que las barras de canal — sin CDN ni build step, el
   proyecto debe funcionar en campo sin internet).

---

## Vision: unificacion de fuentes de hardware hacking (roadmap)

El proyecto no es "cliente de Bruce WebUI": es una capa de ingesta unificada para
datos de hardware hacking, donde Bruce/M5Stick es la primera fuente. El
denominador comun es el **fichero de captura** (pcap/pcapng/cap), no el
hardware: cada dispositivo es un adapter `Source` que produce capturas y se
alimenta al mismo `PcapParser`.

Fuentes objetivo:

- M5Stick/Bruce: pcap por SD serial (v3.2.0) o WebUI HTTP (v3.2.1).
- Marauder ESP32: pcap en SD + web UI similar; el adapter de BruceWebSource se
  reutiliza casi sin cambios (`EspSnifferSource` en potencia).
- Flipper Zero: exporta pcap + logs BLE/RF desde su SD.
- HackRF: cap de Wireshark (Wi-Fi) o IQ crudo (RF generico). El IQ es un
  formato distinto al pcap: si entra, parser propio, fuera de `PcapParser`.
- Hound y otros firmwares ESP32: normalmente pcap en SD; mismo patrón que
  Marauder con tuning.

Consecuencias de diseño:

1. `BruceWebSource` no se diseña como "cliente de Bruce" sino como la primera
   instancia de un source HTTP generico de sniffers ESP (listado + download).
2. Una fuente SD-card genérica (montar/leer tarjeta) cubriría de golpe Bruce,
   Marauder, Flipper y Hound: candidato natural tras v3.2.1.
3. El core unificado es `Source -> PcapParser -> eventos`; los adapters por
target entran como extras opcionales, no en el core.

Hardware disponible para validar contra real (anotar cuando se disponga):
M5Stick: si (validado; COM7 CH9102, WebUI en 172.0.0.1, sin SD card →
LittleFS). Marauder/Flipper/HackRF/Hound: por confirmar.

---

## Pendientes / riesgos abiertos

- **Fixtures no verificados contra log real**: los fixtures reproducen el formato documentado en el código original; la primera corrida contra M5Stick real puede revelar líneas que no parsean (riesgo §17 del plan: añadir test de equivalencia old/new).
- **Repo remoto**: activo (`github.com/PoisonXploIT/m5wireless`, antes `m5stick-wireless-viewer`); v3.0.2 publicada en GitHub y PyPI (fix demo_scan.log).
- **v3.2 Bruce**: v3.2.0 publicada (parsers consola/pcap + `BruceStorageSource`, E2E serial con sniffer real COMPLETADA). v3.2.1 COMPLETADA y validada en hardware (ver 'Validacion final con hardware'): `BruceWebClient` + `BruceWebSource` + CLI `bruce info/reboot/cmd`, `/reboot` real, cmp HTTP vs serial identico.
- **Python version note**: `pyproject` pide >=3.11 (tomllib, dataclass slots, union types en runtime).

## Convenciones de trabajo

- Commits en español, sin emojis, mensaje descriptivo.
- Cada fase termina con: tests pasando, ruff limpio, mypy --strict limpio, commit, y actualización de este SEGUIMIENTO.md (nueva entrada en changelog con su mini prompt).
- No inventar parsers sin fixture real.
- `datetime.now(timezone.utc)` vía `utc_now()`; nunca `utcnow`.

---

## Plan UI/UX v2 — salto cualitativo (decidido 2026-09-07)

Decisiones del usuario: direccion de arte **enterprise limpio** (estilo
Linear/GitHub-dark: sobrio, mucho aire, grises azulados, acento unico; sin
glow ni estetica cyber) y **alcance: todo el frontend** (dashboard indice,
consola, vista detalle, estados, accesibilidad).

Restricciones inamovibles: sin build step, sin CDN ni webfonts (tiene que
funcionar en campo sin internet), vanilla JS/CSS, mobile-first, smoke CDP
en navegador real antes de release, commits en espanol sin emojis. Cero
cambios de backend salvo reutilizar lo que ya existe (`/api/health` ya
expone stats del collector; `/api/status` existe).

### Hito A — Sistema de diseno + dashboard (~1 sesion) — COMPLETO

- A1-A3. Tokens v2 aplicados: 3 niveles de superficie, bordes fuertes,
  sombras suaves, acento #4c8dff, focus-visible global. Mono solo para datos.
- A4. KPIs: icono SVG por tarjeta + sparkline de actividad (10 min, 30
  buckets, SVG linea+area propio) en redes y clientes.
- A5. Tabla: cabecera sticky (`.table-wrap` con max-height), punto
  pulsante "activa ahora" si last_seen < 30 s, RSSI como barra de senal
  mini + valor (relleno -100..0 dBm, color semantico).
- A6. Filtros: persistencia en localStorage (`m5wireless.filters`), chips
  de activos con dismiss, toggle "solo con clientes" (filtra n_clients=0).
- A7. Canales: heatmap por banda (2.4/5 GHz) con color por OCUPACION
  ABSOLUTA (>=6 alta, >=3 media; el ratio al maximo pintaba todo rojo con
  pocas redes — fix visto en capturas).
- Validacion: 187 tests, ruff + mypy limpios; capturas headless escritorio
  1440px y movil 390px verificadas (chrome `--headless=old`; NO usar
  `--virtual-time-budget`: el stream SSE cuelga el screenshot).
- Decisiones: umbrales de congestion absolutos; sparkline propio sin deps.

### Hito B — Consola + vista detalle (~1 sesion) — COMPLETO

- B1. **Consola**: `<div>` con líneas `.console-line` (timestamp alineado +
  color por tipo: `txt-net`/`txt-client`/`txt-status`), botones
  Pausar/Limpiar/Copiar (`.btn btn-sm`), badge de líneas pendientes en
  pausa (`.chip`).
- B2. **Detalle**: gráfica RSSI con área degradada (`linearGradient`),
  puntos `.chart-dot`, crosshair + tooltip en mousemove; histograma de
  actividad (30 buckets) en panel propio; botón Copiar BSSID;
  historial con badges de evento coloreados; tablas de clientes/historial
  estiladas y empty states alineados a la izquierda.
- B3. **Navegacion**: breadcrumb índice > red; filtros + ordenación se
  persisten en `localStorage["m5wireless.filters"]` y se restauran al
  volver.
- Validacion: 187 tests, ruff + mypy limpios; smoke CDP real (dashboard y
  detalle renderizando, SSE OK).
- **Bugs que el smoke atrapó (importante)**:
  1. `consoleLines` estaba declarado dos veces en `dashboard.js` →
     SyntaxError, dashboard en blanco. Eliminada la duplicada.
  2. `network.js` llevaba un docstring estilo Python `"""..."""` desde su
     creación → **la vista de detalle nunca funcionó en navegador hasta
     hoy**. Sustituido por comentarios `//`.
- Decisiones: consola ya no es `<pre>` con textContent (líneas DOM para
  color/badges); histograma en SVG propio, sin deps.

### Hito C — Pulido UX + calidad (~1 sesion) — COMPLETO

- C1. **Estados**: skeletons de carga inicial (6 filas shimmer, eliminadas
  en `finally` de la carga); empty states con SVG propio y dos variantes:
  sin datos → CTA con comando (`m5wireless run --demo` + hint serial);
  filtros que ocultan todo → botón "Limpiar filtros".
- C2. **Toasts**: pila fija abajo-derecha (info/warn/error, entrada/salida
  animadas, tope 4, dedupe 8 s del mismo mensaje). Disparadores: pérdida
  y restablecimiento de SSE, fallo de carga inicial, fallo de
  `/api/status`, copia de consola denegada.
- C3. **Accesibilidad**: anunciador `sr-only` con `aria-live` para la
  consola (pausa/reanuda/vacía — la consola en sí sigue `aria-live=off`
  por alta frecuencia); `role="status"` en la pila de toasts;
  focus-visible ya global desde el Hito A.
- C4. **Pipeline**: 4ª tarjeta KPI (líneas · eventos · errores del
  collector vía `/api/health`, polling 5 s compartido con `/api/status`);
  errores > 0 en rojo. `meta-source` también migra a ese poll.
- C5. **Validacion**: 187 tests, ruff + format + mypy --strict limpios;
  smoke CDP sin excepciones JS (3 filas, stats 11·8·0, consola 8 líneas,
  empty state de filtros con botón limpiar funcional) y capturas
  escritorio 1440px + móvil 390px verificadas.
- C6. **Release**: COMPLETO — bump 3.3.0, tag v3.3.0 empujado;
  release.yml verde; GitHub Release con whl + sdist; PyPI muestra 3.3.0
  (trusted publishing).
- Decisiones: dedupe de toasts en 8 s (el poll de 5 s no puede spammear);
  el contenido nunca depende de la animación del shimmer (regla del
  proyecto); grid de KPIs pasa a 4 columnas (móvil: pipeline a ancho
  completo vía `:last-child`).

Estimacion: 3 sesiones. Orden de los hitos es negociable; no empezar el
siguiente sin cerrar el anterior (tests + smoke del alcance del hito).

### Antes / despues (referencia para C5)

- Antes (v3.2.3): capturas en el changelog del rediseño anterior
  (seccion 'Rediseño visual del dashboard' mas arriba).

---

## Fase A — consola de evaluacion (sesiones, hallazgos, informes)

Plan completo en el vault: `40-IA\PROYECTOS\m5wireless\PLAN-EJECUCION-2026-10-24.md`.
Rama de trabajo: `feat/wifi-assessment` (no se toca `main` hasta cerrar el MVP).
En el repo solo codigo, tests, `README.md`, `docs/` y este fichero.

- **Paso 0 (COMPLETO, 2026-10-24)**: rama, `.gitignore` (`data/sessions/`,
  `reports/`, `*.pdf`), esqueleto de `docs/` (`instalacion.md`, `uso.md`,
  `reglas.md` con el catalogo de 10 reglas) y fixture versionado
  `tests/fixtures/assessment/` (`redes.json` + `sesion_demo.json`): red abierta
  que es gemelo malicioso de una WPA2, una WEP, un cliente en la abierta y una
  red transitoria. 8 tests nuevos de coherencia del fixture (277 passed, 2
  skipped); ruff y mypy --strict sobre `src/m5wireless` limpios.
  Caso negativo cubierto en el fixture: sin WPS, sin SSID oculto, sin congestion
  de canal (max 2 redes por canal).
  Nota de gating: `WIFI-WPS` queda aplazada porque ningun parser actual entrega
  el flag WPS (regla: no escribir reglas sobre datos que el pipeline no produce).
- **Paso 1 (COMPLETO, 2026-10-24)**: `models.py` con `Session`, `Finding`,
  `Active`, `Artifact` y validadores (severidad, estado, datetime aware);
  `make_session_id` (slug `YYYYMMDD-nombre`) y `make_finding_id`
  (`rule_id + hash(activo)`, estable entre ejecuciones). `store/base.py`,
  `memory_store.py` y `sqlite_store.py` con tablas `sessions` y `findings`
  (CREATE IF NOT EXISTS: migracion automatica sobre una DB antigua) e indices
  por sesion/severidad/estado. `src/m5wireless/session.py`: `create_session`,
  `close_session`, `get_live_session` (sesion viva implicita
  `<fecha>-viva`, compatibilidad con el flujo actual), escritura atomica
  (tmp + `os.replace`) de `session.json`, `findings.json` y `hashes.json` en
  `data/sessions/<id>/` con SHA-256 de `artifacts/`. Semantica clave:
  `save_finding` actualiza evidencia pero **no** pisa el triaje ya decidido.
  17 tests nuevos en `tests/test_sessions.py` (294 passed, 2 skipped); ruff y
  mypy --strict sobre `src/m5wireless` limpios. Demo verificada a mano:
  `data/sessions/20261024-demo/` con `session.json`, `findings.json`,
  `hashes.json` y `artifacts/` tras cerrar la sesion del fixture.
- **Paso 2 (COMPLETO, 2026-10-24)**: `src/m5wireless/findings/` con `base.py`
  (`RuleContext`, `NetworkFact`, `ClientFact`, `FindingDraft`, `Rule`),
  `registry.py` (`RULES` ordenadas, `CATALOG_VERSION = 1`) y `engine.py`
  (`evaluate_session`, `context_from_store`, `context_from_fixture`). Una regla
  por fichero en `findings/rules/`: open, wep, wps, hidden, evil_twin,
  client_open, oui_infra, channel_congestion, transient, config_drift. Todas
  puras: sin red, sin disco, sin store.
  Deduplicacion por `(rule_id, activo)` con id determinista; reevaluar no crea
  duplicados ni borra el triaje. `Active` gana el campo `canal` (la regla de
  congestion se identifica por canal, no por BSSID).
  OUI-INFRA usa el bit 'locally assigned' del primer octeto (norma IEEE), no una
  lista de marcas: no se afirman fabricantes que no podemos comprobar.
  Aceptacion verificada: el fixture demo da **exactamente 5 hallazgos**
  (OPEN, WEP, EVILTWIN, CLIENT-OPEN, TRANSIENT), 0 duplicados, y cada regla tiene
  su caso negativo. 29 tests nuevos en `tests/test_findings_*.py` (323 passed,
  2 skipped); ruff y mypy --strict limpios.
- **Paso 3 (COMPLETO, 2026-10-24)**: `src/m5wireless/report/` con `context.py`
  (`ReportContext`, orden determinista por severidad), `markdown.py`, `html.py`
  (CSS embebido, sin CDN, sin JS, sin fuentes externas) y `evidence.py`
  (`build_evidence`, `write_evidence`, `verify_evidence`: recalcula SHA-256 y
  compara con `hashes.json`, detecta artefactos alterados, faltantes o sin hash).
  `writer.py` deja `report.md`, `report.html` y `evidence.json` en la carpeta de
  la sesion. Nueva subcomando CLI: `m5wireless report --session <id> --fmt md,html
  [--db ...] [--root ...]`; devuelve 0 si la integridad esta verificada, 1 si hay
  que revisarla. Escapado: SSID `<img onerror=alert(1)>` sale como texto en HTML
  (`&lt;img...`) y como entidad en Markdown. 11 tests nuevos (334 passed, 2 skipped).
  Limitacion anotada: una sesion alimentada solo con logs de firmware no aporta
  campo de seguridad, asi que OPEN/WEP/CLIENT-OPEN no disparan (con el fixture
  completo salen las 10 reglas evaluables). `network_facts` calcula `seen_count`
  del historico de observaciones; el fixture demo ahora declara tantas
  observaciones como `seen_count` para que la demo sea coherente.
- **Paso 4 (COMPLETO, 2026-10-24)**: endpoints nuevos en `web/api.py` —
  `GET/POST /api/sessions`, `GET/PATCH /api/sessions/{id}`,
  `POST /api/sessions/{id}/close` (evalua el catalogo, escribe informe y
  evidencia), `GET /api/sessions/{id}/findings`, `GET /api/findings`,
  `PATCH /api/findings/{id}`, `POST/GET /api/sessions/{id}/report?fmt=md|html`
  (descarga con `Content-Disposition`), `GET /api/sessions/{id}/evidence`.
  `create_app` expone `app.state.sessions_root`. Schemas Pydantic en
  `web/schemas.py` (`SessionRead/Create/Update`, `FindingRead/Update`,
  `FindingListResponse`, `ReportResponse`). Los endpoints anteriores no cambian.
  14 tests nuevos (352 passed, 2 skipped).
  Dos bugs encontrados al probar contra un servidor real (uvicorn):
  1. `SQLiteStore` abria la conexion en el hilo principal y FastAPI ejecuta las
     rutas sincronas en un threadpool → 500 por `check_same_thread`. Arreglado
     con `check_same_thread=False` + `_write()` serializada con lock.
  2. `make_finding_id` no incluia la sesion: dos sesiones con el mismo activo
     compartian id y la segunda no guardaba hallazgos. El id ahora es
     `rule_id + hash(sesion + activo)`, estable dentro de una sesion.
- **Paso 5 (COMPLETO, 2026-10-24)**: consola de evaluacion en `/evaluacion`
  (`templates/assessment.html` + `static/js/assessment.js`): selector de sesion,
  alta de sesion (nombre, cliente, operador, lugar, alcance, fuente), cierre con
  evaluacion del catalogo, contadores por severidad y sin triar, lista de
  hallazgos con evidencia y recomendacion, botones de triaje
  (abierto/aceptado/falso positivo/corregido), generacion y descarga del informe
  y tabla de hashes con estado de integridad. Navegacion `Redes / Evaluacion` en
  ambas paginas. En `/`, contadores, pipeline y canales pasan a un
  `<details class="panel tech-panel">` plegado por defecto.
  Cambios de soporte: `/evaluacion` entra en `PAGE_PATHS` y en `_NO_CACHE_PATHS`;
  `write_report` registra `report.md`/`report.html` en `hashes.json` (el hash se
  actualiza al regenerar) y `/api/sessions/{id}/evidence` devuelve `hashes` +
  `integrity`.
  Verificacion real con Chrome headless + axe-core (`scripts/axe_check.js`):
  **0 violaciones** en `/evaluacion` (con 5 hallazgos renderizados) y en `/`.
  `scripts/responsive_check.js` a 390 px: `scrollWidth` 390, 0 elementos
  desbordados fuera de contenedores con scroll. 10 tests nuevos
  (`tests/test_web_assessment.py`) y 363 passed en total.
- **Paso 6 (COMPLETO, 2026-10-24)**: integraciones y demo.
  - `src/m5wireless/exporter/webhook.py`: `session.closed` con allowlist
    (`http` solo loopback, `https` con `M5W_WEBHOOK_ALLOWED_HOSTS`), payloads
    `generic` y `discord` (embed por hallazgo, orden por severidad, limites de
    Discord), reintentos y tolerancia a fallos. La URL sale de `--webhook`,
    `M5W_WEBHOOK_URL` o `M5W_DISCORD_WEBHOOK`; la clave de Discord esta solo en
    la variable de entorno del usuario, no en el repo.
  - CSV de hallazgos: `report/findings_csv.py`, CLI `m5wireless findings
    --session --output` y `close --csv`, endpoint
    `GET /api/sessions/{id}/findings.csv`.
  - Demo reproducible: `m5wireless demo [--serve]` con fixture sintetic
    empaquetado en `src/m5wireless/data/assessment_demo.json` (5 hallazgos,
    informe MD/HTML y `findings.csv`). `Dockerfile` + `docker-compose.yml` +
    `.dockerignore` levantan la demo en `http://localhost:8000`.
  - Correccion: el webhook informa de TODOS los hallazgos de la sesion, no solo
    de los creados en esa evaluacion (una reevaluacion no duplica hallazgos).
  - 14 tests nuevos en `tests/test_webhook.py`, 2 en `tests/test_sessions_api.py`
    (CSV y cierre con webhook contra un servidor loopback real) y 3 en
    `tests/test_cli.py` (demo, close, export). Total: 382 passed, 2 skipped.
  - `docs/integraciones.md` redactado. Docker no esta instalado en esta maquina,
    la demo se verifico con `m5wireless demo` local.
- **Paso 7 (COMPLETO, 2026-10-24)**: e2e `fixture -> sesion -> hallazgos -> triaje ->
  informe -> evidencia -> CSV` (`tests/test_e2e_assessment.py`), README reescrito,
  bump a `3.5.0` y changelog. Bug de dedupe encontrado: `WIFI-EVILTWIN` generaba dos
  hallazgos para la misma pareja de APs segun el contexto; el activo se clavea por
  SSID + BSSID minimo. Merge a `main` (`4778e8e`), tag `v3.5.0` y release en GitHub
  con wheel y sdist. **PyPI no publicado**: el job falla con `invalid-publisher`
  (publisher OIDC no registrado). 385 passed, 2 skipped.
- **Paso 8 (COMPLETO, 2026-10-24) — revision posterior al merge**:
  - **Honestidad del informe**: seccion "Comprobaciones no evaluadas en esta sesion"
    (Markdown y HTML, `.gap-note`) calculada en `report/context.py` (`_data_gaps`,
    `previous_sessions`): lista las reglas que no se pudieron aplicar por falta de
    dato. La ausencia de hallazgo ya no se lee como cumplimiento.
  - **Entregable a cliente**: `m5wireless deliver --session <id> --cliente Acme
    --dest C:\Auditorias-WiFi` copia la carpeta de la sesion a
    `<dest>/<cliente>/<fecha>/` solo si la sesion esta cerrada y la evidencia
    verifica; no sobrescribe sin `--force`; sanear el nombre de carpeta.
    Raiz por `--dest`, `M5W_DELIVER_DIR` o `./deliverables`.
  - **Ejemplo de informe** en `docs/ejemplo-informe/` (md + html de la demo).
  - **PyPI y Docker marcados como no verificados** en README y `docs/instalacion.md`.
  - **Contraste y responsive medidos de verdad** (`scripts/contrast_check.js`, ratio
    WCAG del color/fondo computado via CDP): `/evaluacion` minimo 4.7 sobre 63
    elementos, `/` minimo 4.88 sobre 85, 0 por debajo del umbral. Con el viewport
    realmente aplicado (390 px) aparecio un desbordamiento real que antes no se veia:
    el `select` de sesion forzaba 463 px. Corregido con `.field { min-width: 0 }` y
    `width/max-width: 100%`. Los scripts aplican ahora el override de emulacion tras
    navegar y usan `mobile: false`.
  - **axe** detectaba `scrollable-region-focusable` en `.table-wrap`: añadido
    `tabindex="0"` + `aria-label` a las tablas con scroll de `/` y `/evaluacion`.
  - 7 tests nuevos. Gates: 392 passed, 2 skipped; ruff y mypy --strict limpios.

## Continuar (sesion siguiente): roadmap de unificacion

Item 1 COMPLETO en main (ver changelog 'v3.3.0-dev': `SdCardSource` +
`--source sdcard`). Quedan:

2. **Adapter WebUI de Marauder** reutilizando `BruceWebClient` (login cookie,
   listado, download): exige un Marauder real para reconocer endpoints y
   fixtures; sin dispositivo no se escribe parser (regla: no inventar
   parsers sin fixture real). Cierre (2026-11-06, G3.3): se cierra por la via
   de documentacion, NO se escribe codigo. Evidencia de la comprobacion en
   `docs/roadmap-hardware.md`: `arp -a` da 7 hosts de la red local; sockets TCP
   a esos hosts en 80/443/8080/8000 solo responden `192.168.1.1` (ZTE web server,
   router) y `192.0.2.14` (Microsoft-HTTPAPI); `marauder.local`, `esp32.local`,
   `bruce.local` y variantes no resuelven; en serie solo hay un USB serial en COM14
   (canal serial, no WebUI). No hay Marauder con WebUI en la red: gate no levantado.
   Re-verificacion (2026-11-06, G3.4, mismo metodo): ARP de la LAN muestra
   `192.168.1.1`, `.14`, `.15`, `.19`, `.22`, `.26`; con los puertos ampliados a
   80/443/8080/8000/8081 solo siguen abiertos `192.168.1.1` (ZTE, router) y
   `192.0.2.14` (Microsoft-HTTPAPI); los nombres `marauder`, `esp32`, `bruce`,
   `toeis` y sus variantes `.local` siguen sin resolver. Conclusión: no se
   escribe `src/m5wireless/source/marauder_web.py` hasta que haya dispositivo y
   fixture real (checklist en `docs/roadmap-hardware.md`).
3. **Parser IQ de HackRF**: separado de `PcapParser` (denominador comun
   distinto: ficheros IQ, no pcap); exige una muestra IQ real como fixture.

Gating: hardware Marauder/Flipper/HackRF/Hound por confirmar; los items 2 y
3 NO avanzan sin el. Mientras tanto, trabajo no gated: vista de detalle de
red (`/api/networks/{bssid}` ya existe), tiempos relativos en el dashboard,
o release 3.3.0 con SdCardSource (bump + tag).

**L1 Portabilidad a Linux (cerrada el 2026-11-07, sin gating de hardware para la
fuente `wlan`)**: `WlanSource` autodetecta netsh/iw/nmcli, `--wlan-tool` y
`M5W_WLAN_TOOL` la fijan, y el parser lee los tres formatos. Evidencia:
`tests/test_wlan_scan_linux.py` (9 tests) y suite 780 passed, 4 skipped.
Sigue **sin verificar en hardware Linux**: no hay Linux en esta maquina (ni WSL ni
VM, por decision del usuario), de modo que la prueba es de fixture. El modo
monitor real sigue necesitando un chip compatible (AR9271/RT2500, RTL8811AU).

Mini prompt para retomar: el bloque 'PROMPT DE RETOMADA' del INICIO de este
documento es la única copia vigente (hasta v3.2.1 había dos y la superior
derivó, apuntando a v3.1 con 127 tests). Copiar siempre el de arriba.
