# Changelog

Formato por versiones: cada entrada describe lo que cambia y cómo se comprueba.
El seguimiento detallado por fases está en `SEGUIMIENTO.md`.

## 4.1.1 - 2026-11-06 (preparada, pendiente de publicar)

Bump de parcheo sobre 4.1.0: `pyproject.toml` pasa de `4.1.0` a `4.1.1`. Lo que se entrega
desde el ultimo bump es la linea H (UI con degradado azul y tarjeta USB promiscua), H1.1 a
H1.3 y H2.1 a H2.3, ya cerradas en `main`.

El tag `v4.1.1`, la release de GitHub y la publicacion en PyPI **no** se han ejecutado:
requieren OK explicito del usuario (ASK_USER). El orden de cierre y el bloqueo de PyPI estan
en `docs/COMANDOS-RELEASE-v4.1.1.md`.

Comprobacion del bump en disco (2026-11-06): `grep -n 'version = ' pyproject.toml` da
`version = "4.1.1"`; `.venv/Scripts/python.exe -m m5wireless.cli --version` responde `4.1.1`
(hay que refrescar la metadata del editable: `pip install -e .`, y sin red renombrar el
`dist-info` del venv a `m5stick_wireless_viewer-4.1.1.dist-info` y poner `Version: 4.1.1` en
su `METADATA`, como se hizo el 2026-11-06); `git tag -l` no contiene `v4.1.1` (el ultimo tag
sigue siendo `v4.0.0`). Calidad del cierre (2026-11-06): `pytest -q` **766 passed, 3 skipped**
en 68,17 s; `ruff check src tests` All checks passed; `mypy --strict src/m5wireless` sin
issues en 80 ficheros.

### H1 - Estetica UI: degradado azul `#214ea7` en los paneles

- **H1.1 degradado uniforme**: variables `--panel-gradient-start` y `--panel-gradient` en
  `:root` (`src/m5wireless/web/static/css/style.css`) aplicadas a `.panel`, `.stat`,
  `.console-panel` y `.tech-panel`; el hex no aparece fuera de `:root` y el fondo viejo queda
  documentado para rollback. Comprobacion: `grep -n '214ea7' .../style.css` devuelve una
  linea y el test `test_panels_share_the_blue_gradient`.
- **H1.2 coherencia de bordes, sombras y estados**: el degradado cierra al 70 % de altura;
  `--text-on-band: #c9d1d9` para etiquetas y notas sobre la banda azul; badges, chips y
  `.btn-ghost` con superficie solida. Medidor propio de contraste con fondo efectivo:
  minimo **4,88:1** en `/` y **4,70:1** en `/evaluacion`, 0 offenders. Comprobacion:
  `test_chrome_inside_gradient_panels_stays_legible`.
- **H1.3 accesibilidad y responsive**: `scripts/a11y_gate.py --width 390` con 0 violaciones
  serious/critical y 0 desbordamientos (scrollWidth 375 px). Se corrige un SyntaxError en
  `assessment.js` que dejaba el gate midiendo una pagina vacia (falso positivo); los gates
  ahora fallan si la sesion seleccionada no pinta hallazgos. Tres tests nuevos en
  `tests/test_web_ui.py`.

### H2 - Tarjeta USB promiscua y fuente `pcap-live`

- **H2.1 dependencias y listado de interfaces**: scapy 2.8.0 en el venv, npcap presente;
  extra `[pcap-live]` documentado y scapy anadido a `dev`; `m5wireless pcap-interfaces` lista
  7 interfaces y sigue siendo instructivo sin scapy (exit 1, mensaje con motivo y ayuda).
  `docs/captura-monitor.md` pasa a `docs/pcap-live.md` con seccion Instalacion. 7 tests
  nuevos en `tests/test_pcap_live_source.py`.
- **H2.2 modo monitor, BLOQUEADO por hardware (documentado, no inventado)**: la unica WiFi
  USB pinchada (VIA USB2.0 WLAN, `VID_040D&PID_3801`) esta sin driver y en `Status = Error`;
  el Wi-Fi interno Realtek 8852CE no admite monitor en Windows. Prueba real de 15 s: 598
  paquetes, 0 con capa Dot11, linktype 2048. Se documenta en `docs/pcap-live.md#modo-monitor`
  con la seccion BLOQUEADO y se corrigen tres defectos: `--interface`, `--pcap-batch`,
  `--pcap-duration` y `--pcap-max-frames` no llegaban a la config; `scapy.sniff(interface=...)`
  peta en Scapy 2.8.0 (corregido a `iface=`); los paquetes Ethernet de npcap fabricaban
  `probe response` falsos y ahora se descartan con `non_dot11_frames` en el status. 4 tests
  nuevos.
- **H2.3 validacion de la cadena end-to-end, BLOQUEADO por hardware**: `m5wireless run
  --source pcap-live --interface ... --pcap-duration 25 --no-web` sale 0 sin traceback con
  396 paquetes, 0 frames 802.11 y artifact de 24 bytes; el servidor real responde
  `GET /api/networks` 200 con `{"networks":[]}`. La cadena si esta validada con frames
  inyectados: 5 frames de gestion, 4 `NetworkSeen`, 3 redes, 6 hallazgos y `report.md` /
  `report.html` con `WIFI-OPEN` (test nuevo
  `test_pcap_live_chain_reaches_session_report_with_wifi_open`). Saneado de SSID, BSSID y MAC
  reales en fixtures y docstrings (regla dura del repo).

### L1 - Portabilidad a Linux (fuente `wlan` con iw/nmcli), 2026-11-07

- **`WlanSource` ya no está casado con netsh**: `detect_scan_tool()` elige netsh en
  Windows, `iw` en Linux y `nmcli` si `iw` no está instalado. `--wlan-tool` y
  `M5W_WLAN_TOOL` lo fuerzan. Si `iw` falla por permisos (exige root para lanzar el
  escaneo), la fuente reintenta con nmcli y el status refleja la herramienta usada
  (`display` pasa a "antena wifi del PC (iw)", `status["tool"]`).
- **`WlanScanParser` entiende tres formatos**: bloques de netsh (`SSID 1 :`), celdas de
  iw (`Cell N:` / `Address:`, señal en dBm, `Encryption key:`, `IE: WPS Version`) y la
  tabla de nmcli (una red por línea). Discriminador: un SSID numerado (netsh) abre un
  bloque nuevo; un SSID sin número (iw) completa la celda ya abierta.
- **Sin inventar**: iw no dice el protocolo (`Encryption key: on` deja `security` en
  `None`, y WIFI-OPEN solo dispara con `Encryption key: off`). nmcli no da estaciones:
  `n_clients` queda 0. El WPS solo se registra si la fuente lo aporta.
- `report/pdf.py` busca también `chromium` y `chromium-browser` en el PATH.
- **Tests**: nuevos `tests/test_wlan_scan_linux.py` (9, con salida real de `iw` y `nmcli`).
  Suite (2026-11-07): **780 passed, 4 skipped** (antes 771); `ruff check src tests` limpio;
  `mypy --strict src/m5wireless` sin issues en 80 ficheros.
- **Bug de tests corregido el 2026-11-07**: `test_cli_export_geojson` y `test_cli_export_kml`
  hardcodeaban el id `20261106-cli-*` mientras `create_session` lo genera con la fecha del
  día; fallaban al cambiar de día. Se fija con `session_id=`.
- Documentación: `docs/linux.md` (iw/nmcli, modo monitor con libpcap, GPS NMEA/env,
  Chromium para PDF, puertos serie). README y `docs/instalacion.md` actualizados.
- **No ejecutado en hardware Linux**: esta máquina es Windows 11 sin WSL ni VM Linux, así
  que la ruta Linux está cubierta por fixtures, no por una captura real. Queda dicho
  expresamente para no confundir prueba de código con prueba de campo.

## 4.1.0 - 2026-11-06 (preparada, pendiente de publicar)

Bump de version y preparacion de la release: `pyproject.toml` pasa de `4.0.0` a `4.1.0`.
(Evidencias actualizadas el 2026-11-06 con H2.2 y H2.3: suite 766 passed, 3 skipped.)
El tag `v4.1.0`, la release de GitHub y la publicacion en PyPI **no** se han ejecutado:
requieren OK explicito del usuario (ASK_USER). Los comandos exactos y el orden de cierre
estan en `docs/COMANDOS-RELEASE-v4.1.0.md`.

Comprobacion del bump en disco (2026-11-06): `grep -n 'version = ' pyproject.toml` da
`version = "4.1.0"` y `git tag -l` no contiene `v4.1.0` (el ultimo tag es `v4.0.0`, tampoco
publicado en PyPI).

Resumen del plan post-MVP (G1-G5, 17 tareas; plan en el vault
`40-IA/PROYECTOS/m5wireless/PLAN-MEJORA-POST-MVP-2026-11-06.md`). El detalle redactado de
G3.1, G3.2, G3.3, G4.1, G4.2, G4.3, G5.1 y G5.2 queda escrito bajo la seccion 4.0.0 porque
ese bump nunca se publico: en 4.1.0 se agrupa todo lo que se entrega desde v3.5.0.

### G1 - Integraciones con SIEM, TIP y MCP (salida de datos)

- **Hallazgos a JSON normalizado** (`report/findings_json.py`):
  `m5wireless findings --session <id> --fmt json` y
  `GET /api/sessions/{id}/findings.json` con schema estable (id, rule_id, severity, activo,
  evidencia, recomendacion, timestamps). Comprobacion: `tests/test_export_json.py`.
- **Webhook CEF para SIEM** (`exporter/cefformatter.py`, `kind=cef`): linea CEF con
  severity, `deviceExternalId` (BSSID) y accion sugerida. Comprobacion: listener local
  127.0.0.1:8871 captura 5 lineas CEF (2847 bytes) y `tests/test_webhook.py`.
- **Export STIX 2.1 para TIP** (`export/stix.py`): `m5wireless export --session <id>
  --fmt stix [--output bundle.json]`; bundle validado con `stix2` (29 objetos, Indicator,
  Observed-Data y Course-of-Action). `stix2` es extra opcional `[stix]`. Comprobacion:
  `tests/test_export_stix.py` y `docs/siem.md`.
- **Servidor MCP local** (`mcp/server.py`): `m5wireless mcp --db <ruta>` por stdio con
  `spectra_sessions`, `spectra_findings`, `spectra_report` y `spectra_close_session`.
  Comprobacion: `tests/test_mcp.py` y el e2e que levanta el servidor MCP sobre la misma
  base de datos del flujo; `docs/mcp.md`.

### G2 - Analisis multi-sesion

- **`m5wireless diff --session-a <id> --session-b <id>`** y
  `GET /api/sessions/diff`: BSSID nuevos, desaparecidos, cambio de seguridad/canal y de
  clientes, en Markdown/HTML. Comprobacion: `tests/test_diff.py` (y e2e: red nueva y
  `wpa2 -> open`, sin desapariciones inventadas).
- **Regla `WIFI-CONFIG-DRIFT`** (`findings/rules/config_drift.py`): hallazgo de severidad
  alta cuando cambian seguridad o canal respecto a la sesion anterior del mismo alcance.
  Comprobacion: `tests/test_findings_config_drift.py`.
- ** pestana Historial en `/evaluacion`**: sesiones cerradas del mismo alcance/cliente,
  conteo por severidad y boton de diff. Comprobacion: `tests/test_sessions_history.py`
  y smoke CDP.

### G3 - Robustez e importadores

- **Importar pcap desde `/evaluacion`** (`POST /api/sessions/{id}/import/pcap`, cuerpo raw
  octet-stream): guarda el pcap como artefacto hasheado, alimenta el store, reevalua el
  catalogo y regenera el informe; 409 si la sesion esta cerrada, 422 pcap invalido,
  413 si supera 20 MiB. Comprobacion: `tests/test_web_import_pcap.py` (13 tests).
- **Estabilizacion de `WlanSource`** ante fluctuacion de BSSID: baseline en memoria y TTL
  por `last_seen` (`M5W_WLAN_TTL_SEC`, `--wifi-ttl`, `--ttl`); el store nunca borra una red
  por no aparecer en un escaneo. Comprobacion: `tests/test_wlan_ttl.py` (5 tests).
- **Fuente `pcap-live`** (tarjeta USB en modo promiscuo, Scapy, extra `[pcap-live]`):
  captura 802.11 pasiva (solo beacon y probe response) y acumula un pcap linktype 105
  reevaluable. CLI `run --source pcap-live --interface ...` y `pcap-interfaces`.
  Comprobacion: `tests/test_pcap_live_source.py` (10 tests con mock). Sin hardware real
  en modo monitor: no se afirma deteccion de campo, solo el comportamiento con mock.
- **Adapter WebUI de Marauder (G3.3/G3.4)**: investigacion documentada en
  `docs/roadmap-hardware.md`; no se escribe codigo sin fixture real (gate de hardware).

### G4 - Operativa de campo

- **Consentimiento de pruebas activas (G4.1)**: `active_scan_authorized` y
  `active_scan_auth_id` en la sesion, flags CLI `--active-scan-authorized` /
  `--active-scan-auth-id`, casilla en `/evaluacion` y declaracion en el informe.
  No se ejecuta ninguna prueba activa. Comprobacion: `tests/test_session_active_auth.py`
  (17 tests).
- **Posicion GPS opcional (G4.2)**: `lat`/`lon`/`gps_source` en `Session` validadas en
  rango WGS84; `location.py` con prioridad `--lat/--lon` > entorno > NMEA serie > API de
  Windows (best effort); export `m5wireless export --session <id> --fmt geojson|kml` y
  endpoints `/api/sessions/{id}/geojson` y `/kml`. Comprobacion: `tests/test_location.py`
  (23) y `tests/test_export_geo.py` (26).
- **Wardriving con coordenada por red (G4.3)**: `Network` y `NetworkSeen` llevan su
  posicion, `position_provider` en el colector, badge de posicion en el panel **Nuevas
  redes wifi** y GeoJSON/KML por red con degradacion al punto de la sesion.
  Comprobacion real: `m5wireless run --source wlan --lat 40.0 --lon -3.0 --max-scans 1
  --no-web --db-path data/wardriving-check.db` deja 1/1 redes con coordenada;
  `tests/test_wardriving.py` (21 tests).

### G5 - Documentacion y tests de integracion

- **Docs de integraciones y guia de campo (G5.1)**: `docs/siem.md` (webhook generic/CEF,
  CSV, Splunk HEC, STIX 2.1), `docs/wardriving.md` (fuentes, posicion, GeoJSON/KML,
  protocolo de campo), `docs/integraciones.md` reescrito como hub, y `docs/mcp.md`,
  `docs/instalacion.md`, `docs/uso.md` actualizados con `wifi`, `diff`, `mcp`,
  `pcap-interfaces` y extras `[pcap-live]`/`[stix]`. README gana **Integraciones** y
  **Modo de campo**. Comprobacion: `grep -rn 'Pendiente de redactar' docs/` vacio.
- **Tests e2e de integraciones (G5.2)**: `tests/test_e2e_integrations.py` (17 tests)
  encadena pcap-live -> sesion en SQLite -> import pcap por UI -> hallazgos -> export JSON
  identico por CLI/API/MCP -> cierre con webhook CEF a listener local -> diff de dos
  sesiones -> MCP stdio sobre esa misma BD. Refuerzo unitario:
  `tests/test_findings_engine_edges.py` (9) y `tests/test_report_pdf_edges.py` (5, con
  chromium stub). Cobertura: TOTAL 90%, `findings/` 98% (`engine.py` 100%), `report/` 99%
  (`pdf.py` 100%), `mcp/server.py` 81%.

### H - Plan UI y hardware (V4.1.1, plan en el vault `PLAN-V4.1.1-UI-HARDWARE-2026-11-06.md`)

- **H1.1-H1.3 (UI)**: degradado uniforme de paneles, coherencia de bordes/sombras en
  paneles degradados y gate a11y medido con hallazgos renderizados (detalle y evidencia
  en `SEGUIMIENTO.md`).
- **H2.1 (dependencias opcionales y listado de interfaces)**: scapy 2.8.0 instalado en el
  venv y npcap ya presente en `C:\Program Files\Npcap`. `m5wireless pcap-interfaces` sale 0
  y lista 7 interfaces `\Device\NPF_...` (2026-11-06). `docs/captura-monitor.md` se renombra
  a `docs/pcap-live.md` y gana la seccion **Instalacion** (scapy, npcap, permisos,
  verificacion y el bloqueo real: no hay tarjeta WiFi USB en esta maquina, el Wi-Fi es un
  Realtek 8852CE PCI-E interno). `pyproject.toml`: el extra `[pcap-live]` documenta que
  npcap no es un paquete pip (driver de https://npcap.com) y `scapy>=2.5` pasa a `dev`.
  `source/pcap_live_source.py`: nueva `_npcap_detected()` (conf `use_pcap` o nombres
  `\Device\NPF_`) y `explain_requirements()` ya no dice "no disponible" cuando `ok` es True.
  Comprobacion: `tests/test_pcap_live_source.py` (18 tests; 7 nuevos), suite **759 passed,
  3 skipped** el 2026-11-06, `ruff check src tests` y `mypy --strict src/m5wireless` limpios.
  Sin scapy el comando sigue sin reventar: salida 1 con mensaje instructivo (verificado
  simulando la ausencia de la libreria).
- **H2.2 (modo monitor)**: seccion `## Modo monitor` en `docs/pcap-live.md` con evidencia
  real y `### BLOQUEADO`; corregidos `--interface`/`--pcap-*` ignorados en la config de
  `run`, `scapy.sniff(iface=...)` y la lectura de frames Ethernet como probe responses;
  `artifact_name()` sanea el GUID npcap. 4 tests nuevos.
- **H2.3 (captura real y cadena `pcap-live`)**: ejecutada el 2026-11-06 la captura real
  `run --source pcap-live --interface "\Device\NPF_{5E5577BF-...}" --pcap-duration 25`
  (exit 0, sin traceback): **396 paquetes**, **0** frames 802.11, `non_dot11_frames = 396`,
  **0** redes y artifact de 24 bytes. Servidor real con esa fuente: `GET /api/networks`
  responde 200 con `{"networks":[]}`. Bloqueo documentado (no hay adaptador con modo
  monitor: Realtek 8852CE interno sin soporte y dongle USB VIA sin driver). La cadena
  fuente -> consola -> `/api/networks` -> `close_session` -> informe se valida con frames
  802.11 inyectados: 4 eventos `NetworkSeen`, 6 hallazgos y `WIFI-OPEN` en el `report.md`
  (test nuevo `test_pcap_live_chain_reaches_session_report_with_wifi_open`). Saneado de
  datos reales en fixtures y docstrings (SSID y MAC de esta maquina -> valores inventados)
  en 6 ficheros. Nueva seccion `## Validacion de la cadena end-to-end (H2.3, 2026-11-06)`
  en `docs/pcap-live.md`.

### Como se comprueba (ejecutado el 2026-11-06)

```bash
.venv/Scripts/python.exe -m pytest -q                     # 766 passed, 3 skipped (2026-11-06, tras H2.3)
.venv/Scripts/python.exe -m ruff check src tests          # exit 0, All checks passed
.venv/Scripts/python.exe -m ruff format --check src tests # exit 0
.venv/Scripts/python.exe -m mypy --strict src/m5wireless  # exit 0, 80 source files
.venv/Scripts/python.exe -m m5wireless.cli --version      # 4.1.0
git tag -l                                                # sin v4.1.0: no se ha tagueado
```

### Pendientes con razon concreta

- **Tag y release de GitHub**: no ejecutados. La tarea esta marcada ASK_USER; el workflow
  `release.yml` corre al hacer push de un tag `v*`. Hace falta OK explicito del usuario.
- **PyPI**: sigue en 3.4.0. El job `pypi` de `.github/workflows/release.yml` esta
  condicionado a la variable `PUBLISH_TO_PYPI=true` y, aunque se active, falla con
  `invalid-publisher`: PyPI no tiene registrado un *trusted publisher* (OIDC) para el repo
  `PoisonXploIT/spectra` sobre el paquete `m5stick-wireless-viewer`. Razon y pasos de
  desbloqueo en `docs/COMANDOS-RELEASE-v4.1.0.md`. No se publica hasta registrar el
  publisher en PyPI (Settings -> Publishing -> Add new publisher: owner `PoisonXploIT`,
  repository `spectra`, tag pattern `v*`).
- **Docker**: pendiente. No hay motor Docker en esta maquina (`docker` no esta en el PATH
  y no existe `C:\Program Files\Docker`, comprobado el 2026-10-31), así que la imagen no
  puede construirse ni levantarse aqui.

## 4.0.0 - 2026-10-31 (preparada, pendiente de publicar)

Bump de version y preparación de la release. El tag `v4.0.0`, la release de GitHub y la
publicación en PyPI **no** se han ejecutado: requieren OK explícito del usuario (ASK_USER).

### Añadido desde v3.5.0

- **Cadena de custodia**: artefactos hasheados (SHA-256, bytes, ruta relativa POSIX) en
  `hashes.json`; subcomando `verify` (exit 1 si la evidencia no cuadra); tabla de
  artefactos en Markdown, HTML y PDF.
- **PDF del informe** por chromium headless (`report/pdf.py`, `M5W_CHROMIUM_PATH`). Sin
  chromium, el informe sigue en Markdown y HTML.
- **Portada y marca Spectra** configurables (`M5W_BRAND_NAME`, `M5W_BRAND_LOGO`) en UI,
  informes y docs; identificadores técnicos intactos.
- **Coherencia del informe**: narrativa determinista en el resumen ejecutivo, metadatos de
  defendibilidad al crear la sesión, "sin datos observados" cuando no hay dato, hueco
  explícito para `WIFI-CLIENT-OPEN` cuando la captura no registra clientes.
- **Parsers**: seguridad y WPS extraídos de los beacons del pcap (RSN/WPA, vendor, privacy,
  open); importador de capturas desde la interfaz web.
- **Importar pcap a una sesion (G3.1, 2026-11-06)**: panel "Importar pcap" en `/evaluacion`
  (`input type="file" accept=".pcap,.cap"` + boton) y `POST /api/sessions/{id}/import/pcap`
  con cuerpo raw (sin `python-multipart`). El pcap se guarda en `data/sessions/<id>/artifacts/`
  con nombre saneado y sin sobrescribir, se registra en `hashes.json`, alimenta el store con
  `NetworkSeen`/`ClientAssociated`, reevalua el catalogo (`evaluate_session`) y regenera el
  informe md/html. Sesion cerrada: **409**. Comprobacion:
  `tests/test_web_import_pcap.py` (13 tests, pcap sintetico construido en el test) y smoke en
  vivo en 8093 (200, 2 eventos, 3 -> 4 redes, `WIFI-OPEN` disparado; 409 tras cerrar).
- **Estabilización de la fuente `wlan` ante fluctuación de BSSID (G3.2, 2026-11-06)**:
  `WlanSource` guarda un baseline en memoria de los BSSID vistos (`baseline_bssids()`,
  `visible_bssids()`) y la línea de cierre informa del baseline y del TTL. El store
  nunca elimina una red por no aparecer en un escaneo: `AbstractStore` añade
  `ttl_sec()`, `is_stale()`, `get_active_networks()` y `get_stale_networks()` basadas en
  `last_seen`. TTL configurable con `M5W_WLAN_TTL_SEC` (defecto 300 s), `--wifi-ttl` en
  `run` y `--ttl` en `wifi`. Comprobación: `tests/test_wlan_ttl.py` (5 tests: 2 BSSID ->
  1 BSSID -> 0 BSSID; con el TTL defecto ambas siguen presentes tras el segundo escaneo
  y la que no reaparece queda marcada como antigua sin borrarse) y
  `python -m m5wireless.cli wifi` sigue saliendo 0.
- **Consentimiento de pruebas activas (G4.1, 2026-11-06)**: `Session` añade
  `active_scan_authorized: bool` y `active_scan_auth_id: str` (defecto: no declarada), con
  validación de tipos y `active_scan_status()` para el estado. `create_session` y
  `get_live_session` los aceptan; `close_session` los conserva; SQLite migra las columnas con
  `ALTER` en BD antiguas. CLI: `--active-scan-auth-id` y `--active-scan-authorized`
  (`BooleanOptionalAction`) en `session`, `run`, `report`, `close` y `demo`. UI de `/evaluacion`:
  casilla "Autorizacion para pruebas activas" + campo "ID de la autorizacion".
  `report.md` y `report.html` muestran "Autorizacion para pruebas activas: Aut-123" en Alcance y
  metodo, y adaptan la limitación (si hay autorización, remite a ella; si no, avisa de que no la
  hay). No se ejecuta ninguna prueba activa: solo se registra la declaración. Comprobación:
  `tests/test_session_active_auth.py` (17 tests, incluidos demo CLI con y sin flag y BD antigua).
- **Posicion GPS opcional y export GeoJSON/KML (G4.2, 2026-11-06)**: `Session` gana
  `lat: float | None`, `lon: float | None` y `gps_source: str`, validadas con
  `models.validate_coordinates` (rango WGS84; el par debe venir junto; `0.0` es una
  coordenada real, no un hueco). SQLite añade `lat REAL`, `lon REAL` y `gps_source TEXT`
  con `ALTER` para BD anteriores. Nuevo modulo `src/m5wireless/location.py`: prioridad
  `--lat/--lon` > `M5W_LAT`/`M5W_LON` > GPS serie NMEA (pyserial, sentencias GGA/GLL/RMI)
  > API de localizacion de Windows (pywinrt, best effort); si nada funciona, la sesion
  queda sin coordenadas y se avisa (no se inventa un 0,0). CLI: `--lat`, `--lon`,
  `--gps/--no-gps`, `--gps-port`, `--gps-baudrate`, `--gps-source` en `run`, `session`,
  `report`, `close` y `demo`; `m5wireless export --session <id> --fmt geojson|kml
  [--output ficha]`. Nuevos `export/geojson.py` (FeatureCollection WGS84, orden `[lon, lat]`,
  `geometry: null` y `positioned: false` sin coordenadas, auto-validacion
  `validate_geojson`) y `export/kml.py` (KML 2.2 con `<Placemark>` por BSSID, SSID escapado,
  sin `<Point>` si no hay posicion) con `placemark_count`. Endpoints
  `GET /api/sessions/{id}/geojson` (`application/geo+json`) y
  `GET /api/sessions/{id}/kml` (`application/vnd.google-earth.kml+xml`). La coordenada es la
  de la sesion (el punto de escaneo), no la de cada router: se dice en `position_note`.
  Comprobacion: `m5wireless demo --lat 40.4 --lon -3.7` deja `session.json` con lat/lon; el
  export geojson devuelve 6 features validos y el kml 6 placemarks parseables.
  `tests/test_location.py` (23 tests: NMEA real, puerto inexistente, prioridad de fuentes)
  y `tests/test_export_geo.py` (26 tests: geometria, escape XML, CLI y endpoints). Suite:
  695 passed, 2 skipped; ruff y `mypy --strict` limpios. No se probó con hardware GPS real
  (no hay receptor NMEA en esta maquina): la via Windows requiere `pywinrt`, que no es
  dependencia del paquete.
- **Modo wardriving: coordenada por red (G4.3, 2026-11-06)**: `Network` y
  `NetworkSeen` (observaciones, no solo la sesion) llevan `lat`/`lon`/`gps_source`
  validados por `models.validate_coordinates`. El colector acepta un
  `position_provider` que estampa cada `NetworkSeen` sin coordenada con la
  posicion vigente (`--lat/--lon`, `M5W_LAT`/`M5W_LON`, NMEA o Windows); un
  escaneo sin GPS no borra la coordenada ya medida (COALESCE en SQLite y
  guardas en `MemoryStore`). SQLite migra con `ALTER` las tablas `networks`
  (`lat`, `lon`, `gps_source`) y `observations` (`lat`, `lon`); la API y el SSE
  exponen `lat`/`lon`/`gps_source` por red y el panel **Nuevas redes wifi**
  muestra un mini badge `40.0000, -3.0000` cuando la red la tiene. El GeoJSON
  usa la coordenada de cada red y degrada al punto de la sesion si la red no la
  trae (`position_source: red|sesion`, `metadata.positioned_networks`); el KML
  escribe el `<Point>` de cada placemark con esa coordenada. CLI: `run` admite
  `--max-scans` y `--no-web` (headless para wardriving sin dashboard) y `wifi`
  acepta `--lat/--lon/--gps`. Comprobacion real:
  `m5wireless run --source wlan --lat 40.0 --lon -3.0 --max-scans 1 --no-web
  --db-path data/wardriving-check.db` deja 1/1 redes con coordenada y
  `m5wireless export --session 20261106-viva --fmt geojson` emite features con
  geometria `Point` (2 placemarks KML). Evidencia de tests:
  `tests/test_wardriving.py` (21 tests con mocks de ubicacion: estampa, ausencia
  de GPS, no pisan la coordenada previa, migracion de BD antigua, GeoJSON/KML,
  API/SSE y validacion de rangos). Suite tras el cambio: 717 passed, 2 skipped (2026-11-06);
  ruff y `mypy --strict` limpios. Sin receptor GPS real en esta maquina: la
  coordenada se declara por `--lat/--lon` o entorno; la via hardware sigue
  siendo best effort como en G4.2.
- **Docs de integraciones y guia de campo (G5.1, 2026-11-06)**: nuevas fichas
  `docs/siem.md` (webhook generic/CEF, CSV para SIEM, Splunk HEC en vivo y bundle
  STIX 2.1 con su mapeo de severidad y limitaciones) y `docs/wardriving.md`
  (fuentes `wlan` y `pcap-live`, posicion por red, export GeoJSON/KML, argumentos
  `--max-scans`/`--no-web`/`--ttl` y protocolo de campo). `docs/integraciones.md`
  se reescribe como hub (enlace a siem/mcp/wardriving/captura-monitor/roadmap).
  `docs/mcp.md`, `docs/instalacion.md` y `docs/uso.md` se actualizan: subcomandos
  `wifi`, `diff`, `mcp` y `pcap-interfaces`, extras `[pcap-live]` y `[stix]`, y la
  tabla de API con `findings.csv`, `geojson`, `kml`, `diff`, `import/pcap` y los
  endpoints HEC. README gana las secciones **Integraciones (SIEM, MCP y TIP)** y
  **Modo de campo (wardriving)**. La mini-nota del panel **Nuevas redes wifi**
  (`src/m5wireless/web/templates/index.html`) ya no habla solo de `wlan`: cubre
  `wlan` y `pcap-live` y menciona el badge de posicion. Comprobacion: `grep -rn
  'Pendiente de redactar' docs/` vacio; webhook CEF capturado en un listener local
  127.0.0.1:8871 (2847 bytes, 5 lineas CEF) y webhook generic (3404 bytes);
  `export --fmt stix` valida un bundle STIX 2.1 de 29 objetos; geojson 6 features y
  kml 6 placemarks; `m5wireless wifi --json` devuelve 16 redes con lat/lon por red.
  Suite tras el cambio: 717 passed, 2 skipped; ruff y `mypy --strict` limpios.
- **Tests e2e de integraciones (G5.2, 2026-11-06)**: nuevo `tests/test_e2e_integrations.py`
  (17 tests) que encadena el flujo completo sin hardware ni red externa: fuente
  `pcap-live` mock -> sesion en SQLite -> subida de pcap por la UI
  (`/api/sessions/{id}/import/pcap`, 200 abierto y 409 cerrado) -> hallazgos ->
  export JSON idéntico por CLI, API y MCP -> cierre con webhook CEF a un listener
  HTTP local (lineas CEF == hallazgos, orden por severidad, `severity_label`)
  -> diff de dos sesiones por CLI y por `/api/sessions/diff` (red nueva,
  `wpa2 -> open`, clientes, sin desapariciones inventadas) -> servidor MCP por stdio
  sobre esa misma base de datos. Refuerzo unitario: `tests/test_findings_engine_edges.py`
  (9 tests: deduplicacion de borradores, fechas nulas/ingenuas, sesion anterior
  inexistente, evidencia previa ausente, `session_context` sin `root`, alcance no
  declarado) y `tests/test_report_pdf_edges.py` (5 tests con chromium stub: deteccion
  por PATH, `M5W_CHROMIUM_PATH` mal fijada, timeout, salida que no es PDF y
  `render_pdf_from_context`). Comprobacion: `pytest --cov=m5wireless --cov-report=term-missing -q`
  748 passed, 2 skipped en 71 s (re-contado el 2026-11-06); cobertura TOTAL 90% (antes 89%), `findings/` 98%
  (`engine.py` 100%, antes 89%), `report/` 99% (`pdf.py` 100%, antes 88%),
  `mcp/server.py` 81% (antes 51%); `ruff check src tests` All checks passed y
  `mypy --strict src/m5wireless` sin issues en 80 source files.
- **Tarjeta USB en modo promiscuo (G3.3, 2026-11-06)**: nueva fuente `pcap-live`
  (`src/m5wireless/source/pcap_live_source.py`) que captura 802.11 en vivo con Scapy
  (extra opcional `[pcap-live]`, npcap en Windows) y extrae solo **beacon** y
  **probe response** de la interfaz indicada. Las lineas emitidas
  (`[pcap-live] beacon bssid=... ssid="..." canal=... security=... wps=...`) las
  interpreta el parser `pcap_live` (`src/m5wireless/parser/pcap_live.py`), y los helpers
  publicos `frame_to_network()`, `strip_radiotap()`, `pcap_stream_header()` y
  `pcap_record()` de `parser/pcap.py` son los mismos que leen un pcap de fichero: la
  captura en vivo se acumula ademas en un pcap linktype 105 reevaluable por `PcapParser`
  (y se salva como artifact con `--artifacts-dir`). CLI: `run --source pcap-live
  --interface "Wi-Fi USB" [--pcap-batch 2] [--pcap-duration 60] [--pcap-max-frames 5000]`,
  subcomando `pcap-interfaces`, env `M5W_PCAP_INTERFACE`, y opcion `pcap-live` en el
  selector de fuente de `/evaluacion`. Sin Scapy/npcap/permisos: **exit 1** con mensaje
  instructivo y sin traceback; sin interfaz: exit 2. No se inyecta trafico (pasiva).
  Comprobacion: `tests/test_pcap_live_source.py` (10 tests con mock de Scapy: beacons
  parseables, SSID oculto, radiotap con RSSI, round-trip del pcap acumulado por
  `PcapParser`, colector + store, salida 1/2 de la CLI). Suite: 647 passed, 2 skipped;
  ruff y `mypy --strict` limpios. Hardware real en modo monitor NO probado aqui (no hay
  tarjeta USB monitor en esta maquina): la deteccion de interfaz se apoya en Scapy y en
  la linea de estado que informa de frames y redes.
- **Fuente `wlan` (antena WiFi del propio PC, 2026-11-04)**: `WlanSource` sondea
  `netsh wlan show networks mode=bssid` en un hilo con reintentos y backoff; parser
  `wlan_scan` (stateful, etiquetas en español e inglés) extrae SSID, BSSID, canal, banda,
  señal, autenticación y cifrado. CLI: `run --source wlan --wifi-interval 5
  --wifi-interface Wi-Fi` y subcomando `wifi [--json]`. La consola de la UI se habilita por
  `supports_commands()` de la fuente (el comando `scan` fuerza un escaneo) y se añade el cuadro
  "Nuevas redes wifi". Comprobación: `python -m m5wireless.cli wifi` sale 0 y lista la red
  visible; `tests/test_wlan_source.py` (8 tests).
- **Gates de calidad en CI**: cobertura de `findings/` y `report/` al 90 %; gate de
  accesibilidad y responsive (`scripts/a11y_gate.py`: axe-core sin violaciones
  `serious`/`critical` y 0 desbordamiento a 390 px en `/` y `/evaluacion`); e2e de
  evaluación que cierra el ciclo demo → PDF → verify → deliver.
- **Validación sobre captura real** (T-F5-04): `data/bruce_HS_E051630EB6EA_MiFibra-B6E8.pcap`
  (captura propia, fuera de git) ingesta con `PcapParser`, sesión cerrada, informe
  md/html/pdf, `verify` exit 0 con 5 artefactos hasheados y `deliver` ejecutado.

### Cómo se comprueba

```bash
.venv/Scripts/python.exe -m pytest -q                     # 489 passed, 2 skipped
.venv/Scripts/python.exe -m ruff check src tests          # exit 0
.venv/Scripts/python.exe -m ruff format --check src tests # exit 0
.venv/Scripts/python.exe -m mypy --strict src/m5wireless  # exit 0
```

Comprobado en disco el 2026-10-31.

### Pendientes con razón concreta

- **PyPI**: sigue en 3.4.0. El job `pypi` de `.github/workflows/release.yml` falla con
  `invalid-publisher` (publisher OIDC no registrado). No se publica hasta confirmar el
  nombre del paquete y registrar el publisher.
- **Docker**: pendiente. No hay motor Docker en esta máquina (`docker` no está en el PATH
  y no existe `C:\Program Files\Docker`, comprobado el 2026-10-31). La imagen no puede
  construirse ni levantarse aquí.

## 3.5.0 - 2026-10-24

Consola de evaluación (`/evaluación`) con sesiones, hallazgos, triaje, informe
Markdown/HTML/PDF autocontenido, evidencia con hashes, export CSV y webhooks
(Discord/generic). Release publicada en GitHub (`v3.5.0`, con wheel y sdist); no publicada
en PyPI.

## 3.4.0 - 2026-09-30

Importador de capturas desde la interfaz web. Última versión publicada en PyPI.

## 3.3.0 y anteriores

Modelos, parsers, stores, fuentes, colector, interfaz web en vivo (SSE), export
CSV/JSON, CLI unificada y Docker. Detalle por fases en `SEGUIMIENTO.md`.
