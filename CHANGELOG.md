# Changelog

Formato por versiones: cada entrada describe lo que cambia y cómo se comprueba.
El seguimiento detallado por fases está en `SEGUIMIENTO.md`.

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
