# Instalacion

> Spectra convierte una captura WiFi en un informe defendible con hallazgos, evidencia y cadena de custodia.

Index de la documentacion de usuario. La marca visible es **Spectra** (T-F2-03);
`m5stick-wireless-viewer` es el nombre del paquete de PyPI y `m5wireless` el
modulo y el comando de consola: son identificadores tecnicos, no la marca.

Requisitos: Python 3.11 o 3.12. Serial: `pyserial` (opcional, solo para
`--source serial` y para el GPS NMEA con `--gps-port`). Captura en vivo con una
tarjeta USB en modo promiscuo: extra `pcap-live` (`scapy`) y, en Windows, npcap y
permisos de administrador (en Linux basta libpcap). Escaneo de la antena del PC
(`--source wlan`): netsh en Windows; `iw` o `nmcli` en Linux
([linux.md](linux.md)). Validar el bundle STIX: extra `stix` (`stix2`). El PDF
necesita chromium o Chrome instalados en la maquina (ruta fijable con
`M5W_CHROMIUM_PATH`); sin navegador, el informe sigue saliendo en
Markdown y HTML.

Para el **gate de accesibilidad y responsive** (`python scripts/a11y_gate.py`,
explicado en [uso.md](uso.md#gate-de-accesibilidad-y-responsive-axe--390-px)) hacen
falta ademas Node 18+, `axe-core` (`npm install --no-save axe-core`) y un
Chrome/Chromium. Son requisitos de desarrollo: no los necesita el producto instalado.

## Vias de instalacion

1. **Desde el repo (recomendado ahora mismo):**
   ```bash
   git clone https://github.com/PoisonXploIT/m5wireless.git
   cd m5wireless
   pip install .                 # core + CLI
   pip install ".[serial,web,splunk]"   # completo
   pip install ".[pcap-live]"    # solo si vas a capturar con una USB en modo monitor
   ```
2. **PyPI:** `pip install m5stick-wireless-viewer`.
   **Ojo:** en PyPI la ultima version publicada es **3.4.0**. La 3.5.0 (consola de
   evaluacion, sesiones, hallazgos, informes, webhooks, CSV) esta en GitHub y en
   la release `v3.5.0`, pero no se ha podido subir a PyPI porque el publisher OIDC
   del repo no esta registrado en PyPI (`invalid-publisher`). El repo va ya en **4.0.0**
   (bump de T-F5-05, 2026-10-31) y su tag/release siguen pendientes del OK del usuario.
   Si instalas desde PyPI hoy, **no** tienes la consola de evaluacion.
3. **Docker:** `docker compose up` (demo con sesion cerrada).
   **Pendiente de verificacion** (2026-10-31): los ficheros `Dockerfile` y
   `docker-compose.yml` existen y la demo local (`m5wireless demo`) si funciona, pero
   nadie ha ejecutado el contenedor. Razon concreta: no hay motor Docker en la maquina
   de desarrollo (`docker` no esta en el PATH y no existe `C:\Program Files\Docker`).
   Considera la imagen como "sin probar" hasta que se levante en una maquina con Docker.

## Primeros 5 minutos: demo, verify, deliver

Una vez instalado, el flujo de punta a punta no necesita hardware ni interfaz
(verificado el 2026-10-31 con `m5wireless 3.5.0`; los tres comandos terminan con
`exit 0`):

```bash
m5wireless demo                       # fixture sintetico -> sesion cerrada -> informe
m5wireless verify data/sessions/20261031-demo-de-evaluacion
m5wireless deliver --session 20261031-demo-de-evaluacion --dest deliverables
```

- `demo` escribe `report.md`, `report.html`, `report.pdf`, `evidence.json`,
  `findings.csv`, `hashes.json` y `artifacts/` en `data/sessions/<id>/`.
- `verify` comprueba los SHA-256 de los artefactos y la coherencia con
  `evidence.json`; devuelve `1` si algo no cuadra.
- `deliver` copia el entregable a `<dest>/<cliente>/<fecha>/` solo si la sesion
  esta cerrada y la evidencia verifica.

Para ver la consola de evaluacion con la demo en marcha:

```bash
pip install ".[web]"
m5wireless demo --serve               # http://127.0.0.1:8000/evaluacion
```

El flujo completo, con precondiciones, salida esperada y codigos de salida, esta en
[uso.md](uso.md#flujo-de-punta-a-punta-sin-ui-demo--verify--deliver).

## Ficheros que se crean

Cada sesion deja en `data/sessions/<id>/`: `session.json`, `findings.json`,
`findings.csv`, `report.md`, `report.html`, `report.pdf`, `evidence.json`,
`hashes.json` y `artifacts/`. La base de datos es una SQLite (por defecto
`m5wireless.db`, o `M5W_DB_PATH`).

## Documentacion

- [uso.md](uso.md): flujo de 7 pasos, consola de evaluacion, CLI, API.
- [reglas.md](reglas.md): catalogo de las 10 reglas de hallazgos.
- [integraciones.md](integraciones.md): hub de integraciones (webhooks, CSV para
  Splunk, demo Docker) y enlace a las fichas especificas.
- [siem.md](siem.md): webhooks generic/CEF, CSV para SIEM, Splunk HEC en vivo y
  bundle STIX 2.1 para MISP u OpenCTI.
- [mcp.md](mcp.md): servidor MCP local por stdio (sesiones, hallazgos, informe,
  cierre).
- [wardriving.md](wardriving.md): captura en movimiento con posicion, fuentes
  `wlan` y `pcap-live`, export GeoJSON/KML y protocolo de campo.
- [pcap-live.md](pcap-live.md#instalacion): instalacion de scapy y npcap, como listar
  interfaces y limitaciones de la fuente `pcap-live`.
- [roadmap-hardware.md](roadmap-hardware.md): estado de adapters de hardware y la
  regla de gating (no se escribe codigo sin fixture real).
- [legacy/](legacy/): documentacion del visor antiguo, conservada y avisada.
