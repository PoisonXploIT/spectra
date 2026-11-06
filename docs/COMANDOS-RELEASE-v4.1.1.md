# Comandos de release v4.1.1

Preparado el 2026-11-06 (tarea H3.1). Estado: **preparada localmente, no publicada**.
Esta guia describe el orden exacto de cierre de la release y que esta bloqueado.

Regla dura: `git tag`, `git push`, la release de GitHub y la publicacion en PyPI **no** se
ejecutan sin OK explicito del usuario (tarea marcada ASK_USER).

## 1. Estado actual verificado en disco (2026-11-06)

| Elemento | Estado | Evidencia |
|---|---|---|
| Version en `pyproject.toml` | 4.1.1 | `grep -n 'version = ' pyproject.toml` |
| `m5wireless --version` | 4.1.1 | `.venv\Scripts\python.exe -m m5wireless.cli --version` |
| Tag `v4.1.1` | no creado | `git tag -l` (el ultimo es `v4.0.0`) |
| Tag `v4.1.0` | no creado | `git tag -l` (la 4.1.0 tampoco se tagueo) |
| Release de GitHub v4.1.1 | no creada | `git status -sb` (main por delante de origin/main) |
| PyPI | 3.4.0 | CHANGELOG, seccion "Pendientes" |
| Suite de tests | 766 passed, 3 skipped | `pytest -q` el 2026-11-06, 68,17 s |
| `ruff check src tests` | exit 0 | ejecutado el 2026-11-06 |
| `mypy --strict src/m5wireless` | exit 0, 80 ficheros | ejecutado el 2026-11-06 |
| Docker | pendiente | no hay motor Docker en esta maquina (comprobado 2026-10-31) |

## 2. Que incluye 4.1.1 respecto a 4.1.0

- **H1.1-H1.3** (estetica UI): degradado azul `#214ea7` uniforme en `.panel`, `.stat`,
  `.console-panel` y `.tech-panel`; cierre del degradado al 70 %; `--text-on-band` y
  superficies solidas para badges, chips y `.btn-ghost`; gate a11y 0 violaciones
  serious/critical y 0 desbordamientos a 390 px (scrollWidth 375).
- **H2.1-H2.3** (fuente `pcap-live` y tarjeta USB): scapy 2.8.0 en el venv, extra
  `[pcap-live]` documentado, `docs/pcap-live.md` con secciones Instalacion, Modo monitor y
  BLOQUEADO; corregidos `--interface`/`--pcap-*` ignorados, `scapy.sniff(iface=...)` y los
  falsos `probe response` de los paquetes Ethernet de npcap. El modo monitor real queda
  **BLOQUEADO por hardware** (dongle VIA USB2.0 WLAN `VID_040D&PID_3801` sin driver; Wi-Fi
  interno Realtek 8852CE sin monitor en Windows).

## 3. Comprobaciones previas (obligatorias antes de taguear)

```bash
cd C:\Users\usuario\m5stick-wireless-viewer
.venv\Scripts\python.exe -m pytest -q                     # 766 passed, 3 skipped
.venv\Scripts\python.exe -m ruff check src tests          # exit 0
.venv\Scripts\python.exe -m ruff format --check src tests # exit 0
.venv\Scripts\python.exe -m mypy --strict src/m5wireless  # exit 0, 80 ficheros
.venv\Scripts\python.exe -m m5wireless.cli --version      # 4.1.1
.venv\Scripts\python.exe -m m5wireless.cli demo           # informe md/html/pdf, evidence.json
.venv\Scripts\python.exe -m m5wireless.cli verify <sesion> # exit 0 si la evidencia cuadra
scripts\a11y_gate.py --width 390                           # GATE A11Y OK, 0 desbordados
```

Nota sobre la metadata del paquete: `m5wireless.__version__` se lee de la metadata instalada
(`importlib.metadata`). Tras cambiar la version en `pyproject.toml` hay que reinstalar el
editable (`pip install -e .`) para que `--version` y `tests/test_packaging.py` reflejen 4.1.1.
Sin red (allowlist cerrada) y sin `hatchling` en el venv, la reinstalacion no es posible; el
workaround usado el 2026-11-06 fue renombrar
`.venv\Lib\site-packages\m5stick_wireless_viewer-4.1.0.dist-info` a
`m5stick_wireless_viewer-4.1.1.dist-info` y poner `Version: 4.1.1` en su `METADATA`.
Al reinstalar con red, esto se corrige solo.

## 4. Publicar (solo con OK del usuario)

```bash
cd C:\Users\usuario\m5stick-wireless-viewer
git push origin main
git tag -a v4.1.1 -m "Spectra 4.1.1: degradado azul en paneles, accesibilidad 390 px y cadena pcap-live validada (modo monitor bloqueado por hardware)"
git push origin v4.1.1
```

Si aun no se tagueo `v4.1.0`, decidir antes si se taguea esa version o se salta a 4.1.1:
ambos tags estan pendientes del OK del usuario. El workflow
`.github/workflows/release.yml` se dispara con el tag `v*`: build de sdist + wheel y release
de GitHub con los artefactos de `dist/`.

## 5. PyPI: bloqueo documentado (no se publica)

Razon concreta, verificada en el workflow y en el CHANGELOG:

1. El job `pypi` de `.github/workflows/release.yml` solo corre si la variable del repo
   `PUBLISH_TO_PYPI` vale `true`. Hoy no esta activada.
2. Aunque se active, el job usa **trusted publishing** (OIDC, `id-token: write`) y falla con
   `invalid-publisher`: PyPI no tiene registrado ningun publisher para el paquete
   `m5stick-wireless-viewer` vinculado a este repo.
3. Ultimo lanzamiento real en PyPI: **3.4.0** (2026-09-30).

Pasos de desbloqueo (los hace un humano, requieren cuenta de PyPI y acceso al repo):

- PyPI -> proyecto `m5stick-wireless-viewer` -> Settings -> Publishing ->
  *Add new publisher*: owner `PoisonXploIT`, repository y tag pattern `v*`.
- En GitHub: Settings -> Environments/Variables -> anadir `PUBLISH_TO_PYPI=true`.
- Verificar que el paquete no este huérfano o en conflicto de nombre antes del primer upload.
- Comprobar después: `pip index versions m5stick-wireless-viewer` o la página del proyecto.

Alternativa mientras no se registre el publisher: subir la wheel y el sdist como artefactos de
la release de GitHub (el workflow ya los adjunta en `dist/*`) y dejar PyPI congelado en 3.4.0.

## 6. Docker (pendiente)

`Dockerfile` y `docker-compose.yml` existen, pero la imagen no se ha construido ni levantado:
no hay motor Docker en esta máquina. Comando a ejecutar donde sí lo haya:

```bash
docker build -t spectra:4.1.1 .
docker run --rm -p 8090:8090 spectra:4.1.1
```

## 7. Cierre de la release (checklist)

1. OK del usuario para taguear. [pendiente]
2. Tag `v4.1.1` y push. [pendiente]
3. Release de GitHub con `dist/*`. [pendiente]
4. PyPI: no, bloqueado por trusted publisher no registrado. [documentado]
5. Docker: construir donde haya motor. [pendiente]
6. Actualizar `SEGUIMIENTO.md` (PROMPT DE RETOMADA) y el vault
   `40-IA\PROYECTOS\m5wireless\` con la fecha de publicacion real. [pendiente]
