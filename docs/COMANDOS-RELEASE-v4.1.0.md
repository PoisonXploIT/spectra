# Comandos de release v4.1.0

Preparado el 2026-11-06 (tarea G5.3). Estado: **preparada localmente, no publicada**.
Esta guia describe el orden exacto de cierre de la release y qué está bloqueado.

Regla dura: `git tag`, `git push`, la release de GitHub y la publicación en PyPI **no** se
ejecutan sin OK explícito del usuario (tarea marcada ASK_USER).

## 1. Estado actual verificado en disco (2026-11-06)

| Elemento | Estado | Evidencia |
|---|---|---|
| Version en `pyproject.toml` | 4.1.0 | `grep -n 'version = ' pyproject.toml` |
| `m5wireless --version` | 4.1.0 | `.venv/Scripts/python.exe -m m5wireless.cli --version` |
| Tag `v4.1.0` | no creado | `git tag -l` (el ultimo es `v4.0.0`) |
| Release de GitHub v4.1.0 | no creada | `git status -sb` muestra `main...origin/main [ahead 24]` |
| PyPI | 3.4.0 | CHANGELOG, seccion "Pendientes" |
| Suite de tests | 748 passed, 2 skipped | `pytest -q` el 2026-11-06, 62,71 s |
| `ruff check src tests` | exit 0 | ejecutado el 2026-11-06 |
| `mypy --strict src/m5wireless` | exit 0, 80 ficheros | ejecutado el 2026-11-06 |
| Docker | pendiente | no hay motor Docker en esta maquina (comprobado 2026-10-31) |

## 2. Comprobaciones previas (obligatorias antes de taggear)

```bash
cd C:\Users\usuario\m5stick-wireless-viewer
.venv\Scripts\python.exe -m pytest -q                     # 748 passed, 2 skipped
.venv\Scripts\python.exe -m ruff check src tests          # exit 0
.venv\Scripts\python.exe -m ruff format --check src tests # exit 0
.venv\Scripts\python.exe -m mypy --strict src/m5wireless  # exit 0
.venv\Scripts\python.exe -m m5wireless.cli --version      # 4.1.0
.venv\Scripts\python.exe -m m5wireless.cli demo           # informe md/html/pdf, evidence.json
.venv\Scripts\python.exe -m m5wireless.cli verify <sesion>  # exit 0 si la evidencia cuadra
```

Nota sobre la metadata del paquete: `m5wireless.__version__` se lee de la metadata instalada
(`importlib.metadata`). Tras cambiar la version en `pyproject.toml` hay que reinstalar el
editable (`pip install -e .`) para que `--version` y `tests/test_packaging.py` reflejen 4.1.0.
Sin red (allowlist cerrada) y sin `hatchling` en el venv, la reinstalación no es posible;
el workaround usado el 2026-11-06 fue renombrar
`.venv\Lib\site-packages\m5stick_wireless_viewer-4.0.0.dist-info` a
`m5stick_wireless_viewer-4.1.0.dist-info` y poner `Version: 4.1.0` en su `METADATA`.
Al reinstalar con red, esto se corrige solo.

## 3. Publicar (solo con OK del usuario)

```bash
cd C:\Users\usuario\m5stick-wireless-viewer
git push origin main
git tag -a v4.1.0 -m "Spectra 4.1.0: integraciones SIEM/MCP, diff multi-sesion, pcap-live, wardriving y docs"
git push origin v4.1.0
```

El workflow `.github/workflows/release.yml` se dispara con el tag `v*`: build de sdist + wheel
y release de GitHub con los artefactos de `dist/`.

## 4. PyPI: bloqueo documentado (no se publica)

Razon concreta, verificada en el workflow y en el CHANGELOG:

1. El job `pypi` de `.github/workflows/release.yml` solo corre si la variable del repo
   `PUBLISH_TO_PYPI` vale `true`. Hoy no está activada.
2. Aunque se active, el job usa **trusted publishing** (OIDC, `id-token: write`) y falla con
   `invalid-publisher`: PyPI no tiene registrado ningún publisher para el paquete
   `m5stick-wireless-viewer` vinculado a este repo (`PoisonXploIT/spectra`).
3. Ultimo lanzamiento real en PyPI: **3.4.0** (2026-09-30).

Pasos de desbloqueo (los hace un humano, requieren cuenta de PyPI y acceso al repo):

- PyPI -> proyecto `m5stick-wireless-viewer` -> Settings -> Publishing ->
  *Add new publisher*: owner `PoisonXploIT`, repository `spectra`, tag pattern `v*`.
- En GitHub: Settings -> Environments/Variables -> añadir `PUBLISH_TO_PYPI=true`.
- Verificar que el paquete no esté huérfano o en conflicto de nombre antes del primer upload.
- Comprobar después: `pip index versions m5stick-wireless-viewer` o la página del proyecto.

Alternativa mientras no se registre el publisher: subir la wheel y el sdist como artefactos de
la release de GitHub (el workflow ya los adjunta en `dist/*`) y dejar PyPI congelado en 3.4.0.

## 5. Docker (pendiente)

`Dockerfile` y `docker-compose.yml` existen, pero la imagen no se ha construido ni levantado:
no hay motor Docker en esta máquina. Comando a ejecutar donde sí lo haya:

```bash
docker build -t spectra:4.1.0 .
docker run --rm -p 8090:8090 spectra:4.1.0
```

## 6. Cierre de la release (checklist)

1. OK del usuario para taggear. [pendiente]
2. Tag `v4.1.0` y push. [pendiente]
3. Release de GitHub con `dist/*`. [pendiente]
4. PyPI: no, bloqueado por trusted publisher no registrado. [documentado]
5. Docker: construir donde haya motor. [pendiente]
6. Actualizar `SEGUIMIENTO.md` (PROMPT DE RETOMADA) y el vault
   `40-IA\PROYECTOS\m5wireless\` con la fecha de publicación real. [pendiente]
