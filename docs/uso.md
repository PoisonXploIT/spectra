# Uso

> Spectra convierte una captura WiFi en un informe defendible con hallazgos,
> evidencia y cadena de custodia.

Index. Pendiente de redactar en los pasos 4-7; aqui se fija la estructura para
que la UI y la CLI documenten lo mismo. La marca visible es **Spectra**; el
comando `m5wireless`, el modulo y el schema `m5wireless/evidence/1` son
identificadores tecnicos (T-F2-03).

1. Conectar el dispositivo (Marauder / Evil-M5Project / Bruce) o importar un log.
2. Crear una sesion: nombre, cliente, operador, lugar y alcance legal.
3. Dejar que la sesion acumule observaciones (sesion viva implicita si no se crea).
4. Cerrar la sesion: se evaluan las reglas y se genera el informe.
5. Triaje de hallazgos: aceptar, marcar falso positivo o corregido.
6. Descargar el informe (Markdown o HTML) y la evidencia (JSON + hashes).

## Consola de evaluacion (`/evaluacion`)

Abre `http://127.0.0.1:8000/evaluacion` tras `m5wireless run`. La pagina tiene
cuatro bloques: **Sesion**, **Contadores**, **Hallazgos** e **Informe**.

Flujo de triaje (menos de 5 minutos en una sesion de laboratorio):

1. Rellenar nombre, cliente, operador, lugar, alcance y dispositivo; pulsar
   **Crear sesion**. Los cuatro metadatos (operador, lugar, alcance, dispositivo) son de
   defendibilidad: si se dejan vacios, el informe los escribe como "no declarado" y avisa
   de que restan solidez a la evaluacion.
2. Ver observaciones en `/` (Redes) o importar un pcap con **Importar**.
3. Pulsar **Cerrar y evaluar**: se ejecutan las 10 reglas del catalogo, se
   escriben `report.md`, `report.html` y `evidence.json`.
4. En **Hallazgos**, filtrar por severidad o estado y marcar cada hallazgo como
   `abierto`, `aceptado`, `falso positivo` o `corregido`. El triaje sobrevive a
   reevaluaciones posteriores de la misma sesion.
5. En **Informe**, pulsar **Generar informe** y descargar Markdown o HTML. La
   linea de integridad confirma que los hashes de `hashes.json` (artefactos
   crudos y los propios informes) coinciden.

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
m5wireless demo --serve
```

`deliver` copia la carpeta de la sesion a `<dest>/<cliente>/<fecha>/` solo si la
sesion esta **cerrada** y la evidencia verifica; no sobrescribe sin `--force`.
La raiz puede fijarse con `M5W_DELIVER_DIR`.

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

Un ejemplo real generado por la demo esta en
[ejemplo-informe/](ejemplo-informe/).

Las integraciones externas (webhooks, CSV para Splunk, demo Docker) estan en
[docs/integraciones.md](integraciones.md).

La CLI escribe en `data/sessions/<id>/` y devuelve `0` si la integridad de la
evidencia se verifica, `1` si hay problemas (hashes que no coinciden, ficheros
faltantes o artefactos sin registrar).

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

Todas las rutas `/api/*` exigen la cookie de sesion `m5w_ui` (se siembra al
visitar `/` o `/evaluacion`) o la cabecera `X-M5W-Token`.
