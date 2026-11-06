# Servidor MCP de Spectra (G1.4)

Un servidor MCP (Model Context Protocol) local que expone el store de sesiones y
hallazgos a cualquier cliente MCP. Se habla por **stdio** (stdin/stdout, un
mensaje JSON-RPC 2.0 por linea), sin red, sin puertos y **sin autenticacion**:
es un proceso local que comparte la misma base de datos que la CLI y la API.

Si el SDK oficial `mcp` esta instalado, el servidor usa `FastMCP`. Si no
(es el caso de este venv), se usa la implementacion JSON-RPC manual de
`src/m5wireless/mcp/server.py`, que responde los mismos metodos. El resultado
para el cliente es idéntico.

## Arranque

```bash
# desde el repo, con el venv
.venv/Scripts/python.exe -m m5wireless.cli mcp --db data/demo.db --root data/sessions
# o, si el paquete esta instalado:
m5wireless mcp --db data/demo.db --root data/sessions
```

Opciones:

| Opción | Valor por defecto | Qué hace |
|---|---|---|
| `--db` | `M5W_DB_PATH` o `m5wireless.db` | SQLite del store; `:memory:` usa el store de memoria |
| `--root` | `data/sessions` | Carpeta donde viven los informes y la evidencia |
| `--manual` | off | Fuerza la implementacion JSON-RPC manual aunque el SDK `mcp` esté instalado |

El proceso se queda esperando mensajes en stdin y termina al cerrar stdin.

## Herramientas

| Herramienta | Argumentos | Devuelve |
|---|---|---|
| `spectra_sessions` | `estado` (`abierta`/`cerrada`), `cliente`, `limit` (20) | `total`, `limit` y la lista de sesiones (id, nombre, cliente, operador, lugar, alcance, dispositivo, fuente, inicio, fin, estado, artefactos) |
| `spectra_findings` | `session_id`, `severidad` (`critica`/`alta`/`media`/`baja`/`info`), `estado` (`abierto`/`aceptado`/`falso_positivo`/`corregido`), `limit` (50) | `total`, `por_severidad` y los hallazgos ordenados por severidad |
| `spectra_report` | `session_id` (obligatorio), `generate` (false) | Ruta absoluta de `report.md`, `report.html` y `report.pdf`, la carpeta de la sesion y qué formatos faltan; con `generate: true` escribe md y html si no existen |
| `spectra_close_session` | `session_id` (obligatorio) | Evalua las reglas, cierra la sesion, escribe el informe y devuelve la sesion cerrada con el numero de hallazgos |

Errores de herramienta: se devuelven como `{"isError": true, "content": [...]}`
(siguen siendo una respuesta válida de `tools/call`), no como un error JSON-RPC.

Prompt disponible: `spectra_triage` (argumento `session_id`), que da la consigna
de triaje de los hallazgos de una sesion.

## Protocolo soportado

- `initialize` → `protocolVersion` `2025-06-30`, `capabilities` (`tools`, `prompts`), `serverInfo` (`spectra-mcp`, version de la app).
- `notifications/initialized` → sin respuesta (es una notificacion).
- `ping` → resultado vacio.
- `tools/list`, `tools/call`.
- `prompts/list`, `prompts/get`.
- Metodos no soportados (p. ej. `resources/list`) → error `-32601`.

## Ejemplo de sesion con un cliente real

Configuracion de un cliente MCP (Claude Desktop, Cursor, piloop, etc.):

```json
{
  "mcpServers": {
    "spectra": {
      "command": "C:\\Users\\usuario\\m5stick-wireless-viewer\\.venv\\Scripts\\python.exe",
      "args": ["-m", "m5wireless.cli", "mcp", "--db", "C:\\Users\\usuario\\m5stick-wireless-viewer\\data\\demo.db", "--root", "C:\\Users\\usuario\\m5stick-wireless-viewer\\data\\sessions"]
    }
  }
}
```

Prueba cruda desde un terminal (el servidor responde linea a linea):

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n' \
  | .venv/Scripts/python.exe -m m5wireless.cli mcp --db data/demo.db
```

## Limitaciones y decisiones

- Sin autenticacion ni transport HTTP: el servidor solo escucha en stdio.
- No hay recursos (`resources/list`) ni sampling: solo tools y un prompt.
- Las rutas del informe son absolutas y dependen de `--root`; el PDF solo se
  anuncia si ya existe (generarlo exige chromium, igual que la CLI).
- `spectra_close_session` es una escritura real: evalua reglas, cierra la sesion
  y escribe informes. Un cliente MCP la usa para cerrar una sesion viva, no para
  inspeccionar.

## Tests

`tests/test_mcp.py` cubre tres capas:

1. Logica de `SpectraTools` contra `MemoryStore` (filtros, severidades, rutas, cierre).
2. `handle_message` / `run_stdio` en proceso, con stdin y stdout simulados.
3. Cliente stdio real: lanza `python -m m5wireless.mcp.server` (o
   `python -m m5wireless.cli mcp`) en un subprocess del venv, le manda
   `initialize`, `tools/list`, `tools/call` y `prompts/get`, y comprueba que
   `spectra_sessions` devuelve una lista no vacia tras la demo y que
   `spectra_report` apunta a un `report.md` existente.
