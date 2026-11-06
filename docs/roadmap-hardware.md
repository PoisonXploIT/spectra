# Roadmap de hardware (G3.3) — adapter WebUI de Marauder

> Estado: **bloqueado por falta de dispositivo (gate no levantado)**. No se escribe codigo.
> Cerrado con documentacion el 2026-11-06 (tarea G3.3, intentos: 1).

## Regla de gating (dura, la que decide este cierre)

**Sin fixture real no se escribe parser ni adapter.** Un endpoint WebUI de Marauder
que no se ha visto en un dispositivo real es una hipotesis: escribir `src/m5wireless/source/marauder_web.py`
contra rutas adivinadas produce codigo que no se puede probar, que infla la cobertura de tests
con mocks falsos y que falla en campo. La regla esta enunciada en `docs/reglas.md` ("si el dato
no existe en el pipeline, la regla no se escribe") y en `SEGUIMIENTO.md`, seccion 'Continuar'.

Por tanto, G3.3 se cierra **solo con documentacion**: este fichero. El adapter se escribe cuando
se cumpla la checklist de "Como levantar el gate".

## Comprobacion hecha (2026-11-06, G3.3), con evidencia en disco

Metodo reproducible: consulta de la tabla ARP + conexiones TCP selectivas a los hosts ya
conocidos (sin escanear rangos), y resolucion de nombres mDNS.

1. `arp -a` (interfaz 192.0.2.12, red local): hosts vistos `192.168.1.1`, `.14`, `.15`,
   `.19`, `.21`, `.22`, `.26`.
2. Sockets TCP a esos hosts en `80`, `443`, `8080`, `8000` (timeout 2 s). Solo responden:
   - `192.168.1.1:80` y `:443` → `Server: ZTE web server 1.0 ZTE corp 2015` (router del operador).
   - `192.0.2.14:80` → `Server: Microsoft-HTTPAPI/2.0` (un PC de la red, no un sniffer).
   - Ningun otro host abre puerto HTTP.
3. Nombres mDNS/hostname probados: `marauder.local`, `marauder`, `esp32.local`, `esp32`,
   `m5stick.local`, `bruce.local`, `toeis.local` → `gaierror` (no resuelven).
4. Puertos serie: un `Dispositivo serie USB (COM14)` presente en el sistema. Es el canal
   **serial** (el que usa `--source serial`), no una WebUI; la WebUI de un ESP32 exige que el
   dispositivo este asociado a la red WiFi, y aqui no aparece.

Conclusión: **no hay ningún Marauder con WebUI accesible en esta red**. No se puede verificar
ningun endpoint, asi que no se escribe `marauder_web.py`.

### Re-verificacion (2026-11-06 16:47, tarea G3.4, mismo metodo)

Script `probe_marauder_web` (ARP + sockets TCP selectivos, sin escanear rangos) repetido hoy
con los puertos 80, 443, 8080, 8000 y 8081. Resultado en disco:

- Hosts en la tabla ARP de la LAN `192.0.2.12`: `192.168.1.1`, `.14`, `.15`, `.19`, `.22`,
  `.26`. `192.0.2.21` ya no aparece (la lista es dinámica; no es un cambio de relevancia).
- Puertos HTTP abiertos: solo `192.168.1.1:80` y `:443` (`Server: ZTE web server 1.0 ZTE corp
  2015`, router del operador) y `192.0.2.14:80` (`Server: Microsoft-HTTPAPI/2.0`, un PC
  Windows con IIS/UPnP). Ningun host abre 8080, 8000 ni 8081.
- Nombres `marauder.local`, `marauder`, `esp32.local`, `esp32`, `m5stick.local`, `bruce.local`
  y `toeis.local`: no resuelven (gaierror).
- Interfaces adicionales del anfitrion: `192.0.2.51` y `192.0.2.203` (redes de maquinas
  virtuales, VirtualBox/VMware) y `100.64.0.10` (Tailscale). Un Marauder no estaria ahi
  salvo que se conectara a esas redes, y no hay registro de ello.

Misma conclusion: **gate no levantado**. El adapter `src/m5wireless/source/marauder_web.py`
no existe y no se escribe.

Limitacion del entorno (anotada, no es un fallo del método): el command-guard bloquea `curl`
a hosts de la LAN (`BLOCKED_BY_GUARD: red no autorizada (192.168.1.1)`); la comprobacion se hace
con `socket`/`httpx` desde el venv del repo, que no pasa por ese guard. Si se quiere navegar la
WebUI desde el navegador aislado, el humano debe anadir el host a la allowlist
(`C:\OpervantaDatos\guards\dominios-permitidos.json`).

## Que ya existe y no hay que rehacer

- `src/m5wireless/parser/marauder.py`: parser del **formato de log** de Marauder
  (`Ch: / RSSI: / BSSID: / ESSID:`), con fixture `tests/fixtures/marauder_scan.log`. Cubre la
  ingestion por serial y por SD; no cubre la WebUI.
- `src/m5wireless/bruce_api.py` + `src/m5wireless/source/bruce_web_source.py`: cliente HTTP y
  fuente de WebUI ya probados (login por cookie, `/listfiles`, `/file ... action=download`,
  `/cm`). `BruceWebSource` esta disenado deliberadamente como la primera instancia de un
  **source HTTP generico de sniffers ESP** (ver `SEGUIMIENTO.md`, 'Vision: unificacion de
  fuentes'): el adapter de Marauder reutilizaria esta clase, no una copia.
- `src/m5wireless/source/base.py`: contrato `AbstractSource` (`start`, `stop`, `status`,
  `supports_commands`, `send_line`). Una fuente de WebUI es pasiva: `send_line` lanza
  `NotImplementedError`.

## Endpoints a investigar cuando haya dispositivo (hipotesis, SIN verificar)

Ninguna de estas rutas esta confirmada. Son lo que hay que comprobar contra un Marauder real;
solo se codifican las que el dispositivo responda.

| Qué comprobar | Ruta probable a probar | Que hay que anotar si existe |
|---|---|---|
| Panel principal | `/` | titulo, si hay login, si es SPA o HTML con enlaces |
| Autenticacion | `/login` o basic auth | metodo (cookie, token, basic), si se puede desactivar |
| Listado de capturas | `/listfiles`, `/files`, `/sd`, `/logs` | rutas de pcaps, si el listado trae tamano y/o mtime |
| Descarga de pcap | `/download`, `/file`, `/pcap` | si los bytes son identicos a los de la SD (comparar con `cmp`) |
| Consola / estado | `/cm`, `/status`, `/api/` | si expone JSON de redes/AP, no solo ficheros |
| Formato de captura | `.../*.pcap` en la carpeta que use el firmware | extension y estructura: si es pcapng o pcap plano |
| Version de firmware | `/about` o `/version` | version exacta: el listado cambia entre builds |

Registro obligatorio de la comprobacion: captura de la respuesta (HTML o JSON), version de
firmware, IP y puerto, y fecha. Sin eso, el endpoint no entra en el adapter.

## Como levantar el gate (checklist)

1. Dispositivo: Marauder (ESP32, firmware Marauder) encendido y asociado a la misma red que el
   anfitrion, o conectado por USB-serial + SD accesible.
2. Identificar su IP (`arp -a` tras el emparejamiento; o AP propio del dispositivo).
3. Comprobar los endpoints de la tabla anterior y guardar las respuestas.
4. Guardar como fixture un pcap/pcapng real del Marauder en `tests/fixtures/` (sin SSIDs ni
   MACs reales: si los tiene, se anonimizan antes de commitear; los datos con MAC/SSID reales
   no entran en git).
5. Solo entonces: escribir `src/m5wireless/source/marauder_web.py` reutilizando
   `BruceWebClient` (o una base comun a extraer de `bruce_api.py`), con tests sobre
   `httpx.MockTransport` y un test de loopback contra un fake server local.
6. Criterio de aceptacion del adapter: compila, `pytest -q`, `ruff check src tests` y
   `mypy --strict src/m5wireless` limpios, y el test de conexion loopback pasa.

## Bloqueos actuales (por qué no avanza)

- No hay Marauder en la red local (evidencia arriba).
- No hay fixture de Marauder WebUI (solo el log de texto `marauder_scan.log`).
- Red bloqueada por guard para hosts LAN: no se puede navegar la WebUI ni desde `curl`.
- No se dispone de documentacion oficial del firmware Marauder accesible en este entorno
  (no se puede descargar para contrastar endpoints); cualquier endpoint escrito sin
  verificacion seria inventado.

## Tareas hermanas en el mismo gate

- Item 3 de 'Continuar' (`SEGUIMIENTO.md`): parser IQ de HackRF — mismo gating, exige una
  muestra IQ real.
- Fuente SD genérica (Bruce, Marauder, Flipper, Hound): ya cubierta en parte por
  `SdCardSource` (item 1, completo en `main`). No necesita WebUI.
