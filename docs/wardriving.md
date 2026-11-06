# Wardriving: captura en movimiento con posicion GPS

> Spectra convierte una captura WiFi en un informe defendible. El wardriving es la
> modalidad de campo: recorrer una zona recogiendo redes de forma pasiva y dejar
> cada red con su coordenada, para exportar la auditoria como GeoJSON o KML.

Verificado el 2026-11-06 con `m5wireless 4.0.0` (Python 3.12) sobre la antena WiFi
de este PC: una pasada devuelve 16 redes con lat/lon por red. No se publican aqui
los SSID ni los BSSID reales: los datos de campo con identificadores verdaderos no
entran en el repositorio.

## Que hace y que no hace

- **Pasivo**: la antena escucha beacons y probe responses. No se asocia a ninguna
  red, no se descifra nada y no se envia trafico.
- **Con posicion**: cada observacion puede llevar lat/lon y la fuente de esa
  coordenada (`manual`, `environment`, `nmea`, `windows`).
- **No activo**: ninguna prueba activa (deassociacion, WPA cracking, scanner de
  puertos) forma parte del wardriving. Si alguien la hace aparte, se declara con
  `--active-scan-authorized` y su referencia documental (G4.1).

## Fuentes de captura

| Fuente | Comando | Requisito |
|---|---|---|
| `wlan` | `run --source wlan` | Antena WiFi del PC; sin hardware externo |
| `pcap-live` | `run --source pcap-live --interface <nombre>` | Tarjeta USB WiFi en modo promiscuo; extra `pcap-live` (scapy) y, en Windows, npcap y permisos de administrador. Detalle en [captura-monitor.md](captura-monitor.md) |
| `serial` | `run --source serial --port COM3` | M5Stick/Marauder con `pyserial` |
| `bruce` / `bruce-web` | `run --source bruce` | M5Stick con Bruce, por serial o por su WebUI |
| `sdcard` | `run --source sdcard --sdcard-dir E:/` | Tarjeta del dispositivo montada en el PC |
| `file` | `run --source file --log-path captura.log` | Log o pcap ya descargado |

## Posicion: la coordenada es opcional y se declara

Orden de confianza (documentado en `src/m5wireless/location.py`):

1. `--lat` / `--lon` explícitos: el operador decide; es el dato mas defendible
   porque es una decision humana registrada.
2. `M5W_LAT` / `M5W_LON` en el entorno, para despliegues repetibles.
3. GPS serie NMEA con `--gps-port COM3` (extra `serial`), sentencias GGA/GLL/RMI.
4. API de localizacion de Windows (`pywinrt`), best effort: si no hay lectura,
   devuelve `None` con el motivo, nunca una coordenada aproximada.

Ninguna via usa red. El geo-codificado por IP esta fuera a proposito: una
posicion deducida de un public IP no es evidencia de donde esta el operador.

Toda coordenada pasa por `models.validate_coordinates`, asi que una lectura NMEA
corrupta no puede colar un punto absurdo en la sesion.

```bash
m5wireless run --source wlan --lat 40.42 --lon -3.70 --gps-source manual
m5wireless run --source pcap-live --interface "Wi-Fi" --gps --gps-port COM3
```

Salida real del primer comando:

```text
m5wireless: posicion 40.420000, -3.700000 (fuente: manual)
```

## Cada red guarda donde se vio (G4.3)

`NetworkSeen` y `Network` llevan `lat`, `lon` y `gps_source`, y el `Collector`
recibe un `position_provider` que consulta la posicion en cada escaneo. En
SQLite la migracion añade las columnas a `networks` y `observations`.

Consecuencia practica: en una ruta de wardriving, dos redes vistas en dos puntos
distintos quedan con dos coordenadas distintas. Si una red no tiene coordenada
propia, el export usa la de la sesion y lo dice en `position_note`; si ni la red
ni la sesion la tienen, la geometria es `null` (legal en GeoJSON) y no se
inventa un 0,0 que colocaria la auditoria en el golfo de Guinea.

El panel **Nuevas redes wifi** del dashboard muestra el badge de posicion
(`lat, lon`) y, al pasar el raton, la fuente GPS declarada.

## Modo de campo: comandos utiles

```bash
# una pasada de la antena, sin levantar la web, con persistencia
m5wireless wifi --lat 40.42 --lon -3.70 --json

# ruta completa: N escaneos, sin interfaz, base de datos en disco
m5wireless run --source wlan --max-scans 40 --no-web --db-path data/wardriving.db

# ver que interfaces puede abrir scapy antes de salir
m5wireless pcap-interfaces

# capturar en vivo con una USB en modo monitor
m5wireless run --source pcap-live --interface "Wi-Fi" --max-frames 5000 --db-path data/wardriving.db
```

| Argumento | Que hace |
|---|---|
| `--max-scans` | Numero de escaneos de la antena antes de parar (fuente `wlan`) |
| `--no-web` | No levanta el dashboard: procesa la fuente y sale. Es la via para wardriving sin UI |
| `--db-path` | SQLite persistente; sin valor la sesion vive en memoria |
| `--ttl` / `--wifi-ttl` / `M5W_WLAN_TTL_SEC` | Segundos de visibilidad de una red (defecto 300). Las redes nunca se borran, solo se marcan como stale |
| `--max-frames` | Limitar la lectura de frames en `pcap-live` |

`wifi` hace una pasada y devuelve el inventario. Con `--json` la salida es
machine-readable y cada red trae `bssid`, `ssid`, `channel`, `rssi`, `security`,
`n_clients`, `lat`, `lon` y `gps_source`.

## Export geoespacial

```bash
m5wireless export --session <id> --fmt geojson --output ruta.geojson
m5wireless export --session <id> --fmt kml --output ruta.kml
```

GeoJSON (RFC 8223): una red observada = un feature, con geometria propia si la
tiene. Ojo con el orden de coordenadas: `[longitud, latitud]`, al revés de la
costumbre española. El metadato `positioned` avisa si la sesion no tiene
posicion. Salida real de la demo (2026-11-06):

```text
features: 6 (posicion: si)
```

KML (OGC KML 2.2): un placemark por red, con `<coordinates>lon,lat,0</coordinates>`
(la altitud se escribe 0 porque no la tenemos; inventarla seria peor). Sin
posicion, el placemark se emite sin `<Point>`, que es legal: Google Earth lo
lista pero no lo dibuja, y la descripcion lo dice explícitamente.

Por API, descargable desde la consola:

- `GET /api/sessions/{id}/geojson`
- `GET /api/sessions/{id}/kml`

## Protocolo de campo (checklist)

1. **Antes de salir**: declarar el alcance y la autorizacion. El wardriving es
   pasivo, pero si se va a hacer alguna prueba activa hay que llevar la
   autorizacion escrita y registrar su referencia con `--active-scan-auth-id`.
2. **Posicion**: fijar `--lat/--lon` del punto de partida, o llevar un GPS NMEA
   (`--gps --gps-port`). Sin coordenada, el export declara "sin posicion" en
   lugar de inventarla.
3. **Cadencia**: `--max-scans` da un cierre controlado; `--interval` regula el
   tiempo entre escaneos. Mas escaneos no significa mejor informe: una red mal
   vista una vez queda como `WIFI-TRANSIENT` (info) y se reevalua sola si
   reaparece en otra sesion.
4. **Sin UI**: `--no-web` para no depender del navegador en el campo. La web sigue
   disponible luego: `m5wireless run --source file --log-path ...` o la consola de
   `/evaluacion` sobre la misma SQLite.
5. **Cierre y evidencia**: `session`, `close`, `report`, `verify`, `deliver`. El
   GeoJSON y el KML se generan del mismo store que el informe, no de un paso
   aparte, asi que no hay divergencia entre el mapa y los hallazgos.
6. **Entrega**: `deliver` copia solo sesiones cerradas cuya evidencia verifica
   (SHA-256 de `hashes.json`).

## Limites honestos

- La BSSID no tiene posicion propia: lo que se registra es el punto desde el que
  se escaneo, no la ubicacion del router. En una ruta con varios puntos, la
  coordenada es la del escaneo que vio la red.
- El RSSI depende de la distancia, la antena y el momento: comparar dos sesiones
  con RSSI distinto no prueba un cambio de configuracion.
- `wlan` depende del driver y del SO; en Windows la antena interna no siempre
  reporta clientes asociados.
- `pcap-live` exige modo monitor real. Sin trafico inyectado, lo que se ve son
  beacons y probe responses; eso es suficiente para el catalogo de reglas, no
  para analizar clientes.

## Como se comprueba en disco

- `tests/test_wardriving.py`: 21 tests de lat/lon por red, `position_provider`,
  migracion SQLite, badge de posicion y export GeoJSON/KML con geometria.
- `grep -c 'lat' src/m5wireless/models.py` muestra las columnas de posicion en
  `Session`, `Network` y `NetworkSeen`.
- La suite completa, el 2026-11-06: 717 passed, 2 skipped; `ruff check src tests`
  y `mypy --strict src/m5wireless` sin avisos.

Docs relacionadas: [captura-monitor.md](captura-monitor.md) (fuente `pcap-live`),
[uso.md](uso.md) (flujo de cierre y entrega) y [siem.md](siem.md) (salidas a
SIEM y TIP).
