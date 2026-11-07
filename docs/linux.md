# Migracion a Linux

Fecha de la comprobacion: **2026-11-07**.

Spectra no depende de Windows: el nucleo (parsers, store, hallazgos, informes,
exportes JSON/CSV/CEF/STIX/MCP, web) es Python puro y ya funciona en Linux. Lo
que era especifico de Windows era la **fuente `wlan`** (la antena del PC), y desde
2026-11-07 tiene su equivalente en Linux.

## 1. Fuente `wlan`: la antena del PC sin hardware externo

| Plataforma | Herramienta | Comando | Root |
|---|---|---|---|
| Windows | netsh | `netsh wlan show networks mode=bssid` | no |
| Linux | iw | `iw dev <iface> scan` o `iw scan` | si (la orden de escaneo) |
| Linux | nmcli | `nmcli -o dev wifi list` | no (con NetworkManager) |

La herramienta se **autodetecta**: en Windows netsh; en Linux `iw` si existe y si
no `nmcli`. Se puede forzar con `--wlan-tool` (CLI) o `M5W_WLAN_TOOL`.

```bash
pip install "m5wireless[web]"
m5wireless wifi                                   # una pasada, imprime las redes
m5wireless wifi --interface wlan0 --json
m5wireless run --source wlan --wifi-interval 5    # dashboard en http://127.0.0.1:8000
m5wireless run --source wlan --wlan-tool nmcli    # si iw exige root y no se tiene
```

`iw` exige privilegios para lanzar el escaneo (`command failed: No permission to
issue detected command`). La fuente lo detecta y **reintenta con nmcli** sin
romper el escaneo; el estado muestra `tool` (netsh/iw/nmcli) en `/api/health` y
en la consola.

Que aporta cada formato (limites honestos):

- **iw**: BSSID (`Address:`), SSID, canal (`Chan:`), senal en dBm, WPS
  (`IE: WPS Version`). `Encryption key: off` es una red abierta;
  `Encryption key: on` no dice el protocolo, asi que `security` queda `None` y
  las reglas de WPA/WEP no disparan (no se inventa).
- **nmcli**: una red por linea (BSSID, SSID, canal, frecuencia, senal 0-100 y
  SECURITY). Sin numero de estaciones: `n_clients` queda 0.
- **netsh**: senal en porcentaje, convertido a dBm con la aproximacion
  `-100 + 0.7 * %` ya documentada.

## 2. Captura en vivo (pcap-live) en Linux

En Linux no hace falta npcap: scapy usa libpcap.

```bash
sudo apt install libpcap-dev iw            # iw solo si se usa la fuente wlan
pip install "m5wireless[pcap-live]"
sudo iw dev wlan0 set type monitor         # el chip tiene que soportarlo
sudo ip link set wlan0 up
m5wireless pcap-interfaces
m5wireless run --source pcap-live --interface wlan0 --pcap-duration 60
```

El chip tiene que admitir modo monitor. Los AR9271/RT2500 (USB) y RTL8811AU/8812AU
lo admiten con los drivers de kernel (`ath9k_htc`, rtl8812). Un Realtek interno
de laptop suele no permitirlo: `iw <iface> set type monitor` responde
`Operation not permitted` y la fuente informa de `0 frames de gestion` en lugar
de fabricar redes.

**Estado (2026-11-07):** la ruta Linux esta implementada y cubierta por tests
(`tests/test_wlan_scan_linux.py`, 9 tests con salida real de `iw` y `nmcli`).
**No se ha ejecutado en una maquina Linux real**: este equipo es Windows 11 y no
tiene WSL ni VM Linux, asi que la evidencia es de fixture, no de hardware. La
distincion queda aqui expresada, no se afirma una captura real en Linux.

## 3. GPS y wardriving en Linux

No existe la API de localizacion de Windows. En Linux se usa:

- `--lat 40.42 --lon -3.70` (manual), o
- `M5W_LAT` / `M5W_LON` en el entorno, o
- un GPS por serie: `--gps-port /dev/ttyUSB0 --gps-baudrate 9600` (NMEA).

Los exportes GeoJSON y KML no cambian.

## 4. Informe PDF

Necesita Chromium/Chrome en el PATH. En Debian/Ubuntu:
`sudo apt install chromium` y, si no vale con el PATH, `M5W_CHROMIUM_PATH=/usr/bin/chromium`.
Sin navegador, el informe sale igual en Markdown y HTML.

## 5. Puertos serie

`--source serial` funciona igual: el puerto es `/dev/ttyUSB0` en lugar de `COM14`
(`m5wireless serial-ports` los enumera). Hace falta `pip install "m5wireless[serial]"`
y, para acceder sin root, permisos sobre el dispositivo o `sudo`.

## 6. Docker (ya pensado para Linux)

```bash
docker compose up          # demo con sesion cerrada
```
Sin motor Docker instalado en esta maquina (2026-11-06), la imagen no se ha
construido ni verificado.

## 7. Lo que hay que llevarse al migrar

- El codigo y los tests: todo vive en el repo, no depende de rutas de Windows.
- `data/` no es necesario: son pcaps y db de ejemplo; los pcaps reales de
  auditorias se guardan fuera del repo (`C:\Users\usuario\Auditorias-WiFi\` en
  Windows, y en Linux una carpeta propia como `~/auditorias-wifi/`).
- Los secretos van en variables de entorno (`M5W_*`), igual que en Windows.
