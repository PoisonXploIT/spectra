# Captura en vivo con una interfaz WiFi en modo promiscuo (fuente `pcap-live`)

Added 2026-11-06 (tarea G3.3). Renombrada a `pcap-live.md` el 2026-11-06 (tarea H2.1) para
que el nombre coincida con la fuente (`--source pcap-live`). Fuente pasiva: solo lee frames
de gestion, no inyecta ningun paquete.

## Instalacion

Paso a paso, comprobado en esta maquina el 2026-11-06:

1. **Scapy** (extra opcional). Basta con instalar el extra:

   ```bash
   pip install "m5wireless[pcap-live]"      # o, desde el repo: pip install ".[pcap-live]"
   pip install scapy                        # la via minima
   ```

   El extra `[pcap-live]` de `pyproject.toml` solo trae `scapy>=2.5`. Sin Scapy la app
   sigue funcionando con `--source wlan` (netsh en Windows, iw/nmcli en Linux) o importando pcaps con `--source file`:
   la CLI no revienta, sale 1 con un mensaje instructivo.

2. **Windows: npcap** (no es un paquete pip, es un driver). Descargar el instalador de
   https://npcap.com y ejecutarlo marcando "Install Npcap in WinPcap API-compatible Mode".
   Sin npcap, Scapy no puede abrir las interfaces 802.11 en Windows y `sniff` falla al
   abrir la interfaz. Verificar la instalacion:

   ```powershell
   Get-NetAdapter                      # debe aparecer "Npcap Loopback Adapter"
   dir "C:\Program Files\Npcap"        # npcap.sys, npcap.cat, NPFInstall.exe
   ```

3. **Permisos de administrador**: en Windows el sniff raw requiere privilegios elevados.

4. **Verificar que Scapy ve la interfaz** (esto es lo que hace `pcap-interfaces`):

   ```bash
   m5wireless pcap-interfaces
   ```

   Salida real del 2026-11-06 en esta maquina (scapy 2.8.0, npcap instalado, exit 0):

   ```text
   \Device\NPF_{8CC7AE23-F6CF-494A-8107-75CEFB4C362C}
   \Device\NPF_{5E5577BF-F47C-4D66-8D0D-AF37DE0FE70C}
   \Device\NPF_{42AD1564-8E53-4CD9-851C-24BF62E28FF5}
   ...
   ```

   Son 7 interfaces (Wi-Fi, Ethernet, Npcap Loopback, dos VMware, Tailscale y PAN
   Bluetooth). El nombre util es el GUID de npcap, no "Wi-Fi": para elegir la tarjeta hay
   que cruzar el GUID con `Get-NetAdapter` (`InterfaceGuid`).

5. **Bloqueo documentado (2026-11-06, verificado con `Get-NetAdapter`)**: el unico adaptador
   WiFi util es el interno. Corrección (2026-11-06, H2.2): si existe un dongle USB pinchado
   (VIA USB2.0 WLAN, `USB\VID_040D&PID_3801`) pero esta **sin driver** y en estado `Error`,
   y no aparece como interfaz de red. Los adaptadores funcionales son Realtek 8852CE WiFi 6E
   PCI-E NIC (Wi-Fi interno), Realtek PCIe Ethernet, Npcap Loopback, dos VMware, Tailscale
   y Bluetooth PAN. El comando lista interfaces (criterio 1 de la tarea: al menos una
   interfaz), pero no se puede validar la captura real contra una USB en modo monitor
   hasta que se conecte un adaptador externo con soporte de monitor (Alfa AW/AC,
   RTL8811AU/AW, RT2500...). Ver H2.2 en la seccion **Modo monitor** y en `SEGUIMIENTO.md`.

## Modo monitor

Probado en esta maquina el 2026-11-06 (tarea H2.2). Objetivo del modo monitor: que la
interfaz entregue los frames 802.11 crudos (beacon y probe response) en lugar del trafico
ya encapsulado. Si no se activa, `pcap-live` solo ve Ethernet y no hay redes que parsear.

### SO y hardware detectados (evidencia, no suposicion)

| Dato | Valor | Comando que lo da |
|---|---|---|
| SO | Windows 11 Education, build 26300 (10.0.26300) | `Get-ComputerInfo` |
| Wi-Fi interno | Realtek 8852CE WiFi 6E PCI-E NIC, driver `oem48.inf` v6001.16.172.0 | `Get-NetAdapter -Physical`, `pnputil /enum-devices /class Net`, `netsh wlan show drivers` |
| Tarjeta USB pinchada | **VIA USB2.0 WLAN**, instancia `USB\VID_040D&PID_3801\12345` | `Get-CimInstance Win32_PnPEntity` |
| Estado de esa tarjeta | `Status = Error`, **sin driver** (DriverName e InfPath vacios en `Win32_PnPSignedDriver`) | `Get-CimInstance Win32_PnPSignedDriver` |
| npcap | Instalado (`C:\Program Files\Npcap`: npcap.sys, npcap.cat, NPFInstall.exe) y servicio `npcap` en ejecucion | `Get-Service npcap`, `dir 'C:\Program Files\Npcap'` |
| Scapy | 2.8.0 en el venv del repo | `python -c "import scapy; print(scapy.__version__)"` |
| Linux | **No hay**: WSL no instalado (`wsl --status` -> "El Subsistema de Windows para Linux no esta instalado") | `wsl --list` |

La tarjeta USB **no aparece** como interfaz de red: `Get-NetAdapter` y `netsh wlan show
interfaces` listan una sola interfaz WiFi (la interna Realtek). Es decir, el dongle esta
conectado fisicamente pero el sistema no tiene driver para el chipset, con lo que no se
puede poner en modo monitor ni abrir con npcap.

### Windows (metodo probado) y resultado real

```powershell
# 1. npcap instalado y servicio activo (esta maquina lo cumple)
Get-Service npcap
# 2. ver las interfaces que Scapy puede abrir
m5wireless pcap-interfaces          # sale 0, 10 interfaces \Device\NPF_...
# 3. cruzar el GUID con el adaptador real
Get-NetAdapter | Select Name, InterfaceGuid
# 4. capturar 15 s en la interfaz WiFi
m5wireless run --source pcap-live --interface "\Device\NPF_{5E5577BF-F47C-4D66-8D0D-AF37DE0FE70C}" --pcap-duration 15 --artifacts-dir data/artifacts
```

Resultado medido el 2026-11-06 con la Realtek interna:

- `sniff` abre la interfaz y devuelve **598 paquetes en 15 s**, pero **0 llevan capa Dot11**.
- El linktype de la captura es **2048 (DLT_EN10MB, Ethernet)**, no 105 (802.11) ni 127 (Radiotap).
- Los 70 primeros registros del pcap acumulado empiezan por `12 34 56 78 9a bd 12 34 56 78 9a bc 08 00`: MAC propia, MAC del router y ethertype IPv4. Trafico de red normal, no frames de gestion WiFi.

Conclusión: **npcap no proporciona modo monitor 802.11 en Windows**. Abre la interfaz WiFi
como si fuera Ethernet, solo ve el trafico dirigido a la propia MAC y nunca los beacons de
otros AP. Sin una segunda tarjeta con driver que soporte monitor, `--source pcap-live` en
Windows no puede usarse para capturar redes cercanas.

### Linux (metodo documentado, NO ejecutado aqui)

No hay Linux ni WSL en esta maquina, así que estos comandos **no se han probado en esta
tarjeta**; se mantienen como referencia para cuando haya un equipo con `RTL8811AU`,
`RTL8812AU`, `RT2500` o similar:

```bash
sudo iw <iface> set type monitor      # o: sudo iwconfig <iface> mode monitor
sudo ip link set <iface> up
iw <iface>                            # confirma: Mode: monitor
pip install scapy                     # usa libpcap, no npcap
m5wireless run --source pcap-live --interface wlan0
```

Si el driver no acepta monitor, `iw` responde `Error: Could not set interface ... mode: Operation not permitted` o `Invalid argument`; en ese caso no hay forma de monitorizar y la fuente informa de `0 frames de gestion`.

### Lo que hace la app cuando no hay monitor (comportamiento real)

Corregido el 2026-11-06 tras la prueba: sin modo monitor la interfaz entrega Ethernet y el
primer byte de la MAC destino (`0x50`) se interpretaba como subtipo 5, fabricando `probe
response` falsos. Ahora:

- `_looks_like_80211()` descarta los paquetes con capa `Ether` que no tengan capa `Dot11`.
- `status()` añade `non_dot11_frames` (paquetes recibidos que no son 802.11).
- Al cerrar la captura, si `non_dot11_frames > 0` la fuente avisa: `aviso: N paquetes recibidos no son frames 802.11 ... el adaptador no esta en modo monitor`.
- El artifact se escribe con nombre saneado (`pcap_live_Device_NPF_5E5577BF-...pcap`): el GUID con backslashes creaba carpetas anidadas y el pcap no aparecia.

### Que chip es la "VIA USB2.0 WLAN" (identificacion, 2026-11-06)

La instancia `USB\VID_040D&PID_3801\12345` no dice el chipset: `Manufacturer` esta vacio y
`CompatibleIds` es `USB\Class_FF&SubClass_00&Prot_00` (clase vendor-specific, sin clase de red),
por eso Windows no tiene con que emparejarla y da `CM_PROB_FAILED_INSTALL` (Code 28, "The drivers
for this device are not installed"). El chip se identifica por el par vendor/product:

| Dato | Valor | Fuente consultada (2026-11-06) |
|---|---|---|
| Vendor / product | `040d:3801` = VIA Technologies, Inc. "VIA USB2.0 WLAN" | `Get-PnpDevice -InstanceId 'USB\VID_040D&PID_3801\12345'` y LKDDb, linux-hardware.org `?id=usb:040d-3801` |
| Chip real | **Atheros (Qualcomm) AR9271**, USB 2.0 802.11n 2,4 GHz | LKDDb: soporte desde kernel 2.6.36 con `drivers/net/wireless/ath/ath9k/hif_usb.c`, opciones `CONFIG_ATH9K_HTC CONFIG_ATH9K_HW CONFIG_ATH_COMMON CONFIG_WLAN`, match `040d:3801` |
| Driver Linux | `ath9k_htc` (host USB de ath9k) | fuente primaria: `drivers/net/wireless/ath/ath9k/hif_usb.c` del kernel mainline, tabla `ath9k_hif_usb_ids[]` con `{ USB_DEVICE(0x040D, 0x3801) }, /* VIA */` |
| Descartado | Ralink RT2870 (`rt2800usb`) | `drivers/net/wireless/ralink/rt2x00/rt2800usb.c` (mainline) no contiene ningun `USB_DEVICE(0x040d, ...)` |
| Driver Windows | existe, oficial y firmado: "Atheros Communications Inc. - Network - Atheros AR9271 Wireless Network Adapter", "Windows 7, Windows 8, Windows 8.1 and later drivers", 19/05/2010, 1,6 MB | Catalogo de Windows Update: `catalog.update.microsoft.com/Search.aspx?q=Atheros AR9271` |
| Store local de drivers | 0 paquetes Atheros/AR9271/VIA en esta maquina | `pnputil -e` (sin coincidencias) |

Ojo: los dongles "VIA USB2.0 WLAN" son rebranding de AR9271. Comprar un driver "RT2870" para
esta tarjeta es el error habitual y no sirve.

### Ruta Windows: se puede instalar el driver, pero no hay modo monitor

Comando exacto, una vez descargado el INF del Catalogo de Update (hay que hacerlo con una sesion
elevada; esta tarea no es administradora, ver el punto "Por que se bloquea la ejecucion"):

```powershell
pnputil /add-driver ar9271.inf /install
Get-NetAdapter -Physical          # debe aparecer "Atheros AR9271 Wireless Network Adapter"
m5wireless pcap-interfaces        # la interfaz nueva sale como \Device\NPF_{GUID}
Get-NetAdapter | Select Name, InterfaceGuid
m5wireless run --source pcap-live --interface "\Device\NPF_{GUID}" --pcap-duration 15
```

Expectativa honesta, medida ya con la Realtek interna (598 paquetes, 0 frames Dot11, linktype
2048 = `DLT_EN10MB`): npcap abre el adaptador WiFi como Ethernet y no expone los frames 802.11
crudos. Instalar el driver AR9271 en Windows resuelve el `Status = Error` y da una interfaz
usable, **pero no convierte la tarjeta en modo monitor**: el stack nativo de Windows no tiene
monitor mode. La captura real solo llega por la via Linux.

### Ruta Linux (WSL2 + usbipd): la que puede dar frames Dot11, con requisitos duros

`ath9k_htc` si soporta monitor mode (`iw <iface> set type monitor`). Requisitos probados contra
disco el 2026-11-06, no supuestos:

| Requisito | Estado en esta maquina (2026-11-06) |
|---|---|
| WSL2 | No instalado: `wsl --list` -> "El Subsistema de Windows para Linux no esta instalado" | 
| `usbipd-win` | No instalado (`where.exe usbipd` -> "no se pudo encontrar ningun archivo") |
| Firmware `QCM1031.bin` | ath9k_htc necesita el blob propietario de la familia AR9271 (paquete `linux-firmware`, `/lib/firmware/ath9k_htc/`). Sin el firmware el kernel carga el modulo pero la tarjeta no arranca: `ath9k_htc: Firmware - ath9k_htc/./QCM1031.bin download failed` |
| Permisos | La sesion actual no es administradora (`net session` -> "Error de sistema 5. Acceso denegado") |

Procedimiento para un usuario con permisos (no ejecutado aqui, no se ha capturado ningun frame):

```powershell
winget install microsoft.wsl            # o: wsl --install  (pide elevacion y reinicio)
winget install usbipd                   # usbipd-win, pide elevacion
usbipd list                             # debe listar 040d:3801 "VIA USB2.0 WLAN"
usbipd bind --busid 1-10                # Port_#0010.Hub_#0004 -> busid 1-10
usbipd attach --wsl --busid 1-10
```

Dentro de la WSL:

```bash
sudo apt update && sudo apt install -y linux-firmware wireless-tools iw
lsmod | grep ath9k_htc                  # si no esta: sudo modprobe ath9k_htc
iw dev                                    # aparece wlan0 con el AR9271
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
iw dev wlan0 | grep Mode                 # Mode: monitor
pip install scapy
m5wireless run --source pcap-live --interface wlan0 --pcap-duration 30
```

Limitaciones a documentar antes de prometer nada: `usbipd` sobre un dongle WiFi es inestable
(reasociaciones, loss de USB) y la WSL kernel no siempre trae `CONFIG_ATH9K_HTC` cargado. Un
arranque live (Kali Live, que ya trae ath9k_htc y el firmware) es mas fiable que WSL2. Las
VMs de VirtualBox `Kali` y `Kali clonar` existen en `C:\Users\usuario\VirtualBox VMs`, pero
`VBoxManage.exe` no esta instalado (no existe `C:\Program Files\Oracle\virtualbox`): no se
pueden arrancar desde esta sesion.

### Por que se bloquea la ejecucion (error exacto)

- `Get-PnpDevice` sobre la instancia: `Problem : CM_PROB_FAILED_INSTALL`, `ConfigManagerErrorCode :
  CM_PROB_FAILED_INSTALL`, `ProblemDescription : The drivers for this device are not installed.
  (Code 28)`, `Status : Error`, `InstallDate` vacio, `Service` vacio.
- `pnputil /add-driver <inf> /install` y `wsl --install` requieren privilegios administrativos;
  `net session` responde `Error de sistema 5. Acceso denegado` (la sesion del agente no es
  administradora).
- Descarga: el command-guard de red no permite dominios de descarga (el guard bloquea la URL del
  Catalogo de Update). No se ha intentado sortearlo.

### BLOQUEADO

H2.2 queda **BLOQUEADA para la validacion en hardware**: no se puede activar el modo monitor
porque (a) la unica tarjeta USB WiFi pinchada (VIA USB2.0 WLAN, `USB\VID_040D&PID_3801`) esta
sin driver y en estado `Error`, y (b) el Wi-Fi interno Realtek 8852CE no admite monitor bajo
Windows/npcap. No es un problema de permisos: npcap esta instalado y el sniff abre la
interfaz. Para desbloquear hace falta un adaptador USB con driver de monitor
(RTL8811AU/RTL8812AU/RT2500) y, para la via Linux, instalar WSL o usar un equipo Linux.

**Cierre del bloqueo (2026-11-06, H2.3 drivers)**: el chip de esa tarjeta ya esta identificado
(Atheros AR9271, driver `ath9k_htc` en Linux; driver oficial Atheros AR9271 en el Catalogo de
Windows Update) y el obstáculo ya no es la incognita del hardware, sino la falta de privilegios
elevados para instalar el driver y de WSL2/`usbipd` para la via Linux. Queda **BLOQUEADO con el
camino exacto escrito arriba**: instalar `ar9271.inf` con `pnputil` en sesion elevada no aporta
monitor mode (npcap sigue entregando Ethernet, linktype 2048), y la captura real de frames Dot11
exige arrancar Linux con `ath9k_htc` + firmware `QCM1031.bin` y `iw set type monitor`. Ninguna
captura de la VIA USB2.0 WLAN se ha obtenido en esta maquina: no se inventan frames.

## Validacion de la cadena end-to-end (H2.3, 2026-11-06)

Objetivo de la tarea: comprobar que `run --source pcap-live --interface <nombre>` llega
a la consola, que `/api/networks` devuelve redes y que `close_session` genera un informe
con hallazgos (p. ej. `WIFI-OPEN`). Se ha ejecutado dos veces, con significados distintos:

### 1. Ejecucion real contra la interfaz (hardware bloqueado)

```bash
m5wireless run --source pcap-live --interface "\Device\NPF_{5E5577BF-...}" --pcap-duration 25 \
    --no-web --db <db temporal> --artifacts-dir <carpeta temporal>
```

Evidencia recogida el 2026-11-06 (valores de conteo; SSID, BSSID y MAC de la maquina NO se
transcriben aqui, por la regla de no dejar datos reales en git):

| Metrica | Valor real |
|---|---|
| Exit de la CLI | 0 (sin crash, sin traceback) |
| Paquetes recibidos en 25 s | 396 |
| Frames 802.11 (beacon + probe response) | 0 |
| `non_dot11_frames` | 396 |
| Redes en la sesion | 0 |
| Artifact pcap | 24 bytes (solo la cabecera, 0 registros) |
| `GET /api/networks` (servidor real en 127.0.0.1:8577, con token) | **200**, `{"networks":[]}` |

La interfaz se abre y el trafico llega: el bloqueo no es de codigo ni de permisos, es que
npcap entrega la interfaz WiFi como Ethernet (linktype 2048) porque el adaptador no admite
modo monitor. `pcap-live` **no puede generar observaciones reales en esta maquina** hasta
que se conecte un adaptador USB con soporte de monitor. Queda **BLOQUEADO (H2.3)** con la
misma causa que H2.2.

### 2. Cadena validada con frames 802.11 inyectados

Para separar "el codigo funciona" de "el hardware no permite capturar", se ejecuto la misma
ruta con una sniffer inyectada (frames 802.11 con SSID/BSSID inventados):

```text
5 frames de gestion  ->  4 eventos NetworkSeen  ->  3 redes en el store
                       ->  6 hallazgos: WIFI-OPEN x2, WIFI-HIDDEN, WIFI-TRANSIENT x2, WIFI-WPS
                       ->  informe md/html con WIFI-OPEN y evidencia hasheada
```

Resultado: la consola recibe las lineas `[pcap-live] beacon ...`, el colector las convierte
en `NetworkSeen`, `/api/networks` las muestra y `close_session` escribe el informe con los
hallazgos. El unico eslabon que falta es el aire.

Test de regresión añadido el 2026-11-06: `test_pcap_live_chain_reaches_session_report_with_wifi_open`
(`tests/test_pcap_live_source.py`), que encadena fuente -> colector -> SQLite -> sesion ->
cierre -> informe y exige `WIFI-OPEN` en el `report.md`.

### Saneado de datos reales en los fixtures (2026-11-06)

Al validar la tarea se detecto que varios fixtures de tests y docstrings de
`parser/pcap_live.py` y `parser/wlan_scan.py` contenian el SSID real de la red del operador
y la MAC real del adaptador y del router de esta maquina. Sustituidos por valores inventados
(`Red-Test-A`, `12:34:56:78:9a:bc`, `12:34:56:78:9a:bd`). Pendiente para una tarea futura:
`data/bruce_HS_E051630EB6EA_MiFibra-B6E8.pcap` (nombre y contenido con SSID de terceros)
y las sesiones `data/ejemplo-sessions*` no se han tocado en esta tarea.


- **Scapy** (extra opcional): `pip install "m5wireless[pcap-live]"` o `pip install scapy`.
  Sin Scapy la app sigue funcionando con `--source wlan` (netsh en Windows, iw/nmcli en Linux) o importando pcaps.
- **Windows**: npcap (https://npcap.com) y ejecutar con permisos de administrador.
  El nombre de la interfaz es el GUID que muestra npcap, no "Wi-Fi".
- **Linux**: `sudo ip link set <iface> down; sudo iw <iface> set type monitor;
  sudo ip link set <iface> up`. En Linux basta con `pip install scapy` (usa libpcap).
- Adaptador externo con soporte de monitor (Alfa AW/AC, RTL8811AU/AW, RT2500...). El
  wifi interno del portatil normalmente no admite monitor.

## Uso

```bash
m5wireless pcap-interfaces                              # interfaces que Scapy puede abrir
m5wireless run --source pcap-live --interface "Wi-Fi USB"
m5wireless run --source pcap-live --interface "\\Device\\Npcap_..." --pcap-duration 60 \
    --pcap-max-frames 5000 --artifacts-dir data/artifacts
```

`--pcap-batch` (defecto 2 s) es la ventana de `sniff` por lote: permite parar la captura
sin esperar a la duracion total. `--pcap-duration` y `--pcap-max-frames` limitan la sesion.

## Que se procesa y que no

- Solo **beacon** (subtipo 8) y **probe response** (subtipo 5). Un frame de datos o de
  otra gestion se ignora y se cuenta en el contador de frames, no como red.
- SSID, seguridad (RSN/WPA/WEP/open), WPS y canal salen de `frame_to_network()` en
  `src/m5wireless/parser/pcap.py`: el mismo codigo que lee los pcaps de Bruce, de ahi que
  la captura en vivo round-trip (el pcap acumulado lo relee `PcapParser` sin cambios).
- RSSI: solo si la captura trae radiotap (linktype 127). Si no, `rssi` queda `None`; no
  se inventa.
- La fuente escribe la captura en `data/artifacts/pcap_live_<interface>.pcap` cuando se
  pasa `--artifacts-dir`.

## Fallos y salidas

| Situacion | Resultado |
|---|---|
| Scapy no instalado | `run --source pcap-live` sale **1** con mensaje instructivo; la fuente queda en estado `sin_dependencia`; `pcap-interfaces` sale **1** sin traceback |
| Interfaz no indicada | sale **2** pidiendo `--interface` |
| Ninguna interface abrible | `pcap-interfaces` sale **2** indicando conectar la tarjeta y el modo monitor |
| Interfaz inexistente o sin permisos | `PcapLiveError` capturado: linea `[pcap-live] error: ...` en consola, fuente parada, sin crash |
| Sin beacons en la ventana | la linea de cierre informa `0 frames de gestion`; significa modo monitor no activado o adaptador sin soporte |

## Comprobacion en disco

`tests/test_pcap_live_source.py` usa un mock de Scapy (frames 802.11 construidos a mano):
beacons parseables, SSID oculto, radiotap con RSSI, round-trip del pcap acumulado por
`PcapLiveSource` -> `PcapParser`, colector + store, la cadena hasta el informe con `WIFI-OPEN`
y las salidas 0, 1 y 2 de la CLI con y sin Scapy (los tests de CLI no requieren Scapy real:
monkeypatchean `availability` y `list_interfaces`). Suite del 2026-11-06: `pytest -q` 766
passed, 3 skipped; `ruff check src tests` y `mypy --strict src/m5wireless` limpios.

Nota honesta: no se ha probado con una tarjeta USB real en modo monitor en esta maquina
(no hay hardware USB WiFi; ver Instalacion). La deteccion de interfaz delega en Scapy
(`list_interfaces()`) y en la linea de estado de la propia fuente.

## Tests e2e de captura en vivo (H3.2, 2026-11-06)

`tests/test_pcap_live_e2e.py` separa lo que se puede probar sin hardware de lo que exige
una interfaz en modo monitor. Regla dura: **una captura real nunca se inventa**.

| Test | Que hace | Si no hay hardware |
|---|---|---|
| `test_e2e_real_capture_short_if_monitor_capable` | abre la interfaz, captura 3 s, para, exige al menos 1 red, reler el pcap acumulado con `PcapParser` y cerrar la cadena (colector -> SQLite -> hallazgos -> informe) | `pytest.skip` con la evidencia medida (paquetes, `non_dot11_frames`, 0 frames de gestion) |
| `test_e2e_chain_with_injected_frames_end_to_end` | cadena completa con frames 802.11 **sinteticos** construidos en el test (SSID/BSSID inventados a proposito) | corre siempre |
| `test_e2e_no_capture_means_no_invented_networks` | sniffer que entrega paquetes `Ether`: la cadena cierra con 0 redes y 0 hallazgos y la fuente avisa "no esta en modo monitor" | corre siempre |
| `test_e2e_monitor_block_is_documented` | comprueba que el bloqueo de hardware sigue escrito en `docs/pcap-live.md` y en `SEGUIMIENTO.md` | corre siempre |
| `test_e2e_requirements_contract_without_hardware` | `availability()` y `explain_requirements()` explican que falta sin prometer capturas | corre siempre |

Ejecutar la rama real con un adaptador USB en modo monitor:

```bash
m5wireless pcap-interfaces
set M5W_PCAP_E2E_INTERFACE=\Device\NPF_{GUID-de-la-tarjeta}
pytest -q tests/test_pcap_live_e2e.py -k real_capture
```

El carril real se auto-limita a 3 interfaces y 3 segundos por interfaz para no alargar la
suite. Medido el 2026-11-06 en esta maquina (sin `M5W_PCAP_E2E_INTERFACE`): la interfaz
Wi-Fi `\Device\NPF_{5E5577BF-...}` entrega 50 paquetes en 3 s con **0 frames 802.11**, el
test se SITA y `pytest -q` sigue verde. El test no falla ni fabrica redes cuando no hay
monitor: eso es precisamente lo que se pide.
