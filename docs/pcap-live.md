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
   sigue funcionando con `--source wlan` (netsh) o importando pcaps con `--source file`:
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

5. **Bloqueo documentado (2026-11-06, verificado con `Get-NetAdapter`)**: no hay ninguna
   tarjeta WiFi USB pinchada en esta maquina. Los adaptadores son Realtek 8852CE WiFi 6E
   PCI-E NIC (Wi-Fi interno), Realtek PCIe Ethernet, Npcap Loopback, dos VMware, Tailscale
   y Bluetooth PAN. El comando lista interfaces (criterio 1 de la tarea: al menos una
   interfaz), pero no se puede validar la captura real contra una USB en modo monitor
   hasta que se conecte un adaptador externo con soporte de monitor (Alfa AW/AC,
   RTL8811AU/AW, RT2500...). Ver H2.2 en `SEGUIMIENTO.md`.

## Requisitos

- **Scapy** (extra opcional): `pip install "m5wireless[pcap-live]"` o `pip install scapy`.
  Sin Scapy la app sigue funcionando con `--source wlan` (netsh) o importando pcaps.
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
`PcapLiveSource` -> `PcapParser`, colector + store, y las salidas 0, 1 y 2 de la CLI con
y sin Scapy (los tests de CLI no requieren Scapy real: monkeypatchean `availability` y
`list_interfaces`). Suite del 2026-11-06: `pytest -q` 753 passed, 2 skipped;
`ruff check src tests` y `mypy --strict src/m5wireless` limpios.

Nota honesta: no se ha probado con una tarjeta USB real en modo monitor en esta maquina
(no hay hardware USB WiFi; ver Instalacion). La deteccion de interfaz delega en Scapy
(`list_interfaces()`) y en la linea de estado de la propia fuente.
