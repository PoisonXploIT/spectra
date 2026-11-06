# Captura en vivo con una tarjeta USB en modo promiscuo (fuente `pcap-live`)

Added 2026-11-06 (tarea G3.3). Fuente pasiva: solo lee frames de gestion, no inyecta
ningun paquete.

## Requisitos

- **Scapy** (extra opcional): `pip install "m5wireless[pcap-live]"` o `pip install scapy`.
  Sin Scapy la app sigue funcionando con `--source wlan` (netsh) o importando pcaps.
- **Windows**: npcap (https://npcap.com) y ejecutar con permisos de administrador.
  El nombre de la interfaz es el GUID que muestra npcap, no "Wi-Fi".
- **Linux**: `sudo ip link set <iface> down; sudo iw <iface> set type monitor;
  sudo ip link set <iface> up`.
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
| Scapy no instalado | `run --source pcap-live` sale **1** con mensaje instructivo; la fuente queda en estado `sin_dependencia` |
| Interfaz no indicada | sale **2** pidiendo `--interface` |
| Interfaz inexistente o sin permisos | `PcapLiveError` capturado: linea `[pcap-live] error: ...` en consola, fuente parada, sin crash |
| Sin beacons en la ventana | la linea de cierre informa `0 frames de gestion`; significa modo monitor no activado o adaptador sin soporte |

## Comprobacion en disco

`tests/test_pcap_live_source.py` (10 tests) usa un mock de Scapy (frames 802.11
construidos a mano): beacons parseables, SSID oculto, radiotap con RSSI, round-trip del
pcap acumulado por `PcapLiveSource` -> `PcapParser`, colector + store, y las salidas 1 y 2
de la CLI. `pytest -q` (2026-11-06): 647 passed, 2 skipped; `ruff check src tests` y
`mypy --strict src/m5wireless` limpios.

Nota honesta: no se ha probado con una tarjeta USB real en modo monitor en esta maquina
(no hay hardware). La deteccion de interfaz delega en Scapy (`list_interfaces()`) y en la
linea de estado de la propia fuente.
