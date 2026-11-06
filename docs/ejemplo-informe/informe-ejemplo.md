# Informe de evaluacion WiFi: Demo de evaluacion

> Spectra convierte una captura WiFi en un informe defendible con hallazgos, evidencia y cadena de custodia.

- Marca: Spectra
- Sesion: `20261106-demo-de-evaluacion`
- Cliente: Cliente demo
- Operador: Spectra (demo)
- Lugar: no declarado
- Dispositivo: no declarado
- Fuente: file
- Periodo: 2026-11-06T15:15:49.797997+00:00 a 2026-11-06T15:15:49.921152+00:00
- Estado de la sesion: cerrada
- Aplicacion: Spectra 4.0.0
- Catalogo de reglas: v1
- Generado: 2026-11-06T15:15:49.925151+00:00

## Resumen ejecutivo

La sesion 'Demo de evaluacion' (20261106-demo-de-evaluacion), para el cliente Cliente demo, se ha evaluado en un entorno no declarado con un dispositivo no declarado entre 2026-11-06T15:15:49.797997+00:00 y 2026-11-06T15:15:49.921152+00:00; la fuente de datos es 'file' y la sesion esta cerrada. En la captura se han observado 5 redes (Oficina-A, Guest-Printer, Legacy-IOT y 1 mas) y 2 clientes, que se detallan en el anexo tecnico.

El catalogo determinista (v1) ha arrojado 5 hallazgos (4 alta, 1 informativo), de los cuales 5 siguen abiertos. Los de mayor gravedad son: WIFI-CLIENT-OPEN: Cliente aa:aa:aa:aa:aa:01 asociado a una red abierta (Oficina-A) (alta); WIFI-EVILTWIN: Posible gemelo malicioso de 'Oficina-A' (BSSID a8:bb:cc:dd:ee:01) (alta); WIFI-OPEN: Red abierta: Oficina-A (alta). Conclusion accionable: la prioridad es WIFI-CLIENT-OPEN (Cliente aa:aa:aa:aa:aa:01 asociado a una red abierta (Oficina-A)), severidad alta: Ese dispositivo esta traficando sin cifrado. Localizarlo y conectarlo a una red con WPA2/WPA3, o apagar la red abierta que usa. Ademas, 2 comprobaciones no se han podido evaluar por falta de dato: no deben leerse como un cumplimiento.

| Severidad | Hallazgos |
|---|---|
| Alta | 4 |
| Informativo | 1 |

- alta: riesgo inmediato
- info: contexto relevante
- Los graficos (barras por severidad y histograma de canales) estan en la version HTML/PDF del informe.

## Alcance y metodo

- Alcance declarado: no declarado
- Autorizacion para pruebas activas: No declarada
- Metodo: captura pasiva de redes y clientes mediante firmware de auditoria; evaluacion con 5 categorias de severidad y un catalogo determinista de reglas (v1).
- Redes observadas: 5; clientes observados: 2; observaciones: 37.

## Hallazgos

| # | Severidad | Regla | Hallazgo | Estado |
|---|---|---|---|---|
| 1 | Alta | `WIFI-CLIENT-OPEN` | Cliente aa:aa:aa:aa:aa:01 asociado a una red abierta (Oficina-A) | abierto |
| 2 | Alta | `WIFI-EVILTWIN` | Posible gemelo malicioso de 'Oficina-A' (BSSID a8:bb:cc:dd:ee:01) | abierto |
| 3 | Alta | `WIFI-OPEN` | Red abierta: Oficina-A | abierto |
| 4 | Alta | `WIFI-WEP` | Red con WEP: Legacy-IOT | abierto |
| 5 | Informativo | `WIFI-TRANSIENT` | Red efimera: Cafe-Gratis vista una sola vez | abierto |

## Detalle de los hallazgos

### 1. WIFI-CLIENT-OPEN (Alta)

- Titulo: Cliente aa:aa:aa:aa:aa:01 asociado a una red abierta (Oficina-A)
- Activo: BSSID a8:bb:cc:dd:ee:01, SSID Oficina-A, cliente aa:aa:aa:aa:aa:01
- Version de la regla: 1
- Estado de triaje: abierto
- Evidencia:
  - canal: 1
  - seguridad: open
  - primera_vez: 2026-10-24T09:14:00+00:00
  - ultima_vez: 2026-10-24T09:32:00+00:00
- Recomendacion: Ese dispositivo esta traficando sin cifrado. Localizarlo y conectarlo a una red con WPA2/WPA3, o apagar la red abierta que usa.
- Impacto: alta: riesgo inmediato. Un cliente con la red abierta expone su tráfico aunque la red esté bien configurada: el eslabón débil está en el dispositivo.

### 2. WIFI-EVILTWIN (Alta)

- Titulo: Posible gemelo malicioso de 'Oficina-A' (BSSID a8:bb:cc:dd:ee:01)
- Activo: BSSID 11:22:33:44:55:01, SSID Oficina-A
- Version de la regla: 1
- Estado de triaje: abierto
- Evidencia:
  - ssid_duplicado: Oficina-A
  - bssids: ['11:22:33:44:55:01', 'a8:bb:cc:dd:ee:01']
  - sospechoso: a8:bb:cc:dd:ee:01
  - variantes: [{'bssid': '11:22:33:44:55:01', 'seguridad': 'wpa2', 'canal': 6, 'rssi': -60}, {'bssid': 'a8:bb:cc:dd:ee:01', 'seguridad': 'open', 'canal': 1, 'rssi': -55}]
  - referencia: 11:22:33:44:55:01
- Recomendacion: Verificar fisicamente el punto de acceso. Un SSID legitimo con otro BSSID y seguridad distinta es la firma de un AP falso: los clientes conectados a el salen de la red corporativa.
- Impacto: alta: riesgo inmediato. Un clon de la red legítima intercepta el tráfico de los clientes conectados a él: credenciales y datos pasan por el atacante.

### 3. WIFI-OPEN (Alta)

- Titulo: Red abierta: Oficina-A
- Activo: BSSID a8:bb:cc:dd:ee:01, SSID Oficina-A
- Version de la regla: 1
- Estado de triaje: abierto
- Evidencia:
  - canal: 1
  - seguridad: open
  - rssi: -55
  - primera_vez: 2026-10-24T09:12:00+00:00
  - ultima_vez: 2026-10-24T09:33:00+00:00
- Recomendacion: Activar WPA2/WPA3 en la red o eliminar la red abierta. Una red sin clave cualquiera puede leerse y asociarse a ella.
- Impacto: alta: riesgo inmediato. Una red abierta se puede usar sin contraseña: trafico y dispositivos quedan al alcance de cualquiera que esté en el rango.

### 4. WIFI-WEP (Alta)

- Titulo: Red con WEP: Legacy-IOT
- Activo: BSSID 11:22:33:44:55:02, SSID Legacy-IOT
- Version de la regla: 1
- Estado de triaje: abierto
- Evidencia:
  - canal: 3
  - seguridad: wep
  - rssi: -70
  - primera_vez: 2026-10-24T09:05:00+00:00
  - ultima_vez: 2026-10-24T09:30:00+00:00
- Recomendacion: Migrar a WPA2/WPA3. WEP se rompe en minutos con herramientas de auditoria y no admite parches.
- Impacto: alta: riesgo inmediato. WEP se rompe en minutos con herramientas comunes: la red parece protegida pero no lo es, y el acceso se obtiene sin esfuerzo.

### 5. WIFI-TRANSIENT (Informativo)

- Titulo: Red efimera: Cafe-Gratis vista una sola vez
- Activo: BSSID 22:33:44:55:66:77, SSID Cafe-Gratis
- Version de la regla: 1
- Estado de triaje: abierto
- Evidencia:
  - canal: 12
  - seguridad: wpa2
  - rssi: -90
  - veces_vista: 1
  - primera_vez: 2026-10-24T09:20:00+00:00
  - ultima_vez: 2026-10-24T09:20:00+00:00
- Recomendacion: No se puede evaluar una red que aparece una vez. Si vuelve a aparecer en otra sesion, se reevalua automaticamente.
- Impacto: info: contexto relevante. Una red que aparece y desaparece no se puede evaluar: la ausencia de datos impide afirmar que sea segura, y oculta posibles puntos de acceso provisionales.

## Anexo tecnico

### Redes por canal

| Canal | Redes |
|---|---|
| 1 | 1 |
| 3 | 1 |
| 6 | 1 |
| 11 | 1 |
| 12 | 1 |

### Redes observadas

| BSSID | SSID | Canal | RSSI | Seguridad |
|---|---|---|---|---|
| `11:22:33:44:55:01` | Oficina-A | 6 | -60 | wpa2 |
| `11:22:33:44:55:02` | Legacy-IOT | 3 | -70 | wep |
| `22:33:44:55:66:77` | Cafe-Gratis | 12 | -90 | wpa2 |
| `99:88:77:66:55:44` | Guest-Printer | 11 | -80 | wpa2 |
| `a8:bb:cc:dd:ee:01` | Oficina-A | 1 | -55 | open |

### Clientes observados

| MAC | Red asociada |
|---|---|
| `aa:aa:aa:aa:aa:01` | `a8:bb:cc:dd:ee:01` |
| `bb:bb:bb:bb:bb:02` | `11:22:33:44:55:01` |

## Comprobaciones no evaluadas en esta sesion

Las siguientes reglas del catalogo no se pudieron aplicar porque la sesion no aporta el dato necesario. **No significa que la red cumpla**: significa que no se ha podido comprobar.

| Regla | Motivo |
|---|---|
| `WIFI-WPS` | ningun parser de firmware entrega el flag WPS; no se puede afirmar que no exista |
| `WIFI-CONFIG-DRIFT` | no hay sesiones cerradas anteriores con las que comparar |

## Metadatos sin declarar

Estos campos no se han declarado al crear la sesion. **Restan defendibilidad al informe**: sin ellos no se puede acreditar quien ha evaluado, donde, con que dispositivo y sobre que alcance.

| Campo | Situacion |
|---|---|
| `META-LUGAR` | campo 'lugar' no declarado: no se indica donde se ha evaluado: no se puede reproducir ni acotar el entorno |
| `META-ALCANCE` | campo 'alcance' no declarado: no se declara el alcance: el cliente no sabe que se ha evaluado y que no |
| `META-DISPOSITIVO` | campo 'dispositivo' no declarado: no se indica con que dispositivo se ha capturado: la evidencia no es verificable |

## Limitaciones

- La seguridad de cada red solo se evalua si la fuente de datos la aporta. Los logs de firmware no incluyen campo de seguridad, por lo que las reglas dependientes (red abierta, WEP, gemelo malicioso) no disparan con logs puros.
- No se realizan pruebas activas: el informe describe lo observado, no lo probado. No hay autorizacion escrita declarada, por lo que tampoco cabria realizarlas.
- Una red vista una sola vez no puede auditarse; queda como hallazgo informativo.

## Integridad de la evidencia

- Hash de la evidencia (JSON canonico): `0025318df991d04738d8ef99ec8b59e1f288436415f3c2991af4953f149db06c`

| Artefacto | Ruta relativa | Bytes | SHA-256 |
|---|---|---|---|
| demo\_capture.pcap | `artifacts/demo_capture.pcap` | 384 | `2847dcfdf8abd7f326a9cb1ca80c3961257ad5e42a3a14255af2c642bf56c07f` |

## Autoria

- Elaborado por: Spectra (demo)
- Fecha de generacion: 2026-11-06T15:15:49.925151+00:00

