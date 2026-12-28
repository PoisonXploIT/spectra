"""CLI unificada de m5wireless (Fase 5).

Reemplaza los scripts dispersos del repo legado (``serial_logger.py``,
``auto_save_html.py``, ``log_to_csv.py``):

- ``m5wireless run``: captura en vivo + dashboard web. Modo por defecto:
  fuente serial; ``--source file --log-path scan.log`` para leer un log.
- ``m5wireless export csv|json``: conversión offline de un log a CSV/JSON,
  sin servidor y sin dependencias web.
- ``m5wireless snapshot``: polling del dashboard HTML (equivalente legacy de
  ``auto_save_html.py``).

Precedencia de configuración: CLI > variables de entorno ``M5W_*`` >
fichero ``m5wireless.toml`` > valores por defecto. El fichero toml se busca
en la ruta de ``--config``, luego ``./m5wireless.toml`` y
``~/.config/m5wireless/m5wireless.toml``.

El exporter Splunk HEC se activa solo cuando hay URL y token configurados
(``M5W_SPLUNK_HEC_URL`` / ``M5W_SPLUNK_HEC_TOKEN`` o toml); el colector lo
dispara automáticamente, no es una acción manual.
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import sys
import time
import tomllib
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .findings.base import RuleContext
from .findings.registry import CATALOG_VERSION
from .models import (
    Client,
    ClientAssociated,
    Network,
    NetworkSeen,
    Session,
    SourceType,
    utc_now,
)
from .parser.registry import get_parser
from .source.base import AbstractSource
from .source.file_source import FileSource
from .source.serial_source import SerialSource
from .store.base import ObservationRow, event_to_observation_row
from .store.memory_store import MemoryStore
from .store.sqlite_store import SQLiteStore
from .worker.collector import Collector

logger = logging.getLogger(__name__)

# Metadatos de defendibilidad de la sesion: sin ellos el informe no puede
# acreditar quien, donde, con que hardware y sobre que alcance ha evaluado.
METADATA_FIELDS: tuple[str, ...] = ("operador", "lugar", "alcance", "dispositivo")


def _missing_metadata(session: Session) -> list[str]:
    """Campos de defendibilidad que la sesion no declara."""
    return [field for field in METADATA_FIELDS if not getattr(session, field, "").strip()]


def _warn_missing_metadata(session: Session) -> None:
    """Avisar en stderr de los metadatos vacios: no es un hueco silencioso."""
    missing = _missing_metadata(session)
    if missing:
        print(
            "aviso: metadatos sin declarar (" + ", ".join(missing) + "); el informe "
            "pierde defendibilidad y los muestra como 'no declarado'",
            file=sys.stderr,
        )


def _declare_metadata(
    store: SQLiteStore, session_id: str, args: argparse.Namespace, root: str | Path
) -> Session:
    """Escribir en la sesion los metadatos declarados por la CLI.

    Un argumento no pasado o vacio NO borra lo ya declarado: solo se anade lo
    que el operador introduce en el comando. Se actualiza tambien el
    `session.json` de la carpeta de la sesion, que es la evidencia portable: si
    la sesion ya esta cerrada, `close_session` no vuelve a escribirla.
    """
    from .session import _session_payload, session_dir, write_json_atomic

    session = store.get_session(session_id)
    if session is None:
        raise KeyError(f"sesion no encontrada: {session_id}")
    merged = Session(
        id=session.id,
        nombre=session.nombre,
        cliente=session.cliente,
        operador=args.operador or session.operador,
        lugar=args.lugar or session.lugar,
        alcance=args.alcance or session.alcance,
        dispositivo=args.dispositivo or session.dispositivo,
        source=session.source,
        inicio=session.inicio,
        fin=session.fin,
        estado=session.estado,
        version_app=session.version_app,
        artifacts=session.artifacts,
        active_scan_authorized=args.active_scan_authorized or session.active_scan_authorized,
        active_scan_auth_id=args.active_scan_auth_id or session.active_scan_auth_id,
        lat=getattr(args, "lat", None) if getattr(args, "lat", None) is not None else session.lat,
        lon=getattr(args, "lon", None) if getattr(args, "lon", None) is not None else session.lon,
        gps_source=getattr(args, "gps_source", "") or session.gps_source,
    )
    store.save_session(merged)
    write_json_atomic(session_dir(root, session_id) / "session.json", _session_payload(merged))
    return merged


CSV_COLUMNS = (
    "timestamp",
    "firmware",
    "source",
    "event_type",
    "bssid",
    "rssi",
    "client_mac",
    "raw_line",
)

# G3.3: segundos de sniffing por lote. Un lote corto permite parar la captura
# sin esperar a que termine la ventana completa de `sniff`.
DEFAULT_PCAP_BATCH_TIMEOUT = 2.0

DEFAULTS: dict[str, Any] = {
    "source": "file",
    "port": None,
    "baudrate": 115200,
    "log_path": "scan.log",
    "firmware": "auto",
    "host": "0.0.0.0",
    "web_port": 8000,
    "db_path": None,
    "url": None,
    "bruce_user": None,
    "bruce_password": None,
    "bruce_fs": "SD",
    "sdcard_dir": None,
    "splunk_url": None,
    "splunk_token": None,
    "splunk_verify_ssl": True,
    # Fuente wlan: la antena WiFi del propio PC, sin hardware externo. netsh en
    # Windows; iw o nmcli en Linux. "auto" la decide por plataforma.
    "wifi_interval": 5.0,
    "wifi_interface": None,
    "wifi_tool": "auto",
    # G3.2: segundos que una red sigue considerandose 'visible' sin reaparecer.
    # None = defecto 300 (M5W_WLAN_TTL_SEC). Las redes nunca se borran.
    "wifi_ttl_sec": None,
    # G3.3: captura en vivo de una interfaz 802.11 en modo promiscuo (scapy/npcap).
    "pcap_interface": None,
    "pcap_batch_timeout": DEFAULT_PCAP_BATCH_TIMEOUT,
    "pcap_duration": None,
    "pcap_max_frames": None,
}

_ENV_MAP: dict[str, str] = {
    "source": "M5W_SOURCE",
    "log_path": "M5W_LOG_PATH",
    "firmware": "M5W_FIRMWARE",
    "host": "M5W_HOST",
    "web_port": "M5W_WEB_PORT",
    "db_path": "M5W_DB_PATH",
    "url": "M5W_URL",
    "bruce_user": "M5W_BRUCE_USER",
    "bruce_password": "M5W_BRUCE_PASSWORD",
    "bruce_fs": "M5W_BRUCE_FS",
    "sdcard_dir": "M5W_SDCARD_DIR",
    "wifi_interval": "M5W_WIFI_INTERVAL",
    "wifi_interface": "M5W_WIFI_INTERFACE",
    "wifi_tool": "M5W_WLAN_TOOL",
    "wifi_ttl_sec": "M5W_WLAN_TTL_SEC",
    "pcap_interface": "M5W_PCAP_INTERFACE",
    "splunk_url": "M5W_SPLUNK_HEC_URL",
    "splunk_token": "M5W_SPLUNK_HEC_TOKEN",
    "splunk_verify_ssl": "M5W_SPLUNK_VERIFY_SSL",
}

# IP por defecto del softAP de Bruce (BruceNet). El firmware v1.15 fija
# softAPConfig en 172.0.0.1/24 (wifi_common.cpp _setupAP); 192.168.4.1 solo
# aparece en otros modulos (reverseShell, evil portal).
BRUCE_WEB_DEFAULT_URL = "http://172.0.0.1"


def _find_config_file(explicit: str | None) -> Path | None:
    if explicit is not None:
        path = Path(explicit)
        return path if path.exists() else None
    candidates = (
        Path("m5wireless.toml"),
        Path.home() / ".config" / "m5wireless" / "m5wireless.toml",
    )
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def _load_config_file(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    config: dict[str, Any] = {}
    for section in ("run", "splunk"):
        raw = data.get(section)
        if not isinstance(raw, dict):
            continue
        prefix = "" if section == "run" else "splunk_"
        for key, value in raw.items():
            config[f"{prefix}{key}"] = value
    return config


def _demo_log_path() -> Path:
    """Log de ejemplo incluido en el paquete (modo ``run --demo``)."""
    return Path(__file__).parent / "data" / "demo_scan.log"


def _resolve_run_config(args: argparse.Namespace) -> dict[str, Any]:
    """CLI > env (M5W_*) > m5wireless.toml > defaults."""
    config: dict[str, Any] = dict(DEFAULTS)
    file_path = _find_config_file(getattr(args, "config", None))
    if file_path is not None:
        config.update(_load_config_file(file_path))
    for key, env_name in _ENV_MAP.items():
        value = os.environ.get(env_name)
        if value is not None and value != "":
            config[key] = value
    # CLI por último; solo lo que el usuario escribió (default=None en el parser).
    cli_keys = (
        "source",
        "port",
        "baudrate",
        "log_path",
        "firmware",
        "host",
        "web_port",
        "db_path",
        "url",
        "sdcard_dir",
        "wifi_interval",
        "wifi_interface",
        "wifi_tool",
        "wifi_ttl_sec",
        "pcap_interface",
        "pcap_batch_timeout",
        "pcap_duration",
        "pcap_max_frames",
    )
    for key in cli_keys:
        value = getattr(args, key)
        if value is not None:
            config[key] = value
    # --user/--password/--fs solo existen en `run`; mapean a bruce_*/bruce_fs.
    user = getattr(args, "user", None)
    password = getattr(args, "password", None)
    if user is not None:
        config["bruce_user"] = user
    if password is not None:
        config["bruce_password"] = password
    fs = getattr(args, "fs", None)
    if fs is not None:
        config["bruce_fs"] = fs
    # Normalización de tipos (env/toml llegan como str).
    config["baudrate"] = int(config["baudrate"])
    config["web_port"] = int(config["web_port"])
    config["wifi_interval"] = float(config["wifi_interval"])
    if str(config["wifi_tool"]).lower() not in ("auto", "netsh", "iw", "nmcli"):
        print("aviso: --wlan-tool no valida; se usa auto", file=sys.stderr)
        config["wifi_tool"] = "auto"
    else:
        config["wifi_tool"] = str(config["wifi_tool"]).lower()
    ttl_raw = config["wifi_ttl_sec"]
    if ttl_raw is None or ttl_raw == "":
        config["wifi_ttl_sec"] = None
    else:
        try:
            config["wifi_ttl_sec"] = int(float(ttl_raw))
        except (TypeError, ValueError):
            print("aviso: M5W_WLAN_TTL_SEC no es un numero; se usa el defecto 300", file=sys.stderr)
            config["wifi_ttl_sec"] = None
    verify = config["splunk_verify_ssl"]
    if isinstance(verify, str):
        config["splunk_verify_ssl"] = verify.strip().lower() in ("1", "true", "yes", "on")
    else:
        config["splunk_verify_ssl"] = bool(verify)
    return config


def _row_to_values(row: ObservationRow) -> tuple[Any, ...]:
    return (
        row.timestamp.isoformat(),
        row.firmware,
        row.source,
        row.event_type,
        row.bssid or "",
        "" if row.rssi is None else str(row.rssi),
        row.client_mac or "",
        row.raw_line,
    )


def _row_to_dict(row: ObservationRow) -> dict[str, Any]:
    return {
        "timestamp": row.timestamp.isoformat(),
        "firmware": row.firmware,
        "source": row.source,
        "event_type": row.event_type,
        "bssid": row.bssid,
        "rssi": row.rssi,
        "client_mac": row.client_mac,
        "raw_line": row.raw_line,
    }


def _parse_file(path: Path, firmware: str) -> list[ObservationRow]:
    """Parsea un log completo offline (sin store): una fila por evento."""
    parser = get_parser(firmware)
    rows: list[ObservationRow] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        event = parser.parse(line, received_at=utc_now(), source="file")
        if event is not None:
            rows.append(event_to_observation_row(event))
    return rows


def _cmd_export(fmt: str, args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"error: no existe el fichero de entrada: {input_path}", file=sys.stderr)
        return 2
    rows = _parse_file(input_path, args.firmware)
    output_path = Path(args.output)
    if fmt == "csv":
        with output_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(CSV_COLUMNS)
            writer.writerows(_row_to_values(row) for row in rows)
    else:
        with output_path.open("w", encoding="utf-8") as handle:
            json.dump([_row_to_dict(row) for row in rows], handle, ensure_ascii=False, indent=2)
    print(f"{len(rows)} eventos -> {output_path}")
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    """Polling del dashboard HTML (legacy auto_save_html)."""
    dir_path = Path(args.dir)
    dir_path.mkdir(parents=True, exist_ok=True)
    count = 0
    while True:
        try:
            with urllib.request.urlopen(args.url, timeout=15) as response:
                html = response.read().decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"aviso: no se pudo descargar {args.url}: {exc}", file=sys.stderr)
        stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
        target = dir_path / f"snapshot-{stamp}.html"
        # Evita pisar dos snapshots en el mismo segundo.
        suffix = 0
        while target.exists():
            suffix += 1
            target = dir_path / f"snapshot-{stamp}-{suffix}.html"
        target.write_text(html, encoding="utf-8")
        print(f"snapshot guardado: {target}")
        count += 1
        if args.max is not None and count >= args.max:
            break
        time.sleep(args.interval)
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    """Evaluar las reglas de una sesion y escribir su informe."""
    from .findings.engine import evaluate_session, session_context
    from .report import ChromiumNotFoundError, build_context, verify_evidence, write_report
    from .session import session_dir

    db = args.db or os.environ.get("M5W_DB_PATH") or "m5wireless.db"
    store = SQLiteStore(db)
    try:
        # Los metadatos declarados en el comando se escriben antes de informar:
        # si no se declaran, el informe lo dice en lugar de dejar un hueco.
        _declare_metadata(store, args.session, args, args.root)
        evaluate_session(store, session_context(store, args.session, root=args.root))
        ctx = build_context(store, args.session)
    finally:
        store.close()
    _warn_missing_metadata(ctx.session)

    formats = tuple(f.strip().lower() for f in args.fmt.split(",") if f.strip())
    directory = session_dir(args.root, args.session)
    try:
        written = write_report(directory, ctx, formats)
    except ChromiumNotFoundError as exc:
        print(f"error al generar el PDF: {exc}", file=sys.stderr)
        return 1
    for path in written:
        print(f"escrito: {path}")
    check = verify_evidence(directory)
    if check["ok"]:
        print(f"integridad: verificada ({check['comprobados']} artefactos)")
        return 0
    print(
        f"integridad: revisar {check['diferentes']} diferentes, "
        f"{check['faltan']} faltantes, {check['sin_hash']} sin hash",
        file=sys.stderr,
    )
    return 1


def _cmd_close(args: argparse.Namespace) -> int:
    """Cerrar una sesion: evaluar reglas, escribir informe y avisar al webhook."""
    from .findings.engine import evaluate_session, session_context
    from .report import build_context, verify_evidence, write_report
    from .session import close_session, session_dir

    db = args.db or os.environ.get("M5W_DB_PATH") or "m5wireless.db"
    root = args.root
    store = SQLiteStore(db)
    try:
        _declare_metadata(store, args.session, args, root)
        evaluate_session(store, session_context(store, args.session, root=root))
        session = close_session(store, args.session, root=root)
        findings = store.list_findings(session_id=args.session)
        directory = session_dir(root, args.session)
        for path in write_report(directory, build_context(store, args.session), ("md", "html")):
            print(f"escrito: {path}")
        if args.csv:
            from .report.findings_csv import write_findings_csv

            print(f"escrito: {write_findings_csv(args.csv, findings)}")
    finally:
        store.close()

    if args.webhook:
        from .exporter.webhook import WebhookNotifier, resolve_webhook_config

        config = resolve_webhook_config(url=args.webhook, kind=args.webhook_kind)
        if config is None:
            print("aviso: no hay webhook que enviar", file=sys.stderr)
        else:
            notifier = WebhookNotifier(config)
            try:
                result = notifier.notify_session_closed(session, findings, CATALOG_VERSION)
            finally:
                notifier.close()
            print(f"webhook: {'enviado' if result['ok'] else 'fallido'} ({result.get('detail')})")
            if not result["ok"]:
                return 1
    check = verify_evidence(directory)
    print(
        f"integridad: {'verificada' if check['ok'] else 'revisar'} ({check['comprobados']} artefactos)"
    )
    return 0 if check["ok"] else 1


def _cmd_export_findings(args: argparse.Namespace) -> int:
    """Exportar los hallazgos de una sesion a CSV o a JSON normalizado.

    Sin `--output` el resultado se imprime a stdout, que permite redirigirlo a
    un fichero o pipearlo a un SIEM sin tocar la UI.
    """
    db = args.db or os.environ.get("M5W_DB_PATH") or "m5wireless.db"
    store = SQLiteStore(db)
    try:
        findings = store.list_findings(
            session_id=args.session, severidad=args.severidad, estado=args.estado
        )
    finally:
        store.close()
    if args.fmt == "json":
        from .export.findings_json import findings_json, write_findings_json

        if args.output:
            path = write_findings_json(args.output, findings)
            print(f"{len(findings)} hallazgos -> {path}")
        else:
            print(findings_json(findings))
        return 0
    if not args.output:
        print(
            "la salida CSV exige --output; usa --fmt json para imprimir a stdout", file=sys.stderr
        )
        return 2
    from .report.findings_csv import write_findings_csv

    path = write_findings_csv(args.output, findings)
    print(f"{len(findings)} hallazgos -> {path}")
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    """Comparar dos sesiones del mismo alcance: `m5wireless diff --session-a ... --session-b ...`.

    La evidencia leida es la que deja cada cierre (`<root>/<id>/evidence.json`), no el
    store vivo: dos sesiones de una misma BD comparten la tabla `networks`, asi que la
    unica foto por sesion es su evidencia (G2.1).
    """
    from .comparison import compare_sessions, diff_to_dict, diff_to_markdown

    try:
        diff = compare_sessions(args.root, args.session_a, args.session_b)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    fmt = args.fmt.strip().lower()
    if fmt == "json":
        text = json.dumps(diff_to_dict(diff), indent=2, ensure_ascii=False, default=str)
    elif fmt == "html":
        from .report.diff_html import diff_to_html

        text = diff_to_html(diff)
    else:
        text = diff_to_markdown(diff)

    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"escrito: {path}")
    else:
        print(text)
    if not diff.same_scope:
        print("aviso: las sesiones declaran alcances distintos", file=sys.stderr)
    print(f"cambios detectados: {diff.total_changes()}")
    return 0


def _cmd_export_bundle(args: argparse.Namespace) -> int:
    """Exportar una sesion a STIX 2.1, GeoJSON o KML (G1.1 y G4.2).

    Sin `--output` el resultado se imprime a stdout; con `--output` se escribe en
    el fichero indicado. `stix2` no hace falta para generar el bundle: solo se usa
    para validar la salida si esta instalada.
    """
    if not args.session:
        print(
            "export necesita un formato de log (csv|json) o --session con --fmt stix|geojson|kml",
            file=sys.stderr,
        )
        return 2
    if args.fmt not in ("stix", "geojson", "kml"):
        print(
            "para una sesion los formatos soportados son --fmt stix|geojson|kml",
            file=sys.stderr,
        )
        return 2
    db = args.db or os.environ.get("M5W_DB_PATH") or "m5wireless.db"
    store = SQLiteStore(db)
    try:
        session = store.get_session(args.session)
        if session is None:
            print(f"error: no existe la sesion {args.session}", file=sys.stderr)
            return 2
        findings = store.list_findings(
            session_id=args.session, severidad=args.severidad, estado=args.estado
        )
        networks = store.get_networks()
        clients = store.get_clients()
    finally:
        store.close()

    if args.fmt in ("geojson", "kml"):
        return _export_geo(session, networks, fmt=args.fmt, output=args.output)

    from .export.stix import stix_bundle, validate_bundle, validate_with_stix2, write_stix_bundle

    if args.output:
        path = write_stix_bundle(args.output, session, findings, networks=networks, clients=clients)
        bundle = json.loads(path.read_text(encoding="utf-8"))
        print(f"bundle STIX: {path}")
    else:
        bundle = json.loads(stix_bundle(session, findings, networks=networks, clients=clients))
        print(json.dumps(bundle, ensure_ascii=False, indent=2))
    problems = validate_bundle(bundle)
    if problems:
        print("bundle STIX invalido: " + "; ".join(problems), file=sys.stderr)
        return 1
    ok, detail = validate_with_stix2(bundle)
    print(f"validacion: {detail}", file=sys.stderr)
    return 0 if ok else 1


def _export_geo(session: Session, networks: list[Network], *, fmt: str, output: str | None) -> int:
    """Emitir GeoJSON o KML de una sesion (G4.2), con validacion basica.

    El GeoJSON se auto-valida con `validate_geojson` (sin dependencias). El KML se
    parsea con la libreria estandar: si no parsea, no es evidencia y el comando
    sale con 1.
    """
    if fmt == "geojson":
        from .export.geojson import geojson, validate_geojson, write_geojson

        if output:
            path = write_geojson(output, session, networks)
            payload = json.loads(path.read_text(encoding="utf-8"))
            print(f"geojson: {path}")
        else:
            text = geojson(session, networks)
            payload = json.loads(text)
            print(text)
        problems = validate_geojson(payload)
        if problems:
            print("geojson invalido: " + "; ".join(problems), file=sys.stderr)
            return 1
        print(
            f"features: {len(payload['features'])} "
            f"(posicion: {'si' if payload['metadata']['positioned'] else 'no declarada'})",
            file=sys.stderr,
        )
        return 0

    from xml.etree import ElementTree

    from .export.kml import kml, placemark_count, write_kml

    text = kml(session, networks)
    if output:
        path = write_kml(output, session, networks)
        print(f"kml: {path}")
    else:
        print(text)
    try:
        ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        print(f"kml invalido: {exc}", file=sys.stderr)
        return 1
    print(f"placemarks: {placemark_count(text)}", file=sys.stderr)
    return 0


def _cmd_session(args: argparse.Namespace) -> int:
    """Crear una sesion abierta y anotar sus metadatos de defendibilidad.

    Los cuatro campos (operador, lugar, alcance, dispositivo) se piden en el
    comando; si alguno queda vacio se avisa y el informe lo refleja como
    'no declarado'.
    """
    from .session import create_session

    db = args.db or os.environ.get("M5W_DB_PATH") or "m5wireless.db"
    store = SQLiteStore(db)
    lat, lon, gps_source = _resolve_position(args)
    try:
        session = create_session(
            store,
            args.nombre,
            root=args.root,
            cliente=args.cliente,
            operador=args.operador,
            lugar=args.lugar,
            alcance=args.alcance,
            dispositivo=args.dispositivo,
            source=args.source,
            version_app=__version__,
            active_scan_authorized=args.active_scan_authorized,
            active_scan_auth_id=args.active_scan_auth_id,
            lat=lat,
            lon=lon,
            gps_source=gps_source,
        )
    finally:
        store.close()
    print(f"sesion: {session.id}")
    print(
        f"metadatos: operador={session.operador or 'no declarado'}, "
        f"lugar={session.lugar or 'no declarado'}, "
        f"alcance={session.alcance or 'no declarado'}, "
        f"dispositivo={session.dispositivo or 'no declarado'}, "
        f"autorizacion pruebas activas={session.active_scan_status()}"
    )
    if session.lat is not None and session.lon is not None:
        print(
            f"posicion: {session.lat}, {session.lon} (fuente: {session.gps_source or 'declarada'})"
        )
    _warn_missing_metadata(session)
    return 0


def _seed_demo_artifacts(directory: Path) -> list[Path]:
    """Copiar la captura de ejemplo a `artifacts/` antes de cerrar la sesion.

    Sin artefactos, `close_session` no tiene nada que hashear y el informe dice
    'Sin artefactos asociados' (D8). La captura es sintetica y viaja en el
    paquete (src/m5wireless/data/demo_capture.pcap, generado por
    scripts/build_demo_capture.py): SSID, BSSID y MAC inventados, sin datos de
    terceros. Se copia ANTES del cierre para que `hash_artifacts` la registre
    con SHA-256 y bytes en `hashes.json`.
    """
    import shutil

    sample = Path(__file__).parent / "data" / "demo_capture.pcap"
    if not sample.is_file():
        return []
    artifacts_dir = directory / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    target = artifacts_dir / sample.name
    shutil.copyfile(sample, target)
    return [target]


def _cmd_demo(args: argparse.Namespace) -> int:
    """Demo reproducible: fixture sinteticos -> sesion -> cierre -> informe.

    Es lo que levanta `docker compose up`: deja una sesion cerrada con 5
    hallazgos, la captura de ejemplo hasheada en `hashes.json` y su informe
    listo para descargar.
    """
    from dataclasses import replace
    from pathlib import Path as _Path

    from .findings.engine import context_from_fixture, context_from_store, evaluate_session
    from .report import build_context, write_report
    from .report.findings_csv import write_findings_csv
    from .report.pdf import ChromiumNotFoundError
    from .session import close_session, create_session, session_dir

    fixture = _Path(__file__).parent / "data" / "assessment_demo.json"
    db = args.db or os.environ.get("M5W_DB_PATH") or "data/demo.db"
    root = args.root or "data/sessions"
    lat, lon, gps_source = _resolve_position(args)
    store = SQLiteStore(db)
    try:
        session = create_session(
            store,
            "Demo de evaluacion",
            root=root,
            cliente=args.cliente,
            operador=args.operador or "Spectra (demo)",
            lugar=args.lugar,
            alcance=args.alcance,
            dispositivo=args.dispositivo,
            source="file",
            version_app=__version__,
            active_scan_authorized=args.active_scan_authorized,
            active_scan_auth_id=args.active_scan_auth_id,
            lat=lat,
            lon=lon,
            gps_source=gps_source,
        )
        _warn_missing_metadata(session)
        # El fixture se parsea una sola vez; lo que se evalua y lo que se informa
        # sale del store, que es la unica fuente de verdad de la sesion.
        ctx = replace(context_from_fixture(fixture), session_id=session.id)
        _persist_fixture(store, ctx)
        created = evaluate_session(store, context_from_store(store, session.id))
        # La evidencia se deja ANTES de cerrar: close_session hashea lo que hay
        # en artifacts/ y lo registra en hashes.json (D8).
        directory = session_dir(root, session.id)
        seeded = _seed_demo_artifacts(directory)
        closed = close_session(store, session.id, root=root)
        # La demo entrega los tres formatos (md, html y pdf). El PDF se imprime con
        # chromium headless: si no hay navegador instalado, la demo sigue siendo
        # util con md y html y lo avisa en lugar de fallar.
        context = build_context(store, session.id)
        try:
            written = write_report(directory, context, ("md", "html", "pdf"))
        except ChromiumNotFoundError as exc:
            written = write_report(directory, context, ("md", "html"))
            print(f"aviso: no se genero report.pdf ({exc})")
        for path in written:
            print(f"escrito: {path}")
        csv_path = write_findings_csv(directory / "findings.csv", created)
        print(f"escrito: {csv_path}")
        print(f"sesion: {session.id}")
        print(f"hallazgos: {len(created)}")
        for path in seeded:
            print(f"artefacto de ejemplo: {path}")
        print(f"artefactos hasheados: {len(closed.artifacts)}")
        if args.webhook:
            from .exporter.webhook import WebhookNotifier, resolve_webhook_config

            config = resolve_webhook_config(url=args.webhook, kind=args.webhook_kind)
            if config is not None:
                notifier = WebhookNotifier(config)
                try:
                    result = notifier.notify_session_closed(session, created, CATALOG_VERSION)
                finally:
                    notifier.close()
                print(
                    f"webhook: {'enviado' if result['ok'] else 'fallido'} ({result.get('detail')})"
                )
        if args.serve:
            import uvicorn

            from .web import create_app

            print(f"dashboard: http://{args.host}:{args.port} (sesion {session.id})")
            uvicorn.run(
                create_app(store, data_dir=_Path(root).parent), host=args.host, port=args.port
            )
    finally:
        if not args.serve:
            store.close()
    return 0


def _persist_fixture(store: SQLiteStore, ctx: RuleContext) -> None:
    """Sembrar el store desde el contexto del fixture, sin duplicar el parseo.

    Se reproducen las observaciones en orden cronologico: cada `network_seen`
    actualiza la red (conservando seguridad y WPS del fixture) y cada
    `client_associated` el cliente. Con eso el store reconstruye el mismo
    `seen_count`, `first_seen` y `last_seen` que declara el fixture.
    """
    by_bssid = {net.bssid: net for net in ctx.networks}
    for row in sorted(ctx.observations, key=lambda r: r.timestamp):
        if row.event_type == "network_seen" and row.bssid:
            net = by_bssid.get(row.bssid)
            if net is None:
                continue
            store.apply(
                NetworkSeen(
                    timestamp=row.timestamp,
                    firmware=row.firmware,
                    source=row.source,
                    raw_line=row.raw_line,
                    network=Network(
                        bssid=net.bssid,
                        ssid=net.ssid,
                        channel=net.channel,
                        rssi=net.rssi,
                        security=net.security,
                        wps=net.wps,
                    ),
                )
            )
        elif row.event_type == "client_associated" and row.client_mac:
            store.upsert_client(Client(mac=row.client_mac, bssid=row.bssid), at=row.timestamp)
            store.record_observation(
                ClientAssociated(
                    timestamp=row.timestamp,
                    firmware=row.firmware,
                    source=row.source,
                    raw_line=row.raw_line,
                    client=Client(mac=row.client_mac, bssid=row.bssid),
                )
            )


def _safe_component(value: str) -> str:
    """Sanear un nombre de carpeta: sin separadores, sin puntos suspensivos, sin control."""
    cleaned = "".join(char for char in value if char not in '\\/:*?"<>|' and char >= " ")
    cleaned = cleaned.strip().replace(" ", "-")
    return cleaned or "cliente"


def _cmd_deliver(args: argparse.Namespace) -> int:
    """Copiar el entregable de una sesion cerrada a la carpeta del cliente.

    Requisitos: sesion cerrada, carpeta de sesion existente y evidencia verificada.
    No sobrescribe salvo `--force`. La raiz sale de `--dest`, `M5W_DELIVER_DIR`
    o `./deliverables`.
    """
    import shutil

    from .models import utc_now
    from .report import verify_evidence
    from .session import session_dir

    db = args.db or os.environ.get("M5W_DB_PATH") or "m5wireless.db"
    store = SQLiteStore(db)
    try:
        session = store.get_session(args.session)
        findings = store.list_findings(session_id=args.session)
    finally:
        store.close()

    if session is None:
        print(f"error: sesion no encontrada: {args.session}", file=sys.stderr)
        return 1
    if session.estado != "cerrada":
        print("error: la sesion no esta cerrada; no se puede entregar", file=sys.stderr)
        return 1

    directory = session_dir(args.root, args.session)
    if not directory.is_dir():
        print(f"error: no existe la carpeta de la sesion: {directory}", file=sys.stderr)
        return 1
    check = verify_evidence(directory)
    if not check["ok"]:
        print("error: la evidencia no verifica; no se entrega", file=sys.stderr)
        return 1

    root = Path(args.dest or os.environ.get("M5W_DELIVER_DIR") or "deliverables")
    cliente = _safe_component(args.cliente or session.cliente or "interno")
    fecha = (session.fin or utc_now()).strftime("%Y-%m-%d")
    target = root / cliente / fecha
    if target.exists():
        if not args.force:
            print(f"error: {target} ya existe; usa --force para sobrescribir", file=sys.stderr)
            return 1
        shutil.rmtree(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(directory, target)
    print(f"entregable: {target}")
    print(f"hallazgos: {len(findings)}; integridad: verificada ({check['comprobados']} artefactos)")
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    """Arrancar el servidor MCP local por stdio (G1.4).

    El servidor lee el mismo store que la CLI y la API; no abre puertos ni
    requiere autenticacion. Se conecta desde cualquier cliente MCP lanzando
    `m5wireless mcp --db ... --root ...`.
    """
    from .mcp.server import main as mcp_main

    argv: list[str] = []
    if args.db:
        argv.extend(["--db", args.db])
    argv.extend(["--root", args.root])
    if args.manual:
        argv.append("--manual")
    return mcp_main(argv)


def _cmd_wifi(args: argparse.Namespace) -> int:
    """Escanear una vez la antena WiFi del PC y imprimir las redes detectadas.

    Permite comprobar la fuente `wlan` sin levantar el dashboard. No escribe en la
    BD de la instancia: solo parsea y muestra.
    """
    from .parser.wlan_scan import WlanScanParser
    from .source.wlan_source import WlanSource

    source = WlanSource(
        interval=args.interval,
        interface=args.interface,
        ttl_sec=getattr(args, "ttl_sec", None),
        tool=getattr(args, "wlan_tool", None),
    )
    try:
        output = source.scan_text()
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"error: no se pudo leer la antena wifi: {exc}", file=sys.stderr)
        return 2

    parser = WlanScanParser()
    rows: list[Network] = []
    for line in output.splitlines():
        event = parser.parse(line, received_at=utc_now(), source="wlan")
        if isinstance(event, NetworkSeen):
            rows.append(event.network)
    closing = parser.parse("[wlan] fin de escaneo", received_at=utc_now(), source="wlan")
    if isinstance(closing, NetworkSeen):
        rows.append(closing.network)

    # G4.3: si se da coordenada, cada red vista se marca con ella (wardriving).
    from .location import Position

    lat, lon, gps_source = _resolve_position(args)
    position: Position | None = None
    if lat is not None and lon is not None:
        position = Position(lat=lat, lon=lon, source=gps_source or "manual")
        rows = [
            replace(row, lat=position.lat, lon=position.lon, gps_source=position.source)
            for row in rows
        ]
    if args.json:
        print(
            json.dumps(
                {
                    "position": position.as_dict() if position is not None else None,
                    "redes": [
                        {
                            "bssid": n.bssid,
                            "ssid": n.ssid,
                            "channel": n.channel,
                            "rssi": n.rssi,
                            "security": n.security,
                            "n_clients": n.n_clients,
                            "lat": n.lat,
                            "lon": n.lon,
                            "gps_source": n.gps_source,
                        }
                        for n in rows
                    ],
                    "total": len(rows),
                },
                ensure_ascii=False,
            )
        )
        return 0

    if not rows:
        print("sin redes wifi visibles (la antena no detecta nada)")
        return 0
    for n in rows:
        channel = "-" if n.channel is None else str(n.channel)
        rssi = "-" if n.rssi is None else str(n.rssi)
        coords = "" if n.lat is None or n.lon is None else f"  {n.lat}, {n.lon}"
        print(
            f"{n.ssid or '(sin SSID)'}  {n.bssid}  canal {channel}  {rssi} dBm  "
            f"{n.security or '-'}{coords}"
        )
    print(f"{len(rows)} redes wifi visibles desde la antena del PC")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    """Verificar la integridad de la evidencia de una carpeta de sesión.

    Recalcula el SHA-256 de cada artefacto registrado en `hashes.json` y, si
    existe `evidence.json`, comprueba además que los artefactos que declara la
    evidencia coinciden con los ficheros de disco. Imprime el resultado legible
    y devuelve 1 si la cadena de custodia no verifica.
    """
    from .report import verify_evidence
    from .session import sha256_file

    directory = Path(args.carpeta)
    if not directory.is_dir():
        print(f"error: no existe la carpeta de sesión: {directory}", file=sys.stderr)
        return 1

    check = verify_evidence(directory)

    # evidence.json: coherencia entre lo que declara la evidencia y lo que hay en disco.
    evidence_issues: list[str] = []
    evidence_warnings: list[str] = []
    evidence_path = directory / "evidence.json"
    if evidence_path.is_file():
        try:
            evidence: Any = json.loads(evidence_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            evidence = None
            evidence_issues.append(f"no es JSON válido: {exc}")
        if isinstance(evidence, dict):
            for entry in evidence.get("artifacts", []):
                ruta = str(entry.get("ruta") or "")
                if not ruta:
                    evidence_issues.append("un artefacto declarado no tiene ruta")
                    continue
                file = directory / ruta
                if not file.is_file():
                    evidence_issues.append(f"falta el artefacto declarado {ruta}")
                elif sha256_file(file) != entry.get("sha256"):
                    evidence_issues.append(f"hash distinto en {ruta}")
    else:
        evidence_warnings.append("no hay evidence.json: la evidencia no está cerrada con informe")

    ok = bool(check["ok"]) and not evidence_issues
    if args.json:
        payload = dict(check)
        payload["evidence_issues"] = evidence_issues
        payload["evidence_warnings"] = evidence_warnings
        payload["ok"] = ok
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0 if ok else 1

    print(f"verificación de evidencia: {directory}")
    if check.get("error"):
        print(f"error: {check['error']}")
    print(f"artefactos comprobados: {check['comprobados']}")
    for label, items in (
        ("faltan", check["faltan"]),
        ("diferentes", check["diferentes"]),
        ("sin hash registrado", check["sin_hash"]),
    ):
        if items:
            print(f"{label}: {', '.join(items)}")
    if evidence_issues:
        print("evidence.json: " + "; ".join(evidence_issues))
    for warning in evidence_warnings:
        print(f"aviso: {warning}")
    print(
        "resultado: OK, la evidencia verifica"
        if ok
        else "resultado: FALLA, la evidencia no verifica"
    )
    return 0 if ok else 1


def _build_splunk_exporter(cfg: dict[str, Any]) -> Any | None:
    url = cfg["splunk_url"]
    token = cfg["splunk_token"]
    if not url or not token:
        return None
    try:
        from .exporter.splunk_hec import SplunkHecConfig, SplunkHecExporter
    except ImportError:
        print(
            "aviso: Splunk HEC configurado pero httpx no está instalado; "
            "instala el extra con: pip install m5wireless[splunk]",
            file=sys.stderr,
        )
        return None
    verify = cfg["splunk_verify_ssl"]
    if isinstance(verify, str):
        verify = verify.strip().lower() in ("1", "true", "yes", "on")
    config = SplunkHecConfig(url=str(url), token=str(token), verify=bool(verify))
    return SplunkHecExporter(config)


def _cmd_bruce(action: str, args: argparse.Namespace) -> int:
    """Control remoto minimo de Bruce via WebUI (info/reboot/cmd)."""
    from .bruce_api import BruceWebClient, BruceWebError

    url = args.url or BRUCE_WEB_DEFAULT_URL
    try:
        with BruceWebClient(url, username=args.user, password=args.password) as client:
            if action == "info":
                info = client.systeminfo()
                print(json.dumps(info, indent=2, ensure_ascii=False))
                return 0
            if action == "reboot":
                client.reboot()
                print(f"reinicio enviado a {url}")
                return 0
            reply = client.run_command(args.cmnd)
            print(reply.strip())
            print(
                "aviso: con el sniffer activo la WebUI bloquea la shell; "
                "la unica salida limpia es 'm5wireless bruce reboot'"
            )
            return 0
    except BruceWebError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _cmd_ports(args: argparse.Namespace) -> int:
    """Lista puertos serie con una pista de que placa hay detras."""
    from .source.serial_source import list_ports, port_hint

    try:
        ports = list_ports()
    except ImportError:
        print(
            "error: pyserial no esta instalado; instala el extra con: "
            "pip install m5wireless[serial]",
            file=sys.stderr,
        )
        return 3
    if not ports:
        print("no se encontro ningun puerto serial", file=sys.stderr)
        print(
            "pista: comprueba el cable USB, cambia de puerto y vuelve a ejecutar "
            "este comando (el dispositivo suele tardar unos segundos en aparecer)"
        )
        return 2
    for info in ports:
        hint = port_hint(info)
        vid_pid = f"{info.vid}/{info.pid}" if info.vid and info.pid else "-"
        print(f"{info.device}  {vid_pid}  {hint or ''}  {info.description}")
    return 0


def _cmd_pcap_interfaces(args: argparse.Namespace) -> int:
    """Listar las interfaces 802.11 que Scapy puede abrir (source=pcap-live).

    Sin Scapy (extra opcional no instalado) sale 1 con el mensaje instructivo:
    no hay crash ni traceback.
    """
    from .source.pcap_live_source import (
        PcapLiveError,
        availability,
        explain_requirements,
        list_interfaces,
    )

    status = availability()
    if not status["ok"]:
        print(explain_requirements(status), file=sys.stderr)
        return 1
    try:
        interfaces = list_interfaces()
    except (
        PcapLiveError,
        OSError,
        ValueError,
        AttributeError,
    ) as exc:  # sin permisos, sin npcap, sin interfaz
        print(f"error: no se pueden enumerar las interfaces: {exc}", file=sys.stderr)
        return 1
    if not interfaces:
        print(
            "no se encontro ninguna interface 802.11 abrible: conecta la tarjeta "
            "USB, ponla en modo monitor y ejecuta como administrador",
            file=sys.stderr,
        )
        return 2
    for name in interfaces:
        print(name)
    return 0


def _pcap_file_handler(
    collector_box: dict[str, Any], out_dir: Path | None, *, source_tag: SourceType
) -> Callable[[str, bytes], None]:
    """Callback de ficheros pcap compartido por las fuentes binarias.

    Parsea los bytes con ``PcapParser``, guarda el artifact si hay directorio
    y entrega los eventos al colector (que existe cuando el poller arranca:
    ``run`` se invoca despues de construirlo).
    """
    from .parser.pcap import PcapParser

    pcap_parser = PcapParser()

    def on_file(path: str, data: bytes) -> None:
        try:
            events = pcap_parser.parse(data, source=source_tag)
        except Exception:
            logger.exception("no se pudo parsear el pcap %s", path)
            return
        if out_dir is not None:
            (out_dir / Path(path).name).write_bytes(data)
        collector_box["collector"].submit_events(events)

    return on_file


def _cmd_run(args: argparse.Namespace) -> int:
    cfg = _resolve_run_config(args)
    if getattr(args, "demo", False):
        demo_path = _demo_log_path()
        cfg["source"] = "file"
        cfg["log_path"] = str(demo_path)
    # La antena del PC no habla ningún firmware de ESP32: si no se pide otro
    # parser, se usa el de netsh para que el modo auto no reintente Marauder.
    if cfg["source"] == "wlan" and cfg["firmware"] == "auto":
        cfg["firmware"] = "wlan"
    # La captura en vivo de una interfaz en modo monitor tampoco habla un firmware
    # de ESP32: sus lineas las entiende el parser `pcap_live` (G3.3).
    if cfg["source"] == "pcap-live" and cfg["firmware"] == "auto":
        cfg["firmware"] = "pcap_live"
    try:
        parser = get_parser(str(cfg["firmware"]))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    # El canal de ficheros se cablea antes que el colector; la caja se rellena
    # cuando el colector existe (on_file no corre antes: el poller arranca con
    # `run`, ya despues del colector).
    collector_box: dict[str, Any] = {}
    source: AbstractSource
    if cfg["source"] == "bruce":
        from .source.bruce_source import BruceStorageSource
        from .source.bruce_source import artifacts_dir as _ensure_dir

        baudrate = int(cfg["baudrate"])
        source = BruceStorageSource(cfg["port"], baudrate)
        raw_artifacts = getattr(args, "artifacts_dir", None)
        out_dir = _ensure_dir(raw_artifacts) if raw_artifacts else None
        source.observe_files(_pcap_file_handler(collector_box, out_dir, source_tag="serial"))
    elif cfg["source"] == "bruce-web":
        from .source.bruce_web_source import BruceWebSource

        url = str(cfg["url"])
        source = BruceWebSource(
            url,
            username=cfg["bruce_user"],
            password=cfg["bruce_password"],
            fs=str(cfg["bruce_fs"]),
        )
        raw_artifacts = getattr(args, "artifacts_dir", None)
        from .source.bruce_source import artifacts_dir as _ensure_dir

        out_dir = _ensure_dir(raw_artifacts) if raw_artifacts else None
        source.observe_files(_pcap_file_handler(collector_box, out_dir, source_tag="serial"))
    elif cfg["source"] == "sdcard":
        from .source.bruce_source import artifacts_dir as _ensure_dir
        from .source.sd_card_source import SdCardSource

        sdcard_dir = cfg["sdcard_dir"]
        if not sdcard_dir:
            print(
                "error: source=sdcard requiere --sdcard-dir (o M5W_SDCARD_DIR)",
                file=sys.stderr,
            )
            return 2
        root = Path(str(sdcard_dir))
        if not root.is_dir():
            print(f"error: no existe el directorio de la SD: {root}", file=sys.stderr)
            return 2
        print(f"m5wireless: SD {root}")
        source = SdCardSource(root)
        raw_artifacts = getattr(args, "artifacts_dir", None)
        out_dir = _ensure_dir(raw_artifacts) if raw_artifacts else None
        source.observe_files(_pcap_file_handler(collector_box, out_dir, source_tag="sdcard"))
    elif cfg["source"] == "wlan":
        from .source.wlan_source import WlanSource

        source = WlanSource(
            interval=float(cfg["wifi_interval"]),
            interface=cfg["wifi_interface"],
            ttl_sec=cfg["wifi_ttl_sec"],
            max_scans=getattr(args, "max_scans", None),
            tool=None if cfg["wifi_tool"] == "auto" else cfg["wifi_tool"],
        )
        print(
            f"m5wireless: antena wifi del PC, escaneo cada {cfg['wifi_interval']}s "
            f"(interfaz: {cfg['wifi_interface'] or 'todas'}, "
            f"TTL de red {cfg['wifi_ttl_sec'] or 300}s)"
        )
    elif cfg["source"] == "pcap-live":
        from .source.bruce_source import artifacts_dir as _ensure_dir
        from .source.pcap_live_source import (
            PcapLiveSource,
            artifact_name,
            availability,
            explain_requirements,
        )

        status = availability()
        if not status["ok"]:
            print(explain_requirements(status), file=sys.stderr)
            return 1
        interface = cfg["pcap_interface"]
        if not interface:
            print(
                "error: source=pcap-live necesita --interface <nombre o GUID> "
                "(lista con 'm5wireless pcap-interfaces')",
                file=sys.stderr,
            )
            return 2
        raw_artifacts = getattr(args, "artifacts_dir", None)
        out_dir = _ensure_dir(raw_artifacts) if raw_artifacts else None
        artifact = (out_dir / f"pcap_live_{artifact_name(interface)}.pcap") if out_dir else None
        batch = float(cfg["pcap_batch_timeout"] or DEFAULT_PCAP_BATCH_TIMEOUT)
        source = PcapLiveSource(
            interface=str(interface),
            batch_timeout=batch,
            max_seconds=cfg["pcap_duration"],
            max_frames=cfg["pcap_max_frames"],
            pcap_artifact=artifact,
        )
        print(
            f"m5wireless: captura en vivo en {interface} (lotes de {batch}s, "
            "scapy/npcap; solo beacon y probe response, sin inyeccion)"
        )
    elif cfg["source"] == "serial":
        from .source.serial_source import list_ports, pick_port

        baudrate = int(cfg["baudrate"])
        info = pick_port(cfg["port"])
        if info is None:
            print(
                "error: no se encontro ningun puerto serial para autodetecion",
                file=sys.stderr,
            )
            ports = list_ports()
            if ports:
                print("puertos encontrados (usa --port):", file=sys.stderr)
                for found in ports:
                    print(f"  {found.device}  {found.description}", file=sys.stderr)
            else:
                print("pista: ejecuta 'm5wireless ports' con el dispositivo conectado")
            return 2
        from .source.serial_source import port_hint

        desc = info.description if info.description else ""
        hint = port_hint(info)
        print(
            f"m5wireless: serial {info.device} @ {baudrate} ({desc})"
            + (f" [{hint}]" if hint else "")
        )
        source = SerialSource(info.device, baudrate)
    else:
        log_path = Path(str(cfg["log_path"]))
        if not log_path.exists():
            print(f"error: no existe el fichero de log: {log_path}", file=sys.stderr)
            return 2
        # El demo reproduce el log completo de una vez (follow=False); un log
        # real en modo file se sigue como tail -f (follow=True).
        follow = not getattr(args, "demo", False)
        source = FileSource(log_path, follow=follow)
    try:
        from .web.app import create_app
    except ImportError as exc:
        print(
            f"error: faltan dependencias web ({exc}); instala el extra con: "
            "pip install m5wireless[web]",
            file=sys.stderr,
        )
        return 3
    db_path = cfg["db_path"]
    store = SQLiteStore(db_path) if db_path else MemoryStore()
    # G4.1: si la CLI declara la autorizacion de pruebas activas, se anota en la
    # sesion viva antes de arrancar el dashboard. Solo se registra: no se ejecuta
    # ninguna prueba activa (el pipeline sigue siendo pasivo).
    lat, lon, gps_source = _resolve_position(args)
    live = None
    if (
        getattr(args, "active_scan_authorized", False)
        or getattr(args, "active_scan_auth_id", "")
        or lat is not None
        or lon is not None
        or getattr(args, "gps", False)
    ):
        from .session import get_live_session

        live = get_live_session(
            store,
            version_app=__version__,
            active_scan_authorized=getattr(args, "active_scan_authorized", False),
            active_scan_auth_id=getattr(args, "active_scan_auth_id", ""),
            lat=lat,
            lon=lon,
            gps_source=gps_source,
        )
        if getattr(args, "active_scan_authorized", False) or getattr(
            args, "active_scan_auth_id", ""
        ):
            print(
                f"m5wireless: autorizacion de pruebas activas registrada "
                f"(sesion {live.id}: {live.active_scan_status()})"
            )
        if live.lat is not None and live.lon is not None:
            print(
                f"m5wireless: posicion registrada en la sesion viva {live.id} "
                f"({live.lat}, {live.lon}, fuente {live.gps_source or 'manual'})"
            )
    source_type: SourceType = (
        "serial"
        if cfg["source"] in ("serial", "bruce", "bruce-web")
        else "sdcard"
        if cfg["source"] == "sdcard"
        else "wlan"
        if cfg["source"] == "wlan"
        else "pcap-live"
        if cfg["source"] == "pcap-live"
        else "file"
    )
    # G4.3 wardriving: la coordenada de la sesion se estampa en cada red vista,
    # de forma que el wardriving queda en el historico y no solo en la sesion.
    from .location import Position

    position: Position | None = None
    if lat is not None and lon is not None:
        position = Position(lat=lat, lon=lon, source=gps_source or "manual")
    elif live is not None and live.lat is not None and live.lon is not None:
        position = Position(lat=live.lat, lon=live.lon, source=live.gps_source or "sesion")
    collector = Collector(
        source,
        parser,
        store,
        source_type=source_type,
        position_provider=lambda: position,
    )
    collector_box["collector"] = collector
    exporter = _build_splunk_exporter(cfg)
    if getattr(args, "no_web", False):
        # Headless (G4.3): se procesa la fuente y se sale. Sirbe para wardriving
        # sin dashboard y para comprobar en disco que las redes quedan con coordenada.
        import asyncio

        print(
            f"m5wireless: modo sin web ({cfg['source']})"
            + (
                f"; posicion {lat}, {lon}"
                if lat is not None and lon is not None
                else "; sin posicion"
            )
        )
        try:
            asyncio.run(collector.run())
        finally:
            stats = collector.stats()
        networks = store.get_networks()
        positioned = [n for n in networks if n.lat is not None and n.lon is not None]
        print(
            f"m5wireless: {stats['lines']} lineas, {stats['events']} eventos, "
            f"{stats['errors']} errores"
        )
        print(f"m5wireless: {len(positioned)}/{len(networks)} redes con coordenada")
        for network in positioned[:20]:
            print(
                f"  {network.ssid or '(sin SSID)'} {network.bssid} -> "
                f"{network.lat}, {network.lon} (fuente {network.gps_source or 'no declarada'})"
            )
        store.close()
        return 0
    # Directorio de datos de la instancia: donde vive `.ui_token` (0600). Con
    # SQLite es el directorio de la BD; sin ella, `data/` junto al CWD.
    data_dir = Path(str(db_path)).parent if db_path else Path("data")
    app = create_app(store, collector=collector, exporter=exporter, data_dir=data_dir)
    import uvicorn

    host = str(cfg["host"])
    port = int(cfg["web_port"])
    if getattr(args, "demo", False):
        print(f"m5wireless: DEMO (log de ejemplo: {cfg['log_path']})")
    print(f"m5wireless: fuente={cfg['source']} web=http://{host}:{port}")
    print(
        "m5wireless: sesion de la UI: token en M5W_UI_TOKEN o en "
        f"{data_dir / '.ui_token'} (solo localhost)"
    )
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


def _add_gps_args(parser: argparse.ArgumentParser) -> None:
    """Anadir la posicion opcional (G4.2) a un subcomando.

    `--lat/--lon` son la via defendible (el operador decide); `--gps` activa la
    deteccion automatica (NMEA serie si se da `--gps-port`, y la API de
    localizacion de Windows). Si ninguna funciona, la sesion se queda sin
    coordenadas y el export geo/kml lo declara en lugar de inventarlas.
    """
    parser.add_argument("--lat", type=float, default=None, help="latitud WGS84 (p. ej. 40.4)")
    parser.add_argument("--lon", type=float, default=None, help="longitud WGS84 (p. ej. -3.7)")
    parser.add_argument(
        "--gps",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "intentar la posicion desde el hardware: GPS serie NMEA (--gps-port) "
            "o la API de localizacion de Windows"
        ),
    )
    parser.add_argument(
        "--gps-port",
        default=None,
        help="puerto serie del GPS NMEA (p. ej. COM3); implica lectura NMEA con --gps",
    )
    parser.add_argument(
        "--gps-baudrate", type=int, default=9600, help="baudios del GPS serie (defecto 9600)"
    )
    parser.add_argument(
        "--gps-source",
        default="",
        help="etiqueta de la fuente de la coordenada (manual, nmea, windows, environment)",
    )


def _resolve_position(args: argparse.Namespace) -> tuple[float | None, float | None, str]:
    """Resolver (lat, lon, fuente) de los argumentos; None si no hay posicion.

    Los intentos fallidos se imprimen en stderr: una sesion sin coordenadas debe
    explicar por qué no las tiene, no dejar el hueco silencioso.
    """
    from .location import detect_position

    position, notes = detect_position(
        lat=getattr(args, "lat", None),
        lon=getattr(args, "lon", None),
        want_nmea=bool(getattr(args, "gps", False)) and bool(getattr(args, "gps_port", None)),
        gps_port=str(getattr(args, "gps_port", "") or ""),
        gps_baudrate=int(getattr(args, "gps_baudrate", 9600) or 9600),
        want_windows=bool(getattr(args, "gps", False)),
    )
    for note in notes:
        print(note, file=sys.stderr)
    if position is None:
        if getattr(args, "gps", False) or getattr(args, "lat", None) is not None:
            print(
                "aviso: la sesion queda sin coordenadas; el export geojson/kml lo declara explicitamente",
                file=sys.stderr,
            )
        return None, None, str(getattr(args, "gps_source", "") or "")
    source = str(getattr(args, "gps_source", "") or position.source)
    print(f"m5wireless: posicion {position.lat:.6f}, {position.lon:.6f} (fuente: {source})")
    return position.lat, position.lon, source


def _add_session_metadata_args(parser: argparse.ArgumentParser) -> None:
    """Anadir los cuatro metadatos de defendibilidad a un subcomando de sesion.

    Sin ellos la sesion se crea con huecos silenciosos: el informe no puede
    decir quien, donde, con que dispositivo y sobre que alcance se ha evaluado.
    """
    parser.add_argument("--operador", default="", help="tecnico que realiza la evaluacion")
    parser.add_argument(
        "--lugar",
        default="",
        help="lugar de la evaluacion (oficina, planta, domicilio)",
    )
    parser.add_argument(
        "--alcance",
        default="",
        help="alcance declarado: que redes o sistemas se evaluan",
    )
    parser.add_argument(
        "--dispositivo",
        default="",
        help="dispositivo de captura (p. ej. M5StickC Plus2, ESP32 con Bruce)",
    )
    parser.add_argument(
        "--active-scan-auth-id",
        dest="active_scan_auth_id",
        default="",
        help=(
            "referencia de la autorizacion escrita para pruebas activas "
            "(p. ej. Aut-123). Se registra; no se ejecuta ninguna prueba"
        ),
    )
    parser.add_argument(
        "--active-scan-authorized",
        dest="active_scan_authorized",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "declarar que existe autorizacion escrita para pruebas activas "
            "(--no-active-scan-authorized para retirarla)"
        ),
    )
    _add_gps_args(parser)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="m5wireless",
        description="Pipeline de datos y dashboard para firmwares WiFi de hardware hacking en ESP32.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_p = subparsers.add_parser("run", help="captura + dashboard web (por defecto)")
    run_p.add_argument(
        "--source",
        choices=("serial", "file", "bruce", "bruce-web", "sdcard", "wlan", "pcap-live"),
        default=None,
        help=(
            "serial = Marauder/Evil-M5Project en vivo; bruce = CLI Bruce + poller de "
            "storage; bruce-web = WebUI HTTP de Bruce (sin serial); sdcard = capturas "
            "de una SD montada en el PC (Bruce/Marauder/Flipper/Hound); "
            "wlan = antena WiFi del propio PC (netsh en Windows, iw/nmcli en Linux, "
            "sin hardware externo); "
            "pcap-live = interfaz USB WiFi en modo promiscuo/monitor (scapy + npcap, "
            "extra [pcap-live])"
        ),
    )
    run_p.add_argument(
        "--demo",
        action="store_true",
        help="modo demo: reproduce el log de ejemplo incluido, sin hardware",
    )
    run_p.add_argument(
        "--port", default=None, help="puerto serial (p. ej. COM3); None = autodetección"
    )
    run_p.add_argument("--baudrate", type=int, default=None)
    run_p.add_argument("--log-path", default=None, help="fichero del log (source=file)")
    run_p.add_argument("--firmware", default=None, help="auto | marauder | evil_m5project")
    run_p.add_argument("--host", default=None)
    run_p.add_argument("--web-port", dest="web_port", type=int, default=None)
    run_p.add_argument("--url", default=None, help="URL de la WebUI de Bruce (source=bruce-web)")
    run_p.add_argument(
        "--user", default=None, help="usuario WebUI (source=bruce-web; fabrica: admin)"
    )
    run_p.add_argument(
        "--password",
        default=None,
        help="password WebUI (source=bruce-web; fabrica: bruce)",
    )
    run_p.add_argument(
        "--fs",
        default=None,
        choices=("SD", "LittleFS"),
        help="sistema de ficheros donde vive BrucePCAP (solo source=bruce-web; "
        "defecto SD; usa LittleFS si el dispositivo no tiene tarjeta)",
    )
    run_p.add_argument(
        "--sdcard-dir",
        dest="sdcard_dir",
        default=None,
        help="directorio donde esta montada la SD (source=sdcard; o M5W_SDCARD_DIR)",
    )
    run_p.add_argument(
        "--wifi-interval",
        dest="wifi_interval",
        type=float,
        default=None,
        help="segundos entre escaneos de la antena wifi (source=wlan; defecto 5)",
    )
    run_p.add_argument(
        "--wifi-interface",
        dest="wifi_interface",
        default=None,
        help="nombre de la interfaz wifi (source=wlan; defecto: todas)",
    )
    run_p.add_argument(
        "--wifi-ttl",
        dest="wifi_ttl_sec",
        type=int,
        default=None,
        help="segundos que una red sigue considerandose visible sin reaparecer "
        "(source=wlan; defecto 300, o M5W_WLAN_TTL_SEC). Las redes nunca se borran",
    )
    run_p.add_argument(
        "--wlan-tool",
        dest="wifi_tool",
        choices=("netsh", "iw", "nmcli"),
        default=None,
        help="herramienta de escaneo de la antena (source=wlan): netsh (Windows), "
        "iw (Linux, puede pedir root), nmcli (Linux, sin root). Defecto: auto",
    )
    run_p.add_argument(
        "--interface",
        "--pcap-interface",
        dest="pcap_interface",
        default=None,
        help="interfaz 802.11 en modo monitor (nombre o GUID npcap) para "
        "source=pcap-live; tambien M5W_PCAP_INTERFACE",
    )
    run_p.add_argument(
        "--pcap-batch",
        dest="pcap_batch_timeout",
        type=float,
        default=None,
        help=f"segundos de cada lote de sniffing (source=pcap-live; defecto {DEFAULT_PCAP_BATCH_TIMEOUT})",
    )
    run_p.add_argument(
        "--pcap-duration",
        dest="pcap_duration",
        type=float,
        default=None,
        help="segundos totales de captura (source=pcap-live; defecto: sin limite)",
    )
    run_p.add_argument(
        "--pcap-max-frames",
        dest="pcap_max_frames",
        type=int,
        default=None,
        help="maximo de frames leidos (source=pcap-live; defecto: sin limite)",
    )
    run_p.add_argument(
        "--artifacts-dir",
        dest="artifacts_dir",
        default=None,
        help="guardar los pcaps extraidos como artifacts (source=bruce/bruce-web/sdcard)",
    )
    run_p.add_argument(
        "--max-scans",
        dest="max_scans",
        type=int,
        default=None,
        help="numero de escaneos de la antena wifi antes de parar (source=wlan; defecto: sin limite)",
    )
    run_p.add_argument(
        "--no-web",
        action="store_true",
        help="no levantar el dashboard: procesar la fuente y salir (útil para wardriving sin UI)",
    )
    run_p.add_argument("--db-path", default=None, help="SQLite persistente; sin valor = memoria")
    run_p.add_argument("--config", default=None, help="fichero m5wireless.toml específico")
    _add_gps_args(run_p)
    run_p.set_defaults(func=_cmd_run)

    bruce_p = subparsers.add_parser(
        "bruce", help="control remoto de Bruce via WebUI HTTP (info/reboot/cmd)"
    )
    bruce_sub = bruce_p.add_subparsers(dest="bruce_action", required=True)
    for name, help_text in (
        ("info", "systeminfo: version y uso de almacenamiento"),
        ("reboot", "reinicia el dispositivo (unica salida limpia del sniffer)"),
        ("cmd", "ejecuta un comando de la shell serial remota"),
    ):
        p = bruce_sub.add_parser(name, help=help_text)
        p.add_argument(
            "--url",
            default=None,
            help=f"URL de la WebUI (por defecto {BRUCE_WEB_DEFAULT_URL})",
        )
        p.add_argument("--user", default=None, help="usuario WebUI (fabrica: admin)")
        p.add_argument("--password", default=None, help="password WebUI (fabrica: bruce)")
        if name == "cmd":
            p.add_argument("cmnd", help="comando de la shell de Bruce")
        p.set_defaults(func=lambda a, _action=name: _cmd_bruce(_action, a))

    ports_p = subparsers.add_parser(
        "ports", help="listar puertos serie y pistas de placa (M5Stick/ESP32)"
    )
    ports_p.set_defaults(func=_cmd_ports)

    pcap_if_p = subparsers.add_parser(
        "pcap-interfaces",
        help="listar las interfaces 802.11 que Scapy puede abrir (source=pcap-live)",
    )
    pcap_if_p.set_defaults(func=_cmd_pcap_interfaces)

    export_p = subparsers.add_parser(
        "export",
        help="conversion offline de un log (csv/json) o export de una sesion (stix/geojson/kml)",
    )
    export_sub = export_p.add_subparsers(dest="format", required=False)
    for fmt in ("csv", "json"):
        fmt_p = export_sub.add_parser(fmt, help=f"log -> {fmt.upper()}")
        fmt_p.add_argument("--input", required=True)
        fmt_p.add_argument("--firmware", default="auto")
        fmt_p.add_argument("--output", required=True)
        fmt_p.set_defaults(func=lambda a, f=fmt: _cmd_export(f, a))
    # Export de sesion: `m5wireless export --session <id> --fmt stix|geojson|kml`.
    export_p.add_argument("--session", default=None, help="id de la sesion a exportar")
    export_p.add_argument(
        "--fmt",
        choices=("stix", "geojson", "kml"),
        default=None,
        help="formato del export de sesion (stix, geojson o kml)",
    )
    export_p.add_argument(
        "--output", default=None, help="ruta del bundle (sin --output se imprime a stdout)"
    )
    export_p.add_argument("--severidad", default=None, help="filtrar hallazgos por severidad")
    export_p.add_argument("--estado", default=None, help="filtrar hallazgos por estado de triaje")
    export_p.add_argument(
        "--db", default=None, help="SQLite (por defecto M5W_DB_PATH o m5wireless.db)"
    )
    export_p.set_defaults(func=_cmd_export_bundle)

    snap_p = subparsers.add_parser("snapshot", help="guardar el dashboard HTML periódicamente")
    snap_p.add_argument("--url", default="http://localhost:8000")
    snap_p.add_argument("--interval", type=float, default=60.0)
    snap_p.add_argument("--dir", default="snapshots")
    snap_p.add_argument(
        "--max", type=int, default=None, help="número máximo de snapshots (debug/tests)"
    )
    snap_p.set_defaults(func=_cmd_snapshot)

    session_p = subparsers.add_parser(
        "session",
        help="crear una sesion de evaluacion con sus metadatos (operador, lugar, alcance, dispositivo)",
    )
    session_p.add_argument("--nombre", required=True, help="nombre de la sesion")
    session_p.add_argument("--cliente", default="", help="cliente de la evaluacion")
    _add_session_metadata_args(session_p)
    session_p.add_argument(
        "--source",
        choices=("file", "serial", "sdcard", "bruce", "bruce-web"),
        default="file",
        help="fuente de datos de la sesion",
    )
    session_p.add_argument("--root", default="data/sessions", help="carpeta de sesiones")
    session_p.add_argument(
        "--db", default=None, help="SQLite (por defecto M5W_DB_PATH o m5wireless.db)"
    )
    session_p.set_defaults(func=_cmd_session)

    report_p = subparsers.add_parser(
        "report", help="generar el informe (Markdown/HTML/PDF) y la evidencia de una sesion"
    )
    report_p.add_argument("--session", required=True, help="id de la sesion, p. ej. 20261024-demo")
    report_p.add_argument(
        "--fmt",
        default="md,html",
        help=(
            "formatos separados por coma: md, html, pdf (por defecto md y html). "
            "pdf requiere chromium; su ruta se fija con M5W_CHROMIUM_PATH"
        ),
    )
    report_p.add_argument("--root", default="data/sessions", help="carpeta de sesiones")
    report_p.add_argument(
        "--db", default=None, help="SQLite de la sesion (por defecto M5W_DB_PATH o m5wireless.db)"
    )
    _add_session_metadata_args(report_p)
    report_p.set_defaults(func=_cmd_report)

    close_p = subparsers.add_parser(
        "close", help="cerrar una sesion: evaluar reglas, informe, evidencia y webhook"
    )
    close_p.add_argument("--session", required=True, help="id de la sesion, p. ej. 20261024-demo")
    close_p.add_argument("--root", default="data/sessions", help="carpeta de sesiones")
    close_p.add_argument(
        "--db", default=None, help="SQLite (por defecto M5W_DB_PATH o m5wireless.db)"
    )
    close_p.add_argument("--csv", default=None, help="ademas escribir los hallazgos a este CSV")
    close_p.add_argument("--webhook", default=None, help="URL de webhook (o M5W_WEBHOOK_URL)")
    close_p.add_argument(
        "--webhook-kind",
        default=None,
        choices=("generic", "discord", "cef"),
        help="formato del payload (se autodetecta para Discord)",
    )
    _add_session_metadata_args(close_p)
    close_p.set_defaults(func=_cmd_close)

    findings_p = subparsers.add_parser("findings", help="exportar hallazgos a CSV o JSON")
    findings_p.add_argument("--session", required=True)
    findings_p.add_argument(
        "--output",
        default=None,
        help="ruta de destino; sin --output y con --fmt json se imprime a stdout",
    )
    findings_p.add_argument(
        "--fmt",
        choices=("csv", "json"),
        default="csv",
        help="formato de salida (csv por defecto)",
    )
    findings_p.add_argument("--severidad", default=None, help="filtrar por severidad")
    findings_p.add_argument("--estado", default=None, help="filtrar por estado de triaje")
    findings_p.add_argument("--db", default=None)
    findings_p.set_defaults(func=_cmd_export_findings)

    diff_p = subparsers.add_parser(
        "diff",
        help="comparar dos sesiones del mismo alcance: BSSID nuevos, desaparecidos, seguridad, canal y clientes",
    )
    diff_p.add_argument("--session-a", required=True, help="id de la sesion base (antes)")
    diff_p.add_argument("--session-b", required=True, help="id de la sesion comparada (despues)")
    diff_p.add_argument("--root", default="data/sessions", help="carpeta de sesiones")
    diff_p.add_argument(
        "--fmt",
        choices=("md", "html", "json"),
        default="md",
        help="formato de la salida (md por defecto)",
    )
    diff_p.add_argument(
        "--output", default=None, help="fichero de destino; sin --output se imprime"
    )
    diff_p.set_defaults(func=_cmd_diff)

    demo_p = subparsers.add_parser(
        "demo", help="demo reproducible: fixture sinteticos -> sesion cerrada -> informe"
    )
    demo_p.add_argument("--db", default=None, help="SQLite de la demo (por defecto data/demo.db)")
    demo_p.add_argument(
        "--root", default=None, help="carpeta de sesiones (por defecto data/sessions)"
    )
    demo_p.add_argument("--webhook", default=None, help="URL de webhook para avisar del cierre")
    demo_p.add_argument(
        "--webhook-kind",
        default=None,
        choices=("generic", "discord", "cef"),
        help="formato del payload: generic (JSON), discord o cef (linea CEF por hallazgo)",
    )
    demo_p.add_argument("--serve", action="store_true", help="arrancar el dashboard tras la demo")
    demo_p.add_argument("--host", default="127.0.0.1")
    demo_p.add_argument("--port", type=int, default=8000)
    demo_p.add_argument("--cliente", default="Cliente demo", help="nombre del cliente de la demo")
    _add_session_metadata_args(demo_p)
    demo_p.set_defaults(func=_cmd_demo)

    deliver_p = subparsers.add_parser(
        "deliver",
        help="copiar el entregable de una sesion cerrada a la carpeta del cliente",
    )
    deliver_p.add_argument("--session", required=True, help="id de la sesion")
    deliver_p.add_argument("--root", default="data/sessions", help="carpeta de sesiones")
    deliver_p.add_argument(
        "--db", default=None, help="SQLite (por defecto M5W_DB_PATH o m5wireless.db)"
    )
    deliver_p.add_argument(
        "--dest",
        default=None,
        help="carpeta raiz de entregables (por defecto M5W_DELIVER_DIR o ./deliverables)",
    )
    deliver_p.add_argument(
        "--cliente",
        default=None,
        help="nombre de la carpeta del cliente (por defecto el cliente de la sesion)",
    )
    deliver_p.add_argument(
        "--force", action="store_true", help="sobrescribir si la carpeta ya existe"
    )
    deliver_p.set_defaults(func=_cmd_deliver)

    verify_p = subparsers.add_parser(
        "verify",
        help="verificar la integridad (SHA-256) de la evidencia de una carpeta de sesión",
    )
    verify_p.add_argument(
        "carpeta",
        help="carpeta de la sesión, p. ej. C:\\Temp\\f3sessions\\20261031-demo-de-evaluacion",
    )
    verify_p.add_argument("--json", action="store_true", help="salida en JSON para máquinas")
    verify_p.set_defaults(func=_cmd_verify)

    wifi_p = subparsers.add_parser(
        "wifi",
        help="escaneo de la antena wifi del propio PC (una pasada, sin levantar la web)",
    )
    wifi_p.add_argument(
        "--interface", default=None, help="nombre de la interfaz wifi (defecto: todas)"
    )
    wifi_p.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="segundos entre escaneos (solo informativo en esta pasada)",
    )
    wifi_p.add_argument(
        "--ttl",
        dest="ttl_sec",
        type=int,
        default=None,
        help="segundos de TTL de visibilidad de una red (defecto 300, o M5W_WLAN_TTL_SEC)",
    )
    wifi_p.add_argument(
        "--tool",
        dest="wlan_tool",
        choices=("netsh", "iw", "nmcli"),
        default=None,
        help="herramienta de escaneo (defecto: netsh en Windows, iw/nmcli en Linux)",
    )
    wifi_p.add_argument("--json", action="store_true", help="salida en JSON para máquinas")
    _add_gps_args(wifi_p)
    wifi_p.set_defaults(func=_cmd_wifi)

    mcp_p = subparsers.add_parser(
        "mcp",
        help="servidor MCP local por stdio (sesiones, hallazgos, informe y cierre)",
    )
    mcp_p.add_argument(
        "--db",
        default=None,
        help="SQLite (por defecto M5W_DB_PATH o m5wireless.db); ':memory:' para memoria",
    )
    mcp_p.add_argument("--root", default="data/sessions", help="carpeta de sesiones")
    mcp_p.add_argument(
        "--manual",
        action="store_true",
        help="forzar la implementacion JSON-RPC manual aunque el SDK mcp este instalado",
    )
    mcp_p.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada ``m5wireless``. Devuelve el código de salida."""
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("detenido por el usuario")
        return 130


if __name__ == "__main__":
    sys.exit(main())
