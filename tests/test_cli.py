"""Tests de la CLI unificada (Fase 5)."""

from __future__ import annotations

import csv
import hashlib
import http.server
import json
import threading
import time
from pathlib import Path

import pytest

from m5wireless import cli
from m5wireless.session import sha256_file


def test_version_prints_package_version(capsys: pytest.CaptureFixture[str]) -> None:
    import m5wireless

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0
    assert m5wireless.__version__ in capsys.readouterr().out


def test_export_csv_offline(marauder_log_path: Path, tmp_path: Path) -> None:
    output = tmp_path / "out.csv"
    rc = cli.main(
        [
            "export",
            "csv",
            "--input",
            str(marauder_log_path),
            "--firmware",
            "marauder",
            "--output",
            str(output),
        ]
    )
    assert rc == 0
    with output.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == list(cli.CSV_COLUMNS)
    # El fixture marauder produce 4 eventos.
    assert len(rows) == 5
    assert all(row[3] in ("network_seen", "client_associated") for row in rows[1:])


def test_export_json_offline(marauder_log_path: Path, tmp_path: Path) -> None:
    output = tmp_path / "out.json"
    rc = cli.main(
        [
            "export",
            "json",
            "--input",
            str(marauder_log_path),
            "--firmware",
            "marauder",
            "--output",
            str(output),
        ]
    )
    assert rc == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert isinstance(data, list) and len(data) == 4
    assert set(data[0]) >= {"timestamp", "firmware", "event_type", "bssid", "rssi", "raw_line"}


def test_export_missing_input_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        [
            "export",
            "csv",
            "--input",
            str(tmp_path / "nope.log"),
            "--firmware",
            "marauder",
            "--output",
            str(tmp_path / "o.csv"),
        ]
    )
    assert rc == 2
    assert "no existe" in capsys.readouterr().err


def test_run_missing_log_file_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(["run", "--source", "file", "--log-path", str(tmp_path / "missing.log")])
    assert rc == 2
    assert "no existe" in capsys.readouterr().err


def test_snapshot_saves_html(tmp_path: Path) -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>dashboard</body></html>")

        def log_message(self, *args: object) -> None:  # silencio.
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        rc = cli.main(
            [
                "snapshot",
                "--url",
                f"http://127.0.0.1:{port}",
                "--interval",
                "0.05",
                "--dir",
                str(tmp_path / "snaps"),
                "--max",
                "2",
            ]
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert rc == 0
    snaps = sorted((tmp_path / "snaps").glob("snapshot-*.html"))
    assert len(snaps) == 2
    assert "dashboard" in snaps[0].read_text(encoding="utf-8")


def test_config_precedence_cli_over_env_over_toml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    toml = tmp_path / "m5wireless.toml"
    toml.write_text(
        '[run]\nweb_port = 9000\n[splunk]\nurl = "https://splunk:8088"\n', encoding="utf-8"
    )
    monkeypatch.setenv("M5W_WEB_PORT", "9100")

    # toml < env:
    args = cli.build_parser().parse_args(["run", "--config", str(toml)])
    cfg = cli._resolve_run_config(args)
    assert cfg["web_port"] == 9100
    assert cfg["splunk_url"] == "https://splunk:8088"

    # env < CLI:
    args_cli = cli.build_parser().parse_args(["run", "--config", str(toml), "--web-port", "9200"])
    cfg_cli = cli._resolve_run_config(args_cli)
    assert cfg_cli["web_port"] == 9200


def test_splunk_exporter_built_only_with_url_and_token(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Sin URL/token: no exporter.
    assert (
        cli._build_splunk_exporter(
            {"splunk_url": None, "splunk_token": "t", "splunk_verify_ssl": True}
        )
        is None
    )
    monkeypatch.setenv("M5W_SPLUNK_HEC_URL", "https://splunk:8088/services/collector/event")
    monkeypatch.setenv("M5W_SPLUNK_HEC_TOKEN", "tok-abc")
    cfg = {
        "splunk_url": "https://splunk:8088/services/collector/event",
        "splunk_token": "tok-abc",
        "splunk_verify_ssl": True,
    }
    exporter = cli._build_splunk_exporter(cfg)
    assert exporter is not None
    assert exporter.verify is True
    # verify=False solo con configuracion explicita.
    cfg["splunk_verify_ssl"] = "false"
    exporter_off = cli._build_splunk_exporter(cfg)
    assert exporter_off is not None and exporter_off.verify is False


def test_bruce_subcommand_parses() -> None:
    args = cli.build_parser().parse_args(["bruce", "reboot", "--url", "http://1.2.3.4"])
    assert args.url == "http://1.2.3.4"
    cmd_args = cli.build_parser().parse_args(["bruce", "cmd", "power reboot"])
    assert cmd_args.cmnd == "power reboot"


def test_run_source_bruce_web_parses() -> None:
    args = cli.build_parser().parse_args(
        [
            "run",
            "--source",
            "bruce-web",
            "--url",
            "http://1.2.3.4",
            "--user",
            "admin",
            "--password",
            "bruce",
        ]
    )
    assert args.source == "bruce-web"
    assert args.url == "http://1.2.3.4"
    assert args.user == "admin"
    assert args.password == "bruce"


def test_run_source_bruce_web_fs_parses() -> None:
    args = cli.build_parser().parse_args(
        [
            "run",
            "--source",
            "bruce-web",
            "--fs",
            "LittleFS",
        ]
    )
    assert args.fs == "LittleFS"


def test_bruce_web_default_url_is_softap_ip() -> None:
    # El softAP del firmware v1.15 fija 172.0.0.1/24 (wifi_common.cpp).
    assert cli.BRUCE_WEB_DEFAULT_URL == "http://172.0.0.1"


def test_bruce_info_against_local_server(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`m5wireless bruce info` de punta a punta contra un servidor local."""

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/systeminfo":
                body = json.dumps({"BRUCE_VERSION": "1.2.3"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args: object) -> None:  # silencio.
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    try:
        rc = cli.main(["bruce", "info", "--url", f"http://127.0.0.1:{port}"])
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert rc == 0
    assert "BRUCE_VERSION" in capsys.readouterr().out


def test_demo_cli_creates_session_with_five_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Paso 6: `m5wireless demo` deja una sesion cerrada con 5 hallazgos e informe."""
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    rc = cli.main(["demo", "--db", str(db), "--root", str(root)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "hallazgos: 5" in out
    session_id = next(
        line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("sesion:")
    )
    directory = root / session_id
    assert (directory / "report.md").is_file()
    assert (directory / "report.html").is_file()
    assert (directory / "findings.csv").is_file()
    csv_text = (directory / "findings.csv").read_text(encoding="utf-8")
    assert csv_text.count("\n") == 6  # cabecera + 5 hallazgos

    # D3: el store es la unica fuente de verdad. El informe debe listar las redes
    # que citan los hallazgos, no decir "Sin redes registradas".
    report = (directory / "report.md").read_text(encoding="utf-8")
    assert "Redes observadas: 5" in report
    assert "clientes observados: 2" in report
    assert "Sin redes registradas" not in report
    for bssid in (
        "11:22:33:44:55:01",
        "11:22:33:44:55:02",
        "22:33:44:55:66:77",
        "99:88:77:66:55:44",
        "a8:bb:cc:dd:ee:01",
    ):
        assert bssid in report

    # D4: el informe lleva la version real de la aplicacion, no "sin version".
    from m5wireless import __version__

    assert f"Aplicacion: Spectra {__version__}" in report
    assert "sin version" not in report


def _markdown_section(markdown: str, title: str) -> str:
    """Contenido de una seccion '## titulo' hasta la siguiente seccion de nivel 2."""
    block = markdown.split(f"## {title}", 1)[1]
    return block.split("\n## ", 1)[0]


def test_demo_report_is_internally_coherent(tmp_path: Path) -> None:
    """T-F1-06 (d): el demo regenera un informe coherente.

    El resumen ejecutivo, la tabla de hallazgos y el anexo tecnico tienen que decir lo
    mismo: mismas redes, mismos clientes y mismos hallazgos. Si alguien reintroduce la
    contradiccion (anexo vacio con hallazgos que citan redes), este test falla.
    """
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    rc = cli.main(["demo", "--db", str(db), "--root", str(root)])
    assert rc == 0
    directory = next((p for p in root.iterdir() if (p / "report.md").is_file()), None)
    assert directory is not None, "el demo no ha dejado informe en la carpeta de sesion"
    markdown = (directory / "report.md").read_text(encoding="utf-8")
    html = (directory / "report.html").read_text(encoding="utf-8")

    annex = _markdown_section(markdown, "Anexo tecnico")
    network_rows = [
        line
        for line in annex.split("### Redes observadas", 1)[1]
        .split("### Clientes observados", 1)[0]
        .splitlines()
        if line.startswith("| `")
    ]
    client_rows = [
        line
        for line in annex.split("### Clientes observados", 1)[1].splitlines()
        if line.startswith("| `")
    ]
    finding_rows = [
        line
        for line in _markdown_section(markdown, "Hallazgos").splitlines()
        if line.startswith("| ") and not line.startswith("| # ")
    ]
    detail_sections = [
        line for line in markdown.splitlines() if line.startswith("### ") and "(" in line
    ]
    summary_table = [
        line
        for line in _markdown_section(markdown, "Resumen ejecutivo").splitlines()
        if line.startswith("| ")
        and not line.startswith("| Severidad")
        and not line.startswith("|---")
    ]
    total_from_table = sum(int(line.split("|")[2].strip()) for line in summary_table)

    assert len(network_rows) == 5
    assert len(client_rows) == 2
    assert len(finding_rows) == len(detail_sections) == 5
    assert total_from_table == 5
    assert "Redes observadas: 5" in markdown
    assert "clientes observados: 2" in markdown
    assert "5 redes" in markdown.split("## Alcance y metodo")[0]
    assert "2 clientes" in markdown.split("## Alcance y metodo")[0]
    assert "Sin redes registradas" not in markdown and "Sin redes registradas" not in html
    assert "Sin datos observados" not in markdown and "Sin datos observados" not in html

    # Cada BSSID citado por un hallazgo aparece en el anexo: resumen y anexo coinciden.
    for line in finding_rows:
        rule_id = line.split("`")[1]
        assert rule_id in markdown
    for bssid in ("11:22:33:44:55:01", "a8:bb:cc:dd:ee:01", "11:22:33:44:55:02"):
        assert any(bssid in row for row in network_rows)
        assert bssid in html


def test_demo_cli_declares_metadata_in_the_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """T-F1-03: `m5wireless demo` admite operador, lugar, alcance y dispositivo."""
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    rc = cli.main(
        [
            "demo",
            "--db",
            str(db),
            "--root",
            str(root),
            "--cliente",
            "Acme SL",
            "--operador",
            "Sammi",
            "--lugar",
            "Planta 3",
            "--alcance",
            "Redes autorizadas del piso 2",
            "--dispositivo",
            "M5StickC Plus2",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "aviso: metadatos sin declarar" not in captured.err
    session_id = next(
        line.split(":", 1)[1].strip()
        for line in captured.out.splitlines()
        if line.startswith("sesion:")
    )
    payload = json.loads((root / session_id / "session.json").read_text(encoding="utf-8"))
    assert payload["operador"] == "Sammi"
    assert payload["lugar"] == "Planta 3"
    assert payload["alcance"] == "Redes autorizadas del piso 2"
    assert payload["dispositivo"] == "M5StickC Plus2"
    report = (root / session_id / "report.md").read_text(encoding="utf-8")
    assert "Operador: Sammi" in report
    assert "Lugar: Planta 3" in report
    assert "Dispositivo: M5StickC Plus2" in report
    assert "Alcance declarado: Redes autorizadas del piso 2" in report
    assert "Metadatos sin declarar" not in report


def test_demo_cli_without_metadata_warns_and_says_no_declarado(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """T-F1-03: un hueco de metadatos se avisa y se escribe, no se calla."""
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    rc = cli.main(["demo", "--db", str(db), "--root", str(root)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "aviso: metadatos sin declarar" in captured.err
    session_id = next(
        line.split(":", 1)[1].strip()
        for line in captured.out.splitlines()
        if line.startswith("sesion:")
    )
    report = (root / session_id / "report.md").read_text(encoding="utf-8")
    assert "Metadatos sin declarar" in report
    assert "defendibilidad" in report
    assert "Lugar: no declarado" in report
    assert "Dispositivo: no declarado" in report
    html = (root / session_id / "report.html").read_text(encoding="utf-8")
    assert "Metadatos sin declarar" in html
    assert "defendibilidad" in html


def test_session_subcommand_creates_session_with_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """T-F1-03: `m5wireless session` crea la sesion con sus cuatro metadatos."""
    db = tmp_path / "ses.db"
    root = tmp_path / "sessions"
    rc = cli.main(
        [
            "session",
            "--nombre",
            "Auditoria WiFi",
            "--db",
            str(db),
            "--root",
            str(root),
            "--cliente",
            "Acme",
            "--operador",
            "Sammi",
            "--lugar",
            "Oficina",
            "--alcance",
            "2,4 GHz del laboratorio",
            "--dispositivo",
            "Bruce ESP32",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    session_id = next(
        line.split(":", 1)[1].strip()
        for line in captured.out.splitlines()
        if line.startswith("sesion:")
    )
    payload = json.loads((root / session_id / "session.json").read_text(encoding="utf-8"))
    assert payload["estado"] == "abierta"
    assert payload["operador"] == "Sammi"
    assert payload["lugar"] == "Oficina"
    assert payload["alcance"] == "2,4 GHz del laboratorio"
    assert payload["dispositivo"] == "Bruce ESP32"
    assert "aviso: metadatos sin declarar" not in captured.err


def test_session_subcommand_warns_when_metadata_is_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "ses.db"
    root = tmp_path / "sessions"
    rc = cli.main(["session", "--nombre", "Suelta", "--db", str(db), "--root", str(root)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "aviso: metadatos sin declarar" in captured.err
    assert "no declarado" in captured.out


def test_close_cli_declares_metadata_before_closing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """T-F1-03: los metadatos pasados en `close` se escriben en la sesion y en el informe."""
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    cli.main(["demo", "--db", str(db), "--root", str(root)])
    capsys.readouterr()
    session_id = next(
        (root / name).name for name in sorted(p.name for p in root.iterdir() if p.is_dir())
    )
    rc = cli.main(
        [
            "close",
            "--session",
            session_id,
            "--db",
            str(db),
            "--root",
            str(root),
            "--lugar",
            "Planta 2",
            "--dispositivo",
            "M5StickC",
        ]
    )
    assert rc == 0
    payload = json.loads((root / session_id / "session.json").read_text(encoding="utf-8"))
    assert payload["lugar"] == "Planta 2"
    assert payload["dispositivo"] == "M5StickC"
    report = (root / session_id / "report.md").read_text(encoding="utf-8")
    assert "Lugar: Planta 2" in report
    assert "META-LUGAR" not in report


def test_close_cli_writes_csv_and_reports_integrity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    cli.main(["demo", "--db", str(db), "--root", str(root)])
    capsys.readouterr()
    session_id = next(
        (root / name).name for name in sorted(p.name for p in root.iterdir() if p.is_dir())
    )
    rc = cli.main(
        [
            "close",
            "--session",
            session_id,
            "--db",
            str(db),
            "--root",
            str(root),
            "--csv",
            str(tmp_path / "hallazgos.csv"),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "integridad: verificada" in out
    assert (tmp_path / "hallazgos.csv").is_file()


def test_findings_cli_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    cli.main(["demo", "--db", str(db), "--root", str(root)])
    capsys.readouterr()
    session_id = next(
        (root / name).name for name in sorted(p.name for p in root.iterdir() if p.is_dir())
    )
    rc = cli.main(
        ["findings", "--session", session_id, "--output", str(tmp_path / "f.csv"), "--db", str(db)]
    )
    assert rc == 0
    assert "hallazgos ->" in capsys.readouterr().out
    assert (tmp_path / "f.csv").is_file()


def _demo_session(tmp_path: Path) -> tuple[str, Path]:
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    cli.main(["demo", "--db", str(db), "--root", str(root)])
    session_id = next(
        (root / name).name for name in sorted(p.name for p in root.iterdir() if p.is_dir())
    )
    return session_id, root


def test_deliver_copies_closed_session(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    session_id, root = _demo_session(tmp_path)
    dest = tmp_path / "entregables"
    rc = cli.main(
        [
            "deliver",
            "--session",
            session_id,
            "--root",
            str(root),
            "--db",
            str(tmp_path / "demo.db"),
            "--dest",
            str(dest),
            "--cliente",
            "Acme/2026",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    target = dest / "Acme2026"
    assert target.is_dir(), out
    entregable = next(child for child in target.iterdir() if child.is_dir())
    assert (entregable / "report.md").is_file()
    assert (entregable / "report.html").is_file()
    assert (entregable / "evidence.json").is_file()
    assert "integridad: verificada" in out


def test_deliver_refuses_unknown_session(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    cli.main(["demo", "--db", str(db), "--root", str(root)])
    capsys.readouterr()
    rc = cli.main(
        [
            "deliver",
            "--session",
            "no-existe",
            "--root",
            str(root),
            "--db",
            str(db),
            "--dest",
            str(tmp_path / "out"),
        ]
    )
    assert rc == 1
    assert "no encontrada" in capsys.readouterr().err


def test_deliver_refuses_open_session(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = tmp_path / "demo.db"
    root = tmp_path / "sessions"
    from m5wireless.session import create_session
    from m5wireless.store import SQLiteStore

    store = SQLiteStore(db)
    session = create_session(store, "Sesion viva", root=root)
    store.close()
    rc = cli.main(
        [
            "deliver",
            "--session",
            session.id,
            "--root",
            str(root),
            "--db",
            str(db),
            "--dest",
            str(tmp_path / "out"),
        ]
    )
    assert rc == 1
    assert "no esta cerrada" in capsys.readouterr().err


def test_deliver_refuses_overwrite_and_tampered_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    session_id, root = _demo_session(tmp_path)
    dest = tmp_path / "entregables"
    args = [
        "deliver",
        "--session",
        session_id,
        "--root",
        str(root),
        "--db",
        str(tmp_path / "demo.db"),
        "--dest",
        str(dest),
    ]
    cli.main(args)
    capsys.readouterr()
    assert cli.main(args) == 1
    assert "ya existe" in capsys.readouterr().err
    assert cli.main(args + ["--force"]) == 0

    directory = root / session_id
    (directory / "report.md").write_text("manipulado", encoding="utf-8")
    assert cli.main(args + ["--force"]) == 1
    assert "evidencia no verifica" in capsys.readouterr().err


def test_verify_passes_with_intact_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    # T-F3-04: la demo imprime tambien el PDF, asi que report.pdf entra en la
    # evidencia cuando hay navegador; sin navegador la demo avisa y se queda en 3.
    expected = 4 if (directory / "report.pdf").is_file() else 3
    rc = cli.main(["verify", str(directory)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "resultado: OK" in out
    assert f"artefactos comprobados: {expected}" in out


def test_verify_fails_when_a_report_is_tampered(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    (directory / "report.md").write_text("manipulado", encoding="utf-8")
    rc = cli.main(["verify", str(directory)])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "diferentes: report.md" in out
    assert "FALLA" in out


def test_verify_fails_when_an_artifact_is_tampered(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    artifact = next(p for p in (directory / "artifacts").iterdir() if p.is_file())
    artifact.write_bytes(artifact.read_bytes() + b"\x00")
    rc = cli.main(["verify", str(directory)])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert artifact.relative_to(directory).as_posix() in out


def test_verify_fails_when_evidence_json_is_tampered(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    evidence = json.loads((directory / "evidence.json").read_text(encoding="utf-8"))
    evidence["artifacts"][0]["sha256"] = "0" * 64
    (directory / "evidence.json").write_text(
        json.dumps(evidence, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    rc = cli.main(["verify", str(directory)])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "evidence.json: hash distinto" in out


def test_verify_reports_unregistered_artifact(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    (directory / "artifacts" / "extra.bin").write_bytes(b"extra")
    rc = cli.main(["verify", str(directory)])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "sin hash registrado: artifacts/extra.bin" in out


def test_verify_json_output_and_missing_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    expected = 4 if (directory / "report.pdf").is_file() else 3
    capsys.readouterr()
    rc = cli.main(["verify", str(directory), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["ok"] is True and payload["comprobados"] == expected
    assert cli.main(["verify", str(tmp_path / "no-existe")]) == 1
    assert "no existe la carpeta" in capsys.readouterr().err


# --- T-F3-05: tests de la cadena de custodia -------------------------------------------
#
# Cubren tres cosas que hasta ahora no estaban atadas:
#   (a) la demo deja AL MENOS UN artefacto real hasheado en hashes.json;
#   (b) `verify` pasa con la evidencia intacta y FALLA si se cambia un byte de un
#       artefacto (no solo si se añade o se borra el fichero);
#   (c) las rutas de hashes.json son relativas y en POSIX, para que la evidencia
#       se pueda verificar en otro equipo (Windows, Linux o Mac).
# Todo se crea en tmp_path: nunca en data/, que es la carpeta real de trabajo.


def test_demo_leaves_at_least_one_artifact_hashed_in_hashes_json(tmp_path: Path) -> None:
    """(a) Sin artefactos hasheados, hashes.json es un inventario vacio y verify no tiene nada que comprobar."""
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    entries = json.loads((directory / "hashes.json").read_text(encoding="utf-8"))["artifacts"]
    assert len(entries) >= 1, "la demo cerro la sesion sin registrar ningun artefacto"
    for entry in entries:
        file = directory / entry["ruta"]
        assert file.is_file(), f"artefacto registrado pero ausente: {entry['ruta']}"
        assert len(entry["sha256"]) == 64 and all(c in "0123456789abcdef" for c in entry["sha256"])
        assert entry["bytes"] == file.stat().st_size
        assert sha256_file(file) == entry["sha256"], f"hash desactualizado: {entry['ruta']}"


def test_verify_passes_with_intact_demo_evidence_in_tmp_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """(b) La evidencia tal cual sale de la demo verifica: exit 0 y resultado OK.

    Ademas la carpeta de la sesion esta bajo tmp_path, no bajo data/: la prueba
    no escribe en la evidencia real del usuario.
    """
    inicio = time.time()
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    assert directory.is_relative_to(tmp_path), "la sesion de la demo se escribio fuera de tmp_path"
    # El id de la demo lleva la fecha del dia, asi que puede existir ya una carpeta
    # homonima creada por un servidor o una demo real de hoy (data/sessions). Lo que
    # este test debe garantizar es que ESTA ejecucion no la ha tocado: si existe,
    # su mtime es anterior al arranque del test.
    real = Path("data") / "sessions" / session_id
    assert not real.exists() or real.stat().st_mtime < inicio, "la demo escribio en data/"
    rc = cli.main(["verify", str(directory)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "resultado: OK" in out
    assert "artefactos comprobados:" in out


def test_verify_fails_when_a_single_byte_of_an_artifact_is_flipped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """(b) Se altera UN byte del interior de un artefacto: el tamano no cambia y verify FALLA.

    Es el caso real de manipulacion (editar un pcap sin cambiar el tamano). Un test
    que solo appende bytes no detecta una reescritura in situ.
    """
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    artifact = next(p for p in (directory / "artifacts").iterdir() if p.is_file())
    original = artifact.read_bytes()
    data = bytearray(original)
    index = len(data) // 2
    data[index] ^= 0xFF
    artifact.write_bytes(bytes(data))
    assert artifact.stat().st_size == len(original), "el byte flip debe conservar el tamano"
    assert sha256_file(artifact) != hashlib.sha256(original).hexdigest()
    rc = cli.main(["verify", str(directory)])
    out = capsys.readouterr().out
    assert rc == 1, out
    relative = artifact.relative_to(directory).as_posix()
    assert f"diferentes: {relative}" in out
    assert "FALLA" in out


def test_hashes_json_paths_are_relative_and_posix(tmp_path: Path) -> None:
    """(c) Las rutas de hashes.json son relativas a la sesion, con separador POSIX y sin unidad.

    Si se guardara una ruta absoluta de Windows, la evidencia no se podria verificar
    al mover la carpeta a otro equipo (o a Linux/Mac).
    """
    session_id, root = _demo_session(tmp_path)
    directory = root / session_id
    entries = json.loads((directory / "hashes.json").read_text(encoding="utf-8"))["artifacts"]
    assert entries, "hashes.json vacio: no hay rutas que validar"
    for entry in entries:
        ruta = entry["ruta"]
        assert not Path(ruta).is_absolute(), f"ruta absoluta en hashes.json: {ruta}"
        assert not ruta.startswith("/"), f"ruta absoluta en hashes.json: {ruta}"
        assert "\\" not in ruta, f"separador Windows en hashes.json: {ruta}"
        assert ":" not in ruta, f"unidad de disco en la ruta: {ruta}"
        assert ".." not in Path(ruta).parts, f"la ruta sale de la carpeta de la sesion: {ruta}"
        # Normalizada POSIX: coincide con la ruta real del fichero, relativa a la sesion.
        real = (directory / ruta).resolve().relative_to(directory.resolve())
        assert ruta == real.as_posix(), f"ruta no normalizada: {ruta} != {real.as_posix()}"
        assert entry["nombre"] == Path(ruta).name, f"nombre y ruta no coinciden: {entry['nombre']}"
