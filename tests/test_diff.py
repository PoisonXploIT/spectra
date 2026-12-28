"""Tests del diff entre sesiones (G2.1).

Dos fixtures sinteticos consecutivos (demo1 y demo2, misma oficina y mismo
alcance) representan dos pasadas sobre el mismo sitio: una red pasa de wpa2 a
open, otra cambia de canal, una gana clientes, aparece una nueva y otra
desaparece.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from m5wireless.cli import main
from m5wireless.comparison import (
    DiffResult,
    NetworkSnapshot,
    SessionSnapshot,
    compare_sessions,
    compare_snapshots,
    diff_to_dict,
    diff_to_markdown,
    load_session_snapshot,
    normalize_security,
)
from m5wireless.report.diff_html import diff_to_html

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "diff"


def _write_evidence(directory: Path, payload: dict[str, Any]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "evidence.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


@pytest.fixture()
def fixtures_root() -> Path:
    return FIXTURE_ROOT


def test_snapshots_load_from_evidence(fixtures_root: Path) -> None:
    a = load_session_snapshot(fixtures_root, "demo1")
    b = load_session_snapshot(fixtures_root, "demo2")
    assert a.session_id == "demo1"
    assert b.alcance == "oficina-norte"
    # El BSSID 'AA:BB:CC:DD:EE:01' es el mismo que 'aa:bb:cc:dd:ee:01'.
    assert all(network.bssid == network.bssid.lower() for network in b.networks)
    # Deduplicacion: el segundo registro de 11:22:33:44:55:01 (open) gana.
    oficina_a = [n for n in b.networks if n.bssid == "11:22:33:44:55:01"]
    assert len(oficina_a) == 1
    assert oficina_a[0].security == "open"
    assert oficina_a[0].n_clients == 4


def test_diff_detects_all_change_types(fixtures_root: Path) -> None:
    diff = compare_sessions(fixtures_root, "demo1", "demo2")
    new_bssids = {n.bssid for n in diff.new_networks}
    gone_bssids = {n.bssid for n in diff.removed_networks}
    assert new_bssids == {"cd:de:f0:11:22:33"}
    assert gone_bssids == {"aa:bb:cc:dd:ee:01"}
    assert {c.bssid for c in diff.security_changes} == {"11:22:33:44:55:01"}
    assert {c.bssid for c in diff.channel_changes} == {"99:88:77:66:55:44"}
    assert {c.bssid for c in diff.client_changes} == {"11:22:33:44:55:01"}
    assert diff.same_scope is True
    assert diff.total_changes() == 5
    assert diff.has_changes()


def test_wpa2_a_open_genera_fila_de_cambio() -> None:
    """El caso exigido por la tarea: una red que pasa de wpa2 a open."""
    a = SessionSnapshot(
        session_id="demo1",
        networks=(
            NetworkSnapshot(
                bssid="11:22:33:44:55:01", ssid="Oficina-A", channel=6, security="wpa2"
            ),
        ),
    )
    b = SessionSnapshot(
        session_id="demo2",
        networks=(
            NetworkSnapshot(
                bssid="11:22:33:44:55:01", ssid="Oficina-A", channel=6, security="open"
            ),
        ),
    )
    diff = compare_snapshots(a, b)
    assert len(diff.security_changes) == 1
    change = diff.security_changes[0]
    assert (change.before, change.after) == ("wpa2", "open")
    assert not diff.channel_changes
    assert not diff.new_networks
    assert not diff.removed_networks
    assert diff.unchanged == ()


def test_markdown_tiene_secciones_y_tablas(fixtures_root: Path) -> None:
    diff = compare_sessions(fixtures_root, "demo1", "demo2")
    text = diff_to_markdown(diff)
    for section in (
        "## BSSIDs nuevos",
        "## BSSIDs desaparecidos",
        "## Cambio de seguridad",
        "## Cambio de canal",
        "## Cambio en numero de clientes",
        "## Cambio de SSID",
    ):
        assert section in text
    # La seccion de seguridad trae la fila wpa2 -> open.
    security_block = text.split("## Cambio de seguridad", 1)[1].split("## Cambio de canal", 1)[0]
    assert "wpa2" in security_block and "open" in security_block
    assert "| Delta |" in text and "+2" in text
    # La seccion vacia se dice con texto, no con una tabla vacia.
    assert "Sin cambios detectados." in text


def test_json_es_serializable_y_completo(fixtures_root: Path) -> None:
    diff = compare_sessions(fixtures_root, "demo1", "demo2")
    payload = diff_to_dict(diff)
    text = json.dumps(payload)
    loaded = json.loads(text)
    assert loaded["schema"] == "m5wireless/diff/1.0"
    assert loaded["total_changes"] == 5
    for key in (
        "new_networks",
        "removed_networks",
        "security_changes",
        "channel_changes",
        "client_changes",
        "ssid_changes",
        "unchanged",
    ):
        assert key in loaded


def test_html_escapea_contenido_procedente_de_datos() -> None:
    a = SessionSnapshot(
        session_id="a",
        networks=(NetworkSnapshot(bssid="11:22:33:44:55:01", ssid="<script>x</script>"),),
    )
    b = SessionSnapshot(
        session_id="b",
        networks=(
            NetworkSnapshot(bssid="11:22:33:44:55:01", ssid="<script>x</script>", channel=7),
        ),
    )
    html = diff_to_html(compare_snapshots(a, b))
    assert "<script>x</script>" not in html
    assert "&lt;script&gt;" in html
    assert "Cambio de canal" in html


def test_cli_diff_markdown(fixtures_root: Path, capsys: pytest.CapFile) -> None:
    code = main(
        [
            "diff",
            "--session-a",
            "demo1",
            "--session-b",
            "demo2",
            "--root",
            str(fixtures_root),
            "--fmt",
            "md",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "# Diff entre sesiones" in out
    assert "## BSSIDs nuevos" in out
    assert "cd:de:f0:11:22:33" in out
    assert "cambios detectados: 5" in out


def test_cli_diff_json_y_salida_a_fichero(
    fixtures_root: Path, tmp_path: Path, capsys: pytest.CapFile
) -> None:
    out_file = tmp_path / "diff.json"
    code = main(
        [
            "diff",
            "--session-a",
            "demo1",
            "--session-b",
            "demo2",
            "--root",
            str(fixtures_root),
            "--fmt",
            "json",
            "--output",
            str(out_file),
        ]
    )
    assert code == 0
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["session_a"] == "demo1"
    assert payload["security_changes"][0]["before"] == "wpa2"
    assert payload["security_changes"][0]["after"] == "open"


def test_cli_diff_sesion_inexistente(fixtures_root: Path, capsys: pytest.CapFile) -> None:
    code = main(
        [
            "diff",
            "--session-a",
            "demo1",
            "--session-b",
            "no-existe",
            "--root",
            str(fixtures_root),
        ]
    )
    err = capsys.readouterr().err
    assert code == 1
    assert "no existe la carpeta" in err


def test_fallback_networks_json(tmp_path: Path) -> None:
    """Una sesion sin evidence.json pero con networks.json tambien se compara."""
    directory = tmp_path / "s1"
    directory.mkdir()
    (directory / "networks.json").write_text(
        json.dumps(
            [
                {
                    "bssid": "AABBCCDDEEFF",
                    "ssid": "Red",
                    "channel": 5,
                    "security": "WPA2",
                    "n_clients": 3,
                },
            ]
        ),
        encoding="utf-8",
    )
    snapshot = load_session_snapshot(tmp_path, "s1")
    assert snapshot.networks[0].bssid == "aa:bb:cc:dd:ee:ff"
    assert snapshot.networks[0].n_clients == 3


def test_orden_estable_entre_ejecuciones(fixtures_root: Path) -> None:
    first = diff_to_markdown(compare_sessions(fixtures_root, "demo1", "demo2"))
    second = diff_to_markdown(compare_sessions(fixtures_root, "demo1", "demo2"))
    assert first == second


def test_sin_cambios_no_inventa_cambios(fixtures_root: Path) -> None:
    diff: DiffResult = compare_sessions(fixtures_root, "demo1", "demo1")
    assert diff.total_changes() == 0
    assert not diff.has_changes()
    assert len(diff.unchanged) == 4


def test_normalize_security_une_sinonimos() -> None:
    assert normalize_security("WPA2") == "wpa2"
    assert normalize_security("None") == "open"
    assert normalize_security("") is None
    assert normalize_security(None) is None
    assert normalize_security("  Open  ") == "open"
    assert normalize_security("wpa3-personal") == "wpa3-personal"


def test_diff_no_puede_cruzar_alcances_distintos(tmp_path: Path) -> None:
    _write_evidence(
        tmp_path / "casa",
        {
            "session": {"id": "casa", "alcance": "domicilio"},
            "networks": [
                {"bssid": "11:22:33:44:55:01", "ssid": "Casa", "channel": 1, "security": "wpa2"}
            ],
        },
    )
    _write_evidence(
        tmp_path / "trabajo",
        {
            "session": {"id": "trabajo", "alcance": "oficina-norte"},
            "networks": [
                {"bssid": "11:22:33:44:55:01", "ssid": "Casa", "channel": 1, "security": "wpa2"}
            ],
        },
    )
    diff = compare_sessions(tmp_path, "casa", "trabajo")
    assert diff.same_scope is False
    assert diff.total_changes() == 0
    assert "Aviso" in diff_to_markdown(diff)
