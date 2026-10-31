"""El gate de accesibilidad y responsive esta enlazado y documentado (T-F5-03).

Estos tests no necesitan navegador: blindan que el script de un comando existe,
que su interfaz es la documentada y que CI y docs lo referencian. La ejecucion
real (axe-core y 390 px) la hace el propio script en CI y en local.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GATE = REPO / "scripts" / "a11y_gate.py"
CI = REPO / ".github" / "workflows" / "ci.yml"
USO = REPO / "docs" / "uso.md"
INSTALACION = REPO / "docs" / "instalacion.md"
AXE_CHECK = REPO / "scripts" / "axe_check.js"
RESPONSIVE_CHECK = REPO / "scripts" / "responsive_check.js"


def test_script_de_un_comando_existe_y_acepta_ayuda() -> None:
    assert GATE.exists(), "falta scripts/a11y_gate.py"
    proc = subprocess.run(
        [sys.executable, str(GATE), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for opcion in ("--port", "--width", "--paths", "--cdp"):
        assert opcion in proc.stdout, f"el gate no documenta {opcion}"


def test_ci_ejecuta_el_gate() -> None:
    ci = CI.read_text(encoding="utf-8")
    assert "a11y_gate.py" in ci, "el workflow ci.yml no invoca el gate a11y"
    assert "axe-core" in ci, "el workflow no instala axe-core"


def test_docs_documentan_el_comando_exacto() -> None:
    uso = USO.read_text(encoding="utf-8")
    assert "python scripts/a11y_gate.py" in uso, "uso.md no da el comando exacto del gate"
    assert "serious" in uso and "critical" in uso, "uso.md no fija el umbral de axe"
    assert "390" in uso, "uso.md no documenta la comprobacion a 390 px"
    instalacion = INSTALACION.read_text(encoding="utf-8")
    assert "a11y_gate.py" in instalacion, "instalacion.md no menciona el gate"
    assert "axe-core" in instalacion, "instalacion.md no declara el requisito axe-core"


def test_el_gate_no_depende_de_data_axe_demo() -> None:
    gate = GATE.read_text(encoding="utf-8")
    assert "data/axe_demo" not in gate, "el gate no debe depender de data/axe_demo"
    assert "axe_demo" not in AXE_CHECK.read_text(encoding="utf-8")
    assert "axe_demo" not in RESPONSIVE_CHECK.read_text(encoding="utf-8")
