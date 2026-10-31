"""Gate de cobertura local de findings/ y report/ (T-F5-02).

Reproduce en la maquina de desarrollo los dos pasos del gate de CI, para poder
revisar el umbral antes de subir un cambio. Necesita que antes se haya ejecutado
pytest con --cov (deja el fichero .coverage en la raiz del repo).

Uso:
    python scripts/coverage_gate.py
    python scripts/coverage_gate.py --umbral 95

Sale con codigo 1 si findings/ o report/ quedan por debajo del umbral.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

UMBRALES = {
    "findings": "*/m5wireless/findings/*",
    "report": "*/m5wireless/report/*",
}

_TOTAL_RE = re.compile(r"^TOTAL\s+(\d+)\s+(\d+)\s+(\d+)%", re.MULTILINE)


def _run_coverage(include: str, umbral: int) -> tuple[int, str]:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "coverage",
            "report",
            f"--fail-under={umbral}",
            f"--include={include}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--umbral", type=int, default=90, help="Umbral minimo de cobertura (90)")
    args = parser.parse_args()

    fallos: list[str] = []
    for nombre, include in UMBRALES.items():
        code, out = _run_coverage(include, args.umbral)
        match = _TOTAL_RE.search(out)
        total = match.group(3) if match else "sin datos"
        print(f"{nombre}: {total}% (umbral {args.umbral}%) -> {'OK' if code == 0 else 'FALLA'}")
        if code != 0:
            fallos.append(nombre)

    if fallos:
        print(f"Gate de cobertura FALLA en: {', '.join(fallos)}")
        return 1
    print("Gate de cobertura OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
