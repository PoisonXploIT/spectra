"""Gate de accesibilidad y responsive de la consola Spectra (T-F5-03).

Un solo comando:

    python scripts/a11y_gate.py

Que hace, en este orden:

1. Asegura un Chrome/Chromium headless con DevTools Protocol (CDP) en
   http://127.0.0.1:9222; si no esta levantado, lo arranca el propio script.
2. Monta un estado limpio propio en una carpeta temporal: la demo sintetica
   (`m5wireless demo`) crea una sesion cerrada con 5 hallazgos. No se usan los
   fixtures de demostracion previos ni las sesiones del usuario, y la carpeta se
   borra al acabar.
3. Levanta el dashboard en un puerto efimero (por defecto 8123).
4. Ejecuta axe-core (`scripts/axe_check.js`) y la comprobacion de desbordamiento
   a 390 px (`scripts/responsive_check.js`) en `/` y en `/evaluacion`.
5. Imprime el resumen y sale `0` si no hay violaciones `serious`/`critical` y no
   hay desbordamiento horizontal; `1` si el gate falla; `2` si faltan requisitos
   (Node, axe-core o navegador).

Requisitos: Node 18+ (usa el WebSocket global), axe-core en `node_modules` y un
Chrome/Chromium. En CI se instalan con `npm install --no-save axe-core` y
`apt-get install -y chromium`. El binario se puede fijar con `M5W_CHROME_BIN`.

Uso:
    python scripts/a11y_gate.py --width 390
    python scripts/a11y_gate.py --port 8123 --paths /,/evaluacion
    python scripts/a11y_gate.py --cdp http://127.0.0.1:9222
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
AXE_SCRIPT = REPO / "scripts" / "axe_check.js"
RESPONSIVE_SCRIPT = REPO / "scripts" / "responsive_check.js"
AXE_CORE = REPO / "node_modules" / "axe-core" / "axe.min.js"

CHROME_CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)
PLAYWRIGHT_CACHE = Path.home() / ".cache" / "ms-playwright"


def _fetch(url: str, timeout: float = 3.0) -> str:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def cdp_alive(cdp: str) -> bool:
    try:
        _fetch(f"{cdp}/json/version", timeout=3.0)
        return True
    except (urllib.error.URLError, OSError, ValueError):
        return False


def find_chrome() -> str | None:
    """Binario de Chrome/Chromium: M5W_CHROME_BIN, rutas habituales o Playwright."""
    candidates: list[str] = []
    env_bin = os.environ.get("M5W_CHROME_BIN", "").strip()
    if env_bin:
        candidates.append(env_bin)
    candidates.extend(CHROME_CANDIDATES)
    if PLAYWRIGHT_CACHE.exists():
        candidates.extend(str(path) for path in PLAYWRIGHT_CACHE.glob("**/chrome"))
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    return None


def ensure_browser(cdp: str) -> subprocess.Popen[bytes] | None:
    """Devolver el proceso del navegador lanzado por el gate, o None si ya estaba vivo."""
    if cdp_alive(cdp):
        return None
    chrome = find_chrome()
    if chrome is None:
        return None
    port = urllib.parse.urlsplit(cdp).port or 9222
    proc = subprocess.Popen(
        [
            chrome,
            "--headless=new",
            "--no-sandbox",
            f"--remote-debugging-port={port}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(30):
        if cdp_alive(cdp):
            return proc
        time.sleep(1.0)
    return proc


def run_node(script: Path, url: str, width: int, cdp: str) -> tuple[int, str]:
    command = ["node", str(script), url, str(width)]
    env = dict(os.environ, M5W_CDP=cdp)
    started = time.time()
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        cwd=str(REPO),
        env=env,
    )
    chunks: list[str] = []
    try:
        for line in proc.stdout:
            chunks.append(line)
            print(f"    | {line.rstrip()}")
            if time.time() - started > 180:
                proc.kill()
                return 2, "TIMEOUT: " + " ".join(command) + " no termino en 180 s"
    except Exception as error:  # pragma: no cover - defensive
        proc.kill()
        return 2, f"ERROR: {error}"
    proc.wait(timeout=10)
    elapsed = time.time() - started
    print(f"  ({script.name} {url}: {elapsed:.1f} s)")
    return proc.returncode, "".join(chunks)


def parse_json_line(output: str) -> dict[str, object]:
    for line in reversed(output.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {}


def wait_for_server(port: int, attempts: int = 40) -> bool:
    url = f"http://127.0.0.1:{port}/"
    for _ in range(attempts):
        try:
            _fetch(url, timeout=3.0)
            return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.5)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8123, help="puerto efimero del dashboard (8123)")
    parser.add_argument("--width", type=int, default=390, help="ancho de viewport a comprobar (390)")
    parser.add_argument(
        "--paths",
        default="/,/evaluacion",
        help="paginas a pasar por el gate, separadas por coma (/,/evaluacion)",
    )
    parser.add_argument(
        "--cdp",
        default=os.environ.get("M5W_CDP_GATE", "http://127.0.0.1:9333"),
        help="endpoint CDP del navegador del gate (http://127.0.0.1:9333). Si no responde, se arranca un Chrome propio.",
    )
    args = parser.parse_args()

    node = subprocess.run(["node", "--version"], capture_output=True, text=True, check=False)
    if node.returncode != 0:
        print("REQUISITO: falta Node (18+). Instale Node o use el navegador con CDP.")
        return 2
    if not AXE_CORE.exists():
        print("REQUISITO: falta axe-core. Ejecuta: npm install --no-save axe-core")
        return 2

    browser = ensure_browser(args.cdp)
    if not cdp_alive(args.cdp):
        print("REQUISITO: no hay Chrome/Chromium con CDP accesible en", args.cdp)
        print("  arranca: chrome --headless=new --remote-debugging-port=9222 about:blank")
        if browser is not None:
            browser.terminate()
        return 2

    workdir = Path(tempfile.mkdtemp(prefix="m5w-a11y-gate-"))
    db = workdir / "gate.db"
    root = workdir / "sesiones"
    server: subprocess.Popen[str] | None = None
    failures: list[str] = []
    exit_code = 0

    try:
        # Estado limpio propio: la demo sintetica (5 hallazgos, sesion cerrada)
        # se crea en una carpeta temporal, sin fixtures previos en el repo.
        server = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "m5wireless.cli",
                "demo",
                "--serve",
                "--db",
                str(db),
                "--root",
                str(root),
                "--host",
                "127.0.0.1",
                "--port",
                str(args.port),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        if not wait_for_server(args.port):
            output = server.stdout.read() if server.stdout else ""
            print("FALLO: el dashboard no respondio en el puerto", args.port)
            print(output)
            return 1

        base = f"http://127.0.0.1:{args.port}"
        print(f"estado limpio: demo sintetica en {workdir.name} (estado propio, sin fixtures previos)")
        print(f"dashboard: {base}  viewport objetivo: {args.width} px")

        for path in (item.strip() for item in args.paths.split(",") if item.strip()):
            url = f"{base}{path}"

            code, output = run_node(AXE_SCRIPT, url, args.width, args.cdp)
            data = parse_json_line(output)
            blocking = int(data.get("violaciones_blocking", -1))
            total = int(data.get("violaciones_total", -1))
            rendered = bool(data.get("renderizado", True))
            if not rendered:
                print(f"axe {path}: la pagina no renderizo hallazgos (JS de la consola roto) -> FALLA")
                failures.append(f"render {path}")
                exit_code = 1
            if code == 0 and rendered:
                print(f"axe {path}: {total} violaciones, {blocking} blocking (serious/critical) -> OK")
            elif code == 1:
                print(f"axe {path}: {blocking} violaciones blocking -> FALLA")
                print(output)
                failures.append(f"axe {path}")
                exit_code = 1
            else:
                print(f"axe {path}: no se pudo ejecutar (exit {code}) -> FALLA")
                print(output)
                failures.append(f"axe {path} (error)")
                exit_code = 1

            code, output = run_node(RESPONSIVE_SCRIPT, url, args.width, args.cdp)
            data = parse_json_line(output)
            if code == 0:
                print(
                    f"responsive {path} a {args.width} px: scrollWidth "
                    f"{data.get('scrollWidth')}, {data.get('elementos_desbordados')} desbordados -> OK"
                )
            elif code == 1:
                print(f"responsive {path} a {args.width} px: desbordamiento -> FALLA")
                print(output)
                failures.append(f"responsive {path}")
                exit_code = 1
            else:
                print(f"responsive {path}: no se pudo ejecutar (exit {code}) -> FALLA")
                print(output)
                failures.append(f"responsive {path} (error)")
                exit_code = 1

        if exit_code == 0:
            print("GATE A11Y OK: 0 violaciones serious/critical y 0 desbordamiento a", args.width, "px")
        else:
            print("GATE A11Y FALLA en:", ", ".join(failures))
        return exit_code
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
        if browser is not None:
            browser.terminate()
            try:
                browser.wait(timeout=10)
            except subprocess.TimeoutExpired:
                browser.kill()
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
