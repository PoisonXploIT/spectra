"""Tests del frontend (Fase 4): / sirve el dashboard y los assets estaticos.

El comportamiento SSE en vivo ya esta cubierto en test_sse.py; aqui solo se
verifica la capa HTML/estatico y el endpoint de consola que alimenta el
panel de lineas raw.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi import FastAPI
from fastapi.testclient import TestClient
from web_auth import TEST_TOKEN, auth_client

from m5wireless.store import MemoryStore
from m5wireless.web import create_app


@pytest.fixture
def app(seeded_store: MemoryStore) -> FastAPI:
    return create_app(seeded_store, session_token=TEST_TOKEN)


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return auth_client(app)


def test_root_serves_dashboard_html(client: TestClient) -> None:
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]
    body = res.text
    # Estructura minima del dashboard.
    assert 'id="networks-table"' in body
    assert 'id="console"' in body
    assert 'href="/static/css/style.css"' in body
    assert 'src="/static/js/dashboard.js"' in body


def test_root_page_shows_the_canonical_tagline(client: TestClient) -> None:
    """T-F4-01: la pagina / muestra la frase canonica de posicionamiento.

    La tagline se inyecta desde `brand_tagline()`, cuyo defecto es la frase
    registrada en SEGUIMIENTO.md; se comprueba literal (con la coma y el punto
    finales) en el span de marca.
    """
    body = client.get("/").text
    canonical = (
        "Spectra convierte una captura WiFi en un informe defendible con hallazgos, "
        "evidencia y cadena de custodia."
    )
    assert f'<span class="brand-tagline">{canonical}</span>' in body


def test_tagline_moves_from_topbar_to_footer_with_version(client: TestClient) -> None:
    """T-F6-01 S1.3: la tagline sale del topbar y se muestra en el pie con la version.

    La cabecera queda logo + wordmark + nav. El pie lleva la tagline y la version
    (`v<__version__>`), sustituida por `_render_page` desde `{{app_version}}`.
    """
    from m5wireless import __version__

    for path in ("/", "/evaluacion"):
        body = client.get(path).text
        topbar = body.split('<nav class="nav"', 1)[0]
        assert 'class="brand-tagline"' not in topbar, f"la tagline sigue en la cabecera de {path}"
        assert '<footer class="footer">' in body, f"{path} no tiene pie"
        assert 'class="footer-version">v' + __version__ in body, f"{path} no muestra la version"


def test_root_page_has_serial_console_input_disabled_by_default(client: TestClient) -> None:
    """T-F6-01 S2.3: la consola de comandos existe y viene deshabilitada.

    `dashboard.js` la habilita solo si `/api/status` reporta fuente serial; en la
    demo (fuente file) el input y el boton siguen deshabilitados.
    """
    body = client.get("/").text
    assert 'id="serial-form"' in body
    assert 'id="serial-input"' in body
    assert 'id="serial-send"' in body
    assert 'maxlength="200"' in body
    assert 'id="serial-input" type="text" maxlength="200"' in body
    assert body.count("disabled") >= 2
    assert 'id="serial-hint"' in body
    js = client.get("/static/js/dashboard.js").text
    assert "/api/serial/send" in js
    assert 'data.source === "serial"' in js
    css = client.get("/static/css/style.css").text
    assert ".console-send" in css
    assert ".console-cmd" in css


def test_root_head_positioning_is_assessment_not_dashboard(client: TestClient) -> None:
    """T-F4-03: el <title> y la meta description de / se posicionan como consola.

    La raiz ya no se vende como dashboard ni como monitorizacion en tiempo real:
    se anuncia como consola de evaluacion con hallazgos e informe, con la marca
    visible (Spectra por defecto, o M5W_BRAND_NAME si esta configurada).
    """
    body = client.get("/").text
    head = body.split("</head>", 1)[0]
    assert "dashboard" not in head
    assert "monitorizacion en tiempo real" not in head
    assert "consola de evaluacion" in head
    assert "hallazgos" in head
    assert "informe" in head
    assert "Spectra" in head
    assert "{{brand_name}}" not in head


def test_root_serves_dashboard_with_empty_store() -> None:
    app = create_app(MemoryStore(), session_token=TEST_TOKEN)
    with auth_client(app) as client:
        res = client.get("/")
    assert res.status_code == 200
    assert 'id="networks-table"' in res.text


def test_header_applies_the_configured_brand(client: TestClient, monkeypatch) -> None:
    """T-F2-02: M5W_BRAND_NAME cambia la cabecera de la UI sin tocar codigo."""
    monkeypatch.setenv("M5W_BRAND_NAME", "Acme Security Labs")
    for path in ("/", "/evaluacion"):
        body = client.get(path).text
        assert "Acme Security Labs" in body
        assert "{{brand_name}}" not in body
        assert "{{brand_logo}}" not in body


def test_header_keeps_the_default_brand_when_nothing_is_configured(
    client: TestClient, monkeypatch
) -> None:
    """Sin variables de marca, la cabecera usa la marca visible por defecto (Spectra)."""
    monkeypatch.delenv("M5W_BRAND_NAME", raising=False)
    monkeypatch.delenv("M5W_BRAND_LOGO", raising=False)
    body = client.get("/").text
    assert "Spectra" in body
    assert "m5wireless" not in body
    assert 'class="brand-mark"' in body


def test_static_assets_served(client: TestClient) -> None:
    css = client.get("/static/css/style.css")
    assert css.status_code == 200
    assert "text/css" in css.headers["content-type"]
    assert "rssi-good" in css.text

    js = client.get("/static/js/dashboard.js")
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"]
    assert "/api/events" in js.text


def test_console_endpoint_returns_recent_raw_lines(client: TestClient) -> None:
    res = client.get("/api/console", params={"limit": 3})
    assert res.status_code == 200
    lines = res.json()["lines"]
    # Las 3 ultimas en orden de insercion (la semilla no es cronologica);
    # cada linea trae raw_line.
    assert [line["raw_line"] for line in lines] == ["de line", "c1 line", "c2 line"]
    assert all(line["timestamp"] and line["event_type"] for line in lines)


# --- S5: XSS en los chips de filtro (m5w 4/7) ---

_JS_STATIC = ("/static/js/dashboard.js", "/static/js/network.js")


def test_filter_chips_build_text_with_text_content(client: TestClient) -> None:
    """renderChips ya no usa innerHTML: el texto del usuario se pinta literal."""
    js = client.get("/static/js/dashboard.js").text
    start = js.index("function renderChips()")
    end = js.index("chipsEl.appendChild(chip)", start) + len("chipsEl.appendChild(chip)")
    body = js[start:end]
    assert "innerHTML" not in body
    assert 'createElement("b")' in body  # el negrita se crea por DOM, no por cadena
    assert body.count("textContent") >= 2


def test_static_js_has_no_inner_html_with_interpolation(client: TestClient) -> None:
    """Los innerHTML que quedan son literales estaticos (iconos SVG), sin datos del usuario."""
    for path in _JS_STATIC:
        js = client.get(path).text
        for line_no, line in enumerate(js.splitlines(), start=1):
            if "innerHTML" in line and "${" in line:
                pytest.fail(f"{path}:{line_no} innerHTML con interpolacion: {line.strip()}")


def test_console_endpoint_limit_bounds(client: TestClient) -> None:
    # Limit mayor que el total devuelve todo el historico (6 en la semilla).
    res = client.get("/api/console", params={"limit": 100})
    assert len(res.json()["lines"]) == 6
    # limit < 1 -> 422 (Query ge=1).
    assert client.get("/api/console", params={"limit": 0}).status_code == 422


# --- U1/U2/U3/U4/U5: responsive, contraste, h1, favicon y foco (m5w 5/7) ---

_CSS = "/static/css/style.css"
_PAGES = ("/", "/network")


def _rule(css: str, selector: str) -> str:
    """Devuelve el cuerpo de la primera regla exacta de `selector`.

    Normaliza finales de linea con splitlines/join: en Windows el CSS puede llegar
    con CRLF segun core.autocrlf y buscar "selector + espacio + llave" fallaba sin
    motivo real (2026-10-31).
    """
    css = "\n".join(css.splitlines())
    start = css.index(selector + " {")
    end = css.index("}", start)
    return css[start:end]


def _has_rule(css: str, selector: str, needle: str) -> bool:
    """True si ALGUNA regla de `selector` contiene `needle` (hay dos `.footer`)."""
    return any(needle in body for body in css.split(selector + " {")[1:])


def _resolve(css: str, value: str) -> str:
    """Resuelve `var(--nombre)` al hex declarado en :root; deja los hex tal cual.

    T-F6-01 S4.1 centraliza los colores en :root, asi que las reglas ya no
    llevan el literal y el contraste hay que resolverlo a traves de la variable.
    """
    root = _rule(css, ":root")
    while value.startswith("var(--"):
        name = value[4:].rstrip(")")
        value = root.split(name + ":")[1].split(";")[0].strip()
    return value


def _contrast(fg: str, bg: str) -> float:
    """Ratio WCAG entre dos colores hex (#rrggbb)."""

    def lum(hex_color: str) -> float:
        channels = [int(hex_color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    la, lb = lum(fg), lum(bg)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def test_grid_children_can_shrink(client: TestClient) -> None:
    """U1: el grid no puede imponer el min-content de la tabla al viewport."""
    css = client.get(_CSS).text
    assert "minmax(0, 1fr)" in css
    assert "min-width: 0" in _rule(css, ".grid > *")
    assert "min-width: 0" in _rule(css, ".table-wrap")
    assert "minmax(0, 1fr)" in _rule(css, ".detail")
    assert "min-width: 0" in _rule(css, ".detail > *")


def test_console_timestamps_meet_contrast(client: TestClient) -> None:
    """U2: el timestamp de consola pasa a --text-dim y supera 4.5:1."""
    css = client.get(_CSS).text
    ts = _rule(css, ".console-line .ts")
    assert "var(--text-dim)" in ts
    root = _rule(css, ":root")
    faint = root.split("--text-faint:")[1].split(";")[0].strip()
    dim = root.split("--text-dim:")[1].split(";")[0].strip()
    console_bg = _resolve(
        css, css.split(".console {")[1].split("background:")[1].split(";")[0].strip()
    )
    assert _contrast(dim, console_bg) >= 4.5
    assert _contrast(faint, "#10151f") >= 4.5  # superficies de panel
    assert _contrast(faint, console_bg) >= 4.5


def test_primary_button_text_meets_contrast(client: TestClient) -> None:
    """U2: el blanco sobre el boton primario debe alcanzar 4.5:1."""
    css = client.get(_CSS).text
    strong = _rule(css, ":root").split("--accent-strong:")[1].split(";")[0].strip()
    assert _contrast("#ffffff", strong) >= 4.5
    assert "var(--accent-strong)" in _rule(css, ".btn-primary")


def test_network_page_has_h1(client: TestClient) -> None:
    """U3: /network abre con un h1 visible; el SSID sigue siendo h2."""
    body = client.get("/network").text
    assert '<h1 class="detail-heading">Detalle de red</h1>' in body
    assert body.count("<h1") == 1
    assert 'id="detail-ssid" class="detail-title"' in body


def test_favicon_is_a_real_file_not_a_data_uri(client: TestClient) -> None:
    """U4: favicon.svg, apple-touch-icon y mask-icon servidos por ruta (CSP-safe)."""
    svg = client.get("/static/favicon.svg")
    assert svg.status_code == 200
    assert "svg" in svg.headers["content-type"]
    assert "<svg" in svg.text

    png = client.get("/static/apple-touch-icon.png")
    assert png.status_code == 200
    assert "image/png" in png.headers["content-type"]
    assert png.content[:8] == b"\x89PNG\r\n\x1a\n"
    assert png.content[12:16] == b"IHDR"
    assert len(png.content) > 1000  # 180x180 real, no un placeholder

    mask = client.get("/static/mask-icon.svg")
    assert mask.status_code == 200

    for path in _PAGES:
        body = client.get(path).text
        assert 'rel="icon" href="/static/favicon.svg"' in body
        assert 'rel="apple-touch-icon" href="/static/apple-touch-icon.png"' in body
        assert 'rel="mask-icon" href="/static/mask-icon.svg"' in body
        assert "data:image/svg+xml" not in body  # incompatible con CSP estricta


def test_skip_link_and_focus_visible(client: TestClient) -> None:
    """U5: enlace de salto a la zona de contenido y anillo de foco global."""
    css = client.get(_CSS).text
    assert ":focus-visible" in css
    assert ".skip-link" in css
    for path in _PAGES:
        body = client.get(path).text
        assert 'class="skip-link"' in body
        target = body.split('class="skip-link" href="#')[1].split('"')[0]
        assert f'id="{target}"' in body


def test_flex_rows_wrap_at_mobile_width(client: TestClient) -> None:
    """U1: botones de consola y pie no desbordan a 390 px."""
    css = client.get(_CSS).text
    assert _has_rule(css, ".panel-actions", "flex-wrap: wrap")
    assert _has_rule(css, ".footer", "flex-wrap: wrap")
    assert _has_rule(css, ".panel-head", "flex-wrap: wrap")


def test_console_has_follow_button_and_search(client: TestClient) -> None:
    """P1.6: la consola tiene boton 'seguir' (auto-scroll) y caja de busqueda."""
    body = client.get("/").text
    assert 'id="console-follow"' in body
    assert 'id="console-search"' in body
    assert 'aria-pressed="true"' in body  # el boton expone su estado a lectores de pantalla
    assert 'id="console-search-count"' in body
    js = client.get("/static/js/dashboard.js").text
    assert 'followBtn.setAttribute("aria-pressed", String(follow))' in js
    # Con 'seguir' activo la consola va al final; con ite parado no se mueve.
    assert "if (follow) consoleEl.scrollTop = consoleEl.scrollHeight" in js
    assert "nearBottom" not in js  # ya no hay auto-scroll condicion: manda el boton


def test_console_search_highlights_through_dom_not_innerhtml(client: TestClient) -> None:
    """P1.6: el resaltado se monta por DOM (createTextNode + <mark>), nunca innerHTML."""
    js = client.get("/static/js/dashboard.js").text
    start = js.index("function setLineText(")
    body = js[start : js.index("function updateSearchCount()", start)]
    assert 'document.createElement("mark")' in body
    assert "innerHTML" not in body
    assert "createTextNode" in body
    assert 'mark.className = "hl"' in body
    # La busqueda se aplica tambien a las lineas que llegan por SSE (rerender + setLineText).
    assert "setLineText(txt, entry.text)" in js
    assert "function rerenderConsole()" in js


def test_console_highlight_meets_contrast(client: TestClient) -> None:
    """El resaltado (ambar #f2c14e con texto #14181f) supera 4.5:1 en cualquier tema."""
    css = client.get(_CSS).text
    rule = _rule(css, "mark.hl")
    fg = _resolve(css, rule.split("color:")[1].split(";")[0].strip())
    bg = _resolve(css, rule.split("background:")[1].split(";")[0].strip())
    assert _contrast(fg, bg) >= 4.5
    assert _has_rule(css, ".console-search", "font-family: var(--mono)")


def test_filters_persist_in_url_and_localstorage(client: TestClient) -> None:
    """P1.7: los filtros se escriben en la URL (?ssid=, ?ch=) y se leen al recargar."""
    js = client.get("/static/js/dashboard.js").text
    assert "URLSearchParams" in js
    assert "window.history.replaceState" in js
    for key in ("ssid", "ch", "rssi", "clients"):
        assert f'params.set("{key}"' in js
    assert "urlCarriesFilters()" in js
    assert "filtersFromUrl()" in js
    # La URL manda sobre localStorage (vista compartida), y al cambiar un filtro
    # se sincronizan ambas cosas.
    assert "La URL manda" in js
    assert js.count("syncUrlFromFilters()") >= 4  # init, filtros, chips y orden
    assert "FILTERS_STORAGE_KEY" in js
    assert "CONSOLE_STORAGE_KEY" in js  # 'seguir' y la busqueda tambien se recuerdan


def test_url_filters_do_not_touch_the_sse_stream(client: TestClient) -> None:
    """P1.7: los filtros son de cliente; el SSE sigue apuntando a /api/events limpio."""
    js = client.get("/static/js/dashboard.js").text
    assert 'new EventSource("/api/events")' in js
    assert 'EventSource("/api/events?' not in js
    assert 'replaceState({}, "", window.location.pathname' in js


def test_import_modal_has_progress_bar_and_cancel(client: TestClient) -> None:
    """X1: el modal de importacion muestra progreso por fichero y boton de parar."""
    body = client.get("/").text
    for element_id in ("import-progress", "import-bar-fill", "import-results", "import-cancel"):
        assert f'id="{element_id}"' in body
    assert 'role="progressbar"' in body
    assert 'aria-label="Progreso de importacion"' in body
    assert 'aria-live="polite"' in body
    assert 'id="import-cancel" class="btn btn-sm btn-ghost"' in body
    # El progreso se pinta por DOM, no con innerHTML (no hay XSS en los nombres).
    js = client.get("/static/js/dashboard.js").text
    assert "addImportResult(item)" in js
    assert "importBarFill.style.width" in js
    assert "readNdjson(res)" in js
    assert '"/api/import/cancel"' in js


def test_export_is_a_dialog_not_two_links(client: TestClient) -> None:
    """X2: Exportar abre un dialogo (formato + alcance) en lugar de dos enlaces."""
    body = client.get("/").text
    assert 'id="export-open"' in body
    assert 'id="export-modal"' in body
    assert 'aria-labelledby="export-title"' in body
    assert 'data-format="csv"' in body and 'data-format="json"' in body
    assert 'data-scope="filtered"' in body and 'data-scope="all"' in body
    assert "aria-pressed=" in body
    assert 'id="export-count"' in body
    assert 'id="export-splunk-test"' in body
    assert 'id="export-splunk-send"' in body
    # Ya no hay enlaces sueltos a /api/export/csv y /api/export/json en la barra.
    assert '<a class="btn btn-primary" href="/api/export/csv"' not in body
    assert '<a class="btn" href="/api/export/json"' not in body


def test_export_dialog_and_progress_have_css(client: TestClient) -> None:
    """Los elementos nuevos del import/export tienen su estilo definido."""
    css = client.get("/static/css/style.css").text
    for selector in (
        ".import-progress",
        ".import-bar-fill",
        ".import-results",
        ".import-result.fail",
        ".export-form",
        ".export-options",
        ".export-count",
        ".splunk-status.warn",
        ".splunk-status.ok",
    ):
        assert selector in css
    # La barra usa una transicion y el ancho variable: sin eso no hay progreso.
    assert "transition: width" in css


def test_import_history_offers_reimport(client: TestClient) -> None:
    """P2.1: el modal recuerda el ultimo import y ofrece 'Importar de nuevo'."""
    body = client.get("/").text
    assert 'id="import-history"' in body
    assert 'id="import-again"' in body
    js = client.get("/static/js/dashboard.js").text
    assert 'IMPORT_HISTORY_KEY = "m5w_last_import"' in js
    assert "rememberImport(path, data)" in js
    assert "showImportHistory(" in js
    assert 'importAgainBtn.addEventListener("click"' in js
    css = client.get("/static/css/style.css").text
    assert ".import-history" in css


def test_export_dialog_reads_the_table_filters(client: TestClient) -> None:
    """X2: el alcance 'filtrado' reutiliza los filtros de la tabla (SSID/canal/RSSI)."""
    js = client.get("/static/js/dashboard.js").text
    assert "function filterParams()" in js
    for key in ("ssid", "channel", "min_rssi"):
        assert f'params.set("{key}"' in js
    assert "/api/export/count" in js
    assert "/api/export/splunk/status" in js
    assert "/api/export/splunk/test" in js
    assert "/api/export/splunk" in js


# Nota: el orden/limit de `get_recent_observations` en SQLiteStore esta cubierto
# por test_store.py (parametrizado memoria/SQLite); no se repite aqui porque la
# conexion SQLite no puede cruzar el hilo del portal de TestClient.


# --- T-F6-01 bloque 4: estetica oscura refinada (S4.1-S4.4) ---


def test_severity_palette_is_centralized_in_root(client: TestClient) -> None:
    """S4.1: los colores de severidad salen de :root y se usan en contadores y badges.

    Fuera de :root no puede quedar ningun hex literal (los comentarios no cuentan):
    la unica otra fuente de los cinco hex es report/charts.py, y esa coherencia la
    verifica tests/test_charts.py.
    """
    css = client.get(_CSS).text
    root = _rule(css, ":root")
    for name in ("critica", "alta", "media", "baja", "info"):
        assert f"--sev-{name}:" in root, f"falta --sev-{name} en :root"
        assert f"var(--sev-{name})" in css, f"ninguna regla usa --sev-{name}"
    body = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
    start = body.index(":root {")
    outside = body[body.index("}", start) + 1 :]
    assert not re.search(r"#[0-9a-fA-F]{3,6}", outside), "hex literal fuera de :root"
    for selector in (
        ".counter-critica .counter-value",
        ".counter-alta .counter-value",
        ".counter-media .counter-value",
        ".counter-baja .counter-value",
        ".counter-info .counter-value",
    ):
        assert "var(--sev-" in _rule(css, selector), f"{selector} no usa la paleta --sev-*"


def test_numeric_cells_are_right_aligned(client: TestClient) -> None:
    """S4.3: canal, RSSI, clientes y conteos se alinean a la derecha con digitos fijos."""
    css = client.get(_CSS).text
    assert "text-align: right" in _rule(css, "td.num")
    assert "tabular-nums" in _rule(css, "td.num,\ntd.time")
    js = client.get("/static/js/dashboard.js").text
    assert 'td.className = "num"' in js
    assert 'tds[4].className = "num"' in js
    assert 'size.className = "num"' in client.get("/static/js/assessment.js").text
    assert "nth-child(even)" in css  # cebra para seguir la fila en tablas largas
    assert ".sort-btn:focus-visible" in css  # foco visible en la cabecera ordenable


def test_topbar_groups_brand_left_and_nav_right(client: TestClient) -> None:
    """S4.2: marca a la izquierda, chips de estado junto a ella y navegacion a la derecha."""
    css = client.get(_CSS).text
    assert "margin-left: auto" in _rule(css, ".nav")
    assert ".topbar-status" in css
    for path in ("/", "/evaluacion"):
        body = client.get(path).text
        topbar = body.split("</header>", 1)[0]
        assert topbar.index("topbar-status") < topbar.index('<nav class="nav"'), path
        assert 'class="chip status' in topbar, path
    for element_id in ("conn-status", "sse-status", "session-status"):
        assert (
            f'id="{element_id}"'
            in client.get("/" if element_id != "session-status" else "/evaluacion").text
        )
    assert 'aria-live="polite"' in client.get("/").text


def test_cards_and_panels_share_radius_and_shadow(client: TestClient) -> None:
    """S4.4: tarjetas, contadores y hallazgos usan los mismos radios y sombras."""
    css = client.get(_CSS).text
    for selector in (".panel", ".counter", ".finding", ".stat"):
        body = _rule(css, selector)
        assert "var(--radius" in body, f"{selector} no usa la escala de radios"
        assert "var(--shadow" in body, f"{selector} no usa la escala de sombras"
    assert "var(--brand)" in _rule(css, ".topbar h1")
    assert "var(--brand)" in _rule(css, ".panel h2")


def test_panels_share_the_blue_gradient(client: TestClient) -> None:
    """H1.1 (2026-11-06): todos los paneles llevan el degradado azul de :root.

    El literal #214ea7 solo puede aparecer dentro de :root; fuera de esa
    declaracion cualquier regla con el hex suelto rompe la uniformidad.
    """
    css = "\n".join(client.get(_CSS).text.splitlines())
    root = _rule(css, ":root")
    assert "--panel-gradient-start: #214ea7;" in root, "falta la variable del degradado"
    gradient = root.split("--panel-gradient:")[1].split(";")[0]
    assert "var(--panel-gradient-start)" in gradient, "el degradado no usa su variable base"
    assert "var(--panel)" in gradient, "el degradado no cierra en la superficie de panel"
    for selector in (".panel", ".stat", ".console-panel", ".tech-panel"):
        bodies = css.split(selector + " {")[1:]
        assert any("background: var(--panel-gradient)" in body for body in bodies), (
            f"{selector} no aplica el degradado uniforme"
        )
    root_start = css.index(":root {")
    root_end = css.index("}", root_start)
    hex_outside = [i for i in range(len(css)) if css.startswith("#214ea7", i)]
    assert all(root_start < i < root_end for i in hex_outside), "hex del degradado fuera de :root"
    # rollback disponible: --panel y --panel-2 siguen definidas para las variantes claras
    assert "--panel:" in root and "--panel-2:" in root
    start = root.split("--panel-gradient-start:")[1].split(";")[0].strip()
    text = root.split("--text:")[1].split(";")[0].strip()
    assert _contrast(text, start) >= 4.5, "el texto sobre el arranque del degradado baja de 4.5:1"
    assert _contrast(text, "#10151f") >= 4.5, "el texto sobre el cierre del degradado baja de 4.5:1"


def _prop(css: str, selector: str, prop: str) -> str:
    """Valor de `prop` en la primera regla exacta de `selector` (vacio si no hay)."""
    body = _rule(css, selector)
    for line in body.splitlines():
        line = line.strip()
        if line.startswith(prop + ":"):
            return line.split(":", 1)[1].strip().rstrip(";")
    return ""


def test_chrome_inside_gradient_panels_stays_legible(client: TestClient) -> None:
    """H1.2 (2026-11-06): bordes, sombras y estados dentro de paneles degradados.

    El arranque del degradado es azul profundo: un badge translucido o un texto
    tenue sentado encima baja del umbral 4.5:1 (medido con CDP: 2.65:1 para
    --text-dim y 1.9:1 para el rojo sobre la banda). Los elementos de cabecera
    deben llevar una superficie solida de la escala y las tablas seguir con
    fondo transparente o --panel sutil.
    """
    css = "\n".join(client.get(_CSS).text.splitlines())
    root = _rule(css, ":root")
    gradient = root.split("--panel-gradient:")[1].split(";")[0]
    start = _resolve(css, "var(--panel-gradient-start)")
    assert "var(--panel) 70%" in gradient, "el degradado no cierra al 70% de la altura"

    surfaces = ("var(--panel)", "var(--panel-2)", "var(--panel-3)")
    for selector in (".badge", ".chip", ".btn-ghost", ".new-wifi-item", ".new-wifi-pos"):
        background = _prop(css, selector, "background")
        assert background in surfaces, (
            f"{selector} sento su texto sobre el degradado ({background})"
        )
        color = _resolve(css, _prop(css, selector, "color") or "var(--text)")
        surface = _resolve(css, background)
        assert _contrast(color, surface) >= 4.5, f"{selector} baja de 4.5:1 sobre {surface}"

    # los estados de RSSI del badge conservan el matiz en el texto y el borde
    panel_2 = _resolve(css, "var(--panel-2)")
    for variant in ("rssi-good", "rssi-mid", "rssi-bad"):
        color = _resolve(css, _prop(css, f".badge.{variant}", "color"))
        assert _contrast(color, panel_2) >= 4.5, f"badge.{variant} baja de 4.5:1"
        assert "border-color" in _rule(css, f".badge.{variant}"), f"badge.{variant} sin borde"

    # etiquetas y iconos de contador: en la banda alta solo --text supera el umbral
    for selector in (".stat-label", ".stat-icon", ".panel-head h2"):
        color = _resolve(css, _prop(css, selector, "color") or "var(--text)")
        assert _contrast(color, start) >= 4.5, f"{selector} baja de 4.5:1 sobre la banda azul"

    # notas y separadores dentro del panel: el tenue se cambia por el tono de banda
    band = _resolve(css, "var(--text-on-band)")
    assert _contrast(band, start) >= 4.5, "el tono de banda baja de 4.5:1 sobre el arranque"
    for selector in (".stat-sep", ".stat-sub", ".new-wifi-empty", ".new-wifi .mini"):
        color = _resolve(css, _prop(css, selector, "color"))
        assert _contrast(color, start) >= 4.5, f"{selector} baja de 4.5:1 sobre la banda azul"

    # degradados apilados: los contadores del panel tecnico usan superficie solida
    nested = _rule(css, ".tech-panel .stat")
    assert "background: var(--panel-2)" in nested, "los contadores internos repiten el degradado"
    assert "panel-gradient" not in nested

    # tablas: celdas con --panel sutil, sin degradado propio (no compiten con el
    # panel que las envuelve)
    for anchor in ("#networks-table th,", "#clients-table th,", "#history-table thead th"):
        block = css.split(anchor, 1)[1][:400]
        assert "background: var(--panel" in block, f"{anchor} deja las celdas sobre el degradado"
        assert "panel-gradient" not in block, f"{anchor} aplica el degradado a las celdas"


REPO = Path(__file__).resolve().parent.parent
JS_DIR = REPO / "src" / "m5wireless" / "web" / "static" / "js"


def test_static_js_no_une_litales_de_string_adjacentes(client: TestClient) -> None:
    """Regla H1.3 (2026-11-06): dos literales de string seguidos sin `+` rompen el fichero.

    El 2026-11-06 un aviso de dos lineas en assessment.js se escribio como
    "texto " "continuacion" (valido en otros lenguajes, no en JS): SyntaxError,
    todo el JS de la consola no cargaba, la pagina quedaba vacia y el gate a11y
    daba OK midiendo la plantilla sin hallazgos. El gate ahora exige hallazgos
    renderizados; esta prueba lo evita antes de abrir el navegador.
    """
    adjacent = re.compile(r'"[^"\n]*"\s*\n\s*"[^"\n]*"')
    for path in sorted(JS_DIR.glob("*.js")):
        text = path.read_text(encoding="utf-8")
        hit = adjacent.search(text)
        if hit:
            linea = text[: hit.start()].count("\n") + 1
            raise AssertionError(
                f"{path.name}:{linea} concatena dos strings sin '+' (el JS no lo permite)"
            )


def test_static_js_parsea_con_node(client: TestClient) -> None:
    """Blindaje: node --check valida la sintaxis de cada JS de la consola."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node no esta instalado; la comprobacion de sintaxis no aplica")
    for path in sorted(JS_DIR.glob("*.js")):
        proc = subprocess.run(
            [node, "--check", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"{path.name} tiene error de sintaxis: {proc.stdout}"


def test_gate_informa_si_la_pagina_renderizo_hallazgos(client: TestClient) -> None:
    """El gate no puede dar OK sobre una pagina vacia: informa de renderizado."""
    for path in (REPO / "scripts" / "axe_check.js", REPO / "scripts" / "responsive_check.js"):
        assert "renderizado" in path.read_text(encoding="utf-8"), (
            f"{path.name} no reporta renderizado"
        )
    gate = (REPO / "scripts" / "a11y_gate.py").read_text(encoding="utf-8")
    assert "renderizado" in gate, "a11y_gate.py no comprueba que la pagina tenga contenido"
