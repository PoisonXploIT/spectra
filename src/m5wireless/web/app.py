"""Fabrica de la aplicacion FastAPI (Fase 3, frontend en Fase 4).

- `create_app(store, collector=...)` es el unico punto de construccion; el
  store se inyecta y NUNCA hay instancia global mutable.
- El lifespan arranca/detiene el Collector si se proporciona: `run()` va en un
  task (una fuente serial no termina sola) y `stop()` libera la fuente al
  cerrar.
- El hub SSE (`EventHub`) se liga al event loop en el lifespan; si hay
  colector, este publica sus eventos via `hub.publish_sync` (thread-safe).
- Fase 4: `/` sirve `templates/index.html` (dashboard) y `/static` monta
  `web/static` (CSS/JS vanilla, sin frameworks).
- Seguridad (P0.1): `SecurityMiddleware` valida el `Host` (solo loopback) y
  exige el token de sesion en `/api/*`; la cookie `m5w_ui` se siembra en `/`
  y `/network`. Ver `web/security.py`.
- Seguridad (P0.3): `SecurityHeadersMiddleware` añade CSP, `nosniff`,
  `Referrer-Policy`, `X-Frame-Options` y `Permissions-Policy` a todas las
  respuestas, incluidos los errores y el SSE.
"""

from __future__ import annotations

import asyncio
import html
import mimetypes
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import FastAPI, Response
from fastapi.staticfiles import StaticFiles

from ..brand import brand_name, brand_tagline, logo_html
from ..store.base import AbstractStore
from .api import router as api_router
from .security import (
    SecurityHeadersMiddleware,
    SecurityMiddleware,
    resolve_allowed_hosts,
    resolve_browse_roots,
    resolve_session_token,
)
from .splunk_export import router as splunk_router
from .sse import EventHub
from .sse import router as sse_router

if TYPE_CHECKING:
    from ..exporter.splunk_hec import SplunkHecExporter
    from ..worker.collector import Collector

# Windows no siempre conoce el tipo de los WOFF2: sin esto StaticFiles sirve la
# tipografia como `application/octet-stream`. Chrome y Firefox lo toleran, pero el
# MIME correcto es parte del producto (y permite cache/compresion coherentes).
mimetypes.add_type("font/woff2", ".woff2")

_WEB_DIR = Path(__file__).parent
_STATIC_DIR = _WEB_DIR / "static"
_INDEX_HTML = _WEB_DIR / "templates" / "index.html"
_NETWORK_HTML = _WEB_DIR / "templates" / "network.html"
_ASSESSMENT_HTML = _WEB_DIR / "templates" / "assessment.html"

# Marca de la cabecera (T-F2-02, renombrado T-F2-03): `{{brand_name}}`,
# `{{brand_logo}}` y `{{brand_tagline}}` se sustituyen al servir la pagina, de
# modo que cambiar M5W_BRAND_NAME, M5W_BRAND_LOGO o M5W_BRAND_TAGLINE afecta a
# la UI sin tocar codigo ni regenerar nada.
_BRAND_PLACEHOLDER_NAME = "{{brand_name}}"
_BRAND_PLACEHOLDER_LOGO = "{{brand_logo}}"
_BRAND_PLACEHOLDER_TAGLINE = "{{brand_tagline}}"
# Version de la app para el pie (T-F6-01, S1.3): se sustituye por `v<__version__>`.
_BRAND_PLACEHOLDER_VERSION = "{{app_version}}"


def _render_page(path: Path) -> Response:
    """Servir una plantilla con la marca aplicada (nombre, logo, tagline y version)."""
    from .. import __version__

    text = path.read_text(encoding="utf-8")
    rendered = (
        text.replace(_BRAND_PLACEHOLDER_NAME, html.escape(brand_name(), quote=True))
        .replace(_BRAND_PLACEHOLDER_LOGO, logo_html(20))
        .replace(_BRAND_PLACEHOLDER_TAGLINE, html.escape(brand_tagline(), quote=True))
        .replace(_BRAND_PLACEHOLDER_VERSION, f"v{__version__}")
    )
    return Response(content=rendered, media_type="text/html")


# Rutas cuyo contenido cambia entre versiones del paquete: sin `Cache-Control`
# el navegador aplica heuristic caching y puede servir CSS/JS viejo tras
# actualizar (el usuario "no ve cambios"). `no-cache` = revalidar siempre;
# el ETag/Last-Modified del StaticFiles hace la revalidacion barata (304).
_NO_CACHE_PATHS = ("/", "/network", "/evaluacion")
_NO_CACHE_PREFIXES = ("/static/",)


class _NoCacheMiddleware:
    """ASGI puro (sin buffering): anade `Cache-Control: no-cache` a los assets.

    BaseHTTPMiddleware no sirve aqui: bufferiza respuestas streaming y
    romperia el SSE de /api/events. Este middleware solo toca las cabeceras
    del http.response.start de las rutas versionables.
    """

    def __init__(self, app: object) -> None:
        self._app = app

    def _applies(self, path: str) -> bool:
        return path in _NO_CACHE_PATHS or any(path.startswith(p) for p in _NO_CACHE_PREFIXES)

    async def __call__(self, scope: object, receive: object, send: object) -> None:
        if not isinstance(scope, dict) or scope.get("type") != "http":
            await self._app(scope, receive, send)  # type: ignore[operator]
            return
        path = str(scope.get("path", ""))
        if not self._applies(path):
            await self._app(scope, receive, send)  # type: ignore[operator]
            return

        async def send_no_cache(message: object) -> None:
            if isinstance(message, dict) and message.get("type") == "http.response.start":
                headers = message.setdefault("headers", [])
                headers.append((b"cache-control", b"no-cache"))
            await send(message)  # type: ignore[operator]

        await self._app(scope, receive, send_no_cache)  # type: ignore[operator]


def create_app(
    store: AbstractStore,
    *,
    collector: Collector | None = None,
    exporter: SplunkHecExporter | None = None,
    session_token: str | None = None,
    data_dir: Path | None = None,
    allowed_hosts: Iterable[str] | None = None,
    browse_roots: Iterable[str] | None = None,
) -> FastAPI:
    """Construye la app.

    - `collector` es opcional: sin el, solo lectura/export.
    - `exporter` (Splunk HEC) es opcional: si se pasa, su ciclo de vida corre
      en el lifespan y el colector le reenvia cada evento via `submit`.
    - `session_token`: token de sesion para `/api/*`. Si no se pasa, se resuelve
      con `resolve_session_token(data_dir)` (env `M5W_UI_TOKEN`, fichero
      `.ui_token` en `data_dir`, o generado en memoria).
    - `allowed_hosts`: hosts admitidos ademas del loopback.
    - `browse_roots`: raices navegables/importables (`M5W_BROWSE_ROOTS`). Sin
      declaracion, `data_dir` + perfil del usuario (ver `web/security.py`).
    """
    hub = EventHub()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        hub.bind_loop(asyncio.get_running_loop())
        exporter_started = False
        if exporter is not None:
            await exporter.start()
            exporter_started = True
        task: asyncio.Task[None] | None = None
        if collector is not None:
            collector.observe(hub.publish_sync)
            if exporter is not None:
                collector.observe(exporter.submit)
            task = asyncio.create_task(collector.run())
        try:
            yield
        finally:
            if collector is not None and task is not None:
                await collector.stop()
                # `run()` termina cuando la fuente se cierra; si no, forzar.
                try:
                    await asyncio.wait_for(task, timeout=5.0)
                except TimeoutError:
                    # wait_for ya cancelo el task; reap para sin warnings.
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
            if exporter is not None and exporter_started:
                await exporter.stop()

    from .. import __version__

    # La marca visible es Spectra (T-F2-03); `m5wireless` sigue siendo el identificador
    # tecnico (modulo, comando y schema). El title se ve en /docs y /openapi.json.
    app = FastAPI(title=brand_name(), version=__version__, lifespan=lifespan)
    token = session_token if session_token is not None else resolve_session_token(data_dir)
    # Anadido despues del de cache: va primero (es el mas externo), asi un Host
    # ajeno o una llamada sin sesion se rechazan antes de tocar el store.
    # En Starlette el ULTIMO middleware añadido es el mas externo. Las cabeceras
    # de seguridad van las ultimas para envolver todo, incluidos los 401/403 que
    # genera `SecurityMiddleware` y el streaming del SSE.
    app.add_middleware(
        SecurityMiddleware,
        session_token=token,
        allowed_hosts=resolve_allowed_hosts(allowed_hosts),
    )
    app.add_middleware(_NoCacheMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.state.session_token = token
    app.state.browse_roots = resolve_browse_roots(data_dir, browse_roots)
    app.state.sessions_root = (data_dir or Path("data")) / "sessions"
    app.state.store = store
    app.state.hub = hub
    app.state.collector = collector
    app.state.exporter = exporter
    app.include_router(api_router)
    app.include_router(sse_router)
    app.include_router(splunk_router)

    app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def root() -> Response:
        """Dashboard (Fase 4): HTML + assets, sin build step; siembra la cookie."""
        return _render_page(_INDEX_HTML)

    @app.get("/network", include_in_schema=False)
    def network() -> Response:
        """Vista de detalle de red (clientes, historico, evolucion RSSI)."""
        return _render_page(_NETWORK_HTML)

    @app.get("/evaluacion", include_in_schema=False)
    def assessment() -> Response:
        """Consola de evaluacion: sesiones, hallazgos, triaje e informe (Paso 5)."""
        return _render_page(_ASSESSMENT_HTML)

    return app
