"""Tests de SerialSource sin hardware: transporte falso inyectado.

Cubre los dos comportamientos que no se pueden probar contra un M5Stick real:
que las lineas llegan al callback, y que una conexion perdida se reintenta con
backoff hasta recuperarse.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from m5wireless.source import SerialSource


class _FakePort:
    """Transporte falso: entrega unas lineas fijas y luego 'no hay datos'."""

    def __init__(self, lines: list[bytes]) -> None:
        self._lines = list(lines)
        self.closed = False
        self.written: list[bytes] = []

    def readline(self) -> bytes:
        if self._lines:
            return self._lines.pop(0)
        time.sleep(0.01)  # simula el timeout de pyserial para no hacer spin.
        return b""

    def write(self, data: bytes) -> int:
        self.written.append(data)
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


async def _run_to_completion(source: SerialSource, timeout: float = 3.0) -> list[str]:
    """Ejecuta start() hasta que termine solo (p. ej. reintentos agotados)."""
    received: list[str] = []
    task = asyncio.create_task(source.start(lambda line: received.append(line)))
    try:
        await asyncio.wait_for(task, timeout)
    finally:
        await source.stop()
    return received


async def _collect(source: SerialSource, expected: int, timeout: float = 3.0) -> list[str]:
    received: list[str] = []
    done = asyncio.Event()

    def cb(line: str) -> None:
        received.append(line)
        if len(received) >= expected:
            done.set()

    task = asyncio.create_task(source.start(cb))
    try:
        await asyncio.wait_for(done.wait(), timeout)
    finally:
        await source.stop()
        await task
    return received


def test_delivers_lines_and_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakePort([b"linea uno\n", b"linea dos\n"])

    def fake_open(self: SerialSource) -> _FakePort:
        return fake

    monkeypatch.setattr(SerialSource, "_open_port", fake_open)
    source = SerialSource(port="COM9")

    received = asyncio.run(_collect(source, expected=2))
    assert received == ["linea uno", "linea dos"]
    assert fake.closed  # el transporte se cierra al parar.


def test_reconnects_after_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}
    recovered = _FakePort([b"recovered\n"])

    def fake_open(self: SerialSource) -> _FakePort:
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("no hay dispositivo")
        return recovered

    monkeypatch.setattr(SerialSource, "_open_port", fake_open)
    source = SerialSource(port="COM9", max_retries=3, base_backoff=0.01)

    received = asyncio.run(_collect(source, expected=1))
    assert received == ["recovered"]
    assert calls["n"] >= 2  # la primera fallo y la segunda reconecto.


def test_gives_up_after_max_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}

    def fake_open(self: SerialSource) -> _FakePort:
        calls["n"] += 1
        raise ConnectionError("siempre fallando")

    monkeypatch.setattr(SerialSource, "_open_port", fake_open)
    source = SerialSource(port="COM9", max_retries=2, base_backoff=0.01)

    # No llega ninguna linea; start debe terminar solo tras agotar reintentos.
    received = asyncio.run(_run_to_completion(source))
    assert received == []
    assert calls["n"] == 3  # 1 intento inicial + 2 reintentos.


# --- T-F6-01 S2.1: consola serial interactiva (send_line) ---


def test_send_line_writes_crlf(monkeypatch: pytest.MonkeyPatch) -> None:
    """`send_line` escribe el comando con CRLF: Marauder/Bruce no aceptan solo \n."""
    port = _FakePort([b"ready\n"])
    monkeypatch.setattr(SerialSource, "_open_port", lambda self: port)
    source = SerialSource(port="COM9", base_backoff=0.01)

    async def run() -> None:
        task = asyncio.create_task(source.start(lambda _line: None))
        await asyncio.sleep(0.05)  # el hilo lector abre el puerto
        source.send_line("scanap")
        await source.stop()
        await task

    asyncio.run(run())
    assert port.written == [b"scanap\r\n"]
    assert b"\n" not in port.written[0][:-2]  # no se escribe un \n suelto


def test_send_line_without_connection_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sin handle (nunca abierto, o tras cerrar) la consola no puede enviar."""
    monkeypatch.setattr(SerialSource, "_open_port", lambda self: _FakePort([]))
    source = SerialSource(port="COM9", max_retries=1, base_backoff=0.01)
    with pytest.raises(RuntimeError, match="no hay conexion serial"):
        source.send_line("scanap")


def test_handle_is_cleared_after_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tras parar la lectura, el handle vuelve a None: ya no se puede escribir."""
    port = _FakePort([b"line\n"])
    monkeypatch.setattr(SerialSource, "_open_port", lambda self: port)
    source = SerialSource(port="COM9", base_backoff=0.01)

    async def run() -> None:
        task = asyncio.create_task(source.start(lambda _line: None))
        await asyncio.sleep(0.05)  # el hilo lector abre el puerto
        assert source._handle is not None
        await source.stop()
        await asyncio.wait_for(task, 3.0)  # el finally deja el handle a None

    asyncio.run(run())
    assert source._handle is None
    assert port.closed is True
    with pytest.raises(RuntimeError, match="no hay conexion serial"):
        source.send_line("scanap")


def test_send_line_propagates_write_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Un fallo de escritura se propaga como RuntimeError con el detalle."""

    class _BrokenPort(_FakePort):
        def write(self, data: bytes) -> int:
            raise OSError("puerto cerrado por el dispositivo")

    port = _BrokenPort([b"ready\n"])
    monkeypatch.setattr(SerialSource, "_open_port", lambda self: port)
    source = SerialSource(port="COM9", base_backoff=0.01)

    async def run() -> None:
        task = asyncio.create_task(source.start(lambda _line: None))
        await asyncio.sleep(0.05)
        try:
            source.send_line("scanap")
        finally:
            await source.stop()
            await task

    with pytest.raises(RuntimeError, match="no se pudo escribir"):
        asyncio.run(run())


def test_non_serial_sources_do_not_accept_commands() -> None:
    """Las fuentes pasivas (archivo, SD) siguen lanzando NotImplementedError."""
    from m5wireless.source import FileSource

    with pytest.raises(NotImplementedError, match="no admite comandos"):
        FileSource("no-existe.txt").send_line("scanap")
