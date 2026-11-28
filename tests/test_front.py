"""Вход к LiteLLM: только пути запросов к моделям, ответ потоком."""
from __future__ import annotations

import asyncio
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netgw.api import Front  # noqa: E402
from netgw.audit import Audit  # noqa: E402


async def scenario() -> dict:
    seen: list[bytes] = []

    async def backend(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        head = await r.readuntil(b"\r\n\r\n")
        n = int([ln.split(b":")[1] for ln in head.split(b"\r\n") if ln.lower().startswith(b"content-length")][0])
        seen.append(head + await r.readexactly(n))
        w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: one\n\n")
        await w.drain()
        await asyncio.sleep(0.05)
        w.write(b"data: two\n\n")
        await w.drain()
        w.close()
    b = await asyncio.start_server(backend, "127.0.0.1", 0)
    f = await Front(Audit({}, "t", stream=io.StringIO()), ("127.0.0.1", b.sockets[0].getsockname()[1])).serve(
        "127.0.0.1", 0)
    port = f.sockets[0].getsockname()[1]

    async def call(raw: bytes) -> bytes:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(raw)
        await w.drain()
        out = await r.read()
        w.close()
        return out
    res = {"ok": await call(b"POST /v1/messages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer k\r\n"
                            b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
           "ui": await call(b"GET /ui HTTP/1.1\r\nHost: x\r\n\r\n"),
           "keys": await call(b"POST /key/generate HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}"),
           "seen": seen}
    f.close()
    b.close()
    return res


def test_front() -> None:
    r = asyncio.run(scenario())
    assert b"data: one" in r["ok"] and b"data: two" in r["ok"], r["ok"]
    assert r["seen"][0].endswith(b"hello") and b"Content-Length: 5" in r["seen"][0] and b"chunked" not in r["seen"][0]
    assert b" 404 " in r["ui"] and b" 404 " in r["keys"] and len(r["seen"]) == 1


if __name__ == "__main__":
    test_front()
    print("front: ок")
