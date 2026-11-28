"""Прокси выхода на настоящих сокетах: список адресов, токены клиентов, SNI, внутренние сети, monitor, DLP в HTTP,
предел выгрузки, служебный API."""
from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["NETGW_CLIENT_SECRET"] = "test-secret"
os.environ["NETGW_API_TOKEN"] = "api-token"
from netgw.api import Api  # noqa: E402
from netgw.audit import Audit  # noqa: E402
from netgw.config import check, client_token  # noqa: E402
from netgw.dlp import Scanner  # noqa: E402
from netgw.egress import Egress, sni_of  # noqa: E402

HOSTS = {"api.allowed.test": "127.0.0.1", "cdn.allowed.test": "127.0.0.1", "evil.test": "127.0.0.1",
         "rebind.allowed.test": "10.1.2.3", "plain.allowed.test": "127.0.0.1"}


def hello(sni: str) -> bytes:
    """Минимальный TLS ClientHello с расширением server_name."""
    name = sni.encode()
    ext_sni = (0).to_bytes(2, "big") + (len(name) + 5).to_bytes(2, "big") + (len(name) + 3).to_bytes(2, "big") + \
        b"\x00" + len(name).to_bytes(2, "big") + name
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + \
        len(ext_sni).to_bytes(2, "big") + ext_sni
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


async def echo_server() -> tuple[asyncio.AbstractServer, int, list[bytes]]:
    got: list[bytes] = []

    async def h(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        data = await r.read(65536)
        got.append(data)
        if data.startswith(b"POST") or data.startswith(b"GET"):
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        else:
            w.write(b"ECHO:" + data[:10])
        await w.drain()
        w.close()
    s = await asyncio.start_server(h, "127.0.0.1", 0)
    return s, s.sockets[0].getsockname()[1], got


def auth(client: str, token: str | None = None) -> str:
    tok = token or client_token("test-secret", client)
    return "Proxy-Authorization: Basic " + base64.b64encode(f"{client}:{tok}".encode()).decode() + "\r\n"


async def connect(port: int, target: str, hdr: str, first: bytes | None = None) -> tuple[str, bytes]:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{hdr}\r\n".encode())
    await w.drain()
    head = (await r.readuntil(b"\r\n\r\n")).decode()
    status = head.split("\r\n")[0] + " "
    rest = b""
    if " 200 " in status:
        if first is not None:
            w.write(first)
            await w.drain()
            try:
                rest = await asyncio.wait_for(r.read(100), 3)
            except asyncio.TimeoutError:
                rest = b""
    else:
        rest = await r.read()
    w.close()
    return status, rest


async def scenario(mode: str) -> tuple[list[dict], dict]:
    up, up_port, got = await echo_server()
    cfg = check({"org": "acme", "mode": mode, "egress": {
        "allow": [f"api.allowed.test:{up_port}", f"*.allowed.test:{up_port}"], "ports": [443],
        "deny": [f"cdn.allowed.test:{up_port}"], "allow_plain_http": True,
        "clients": {"blocks": {"triage": {"allow": [f"evil.test:{up_port}"]}}},
        "limits": {"upload_mb_per_hour": 0.001}}})
    buf = io.StringIO()
    audit = Audit({}, "acme", stream=buf)

    async def resolver(host: str, port: int) -> list[str]:
        return [HOSTS[host]] if host in HOSTS else []
    cfg["egress"]["internal_allow"] = ["127.0.0.0/8"]
    eg = Egress(cfg, audit, Scanner(cfg["dlp"]), resolver=resolver)
    eg.policy.internal = [__import__("ipaddress").ip_network("127.0.0.0/8")]
    srv = await eg.serve("127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    res: dict = {}
    res["noauth"] = await connect(port, f"api.allowed.test:{up_port}", "")
    res["badtoken"] = await connect(port, f"api.allowed.test:{up_port}", auth("agent", "wrong"))
    res["ok"] = await connect(port, f"api.allowed.test:{up_port}", auth("agent"), hello("api.allowed.test"))
    res["notlisted"] = await connect(port, f"evil.test:{up_port}", auth("agent"), hello("evil.test"))
    res["block_list"] = await connect(port, f"evil.test:{up_port}", auth("triage"), hello("evil.test"))
    res["denied"] = await connect(port, f"cdn.allowed.test:{up_port}", auth("agent"), hello("cdn.allowed.test"))
    res["sni"] = await connect(port, f"api.allowed.test:{up_port}", auth("agent"), hello("evil.test"))
    res["nottls"] = await connect(port, f"api.allowed.test:{up_port}", auth("agent"), b"GET / HTTP/1.0\r\n\r\n")
    res["rebind"] = await connect(port, f"rebind.allowed.test:{up_port}", auth("agent"), hello("rebind.allowed.test"))
    res["metadata"] = await connect(port, "169.254.169.254:443", auth("agent"), hello("x"))
    res["port"] = await connect(port, "api.allowed.test:8443", auth("agent"), hello("api.allowed.test"))
    res["llm"] = await connect(port, f"api.allowed.test:{up_port}", auth("llm"), hello("api.allowed.test"))
    big = hello("api.allowed.test") + b"x" * 5000
    res["upload"] = await connect(port, f"api.allowed.test:{up_port}", auth("agent"), big)

    async def http(body: bytes) -> str:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"POST http://plain.allowed.test:{up_port}/x HTTP/1.1\r\nHost: plain.allowed.test\r\n{auth('agent')}"
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
        await w.drain()
        out = (await r.read()).decode("utf-8", "replace")
        w.close()
        return out
    res["http_clean"] = await http(b'{"a": "hello"}')
    res["http_secret"] = await http(json.dumps({"k": "AKIAIOSFODNN7EXAMPLE"}).encode())
    # служебный API
    api = await Api(cfg, audit, Scanner(cfg["dlp"])).serve("127.0.0.1", 0)
    aport = api.sockets[0].getsockname()[1]

    async def call(method: str, path: str, body: dict | None = None, token: str = "api-token") -> tuple[int, dict]:
        r, w = await asyncio.open_connection("127.0.0.1", aport)
        raw = json.dumps(body).encode() if body is not None else b""
        w.write(f"{method} {path} HTTP/1.1\r\nAuthorization: Bearer {token}\r\nContent-Length: {len(raw)}\r\n\r\n"
                .encode() + raw)
        await w.drain()
        data = await r.read()
        w.close()
        head, _, b = data.partition(b"\r\n\r\n")
        return int(head.split()[1]), (json.loads(b) if b.startswith(b"{") else {"text": b.decode()})
    res["scan"] = await call("POST", "/v1/scan", {"text": "карта 5500 0000 0000 0004", "client": "cloud:connector"})
    res["scan_noauth"] = await call("POST", "/v1/scan", {"text": "x"}, token="bad")
    res["policy"] = await call("GET", "/v1/policy")
    res["metrics"] = await call("GET", "/metrics", token="")
    srv.close()
    api.close()
    up.close()
    events = [json.loads(x) for x in buf.getvalue().splitlines()]
    res["_upstream_got"] = got
    return events, res


def test_enforce() -> None:
    events, r = asyncio.run(scenario("enforce"))
    assert " 407 " in r["noauth"][0] and " 407 " in r["badtoken"][0]
    assert " 200 " in r["ok"][0] and r["ok"][1].startswith(b"ECHO:"), r["ok"]
    assert " 403 " in r["notlisted"][0] and "not-in-list" in r["notlisted"][1].decode()
    assert " 200 " in r["block_list"][0] and r["block_list"][1].startswith(b"ECHO:")   # список блока triage
    assert " 403 " in r["denied"][0]
    assert " 200 " in r["sni"][0] and r["sni"][1] == b""        # туннель открыт, но после ClientHello – закрыт
    assert r["nottls"][1] == b""
    assert " 403 " in r["rebind"][0] and "internal" in r["rebind"][1].decode()
    assert " 403 " in r["metadata"][0]
    assert " 403 " in r["port"][0]
    assert " 403 " in r["llm"][0]                                # LiteLLM – только к провайдерам моделей
    assert "200 OK" in r["http_clean"] and " 403 " in r["http_secret"] and "AWS" in r["http_secret"]
    code, scan = r["scan"]
    assert code == 200 and scan["action"] == "mask" and scan["text"] == "карта [card…0004]"
    assert r["scan_noauth"][0] == 401
    assert r["policy"][1]["egress"]["mode"] == "enforce"
    assert "netgw_events_total" in r["metrics"][1]["text"]
    kinds = {(e["kind"], e.get("decision"), e.get("rule", "").split(":")[0]) for e in events}
    assert ("tunnel", "deny", "sni-mismatch") in kinds and ("tunnel", "deny", "upload_mb_per_hour") in kinds, kinds
    assert ("http", "deny", "dlp") in kinds and ("scan", "mask", "") in kinds
    assert not any("AKIA" in json.dumps(e) or "5500" in json.dumps(e) for e in events)   # содержимого в журнале нет


def test_monitor() -> None:
    events, r = asyncio.run(scenario("monitor"))
    assert " 200 " in r["notlisted"][0] and r["notlisted"][1].startswith(b"ECHO:")    # пропущен, записан
    assert " 200 " in r["sni"][0] and r["sni"][1].startswith(b"ECHO:")
    assert " 403 " in r["rebind"][0] and " 403 " in r["metadata"][0]                   # внутренние сети – всегда
    assert " 407 " in r["noauth"][0]
    assert "200 OK" in r["http_secret"]
    dec = {(e["kind"], e.get("decision"), e.get("rule", "").split(":")[0]) for e in events}
    assert ("tunnel", "would_deny", "not-in-list") in dec and ("http", "would_deny", "dlp") in dec, dec


def test_sni_parser() -> None:
    assert sni_of(hello("api.example.com")) == "api.example.com"
    assert sni_of(b"GET / HTTP/1.1\r\n") is False


if __name__ == "__main__":
    test_sni_parser()
    test_enforce()
    test_monitor()
    print("egress: ок")
