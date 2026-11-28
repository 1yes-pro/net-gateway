"""Служебный HTTP шлюза (порт 8081): здоровье, метрики Prometheus, действующая политика и API проверки содержимого.

POST /v1/scan – проверить, можно ли отправить наружу: облако зовёт его перед вызовом коннектора, приложения – перед
отправкой в чужую систему. Вход – Authorization: Bearer <NETGW_API_TOKEN>.
    {"text": "..."} или {"json": {...}}, "client": "<кто>", "dest": "<куда>"
    → {"action": allow|alert|mask|block, "enforced": bool, "rules": {...}, "text"|"json": <со скрытым при mask>}
"""
from __future__ import annotations

import asyncio
import hmac
import json
import os
from typing import Any

from . import __version__
from .audit import Audit
from .dlp import Scanner


class Api:
    def __init__(self, cfg: dict[str, Any], audit: Audit, scanner: Scanner):
        self.cfg, self.audit, self.scanner = cfg, audit, scanner
        self.token = os.environ.get("NETGW_API_TOKEN", "")

    async def serve(self, host: str = "0.0.0.0", port: int = 8081) -> asyncio.AbstractServer:
        return await asyncio.start_server(self.handle, host, port)

    def policy(self) -> dict[str, Any]:
        e, d = self.cfg["egress"], self.cfg["dlp"]
        return {"version": __version__, "org": self.cfg.get("org"), "egress": {
            "mode": e["mode"], "allow": e["allow"], "deny": e["deny"], "ports": e["ports"],
            "allow_plain_http": e["allow_plain_http"], "blocks": {k: v.get("allow", []) for k, v in
                                                                   e["clients"]["blocks"].items()},
            "limits": e["limits"]},
            "dlp": {"mode": d["mode"], "rules": [{"id": r.id, "title": r.title, "category": r.category, "action": a}
                                                 for r, a in self.scanner.rules]},
            "llm": {"upstreams": [{"name": u["name"], "api_base": u["api_base"], "models": u["models"],
                                   "location": u["location"], "model": u.get("model"),
                                   "key": "client" if u["key"] == "client" else "company"}
                                  for u in self.cfg["llm"]["upstreams"]]},
            "classes": self.cfg["classes"],
            "routing": {k: v for k, v in self.cfg["routing"].items() if k != "dictionary"} |
            {"dictionary": {c: len(w) for c, w in self.cfg["routing"]["dictionary"].items()}}}

    def scan(self, body: dict[str, Any]) -> dict[str, Any]:
        if "json" in body:
            v, out = self.scanner.scan_json(body["json"])
            res: dict[str, Any] = {**v.summary(), "json": out if v.action == "mask" else body["json"]}
        else:
            text = str(body.get("text") or "")
            v = self.scanner.scan(text)
            res = {**v.summary(), "text": v.text if v.text is not None else text}
        res["reason"] = v.reason() if v.findings else ""
        if v.findings:
            act = v.action
            decision = ({"block": "deny", "mask": "mask"}.get(act, "alert") if v.enforced else
                        ("would_deny" if act == "block" else "would_mask" if act == "mask" else "alert"))
            self.audit.emit("scan", client=str(body.get("client") or "")[:120], dest=str(body.get("dest") or "")[:200],
                            decision=decision, dlp=v.summary())
        return res

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            lines = head.decode("latin-1").split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            h = {k.strip().lower(): v.strip() for k, v in (ln.split(":", 1) for ln in lines[1:] if ":" in ln)}
            n = int(h.get("content-length") or 0)
            if n > 8 * 1024 * 1024:
                return await self.send(writer, 413, {"error": "больше 8 МБ"})
            raw = await reader.readexactly(n) if n else b""
            if method == "GET" and path in ("/healthz", "/health"):
                return await self.send(writer, 200, {"ok": True, "version": __version__})
            if method == "GET" and path == "/metrics":
                return await self.send(writer, 200, self.audit.metrics(), "text/plain; version=0.0.4")
            auth = h.get("authorization", "")
            if not self.token or not hmac.compare_digest(auth, f"Bearer {self.token}"):
                return await self.send(writer, 401, {"error": "нужен токен API шлюза"})
            if method == "GET" and path == "/v1/policy":
                return await self.send(writer, 200, self.policy())
            if method == "POST" and path == "/v1/scan":
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    return await self.send(writer, 400, {"error": "тело – JSON"})
                return await self.send(writer, 200, self.scan(body if isinstance(body, dict) else {}))
            return await self.send(writer, 404, {"error": "нет такого пути"})
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError,
                ValueError):
            pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    async def send(w: asyncio.StreamWriter, code: int, body: Any, ctype: str = "application/json") -> None:
        data = body.encode() if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode()
        w.write(f"HTTP/1.1 {code} X\r\nContent-Type: {ctype}\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n"
                .encode() + data)
        await w.drain()


# вход LiteLLM: наружу пода – только пути запросов к моделям; админка, UI, /routes, ключи – недоступны ----------------

FRONT_ROUTES = {("POST", "/v1/messages"), ("POST", "/v1/messages/count_tokens"), ("POST", "/v1/chat/completions"),
                ("POST", "/chat/completions"), ("POST", "/v1/responses"), ("POST", "/v1/embeddings"),
                ("GET", "/v1/models"), ("GET", "/health/liveliness"), ("GET", "/health/readiness")}
FRONT_DROP = {"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te", "trailer", "host",
              "content-length"}


class Front:
    """Обратный прокси перед LiteLLM (он слушает 127.0.0.1): только пути из FRONT_ROUTES, ответ – потоком (SSE)."""

    def __init__(self, audit: Audit, backend: tuple[str, int] = ("127.0.0.1", 4000), max_mb: int = 32):
        self.audit, self.backend, self.cap = audit, backend, max_mb * 1024 * 1024

    async def serve(self, host: str = "0.0.0.0", port: int = 8080) -> asyncio.AbstractServer:
        return await asyncio.start_server(self.handle, host, port, limit=65536)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_w = None
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            headers = [(k.strip(), v.strip()) for k, v in (ln.split(":", 1) for ln in lines[1:] if ":" in ln)]
            h = {k.lower(): v for k, v in headers}
            path = target.split("?", 1)[0]
            if (method.upper(), path) not in FRONT_ROUTES:
                self.audit.emit("front", dest=f"{method} {path[:100]}", decision="deny", rule="route")
                return await Api.send(writer, 404, {"error": {"type": "not_found", "message": "netgw: путь закрыт"}})
            body = b""
            if "chunked" in h.get("transfer-encoding", "").lower():
                while True:
                    size = int((await reader.readuntil(b"\r\n")).split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        await reader.readuntil(b"\r\n")
                        break
                    if len(body) + size > self.cap:
                        return await Api.send(writer, 413, {"error": {"message": "netgw: запрос больше предела"}})
                    body += await reader.readexactly(size)
                    await reader.readexactly(2)
            elif h.get("content-length"):
                n = int(h["content-length"])
                if n > self.cap:
                    return await Api.send(writer, 413, {"error": {"message": "netgw: запрос больше предела"}})
                body = await reader.readexactly(n)
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(*self.backend), 10)
            out = [f"{method} {target} HTTP/1.1", f"Host: {self.backend[0]}:{self.backend[1]}"]
            out += [f"{k}: {v}" for k, v in headers if k.lower() not in FRONT_DROP]
            out += [f"Content-Length: {len(body)}", "Connection: close", "", ""]
            up_w.write("\r\n".join(out).encode("latin-1") + body)
            await up_w.drain()
            while True:
                chunk = await up_r.read(65536)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError,
                ValueError, OSError):
            pass
        finally:
            for w in (up_w, writer):
                try:
                    if w:
                        w.close()
                except Exception:  # noqa: BLE001
                    pass
