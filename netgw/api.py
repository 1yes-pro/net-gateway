"""Служебный HTTP шлюза (порт 8081): здоровье, метрики Prometheus, действующая политика, API проверки содержимого
и управление туннелями / MFA (`/_tunnels/...`, `/v1/tunnels/...`).

POST /v1/scan – проверить, можно ли отправить наружу: облако зовёт его перед вызовом коннектора, приложения – перед
отправкой в чужую систему. Вход – Authorization: Bearer <NETGW_API_TOKEN>.
    {"text": "..."} или {"json": {...}}, "client": "<кто>", "dest": "<куда>"
    → {"action": allow|alert|mask|block, "enforced": bool, "rules": {...}, "text"|"json": <со скрытым при mask>}

GET  /_tunnels                  – состояние всех туннелей, доступные плагины и повышенные классы сессий
GET  /_tunnels/<name>           – состояние и health конкретного туннеля
POST /_tunnels/<name>/mfa       – передать код OTP или ответ «Решений» ({"code": "..."} / {"approved": true})
POST /_tunnels/<name>/mfa/request – запросить переавторизацию MFA
POST /_tunnels/<name>/start|stop|restart – управление жизненным циклом туннеля
(все пути /_tunnels/* также доступны под префиксом /v1/tunnels/*)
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
from .tunnels import TunnelError


class Api:
    def __init__(self, cfg: dict[str, Any], audit: Audit, scanner: Scanner, tunnels: Any = None):
        self.cfg, self.audit, self.scanner, self.tunnels = cfg, audit, scanner, tunnels
        self.token = os.environ.get("NETGW_API_TOKEN", "")

    async def serve(self, host: str = "0.0.0.0", port: int = 8081) -> asyncio.AbstractServer:
        return await asyncio.start_server(self.handle, host, port)

    def policy(self) -> dict[str, Any]:
        e, d = self.cfg["egress"], self.cfg["dlp"]
        tunnels_summary = (
            self.tunnels.policy_summary()
            if self.tunnels is not None
            else {
                n: {
                    "kind": t.get("kind"), "mode": t.get("mode"), "allow": t.get("allow", []),
                    "data_class": t.get("data_class"),
                    "ports": {str(lp): ps["target"] for lp, ps in (t.get("ports") or {}).items()},
                    "mfa": {"kind": t["mfa"]["kind"], "mode": t["mfa"]["mode"]} if t.get("mfa") else None,
                    **({"dns": list(t["dns"])} if t.get("dns") else {}),
                    **({"via": t["via"]} if t.get("via") else {}),
                }
                for n, t in (self.cfg.get("tunnels") or {}).items()
            }
        )
        return {"version": __version__, "org": self.cfg.get("org"), "egress": {
            "mode": e["mode"], "allow": e["allow"], "deny": e["deny"], "ports": e["ports"],
            "allow_plain_http": e["allow_plain_http"],
            "blocks": {k: v.get("allow", []) + [f"vpn:{x['tunnel']}/{x['target']}" for x in v.get("vpn", [])]
                       for k, v in e["clients"]["blocks"].items()},
            "limits": e["limits"]},
            "tunnels": tunnels_summary,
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
                payload: dict[str, Any] = {"ok": True, "version": __version__}
                if self.tunnels is not None and self.tunnels.plugins:
                    payload["tunnels"] = {n: p.state.value for n, p in self.tunnels.plugins.items()}
                return await self.send(writer, 200, payload)
            if method == "GET" and path == "/metrics":
                extra = self.tunnels.metrics() if self.tunnels is not None else ""
                return await self.send(writer, 200, self.audit.metrics() + extra, "text/plain; version=0.0.4")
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
            clean_path = path.split("?", 1)[0]
            if clean_path.startswith(("/_tunnels", "/v1/tunnels")):
                return await self._handle_tunnels(writer, method, clean_path, raw)
            return await self.send(writer, 404, {"error": "нет такого пути"})
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError,
                ValueError):
            pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    async def _handle_tunnels(self, writer: asyncio.StreamWriter, method: str, path: str, raw: bytes) -> None:
        rest = path[len("/v1/tunnels"):] if path.startswith("/v1/tunnels") else path[len("/_tunnels"):]
        parts = [p for p in rest.strip("/").split("/") if p]
        if self.tunnels is None:
            if method == "GET" and not parts:
                return await self.send(writer, 200, {"tunnels": {}, "plugins": [], "sessions": {}})
            return await self.send(writer, 404, {"error": "туннели не настроены"})
        if method == "GET" and not parts:
            return await self.send(writer, 200, self.tunnels.status_all())
        name = parts[0]
        plugin = self.tunnels.get(name)
        if plugin is None:
            return await self.send(writer, 404, {"error": f"туннель {name} не найден"})
        if method == "GET" and len(parts) == 1:
            healthy = await plugin.health()
            return await self.send(writer, 200, {**plugin.status(), "healthy": healthy})
        if method == "POST" and len(parts) == 2 and parts[1] == "mfa":
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                return await self.send(writer, 400, {"error": "тело – JSON"})
            try:
                res = await self.tunnels.submit_mfa(name, body)
                return await self.send(writer, 200, res)
            except (ValueError, TunnelError) as e:
                return await self.send(writer, 400, {"error": str(e)[:300]})
        if method == "POST" and len(parts) == 3 and parts[1] == "mfa" and parts[2] == "request":
            try:
                body = json.loads(raw or b"{}") if raw else {}
            except ValueError:
                body = {}
            reason = str(body.get("reason") or "manual") if isinstance(body, dict) else "manual"
            try:
                res = await self.tunnels.request_mfa(name, reason=reason)
                return await self.send(writer, 200, res)
            except Exception as e:  # noqa: BLE001
                return await self.send(writer, 400, {"error": str(e)[:300]})
        if method == "POST" and len(parts) == 2 and parts[1] in ("start", "stop", "restart"):
            action = parts[1]
            try:
                if action in ("stop", "restart"):
                    await plugin.stop()
                if action in ("start", "restart"):
                    await plugin.start()
                return await self.send(writer, 200, {"ok": True, "action": action, "status": plugin.status()})
            except Exception as e:  # noqa: BLE001
                return await self.send(writer, 502, {"ok": False, "action": action, "error": str(e)[:300],
                                                    "status": plugin.status()})
        return await self.send(writer, 404, {"error": "нет такого пути"})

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

    def __init__(self, audit: Audit, backend: tuple[str, int] = ("127.0.0.1", 4000), max_mb: int = 32,
                 tunnels: Any = None):
        self.audit, self.backend, self.cap, self.tunnels = audit, backend, max_mb * 1024 * 1024, tunnels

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
            fwd_headers = [(k, v) for k, v in headers if k.lower() not in FRONT_DROP]
            if self.tunnels is not None:
                client = h.get("x-oaf-agent") or h.get("x-netgw-client") or ""
                if client:
                    elev_cls, elev_src = self.tunnels.elevate_headers(
                        client, h.get("x-netgw-data-class"), h.get("x-netgw-data-sources")
                    )
                    if elev_cls and elev_cls != h.get("x-netgw-data-class"):
                        fwd_headers = [(k, v) for k, v in fwd_headers if k.lower() != "x-netgw-data-class"]
                        fwd_headers.append(("X-Netgw-Data-Class", elev_cls))
                    if elev_src and elev_src != h.get("x-netgw-data-sources"):
                        fwd_headers = [(k, v) for k, v in fwd_headers if k.lower() != "x-netgw-data-sources"]
                        fwd_headers.append(("X-Netgw-Data-Sources", elev_src))
            out = [f"{method} {target} HTTP/1.1", f"Host: {self.backend[0]}:{self.backend[1]}"]
            out += [f"{k}: {v}" for k, v in fwd_headers]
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
