"""Прокси выхода: агенты и приложения ходят в интернет только через него (HTTPS_PROXY), и только по списку адресов.

- CONNECT host:port – туннель для HTTPS. Содержимое не расшифровывается: проверяются адрес по списку, порт, имя в
  TLS (SNI должно совпадать с адресом CONNECT – иначе это попытка обойти список) и объём выгрузки.
- Обычный HTTP (абсолютный адрес) – по умолчанию запрещён; если разрешён, тело и адрес проверяются DLP.
- Внутренние сети (частные, loopback, link-local с метаданными облака 169.254.169.254, CGNAT, IPv6 ULA) закрыты всегда,
  даже в режиме monitor: имя разрешается один раз, проверяется каждый адрес, соединение идёт на проверенный адрес –
  подмена DNS между проверкой и соединением (DNS rebinding) не проходит.
- Клиент – по Proxy-Authorization (Basic <блок>:<токен>, токен – HMAC от секрета шлюза), у блока может быть свой
  список сверх общего.
- monitor – запрещённое пропускается и пишется как would_deny; enforce – запрещается.
"""
from __future__ import annotations

import asyncio
import base64
import hmac
import ipaddress
import socket
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from .audit import Audit
from .config import client_secret, client_token, upstream_hosts
from .dlp import Scanner
from .tunnels import CedarDeniedError, MfaRequiredError, TunnelError, match_tunnel_target

BLOCKED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
    "240.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64",
    "fc00::/7", "fe80::/10", "ff00::/8", "2001:db8::/32")]
HOP = {"connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "proxy-connection", "te", "trailer",
       "transfer-encoding", "upgrade"}


def match_host(pattern: str, host: str, port: int) -> bool:
    p, pp = pattern, None
    if ":" in pattern and not pattern.startswith("["):
        p, pps = pattern.rsplit(":", 1)
        pp = int(pps)
    if pp is not None and pp != port:
        return False
    if p == "*":
        return True
    if p.startswith("*."):
        return host.endswith(p[1:]) and host != p[2:]
    return host == p


@dataclass
class Decision:
    allowed: bool
    rule: str


class Policy:
    def __init__(self, cfg: dict[str, Any]):
        e = cfg["egress"]
        self.mode = e["mode"]
        self.allow = e["allow"]
        self.deny = e["deny"]
        self.ports = set(e["ports"])
        self.blocks = e["clients"]["blocks"]
        self.auth = e["clients"]["auth"]
        self.internal = [ipaddress.ip_network(n) for n in e["internal_allow"]]
        self.plain = bool(e["allow_plain_http"])
        self.non_tls = bool(e["allow_non_tls"])
        self.limits = e["limits"]
        self.secret = client_secret()
        self.tunnels_cfg = cfg.get("tunnels") or {}
        # LiteLLM того же пода ходит к провайдерам моделей через этот же прокси – только к ним
        self.blocks = {**self.blocks, "llm": {"allow": upstream_hosts(cfg), "vpn": [], **self.blocks.get("llm", {})}}

    def client(self, header: str | None) -> str | None:
        """Имя клиента по Proxy-Authorization; None – не прошёл проверку."""
        if not header:
            return "-" if self.auth == "none" else None
        try:
            scheme, val = header.split(" ", 1)
            user, token = base64.b64decode(val.strip()).decode().split(":", 1)
        except (ValueError, UnicodeDecodeError):
            return None
        if scheme.lower() != "basic" or not self.secret:
            return None
        user = urllib.parse.unquote(user)
        return user if hmac.compare_digest(client_token(self.secret, user), urllib.parse.unquote(token)) else None

    def check(self, client: str, host: str, port: int) -> Decision:
        host = host.lower().rstrip(".")
        for p in self.deny:
            if match_host(p, host, port):
                return Decision(False, f"deny:{p}")
        own = self.blocks.get(client, {}).get("allow", [])
        hit = next((("block", p) for p in own if match_host(p, host, port)), None)
        if not hit and client != "llm":   # LiteLLM – только к провайдерам моделей
            hit = next((("allow", p) for p in self.allow if match_host(p, host, port)), None)
        if not hit:
            return Decision(False, "llm-upstreams-only" if client == "llm" else "not-in-list")
        if ":" not in hit[1] and port not in self.ports:
            return Decision(False, f"port:{port}")
        return Decision(True, f"{hit[0]}:{hit[1]}")

    def check_tunnel(self, client: str, host: str, port: int,
                     explicit_tunnel: str | None = None) -> tuple[str, str] | None:
        """Проверить, должен ли `(client, host, port)` идти через VPN-туннель по правилам блока.

        Возвращает `(tunnel_name, rule)` или `None`. Запрет в `egress.deny` сильнее любого туннельного правила.
        """
        host = host.lower().rstrip(".")
        for p in self.deny:
            if match_host(p, host, port):
                return None
        vpn_rules = self.blocks.get(client, {}).get("vpn") or []
        if not vpn_rules:
            return None
        for entry in vpn_rules:
            tname = entry["tunnel"]
            if explicit_tunnel and tname != explicit_tunnel:
                continue
            if not match_tunnel_target(entry["target"], host, port, self.ports):
                continue
            tcfg = self.tunnels_cfg.get(tname)
            if not tcfg:
                continue
            # двойная проверка: цель обязана входить в allow самого туннеля
            if any(match_tunnel_target(pat, host, port, self.ports) for pat in tcfg.get("allow") or []):
                return tname, f"vpn:{tname}:{entry['target']}"
        return None

    def ip_ok(self, ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        if getattr(a, "ipv4_mapped", None):
            a = a.ipv4_mapped
        if any(a in n for n in self.internal):
            return True
        return not any(a in n for n in BLOCKED_NETS)


def sni_of(data: bytes) -> str | None | bool:
    """Имя сервера из TLS ClientHello: строка, None (TLS без SNI) или False (это не TLS)."""
    try:
        if len(data) < 5 or data[0] != 0x16:
            return False
        p = 5
        if data[p] != 0x01:   # не ClientHello
            return None
        p += 4 + 2 + 32
        p += 1 + data[p]                                  # session id
        p += 2 + int.from_bytes(data[p:p + 2], "big")     # cipher suites
        p += 1 + data[p]                                  # compression
        end = p + 2 + int.from_bytes(data[p:p + 2], "big")
        p += 2
        while p + 4 <= end and p + 4 <= len(data):
            typ, ln = int.from_bytes(data[p:p + 2], "big"), int.from_bytes(data[p + 2:p + 4], "big")
            if typ == 0:
                q = p + 4 + 2
                while q + 3 <= p + 4 + ln:
                    nt, nl = data[q], int.from_bytes(data[q + 1:q + 3], "big")
                    if nt == 0:
                        return data[q + 3:q + 3 + nl].decode("ascii", "replace").lower()
                    q += 3 + nl
                return None
            p += 4 + ln
        return None
    except IndexError:
        return None


class Egress:
    def __init__(self, cfg: dict[str, Any], audit: Audit, scanner: Scanner | None = None, resolver: Any = None,
                 tunnels: Any = None):
        self.cfg = cfg
        self.policy = Policy(cfg)
        self.audit = audit
        self.scanner = scanner or Scanner(cfg["dlp"])
        self.resolver = resolver   # для проверок: async (host, port) -> [ip]
        self.tunnels = tunnels     # TunnelManager (опционально)
        self.conns: dict[str, int] = {}
        self.uploads: dict[tuple[str, str], list[tuple[float, int]]] = {}

    def reload(self, cfg: dict[str, Any]) -> None:
        """Новая конфигурация без перезапуска: открытые туннели живут по старой, новые – по новой."""
        self.cfg = cfg
        self.policy = Policy(cfg)
        self.scanner = Scanner(cfg["dlp"], self.scanner.salt)

    @property
    def enforce(self) -> bool:
        return self.policy.mode == "enforce"

    async def resolve(self, host: str, port: int) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        if self.resolver:
            return await self.resolver(host, port)
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(i[4][0] for i in infos))

    def uploaded(self, client: str, host: str, n: int) -> int:
        """Сколько клиент выгрузил на хост за последний час (с этим куском)."""
        now = time.time()
        k = (client, host)
        rows = [r for r in self.uploads.get(k, []) if now - r[0] < 3600]
        rows.append((now, n))
        self.uploads[k] = rows
        return sum(r[1] for r in rows)

    # сервер ----------------------------------------------------------------------------------------------------------

    async def serve(self, host: str = "0.0.0.0", port: int = 3128) -> asyncio.AbstractServer:
        return await asyncio.start_server(self.handle, host, port, limit=65536)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("?",))[0]
        client = "?"
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError):
            writer.close()
            return
        try:
            lines = head.decode("latin-1").split("\r\n")
            method, target, version = lines[0].split(" ", 2)
            headers: list[tuple[str, str]] = []
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers.append((k.strip(), v.strip()))
            hmap = {k.lower(): v for k, v in headers}
            who = self.policy.client(hmap.get("proxy-authorization"))
            if who is None:
                self.audit.emit("auth", peer=peer, decision="deny", rule="proxy-auth")
                await self.reply(writer, 407, "нужен токен клиента шлюза (Proxy-Authorization)",
                                 extra="Proxy-Authenticate: Basic realm=\"netgw\"\r\n")
                return
            client = who
            if self.conns.get(client, 0) >= int(self.policy.limits["connections_per_client"]):
                self.audit.emit("limit", client=client, decision="deny", rule="connections_per_client")
                await self.reply(writer, 429, "слишком много соединений клиента")
                return
            self.conns[client] = self.conns.get(client, 0) + 1
            try:
                if method.upper() == "CONNECT":
                    agent_status = str(hmap.get("x-netgw-agent-status") or "active")[:20]
                    untrusted = str(hmap.get("x-netgw-untrusted", "0")).lower() in ("1", "true", "yes")
                    await self.tunnel(
                        reader, writer, client, target,
                        explicit_tunnel=hmap.get("x-netgw-tunnel"),
                        agent_status=agent_status,
                        untrusted=untrusted,
                    )
                else:
                    await self.plain(reader, writer, client, method, target, version, headers)
            finally:
                self.conns[client] -= 1
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        except Exception as e:   # noqa: BLE001 – прокси не падает из-за одного запроса
            self.audit.emit("error", client=client, peer=peer, error=f"{type(e).__name__}: {e}"[:300])
            try:
                await self.reply(writer, 502, "ошибка шлюза")
            except Exception:  # noqa: BLE001
                pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    async def reply(self, w: asyncio.StreamWriter, code: int, text: str, extra: str = "") -> None:
        reason = {200: "OK", 403: "Forbidden", 407: "Proxy Authentication Required", 411: "Length Required",
                  413: "Payload Too Large", 429: "Too Many Requests", 502: "Bad Gateway", 503: "Service Unavailable",
                  400: "Bad Request", 504: "Gateway Timeout"}.get(code, "Error")
        body = (f"netgw: {text}\n").encode()
        w.write(f"HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}"
                f"\r\nX-Netgw-Decision: {'deny' if code in (403, 407) else 'error'}\r\n{extra}Connection: close\r\n\r\n"
                .encode() + body)
        await w.drain()

    async def admit(self, client: str, host: str, port: int, kind: str) -> tuple[str | None, str, str]:
        """Решение по адресу и проверенный IP. Возвращает (ip или None, decision, rule)."""
        d = self.policy.check(client, host, port)
        decision = "allow" if d.allowed else ("deny" if self.enforce else "would_deny")
        if decision == "deny":
            return None, decision, d.rule
        try:
            ips = await asyncio.wait_for(self.resolve(host, port), 10)
        except (OSError, asyncio.TimeoutError):
            return None, "error", "dns"
        bad = [ip for ip in ips if not self.policy.ip_ok(ip)]
        if not ips or bad:   # внутренняя сеть – закрыто всегда, в любом режиме
            return None, "deny", "internal-network"
        return ips[0], decision, d.rule

    async def tunnel(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, client: str,
                     target: str, explicit_tunnel: str | None = None,
                     agent_status: str = "active", untrusted: bool = False) -> None:
        if target.lower().startswith("vpn:") and "/" in target[4:]:
            explicit_tunnel, target = target[4:].split("/", 1)
            explicit_tunnel = explicit_tunnel.strip().lower()
        host, _, ps = target.rpartition(":")
        host = host.strip("[]").lower()
        if not host or not ps.isdigit():
            await self.reply(writer, 400, "CONNECT host:port")
            return
        port = int(ps)
        t0 = time.time()

        vpn_route = self.policy.check_tunnel(client, host, port, explicit_tunnel=explicit_tunnel)
        if explicit_tunnel and vpn_route is None:
            self.audit.emit("tunnel", client=client, dest=f"{host}:{port}", tunnel=explicit_tunnel,
                            decision="deny", rule="vpn-not-allowed")
            await self.reply(writer, 403, f"доступ в туннель {explicit_tunnel} к {host}:{port} не разрешён блоку")
            return

        tunnel_name: str | None = None
        tunnel_extra: dict[str, Any] = {}
        allow_non_tls = self.policy.non_tls
        ip: str | None = None

        if vpn_route is not None and self.tunnels is not None:
            tunnel_name, rule = vpn_route
            decision = "allow"
            tcfg = self.policy.tunnels_cfg.get(tunnel_name) or {}
            plugin = self.tunnels.get(tunnel_name)
            allow_non_tls = allow_non_tls or bool((tcfg.get("options") or {}).get("allow_non_tls", False))
            tunnel_extra = {
                "tunnel": tunnel_name,
                "plugin": plugin.kind if plugin else tcfg.get("kind"),
                "mfa_state": plugin.mfa_state if plugin else "none",
                "data_class": tcfg.get("data_class"),
            }
            if getattr(self.tunnels, "cedar", None) is not None:
                proceed, cdec, crules = self.tunnels.evaluate_cedar(
                    client, tunnel_name, host, port, port_forward=False,
                    status=agent_status, untrusted=untrusted,
                )
                if not proceed:
                    self.audit.emit("tunnel", client=client, dest=f"{host}:{port}", decision="deny",
                                    rule="cedar", rules=crules, **tunnel_extra)
                    why = ", ".join(crules) or "политика Cedar"
                    await self.reply(writer, 403, f"доступ в туннель {tunnel_name} к {host}:{port} запрещён Cedar ({why})")
                    return
                if cdec == "would_deny":
                    decision, rule = "would_deny", "cedar"
                    tunnel_extra["rules"] = crules
            try:
                up_r, up_w = await self.tunnels.dial(
                    tunnel_name, host, port, client=client, timeout=15.0, check_cedar=False
                )
                if plugin:
                    tunnel_extra["mfa_state"] = plugin.mfa_state
            except CedarDeniedError as e:
                self.audit.emit("tunnel", client=client, dest=f"{host}:{port}", decision="deny",
                                rule="cedar", rules=e.rules, **tunnel_extra)
                await self.reply(writer, 403, str(e))
                return
            except MfaRequiredError as e:
                tunnel_extra["mfa_state"] = e.state
                self.audit.emit("tunnel", client=client, dest=f"{host}:{port}", decision="deny",
                                rule="mfa-required", **tunnel_extra)
                extra_hdr = f"X-Netgw-Tunnel: {tunnel_name}\r\nX-Netgw-Mfa-State: {e.state}\r\n"
                await self.reply(writer, 503, f"туннель {tunnel_name} ожидает подтверждения MFA ({e.state})",
                                 extra=extra_hdr)
                return
            except (TunnelError, OSError, asyncio.TimeoutError) as e:
                self.audit.emit("tunnel", client=client, dest=f"{host}:{port}", decision="error",
                                rule="tunnel-connect", error=str(e)[:200], **tunnel_extra)
                await self.reply(writer, 504, f"туннель {tunnel_name}: {host}:{port} не отвечает")
                return
        else:
            ip, decision, rule = await self.admit(client, host, port, "tunnel")
            if ip is None:
                self.audit.emit("tunnel", client=client, dest=f"{host}:{port}", decision=decision, rule=rule)
                await self.reply(writer, 403 if decision == "deny" else 502,
                                 f"выход на {host}:{port} закрыт ({rule}) – адрес добавляет служба безопасности в список "
                                 "шлюза" if decision == "deny" else f"{host} не находится")
                return
            try:
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection(ip, port), 15)
            except (OSError, asyncio.TimeoutError):
                self.audit.emit("tunnel", client=client, dest=f"{host}:{port}", ip=ip, decision="error", rule="connect")
                await self.reply(writer, 504, f"{host}:{port} не отвечает")
                return

        try:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            # первое сообщение клиента – ClientHello: имя в нём должно совпасть с адресом CONNECT
            try:
                first = await asyncio.wait_for(reader.read(16384), 30)
            except asyncio.TimeoutError:
                first = b""
            sni = sni_of(first) if first else None
            bad = None
            if sni is False and not allow_non_tls:
                bad = "not-tls"
            elif isinstance(sni, str) and sni != host:
                bad = f"sni-mismatch:{sni[:100]}"
            if bad:
                if self.enforce:
                    up_w.close()
                    self.audit.emit("tunnel", client=client, dest=f"{host}:{port}", ip=ip, decision="deny", rule=bad,
                                    **tunnel_extra)
                    return
                decision, rule = "would_deny", bad
            # открытие – сразу (соединения к API живут долго), закрытие – с объёмами
            self.audit.emit("tunnel", phase="open", client=client, dest=f"{host}:{port}", ip=ip,
                            sni=sni if isinstance(sni, str) else None, decision=decision, rule=rule, **tunnel_extra)
            limit = int(float(self.policy.limits["upload_mb_per_hour"]) * 1024 * 1024)
            counts = {"up": 0, "down": 0}
            over = {"hit": False}

            async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, key: str, data: bytes = b"") -> None:
                try:
                    while True:
                        if data:
                            chunk, data = data, b""
                        else:
                            chunk = await asyncio.wait_for(src.read(65536), float(self.policy.limits["idle_timeout_s"]))
                        if not chunk:
                            break
                        counts[key] += len(chunk)
                        if key == "up" and limit and self.uploaded(client, host, len(chunk)) > limit:
                            over["hit"] = True
                            if self.enforce:
                                break
                        dst.write(chunk)
                        await dst.drain()
                except (ConnectionError, asyncio.TimeoutError, OSError):
                    pass
                finally:
                    try:
                        dst.close()
                    except Exception:  # noqa: BLE001
                        pass

            await asyncio.gather(pump(reader, up_w, "up", first), pump(up_r, writer, "down"))
            if over["hit"]:
                decision, rule = ("deny" if self.enforce else "would_deny"), "upload_mb_per_hour"
            self.audit.emit("tunnel", phase="close", client=client, dest=f"{host}:{port}", ip=ip,
                            sni=sni if isinstance(sni, str) else None, decision=decision, rule=rule,
                            bytes_up=counts["up"], bytes_down=counts["down"],
                            ms=int((time.time() - t0) * 1000), **tunnel_extra)
        finally:
            if tunnel_name is not None and self.tunnels is not None:
                self.tunnels.release_connection(tunnel_name)

    async def plain(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, client: str, method: str,
                    target: str, version: str, headers: list[tuple[str, str]]) -> None:
        u = urllib.parse.urlsplit(target)
        if u.scheme != "http" or not u.hostname:
            await self.reply(writer, 400, "прокси принимает CONNECT или абсолютный адрес http://")
            return
        host, port = u.hostname.lower(), u.port or 80
        dest = f"{host}:{port}"
        t0 = time.time()
        hmap = {k.lower(): v for k, v in headers}
        explicit_tunnel = hmap.get("x-netgw-tunnel")
        vpn_route = self.policy.check_tunnel(client, host, port, explicit_tunnel=explicit_tunnel)
        tcfg_plain = self.policy.tunnels_cfg.get(vpn_route[0]) if vpn_route else None
        allow_plain = self.policy.plain or bool((tcfg_plain or {}).get("options", {}).get("allow_plain_http", False))
        if not allow_plain:
            d = "deny" if self.enforce else "would_deny"
            if d == "deny":
                self.audit.emit("http", client=client, dest=dest, method=method, decision=d, rule="plain-http")
                await self.reply(writer, 403, "открытый HTTP закрыт – только HTTPS")
                return
        # тело: Content-Length или chunked, не больше max_body_mb
        cap = int(float(self.policy.limits["max_body_mb"]) * 1024 * 1024)
        body = b""
        if "chunked" in hmap.get("transfer-encoding", "").lower():
            while True:
                size_line = await reader.readuntil(b"\r\n")
                size = int(size_line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    await reader.readuntil(b"\r\n")
                    break
                if len(body) + size > cap:
                    await self.reply(writer, 413, "тело больше предела шлюза")
                    return
                body += await reader.readexactly(size)
                await reader.readexactly(2)
        elif hmap.get("content-length"):
            n = int(hmap["content-length"])
            if n > cap:
                await self.reply(writer, 413, "тело больше предела шлюза")
                return
            body = await reader.readexactly(n)

        tunnel_name: str | None = None
        tunnel_extra: dict[str, Any] = {}
        ip: str | None = None
        if vpn_route is not None and self.tunnels is not None:
            tunnel_name, rule = vpn_route
            decision = "allow"
            plugin = self.tunnels.get(tunnel_name)
            tunnel_extra = {
                "tunnel": tunnel_name,
                "plugin": plugin.kind if plugin else (tcfg_plain or {}).get("kind"),
                "mfa_state": plugin.mfa_state if plugin else "none",
                "data_class": (tcfg_plain or {}).get("data_class"),
            }
            if getattr(self.tunnels, "cedar", None) is not None:
                agent_status = str(hmap.get("x-netgw-agent-status") or "active")[:20]
                untrusted = str(hmap.get("x-netgw-untrusted", "0")).lower() in ("1", "true", "yes")
                proceed, cdec, crules = self.tunnels.evaluate_cedar(
                    client, tunnel_name, host, port, port_forward=False,
                    status=agent_status, untrusted=untrusted,
                )
                if not proceed:
                    self.audit.emit("http", client=client, dest=dest, method=method, decision="deny",
                                    rule="cedar", rules=crules, **tunnel_extra)
                    why = ", ".join(crules) or "политика Cedar"
                    await self.reply(writer, 403, f"доступ в туннель {tunnel_name} к {dest} запрещён Cedar ({why})")
                    return
                if cdec == "would_deny":
                    decision, rule = "would_deny", "cedar"
                    tunnel_extra["rules"] = crules
        else:
            ip, decision, rule = await self.admit(client, host, port, "http")
            if ip is None:
                self.audit.emit("http", client=client, dest=dest, method=method, decision=decision, rule=rule)
                await self.reply(writer, 403 if decision == "deny" else 502, f"выход на {dest} закрыт ({rule})")
                return
        if not allow_plain:
            decision, rule = "would_deny", "plain-http"
        v = self.scanner.scan(urllib.parse.unquote_plus(target))
        vb = self.scanner.scan_body(body, hmap.get("content-type", "")) if body else None
        findings = v.findings + (vb.findings if vb else [])
        dlp = None
        if findings:
            from .dlp import RANK, Verdict
            top = max((f.action for f in findings), key=lambda a: RANK[a])
            ver = Verdict(top, findings, None, self.scanner.mode == "enforce")
            dlp = ver.summary()
            if top in ("block", "mask"):   # тело HTTP не правим: скрыть нельзя – значит запретить
                if ver.enforced:
                    self.audit.emit("http", client=client, dest=dest, method=method, decision="deny",
                                    rule="dlp", dlp=dlp, **tunnel_extra)
                    await self.reply(writer, 403, f"в запросе {ver.reason()} – такое наружу не отправляется")
                    return
                decision, rule = "would_deny", "dlp"
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        try:
            if tunnel_name is not None and self.tunnels is not None:
                up_r, up_w = await self.tunnels.dial(
                    tunnel_name, host, port, client=client, timeout=15.0, check_cedar=False
                )
            else:
                assert ip is not None
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection(ip, port), 15)
        except MfaRequiredError as e:
            tunnel_extra["mfa_state"] = e.state
            self.audit.emit("http", client=client, dest=dest, method=method, decision="deny", rule="mfa-required",
                            **tunnel_extra)
            await self.reply(writer, 503, f"туннель {tunnel_name} ожидает подтверждения MFA ({e.state})",
                             extra=f"X-Netgw-Tunnel: {tunnel_name}\r\nX-Netgw-Mfa-State: {e.state}\r\n")
            return
        except (TunnelError, OSError, asyncio.TimeoutError):
            self.audit.emit("http", client=client, dest=dest, method=method, decision="error", rule="connect",
                            **tunnel_extra)
            await self.reply(writer, 504, f"{dest} не отвечает")
            return
        out = [f"{method} {path} HTTP/1.1", f"Host: {u.netloc.split('@')[-1]}"]
        out += [f"{k}: {val}" for k, val in headers if k.lower() not in HOP | {"host", "content-length", "x-netgw-tunnel"}]
        out += [f"Content-Length: {len(body)}"] if body or method.upper() in ("POST", "PUT", "PATCH") else []
        out += ["Connection: close", "", ""]
        up_w.write("\r\n".join(out).encode("latin-1") + body)
        await up_w.drain()
        down = 0
        try:
            while True:
                chunk = await asyncio.wait_for(up_r.read(65536), float(self.policy.limits["idle_timeout_s"]))
                if not chunk:
                    break
                down += len(chunk)
                writer.write(chunk)
                await writer.drain()
        finally:
            up_w.close()
            if tunnel_name is not None and self.tunnels is not None:
                self.tunnels.release_connection(tunnel_name)
        self.audit.emit("http", client=client, dest=dest, method=method, ip=ip, decision=decision, rule=rule,
                        bytes_up=len(body), bytes_down=down, ms=int((time.time() - t0) * 1000), dlp=dlp,
                        **tunnel_extra)
