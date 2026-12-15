"""Базовый интерфейс плагинов туннелей сетевого шлюза (`TunnelPlugin`) и общие сетевые утилиты.

Каждый туннель (WireGuard, OpenVPN, обратный relay или сторонний корпоративный VPN/MFA-адаптер) реализует
единый жизненный цикл: validate_config → start → health/status → dial → stop, плюс хуки MFA:
needs_mfa → request_mfa → submit_mfa.

Секреты (ключи, профили, пароли, TOTP-сиды, коды MFA) никогда не пишутся в журнал и не возвращаются в status().
"""
from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import struct
import time
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, Awaitable, Callable

from ..audit import Audit


class TunnelError(RuntimeError):
    """Ошибка запуска, конфигурации или соединения через туннель."""


class CedarDeniedError(TunnelError):
    """Подключение через туннель запрещено политикой Cedar."""

    def __init__(self, tunnel: str, dest: str, rules: list[str] | None = None, message: str = ""):
        self.tunnel = tunnel
        self.dest = dest
        self.rules = list(rules or [])
        why = ", ".join(self.rules) or "политика Cedar"
        super().__init__(message or f"доступ в туннель {tunnel} к {dest} запрещён Cedar ({why})")


class MfaRequiredError(TunnelError):
    """Туннель требует прохождения или обновления MFA перед установкой соединения."""

    def __init__(self, tunnel: str, message: str = "", state: str = "needs_mfa", challenge_id: str | None = None):
        super().__init__(message or f"туннель {tunnel} ожидает подтверждения MFA")
        self.tunnel = tunnel
        self.state = state
        self.challenge_id = challenge_id


SubprocessRunner = Callable[..., Awaitable[Any]]


class TunnelState(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    NEEDS_MFA = "needs_mfa"
    PENDING_MFA = "pending_mfa"
    CONNECTED = "connected"
    DEGRADED = "degraded"
    ERROR = "error"


class TunnelPlugin(ABC):
    """Базовый класс (протокол) плагина туннеля.

    Сторонние плагины наследуют `TunnelPlugin`, задают `kind` (например, `"fortinet"` или `"cisco-anyconnect"`)
    и подключаются либо через `plugin: "pkg.mod:Class"`, либо через каталог `tunnel_plugins_dir` и
    `register_plugin(kind, Cls)`.
    """

    kind: str = "custom"

    def __init__(self, name: str, cfg: dict[str, Any], audit: Audit | None = None, mfa: Any = None):
        self.name = name
        self.cfg = cfg
        self.audit = audit
        self.mfa = mfa
        self.dns: list[str] = list(cfg.get("dns") or [])
        self.via: str | None = str(cfg["via"]).strip().lower() if cfg.get("via") else None
        self.via_tunnel: TunnelPlugin | None = None
        self.state: TunnelState = TunnelState.STOPPED
        self.last_error: str = ""
        self.started_at: float | None = None
        self.connected_at: float | None = None
        self.active_connections: int = 0
        self.total_connections: int = 0

    def set_via_tunnel(self, parent: TunnelPlugin | None) -> None:
        """Привязать родительский туннель для цепочек `via: <имя>`."""
        self.via_tunnel = parent

    async def resolve_host(self, host: str, timeout: float = 5.0) -> str:
        """Разрешить имя хоста через per-tunnel `dns: [...]` (если задано); иначе вернуть `host` как есть."""
        if not self.dns:
            return host
        try:
            ipaddress.ip_address(host.strip("[]"))
            return host.strip("[]")
        except ValueError:
            pass
        ips = await resolve_via_dns(host, self.dns, timeout=timeout)
        return ips[0]

    @classmethod
    def validate_config(cls, cfg: dict[str, Any]) -> None:
        """Проверить специфичные для плагина поля конфигурации при загрузке gateway.yaml.

        Должен бросать `ConfigError` или `ValueError` при ошибке; не должен открывать соединения и
        не должен требовать наличия секретов в окружении во время `python -m netgw check`.
        """

    @abstractmethod
    async def start(self) -> None:
        """Запустить туннель (поднять интерфейс/процесс/слушатель и при необходимости инициировать MFA)."""

    @abstractmethod
    async def stop(self) -> None:
        """Остановить туннель и освободить ресурсы (процессы, сокеты, временные файлы)."""

    @abstractmethod
    async def dial(self, host: str, port: int, timeout: float = 15.0) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Установить TCP-соединение к `(host, port)` внутри туннеля.

        Возвращает пару `(StreamReader, StreamWriter)`. Если сторонний плагин открывает обычный `socket.socket`,
        его можно обернуть через `await streams_from_socket(sock)`.
        """

    async def health(self) -> bool:
        """Проверить готовность туннеля принимать соединения."""
        if self.state != TunnelState.CONNECTED:
            return False
        if self.mfa is not None and not self.mfa.is_authenticated():
            return False
        return True

    @property
    def mfa_state(self) -> str:
        if self.mfa is None:
            return "none"
        return str(self.mfa.state)

    def needs_mfa(self) -> bool:
        """Нужно ли туннелю прохождение или обновление MFA прямо сейчас."""
        if self.mfa is None:
            return False
        return bool(self.mfa.needs_auth())

    async def request_mfa(self, reason: str = "connect") -> dict[str, Any]:
        """Запросить MFA-код или подтверждение (TOTP / 1Yes «Решения» / webhook)."""
        if self.mfa is None:
            return {"status": "none", "kind": "none"}
        res = await self.mfa.request(self.name, reason=reason)
        st = res.get("status")
        if st == "authenticated":
            code = self.mfa.pop_secret_credential()
            await self.on_mfa_authenticated(code)
        elif st in ("pending_mfa", "push_sent"):
            if self.state in (TunnelState.STARTING, TunnelState.NEEDS_MFA, TunnelState.STOPPED):
                self.state = TunnelState.PENDING_MFA
        return res

    async def submit_mfa(self, code_or_decision: str | dict[str, Any]) -> dict[str, Any]:
        """Передать в туннель ответ MFA (код OTP или решение approve/reject из «Решений»)."""
        if self.mfa is None:
            raise TunnelError(f"туннель {self.name}: MFA не настроен")
        res = await self.mfa.submit(self.name, code_or_decision)
        if res.get("status") == "authenticated":
            code = self.mfa.pop_secret_credential()
            await self.on_mfa_authenticated(code)
        elif res.get("status") == "denied":
            self.last_error = str(res.get("reason") or "MFA отклонено")
            self.state = TunnelState.NEEDS_MFA
        return res

    async def on_mfa_authenticated(self, credential: str | None = None) -> None:
        """Хук плагина после успешного прохождения MFA (переопределяется при необходимости)."""
        _ = credential
        if self.state in (TunnelState.NEEDS_MFA, TunnelState.PENDING_MFA, TunnelState.STARTING):
            self.state = TunnelState.CONNECTED
            self.connected_at = time.time()
            self.last_error = ""

    def status(self) -> dict[str, Any]:
        """Безопасный снимок состояния туннеля для API и мониторинга (без секретов)."""
        out: dict[str, Any] = {
            "name": self.name,
            "kind": self.kind,
            "mode": self.cfg.get("mode", ""),
            "state": self.state.value,
            "data_class": self.cfg.get("data_class"),
            "active_connections": self.active_connections,
            "total_connections": self.total_connections,
            "started_at": self.started_at,
            "connected_at": self.connected_at,
            "mfa": self.mfa.status() if self.mfa is not None else {"enabled": False, "state": "none"},
        }
        if self.dns:
            out["dns"] = list(self.dns)
        if self.via:
            out["via"] = self.via
        if self.last_error:
            out["error"] = self.last_error[:300]
        return out

    def _emit(self, kind: str = "vpn", **ev: Any) -> None:
        if self.audit is not None:
            self.audit.emit(kind, tunnel=self.name, plugin=self.kind, mfa_state=self.mfa_state, **ev)


async def streams_from_socket(sock: socket.socket) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Обернуть подключённый `socket.socket` в asyncio `(StreamReader, StreamWriter)`."""
    sock.setblocking(False)
    return await asyncio.open_connection(sock=sock)


async def dial_socks5(proxy_host: str, proxy_port: int, target_host: str, target_port: int,
                      timeout: float = 15.0) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Чистый stdlib SOCKS5-клиент (RFC 1928, без аутентификации) для userspace-туннелей (wireproxy/netstack)."""
    r, w = await asyncio.wait_for(asyncio.open_connection(proxy_host, proxy_port), timeout)
    try:
        # приветствие: VER=5, NMETHODS=1, METHOD=0 (no auth)
        w.write(b"\x05\x01\x00")
        await w.drain()
        ver, method = await asyncio.wait_for(r.readexactly(2), timeout)
        if ver != 5 or method != 0:
            raise TunnelError(f"SOCKS5 {proxy_host}:{proxy_port}: неподдерживаемый ответ ({ver}, {method})")
        # запрос CONNECT
        addr_part: bytes
        try:
            ip = ipaddress.ip_address(target_host)
            if ip.version == 4:
                addr_part = b"\x01" + ip.packed
            else:
                addr_part = b"\x04" + ip.packed
        except ValueError:
            raw_host = target_host.encode("idna")
            if len(raw_host) > 255:
                raise TunnelError("SOCKS5: слишком длинное имя хоста")
            addr_part = b"\x03" + bytes([len(raw_host)]) + raw_host
        w.write(b"\x05\x01\x00" + addr_part + struct.pack("!H", target_port))
        await w.drain()
        hdr = await asyncio.wait_for(r.readexactly(4), timeout)
        if hdr[0] != 5 or hdr[1] != 0:
            raise TunnelError(f"SOCKS5 отказ подключения к {target_host}:{target_port} (код {hdr[1]})")
        atyp = hdr[3]
        if atyp == 1:
            await asyncio.wait_for(r.readexactly(4 + 2), timeout)
        elif atyp == 4:
            await asyncio.wait_for(r.readexactly(16 + 2), timeout)
        elif atyp == 3:
            ln = (await asyncio.wait_for(r.readexactly(1), timeout))[0]
            await asyncio.wait_for(r.readexactly(ln + 2), timeout)
        else:
            raise TunnelError(f"SOCKS5: неизвестный тип адреса {atyp}")
        return r, w
    except Exception:
        try:
            w.close()
        except Exception:  # noqa: BLE001
            pass
        raise


def parse_credentials(raw: str) -> tuple[str, str]:
    """Разобрать учётные данные из переменной окружения: `user\\npassword` или `user:password`."""
    text = raw.strip()
    if "\n" in text:
        lines = [ln.rstrip("\r") for ln in text.splitlines()]
        return lines[0], lines[1] if len(lines) > 1 else ""
    if ":" in text:
        u, p = text.split(":", 1)
        return u, p
    return text, ""


def parse_host_port(addr: str, default_port: int | None = None) -> tuple[str, int]:
    """Разобрать `host:port` (или `[ipv6]:port`, или `host` при заданном `default_port`)."""
    s = addr.strip()
    if not s:
        raise ValueError("пустой адрес host:port")
    if s.startswith("["):
        end = s.find("]")
        if end < 0:
            raise ValueError(f"незакрытая скобка IPv6: {addr}")
        host = s[1:end]
        rest = s[end + 1:]
        if not rest:
            if default_port is None:
                raise ValueError(f"ожидается host:port, получено {addr}")
            return host, default_port
        if rest.startswith(":") and rest[1:].isdigit() and 0 < int(rest[1:]) < 65536:
            return host, int(rest[1:])
        raise ValueError(f"некорректный порт в {addr}")
    if s.count(":") == 1:
        host, ps = s.rsplit(":", 1)
        if not host or not ps.isdigit() or not 0 < int(ps) < 65536:
            raise ValueError(f"ожидается host:port, получено {addr}")
        return host, int(ps)
    if default_port is not None:
        return s, default_port
    raise ValueError(f"ожидается host:port, получено {addr}")


def pick_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def parse_dns_server(raw: str) -> tuple[str, int]:
    """Разобрать адрес DNS-сервера `ip` или `ip:port` / `[ipv6]:port` (порт по умолчанию 53)."""
    s = str(raw).strip()
    if not s:
        raise ValueError("пустой адрес DNS-сервера")
    try:
        ip = ipaddress.ip_address(s.strip("[]"))
        return str(ip), 53
    except ValueError:
        pass
    host, port = parse_host_port(s)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"DNS-сервер должен быть IP-адресом (или IP:порт), получено: {raw}") from None
    return str(ip), port


def _skip_dns_name(data: bytes, offset: int) -> int:
    n = len(data)
    while offset < n:
        ln = data[offset]
        if ln == 0:
            return offset + 1
        if (ln & 0xC0) == 0xC0:
            if offset + 2 > n:
                raise TunnelError("DNS: обрезанный указатель имени")
            return offset + 2
        offset += 1 + ln
    raise TunnelError("DNS: обрезанное имя в ответе")


def build_dns_query(host: str, qtype: int = 1, txid: int | None = None) -> tuple[int, bytes]:
    """Собрать минимальный RFC 1035 DNS-запрос (чистый stdlib; qtype 1=A, 28=AAAA)."""
    tid = random.randint(1, 65535) if txid is None else (int(txid) & 0xFFFF)
    labels = [p.encode("idna") for p in host.strip().rstrip(".").split(".") if p]
    if not labels or any(len(lb) > 63 for lb in labels):
        raise TunnelError(f"DNS: некорректное имя хоста '{host}'")
    qname = b"".join(bytes([len(lb)]) + lb for lb in labels) + b"\x00"
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = qname + struct.pack("!HH", qtype, 1)
    return tid, header + question


def parse_dns_response(data: bytes, expected_txid: int) -> list[str]:
    """Разобрать RFC 1035 DNS-ответ и вернуть список IPv4/IPv6-адресов из секции Answer."""
    if len(data) < 12:
        raise TunnelError("DNS: слишком короткий ответ")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if txid != expected_txid:
        raise TunnelError("DNS: несовпадение идентификатора транзакции")
    rcode = flags & 0x0F
    if rcode != 0 or ancount == 0:
        return []
    off = 12
    for _ in range(qdcount):
        off = _skip_dns_name(data, off) + 4
    ips: list[str] = []
    for _ in range(ancount):
        if off >= len(data):
            break
        off = _skip_dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and len(rdata) == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return ips


def _udp_dns_query(server_ip: str, server_port: int, packet: bytes, timeout: float) -> bytes:
    ip = ipaddress.ip_address(server_ip)
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server_ip, server_port))
        resp, _ = sock.recvfrom(4096)
        return resp


async def resolve_via_dns(host: str, servers: list[str], timeout: float = 5.0) -> list[str]:
    """Разрешить имя хоста через указанные DNS-серверы туннеля (`dns: ['10.10.10.10']`)."""
    clean = host.strip().strip("[]")
    try:
        ipaddress.ip_address(clean)
        return [clean]
    except ValueError:
        pass
    if not servers:
        raise TunnelError(f"DNS: не заданы серверы для разрешения {host}")
    last_err: Exception | None = None
    for srv in servers:
        sip, sport = parse_dns_server(srv)
        for qtype in (1, 28):  # сначала A, затем AAAA
            try:
                tid, pkt = build_dns_query(clean, qtype=qtype)
                resp = await asyncio.to_thread(_udp_dns_query, sip, sport, pkt, timeout)
                ips = parse_dns_response(resp, tid)
                if ips:
                    return ips
            except Exception as e:  # noqa: BLE001
                last_err = e
    detail = f": {last_err}" if last_err else ""
    raise TunnelError(f"DNS ({', '.join(servers)}): не удалось разрешить '{host}'{detail}")
