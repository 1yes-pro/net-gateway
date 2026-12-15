"""Базовый интерфейс плагинов туннелей сетевого шлюза (`TunnelPlugin`) и общие сетевые утилиты.

Каждый туннель (WireGuard, OpenVPN, обратный relay или сторонний корпоративный VPN/MFA-адаптер) реализует
единый жизненный цикл: validate_config → start → health/status → dial → stop, плюс хуки MFA:
needs_mfa → request_mfa → submit_mfa.

Секреты (ключи, профили, пароли, TOTP-сиды, коды MFA) никогда не пишутся в журнал и не возвращаются в status().
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
import time
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any

from ..audit import Audit


class TunnelError(RuntimeError):
    """Ошибка запуска, конфигурации или соединения через туннель."""


class MfaRequiredError(TunnelError):
    """Туннель требует прохождения или обновления MFA перед установкой соединения."""

    def __init__(self, tunnel: str, message: str = "", state: str = "needs_mfa", challenge_id: str | None = None):
        super().__init__(message or f"туннель {tunnel} ожидает подтверждения MFA")
        self.tunnel = tunnel
        self.state = state
        self.challenge_id = challenge_id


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
        self.state: TunnelState = TunnelState.STOPPED
        self.last_error: str = ""
        self.started_at: float | None = None
        self.connected_at: float | None = None
        self.active_connections: int = 0
        self.total_connections: int = 0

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
        elif st == "pending_mfa":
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
