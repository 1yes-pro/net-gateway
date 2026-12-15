"""Плагин туннеля WireGuard (`kind: wireguard`).

Поддерживает два режима работы:
- `userspace` (по умолчанию, без привилегий `NET_ADMIN` и `/dev/net/tun`):
  - либо подключается к локальному userspace SOCKS5/netstack-прокси (`options.socks_addr`, например sidecar
    `wireproxy` / `wg-netstack` в поде шлюза),
  - либо сам запускает `wireproxy` (или `options.binary`) поверх временного файла конфигурации с правами `0600`,
    собираемого из профиля в переменной окружения `profile_env`.
- `kernel` (`wg-quick up/down`, требует `NET_ADMIN` и `/dev/net/tun` в отдельном контейнере `tunnel`):
  поднимает интерфейс ядра и направляет соединения через него.

Ключи и содержимое профиля читаются только из переменной окружения `profile_env`, пишутся только во временный
файл `0600` при запуске, удаляются при остановке и никогда не попадают в журнал или API.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import os
import re
import shutil
import socket
import tempfile
import time
from pathlib import Path
from typing import Any

from .base import MfaRequiredError, TunnelError, TunnelPlugin, TunnelState, dial_socks5, streams_from_socket

WG_MODES = ("userspace", "kernel")


def _is_wg_key(val: str) -> bool:
    """Проверить, что строка похожа на 32-байтный ключ WireGuard в Base64."""
    try:
        raw = base64.b64decode(val.strip().encode("ascii"), validate=True)
        return len(raw) == 32
    except Exception:  # noqa: BLE001
        return False


def parse_wireguard_profile(text: str) -> dict[str, Any]:
    """Разобрать и проверить INI-профиль WireGuard. Возвращает метаданные без закрытых ключей."""
    interface: dict[str, str] = {}
    peers: list[dict[str, str]] = []
    section: str | None = None
    cur_peer: dict[str, str] | None = None

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip().lower()
            if sec == "interface":
                section = "interface"
            elif sec == "peer":
                section = "peer"
                cur_peer = {}
                peers.append(cur_peer)
            else:
                raise TunnelError(f"WireGuard: неизвестная секция [{sec}]")
            continue
        if "=" not in line or section is None:
            raise TunnelError("WireGuard: некорректная строка в профиле")
        k, v = [p.strip() for p in line.split("=", 1)]
        kl = k.lower()
        if section == "interface":
            interface[kl] = v
        elif cur_peer is not None:
            cur_peer[kl] = v

    if not interface:
        raise TunnelError("WireGuard: отсутствует секция [Interface]")
    if not interface.get("privatekey") or not _is_wg_key(interface["privatekey"]):
        raise TunnelError("WireGuard: в [Interface] нужен корректный PrivateKey (Base64, 32 байта)")
    if not interface.get("address"):
        raise TunnelError("WireGuard: в [Interface] нужен Address (CIDR)")
    for addr in [a.strip() for a in interface["address"].split(",") if a.strip()]:
        try:
            ipaddress.ip_interface(addr)
        except ValueError:
            raise TunnelError(f"WireGuard: некорректный Address: {addr}") from None

    if not peers:
        raise TunnelError("WireGuard: нужна хотя бы одна секция [Peer]")
    safe_peers: list[dict[str, Any]] = []
    for idx, peer in enumerate(peers):
        if not peer.get("publickey") or not _is_wg_key(peer["publickey"]):
            raise TunnelError(f"WireGuard: у [Peer] #{idx + 1} нужен корректный PublicKey")
        if peer.get("presharedkey") and not _is_wg_key(peer["presharedkey"]):
            raise TunnelError(f"WireGuard: у [Peer] #{idx + 1} некорректный PresharedKey")
        allowed = [a.strip() for a in (peer.get("allowedips") or "").split(",") if a.strip()]
        if not allowed:
            raise TunnelError(f"WireGuard: у [Peer] #{idx + 1} нужен AllowedIPs")
        for cidr in allowed:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                raise TunnelError(f"WireGuard: некорректный AllowedIPs: {cidr}") from None
        safe_peers.append({
            "endpoint": peer.get("endpoint", ""),
            "allowed_ips": allowed,
            "has_psk": bool(peer.get("presharedkey")),
        })

    return {
        "addresses": [a.strip() for a in interface["address"].split(",") if a.strip()],
        "mtu": interface.get("mtu"),
        "dns": [d.strip() for d in (interface.get("dns") or "").split(",") if d.strip()],
        "peers": safe_peers,
    }


def _parse_host_port(addr: str) -> tuple[str, int]:
    host, _, ps = addr.rpartition(":")
    host = host.strip("[]")
    if not host or not ps.isdigit() or not 0 < int(ps) < 65536:
        raise ValueError(f"ожидается host:port, получено {addr}")
    return host, int(ps)


def _pick_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


class WireGuardPlugin(TunnelPlugin):
    kind = "wireguard"

    def __init__(self, name: str, cfg: dict[str, Any], audit: Any = None, mfa: Any = None):
        super().__init__(name, cfg, audit=audit, mfa=mfa)
        self.mode: str = str(cfg.get("mode") or "userspace")
        self.options: dict[str, Any] = dict(cfg.get("options") or {})
        self.profile_meta: dict[str, Any] = {}
        self._proc: asyncio.subprocess.Process | None = None
        self._tmp_dir: Path | None = None
        self._iface: str = str(self.options.get("interface") or f"wg_{re.sub(r'[^a-z0-9]', '', name)[:11] or 'gw'}")
        self._socks_host: str | None = None
        self._socks_port: int | None = None

    @classmethod
    def validate_config(cls, cfg: dict[str, Any]) -> None:
        mode = str(cfg.get("mode") or "userspace")
        if mode not in WG_MODES:
            raise ValueError(f"wireguard: mode должен быть одним из {', '.join(WG_MODES)}")
        opts = cfg.get("options") or {}
        if not isinstance(opts, dict):
            raise ValueError("wireguard: options должен быть объектом")
        socks_addr = opts.get("socks_addr")
        if socks_addr:
            _parse_host_port(str(socks_addr))
        if not cfg.get("profile_env") and not socks_addr:
            raise ValueError("wireguard: нужен profile_env (переменная с профилем) или options.socks_addr")

    def _load_profile(self) -> str | None:
        env_name = str(self.cfg.get("profile_env") or "")
        if not env_name:
            return None
        raw = os.environ.get(env_name, "")
        if not raw.strip():
            raise TunnelError(f"wireguard ({self.name}): не задана переменная окружения {env_name}")
        # допускаем профиль в Base64 или открытым INI-текстом
        text = raw.strip()
        if "[Interface]" not in text and "[interface]" not in text.lower():
            try:
                decoded = base64.b64decode(text).decode("utf-8")
                if "[interface]" in decoded.lower():
                    text = decoded
            except Exception:  # noqa: BLE001
                pass
        self.profile_meta = parse_wireguard_profile(text)
        return text

    async def start(self) -> None:
        self.state = TunnelState.STARTING
        self.started_at = time.time()
        self.last_error = ""
        try:
            profile_text = self._load_profile()
            socks_addr = self.options.get("socks_addr")
            if socks_addr:
                self._socks_host, self._socks_port = _parse_host_port(str(socks_addr))
            elif self.mode == "userspace":
                await self._start_userspace(profile_text or "")
            else:
                await self._start_kernel(profile_text or "")

            if self.mfa is not None and self.mfa.needs_auth():
                self.state = TunnelState.NEEDS_MFA
                res = await self.request_mfa(reason="initial_connect")
                if res.get("status") == "authenticated":
                    self.state = TunnelState.CONNECTED
                    self.connected_at = time.time()
                else:
                    self.state = TunnelState.PENDING_MFA
            else:
                self.state = TunnelState.CONNECTED
                self.connected_at = time.time()
            self._emit("vpn", decision="allow", rule=f"start:{self.mode}", state=self.state.value)
        except Exception as e:
            self.state = TunnelState.ERROR
            self.last_error = str(e)[:300]
            self._emit("vpn", decision="error", rule="start", error=self.last_error)
            raise

    async def _start_userspace(self, profile_text: str) -> None:
        """Запустить userspace-туннель через `wireproxy` (или `options.binary`), создав 0600-конфиг в /tmp."""
        binary = str(self.options.get("binary") or "wireproxy")
        exe = shutil.which(binary)
        if not exe:
            raise TunnelError(
                f"wireguard userspace ({self.name}): не найден бинарник '{binary}'; установите wireproxy или "
                "задайте options.socks_addr на контейнер wireguard-netstack"
            )
        port = int(self.options.get("socks_port") or _pick_free_port())
        self._socks_host, self._socks_port = "127.0.0.1", port
        self._tmp_dir = Path(tempfile.mkdtemp(prefix=f"netgw-wg-{self.name}-"))
        os.chmod(self._tmp_dir, 0o700)
        cfg_file = self._tmp_dir / "wireproxy.conf"
        conf = profile_text.rstrip() + f"\n\n[Socks5]\nBindAddress = 127.0.0.1:{port}\n"
        fd = os.open(str(cfg_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, conf.encode("utf-8"))
        finally:
            os.close(fd)
        self._proc = await asyncio.create_subprocess_exec(
            exe, "-c", str(cfg_file),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        # ждём готовности локального SOCKS5 (до 5 секунд)
        deadline = time.time() + float(self.options.get("start_timeout_s", 5.0))
        while time.time() < deadline:
            if self._proc.returncode is not None:
                raise TunnelError(f"wireproxy завершился с кодом {self._proc.returncode}")
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(self._socks_host, self._socks_port), 0.3)
                w.close()
                return
            except OSError:
                await asyncio.sleep(0.1)
        raise TunnelError(f"wireproxy не открыл SOCKS5 на {self._socks_host}:{self._socks_port}")

    async def _start_kernel(self, profile_text: str) -> None:
        """Поднять kernel-интерфейс через `wg-quick up` (требует NET_ADMIN и /dev/net/tun)."""
        exe = shutil.which(str(self.options.get("wg_quick") or "wg-quick"))
        if not exe:
            raise TunnelError(f"wireguard kernel ({self.name}): не найден wg-quick; используйте mode: userspace")
        self._tmp_dir = Path(tempfile.mkdtemp(prefix=f"netgw-wg-{self.name}-"))
        os.chmod(self._tmp_dir, 0o700)
        cfg_file = self._tmp_dir / f"{self._iface}.conf"
        fd = os.open(str(cfg_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, profile_text.encode("utf-8"))
        finally:
            os.close(fd)
        proc = await asyncio.create_subprocess_exec(
            exe, "up", str(cfg_file),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode != 0:
            raise TunnelError(f"wg-quick up: код {proc.returncode}: {stderr.decode('utf-8', 'replace')[:200]}")

    async def stop(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                await asyncio.wait_for(self._proc.wait(), 3.0)
            except (ProcessLookupError, asyncio.TimeoutError):
                try:
                    self._proc.kill()
                except ProcessLookupError:
                    pass
            self._proc = None
        if self.mode == "kernel" and self._tmp_dir is not None:
            cfg_file = self._tmp_dir / f"{self._iface}.conf"
            exe = shutil.which(str(self.options.get("wg_quick") or "wg-quick"))
            if exe and cfg_file.exists():
                proc = await asyncio.create_subprocess_exec(
                    exe, "down", str(cfg_file),
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await proc.wait()
        if self._tmp_dir is not None:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = None
        self.state = TunnelState.STOPPED
        self._emit("vpn", decision="allow", rule="stop", state=self.state.value)

    async def health(self) -> bool:
        if not await super().health():
            return False
        if self._proc is not None and self._proc.returncode is not None:
            self.state = TunnelState.DEGRADED
            self.last_error = f"процесс WireGuard завершился (код {self._proc.returncode})"
            return False
        if self._socks_host and self._socks_port:
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(self._socks_host, self._socks_port), 2.0)
                w.close()
                return True
            except OSError:
                self.state = TunnelState.DEGRADED
                return False
        return True

    async def dial(self, host: str, port: int, timeout: float = 15.0) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self.mfa is not None and not self.mfa.is_authenticated():
            pending_id = (self.mfa.pending or {}).get("challenge_id")
            raise MfaRequiredError(self.name, state=self.mfa.state, challenge_id=pending_id)
        if self.state != TunnelState.CONNECTED:
            raise TunnelError(f"туннель {self.name} не подключён ({self.state.value})")
        target_host = host
        if self.dns and (self._socks_host is None or bool(self.options.get("resolve_locally", False))):
            target_host = await self.resolve_host(host, timeout=min(timeout, 5.0))
        if self._socks_host and self._socks_port:
            return await dial_socks5(self._socks_host, self._socks_port, target_host, port, timeout=timeout)
        # kernel mode: привязываем сокет к интерфейсу, если ОС поддерживает SO_BINDTODEVICE
        if self.mode == "kernel" and hasattr(socket, "SO_BINDTODEVICE"):
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(loop.getaddrinfo(target_host, port, type=socket.SOCK_STREAM), timeout)
            if not infos:
                raise TunnelError(f"не удалось разрешить {host} в туннеле {self.name}")
            family, stype, proto, _, sockaddr = infos[0]
            sock = socket.socket(family, stype, proto)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self._iface.encode("ascii") + b"\x00")
                sock.setblocking(False)
                await asyncio.wait_for(loop.sock_connect(sock, sockaddr), timeout)
                return await streams_from_socket(sock)
            except Exception:
                sock.close()
                raise
        return await asyncio.wait_for(asyncio.open_connection(target_host, port), timeout)

    def status(self) -> dict[str, Any]:
        st = super().status()
        if self.profile_meta:
            st["peers"] = len(self.profile_meta.get("peers", []))
            st["addresses"] = self.profile_meta.get("addresses", [])
        if self._socks_host and self._socks_port:
            st["socks"] = f"{self._socks_host}:{self._socks_port}"
        return st
