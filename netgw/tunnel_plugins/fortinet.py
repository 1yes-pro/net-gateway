"""Плагин туннеля Fortinet SSL VPN (`kind: fortinet`) поверх `openconnect --protocol=fortinet`.

Возможности:
- Поддержка списка шлюзов для отказоустойчивости (`gateways: ["vpn1.corp.ru:443", "vpn2.corp.ru:443"]`) или
  одиночного `gateway: "vpn.corp.ru:443"` (порт по умолчанию 443).
- Два режима работы:
  - `userspace` (по умолчанию, без привилегий `NET_ADMIN`): `openconnect --protocol=fortinet --script-tun` с
    userspace-прокси (`ocproxy` / `tunsocks`) или внешний sidecar `options.socks_addr`;
  - `tun` / `kernel`: интерфейс ядра (`--interface`, требует `NET_ADMIN` и `/dev/net/tun`).
- Учётные данные читаются только из переменной окружения `credentials_env` (`user\\npass` или `user:pass`) и
  передаются через stdin (`--passwd-on-stdin`), никогда не попадают в аргументы командной строки, логи и `status()`.
- Интеграция с любым MFA (`totp`, `decision`, `webhook` и `push` / `PushMfaProvider` для out-of-band push
  наподобие «Контур.Коннект»: шлюз отправляет уведомление `push_notify` и даёт `openconnect` дождаться
  подтверждения на телефоне до `timeout_s`, по умолчанию 180 с).
- Per-tunnel внутренний DNS (`dns: [...]`).
"""
from __future__ import annotations

import asyncio
import os
import re
import shlex
import shutil
import socket
import tempfile
import time
from pathlib import Path
from typing import Any

from .base import (
    MfaRequiredError,
    SubprocessRunner,
    TunnelError,
    TunnelPlugin,
    TunnelState,
    dial_socks5,
    parse_credentials,
    parse_dns_server,
    parse_host_port,
    pick_free_port,
    streams_from_socket,
)

FORTINET_MODES = ("userspace", "tun", "kernel")
_CONNECTED_MARKERS = (
    "connected as ",
    "cstp connected",
    "established dtls",
    "esp session established",
    "tunnel connected",
    "fortinet connected",
)


def _normalize_gateways(cfg: dict[str, Any]) -> list[str]:
    opts = cfg.get("options") or {}
    raw_list = cfg.get("gateways") if cfg.get("gateways") is not None else opts.get("gateways")
    single = cfg.get("gateway") if cfg.get("gateway") is not None else opts.get("gateway")
    out: list[str] = []
    if raw_list is not None:
        if isinstance(raw_list, str):
            raw_list = [raw_list]
        if not isinstance(raw_list, list):
            raise ValueError("fortinet: gateways должен быть списком адресов host[:port]")
        for item in raw_list:
            h, p = parse_host_port(str(item), default_port=443)
            out.append(f"{h}:{p}")
    if single is not None and str(single).strip():
        h, p = parse_host_port(str(single), default_port=443)
        addr = f"{h}:{p}"
        if addr not in out:
            out.append(addr)
    return out


class FortinetPlugin(TunnelPlugin):
    kind = "fortinet"

    def __init__(self, name: str, cfg: dict[str, Any], audit: Any = None, mfa: Any = None,
                 runner: SubprocessRunner | None = None):
        super().__init__(name, cfg, audit=audit, mfa=mfa)
        self.mode: str = str(cfg.get("mode") or "userspace").strip().lower()
        self.options: dict[str, Any] = dict(cfg.get("options") or {})
        self.gateways: list[str] = _normalize_gateways(cfg)
        self.active_gateway: str | None = None
        self._runner: SubprocessRunner | None = runner or self.options.get("runner")
        self._proc: Any = None
        self._socks_host: str | None = None
        self._socks_port: int | None = None
        self._iface: str = str(self.options.get("interface") or f"ft_{re.sub(r'[^a-z0-9]', '', name)[:11] or 'gw'}")
        self._last_cmd: list[str] = []
        self._configured_dns: list[str] = list(self.dns)
        self._discovered_dns: list[str] = []
        self._tmp_dir: str | None = None
        self._dns_file: Path | None = None

    @classmethod
    def validate_config(cls, cfg: dict[str, Any]) -> None:
        mode = str(cfg.get("mode") or "userspace").strip().lower()
        if mode not in FORTINET_MODES:
            raise ValueError(f"fortinet: mode должен быть одним из {', '.join(FORTINET_MODES)}")
        opts = cfg.get("options") or {}
        if not isinstance(opts, dict):
            raise ValueError("fortinet: options должен быть объектом")
        socks_addr = opts.get("socks_addr")
        if socks_addr:
            parse_host_port(str(socks_addr))
        gateways = _normalize_gateways(cfg)
        if not gateways and not socks_addr:
            raise ValueError("fortinet: укажите gateway / gateways (host[:port]) или options.socks_addr")

    def _load_credentials(self) -> tuple[str, str]:
        env_name = str(self.cfg.get("credentials_env") or "")
        user_cfg = str(self.cfg.get("user") or self.options.get("user") or "")
        if not env_name:
            return user_cfg, ""
        raw = os.environ.get(env_name, "")
        if not raw.strip():
            raise TunnelError(f"fortinet ({self.name}): не задана переменная окружения {env_name}")
        u, p = parse_credentials(raw)
        if not p and user_cfg and u:
            return user_cfg, u
        return u or user_cfg, p

    def _load_servercert(self) -> str:
        env_name = str(self.cfg.get("servercert_env") or self.options.get("servercert_env") or "")
        if env_name:
            return os.environ.get(env_name, "").strip()
        return str(self.cfg.get("servercert") or self.options.get("servercert") or "").strip()

    def build_command(self, gateway: str, *, socks_port: int | None = None, user: str = "",
                      servercert: str = "", auth_timeout_s: float | None = None,
                      dns_file: str | None = None) -> list[str]:
        """Собрать безопасную командную строку `openconnect --protocol=fortinet` (без паролей и OTP)."""
        binary = str(self.options.get("binary") or "openconnect")
        cmd: list[str] = [binary, "--protocol=fortinet", "--non-inter", "--passwd-on-stdin"]
        if user:
            cmd.extend(["--user", user])
        realm = str(self.cfg.get("realm") or self.options.get("realm") or self.options.get("authgroup") or "").strip()
        if realm:
            cmd.extend(["--authgroup", realm])
        if servercert:
            cmd.extend(["--servercert", servercert])
        if self.mode == "userspace":
            script_cmd = str(self.options.get("script_tun_cmd") or "").strip()
            if not script_cmd:
                sp = socks_port if socks_port is not None else int(self.options.get("socks_port") or 1080)
                if dns_file:
                    inner = (
                        f'printf "%s\\n" "${{INTERNAL_IP4_DNS:-}}" > {shlex.quote(str(dns_file))}; '
                        f"exec ocproxy -D 127.0.0.1:{sp}"
                    )
                    script_cmd = f"sh -c {shlex.quote(inner)}"
                else:
                    script_cmd = f"ocproxy -D 127.0.0.1:{sp}"
            cmd.extend(["--script-tun", "--script", script_cmd])
        else:
            cmd.extend(["--interface", self._iface])
        if auth_timeout_s is not None and auth_timeout_s > 0:
            cmd.extend(["--auth-timeout", str(int(auth_timeout_s))])
        for extra in (self.options.get("extra_args") or []):
            s = str(extra).strip()
            if s:
                cmd.append(s)
        cmd.append(gateway)
        return cmd

    @staticmethod
    def build_stdin_payload(password: str, otp: str | None = None) -> bytes:
        """Собрать ввод для `--passwd-on-stdin` (пароль и опциональный OTP-код)."""
        lines: list[str] = []
        if password:
            lines.append(password)
        if otp:
            lines.append(otp)
        if not lines:
            return b""
        return ("\n".join(lines) + "\n").encode("utf-8")

    async def start(self) -> None:
        self.state = TunnelState.STARTING
        self.started_at = time.time()
        self.last_error = ""
        try:
            socks_addr = self.options.get("socks_addr")
            if socks_addr:
                self._socks_host, self._socks_port = parse_host_port(str(socks_addr))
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
                return

            # интерактивное MFA (decision / webhook, требующее код до запуска openconnect)
            otp: str | None = None
            is_push_mfa = self.mfa is not None and self.mfa.kind == "push"
            if self.mfa is not None and self.mfa.needs_auth():
                if self.mfa.kind == "totp":
                    res = await self.request_mfa(reason="initial_connect")
                    otp = self.mfa.pop_secret_credential() if res.get("status") == "authenticated" else None
                elif is_push_mfa:
                    # Out-of-band push MFA: отправляем уведомление и НЕ ждём код — ждёт сам openconnect
                    self.state = TunnelState.PENDING_MFA
                    await self.request_mfa(reason="connect")
                else:
                    # decision / webhook с кодом — ждём submit_mfa -> on_mfa_authenticated(code)
                    self.state = TunnelState.NEEDS_MFA
                    res = await self.request_mfa(reason="initial_connect")
                    if res.get("status") == "authenticated":
                        otp = self.mfa.pop_secret_credential()
                    else:
                        self.state = TunnelState.PENDING_MFA
                        self._emit("vpn", decision="allow", rule="mfa-pending", state=self.state.value)
                        return

            await self._connect_with_failover(otp=otp, is_push_mfa=is_push_mfa)
            self._emit("vpn", decision="allow", rule=f"start:{self.mode}", state=self.state.value,
                       gateway=self.active_gateway)
        except Exception as e:
            self.state = TunnelState.ERROR
            self.last_error = str(e)[:300]
            self._emit("vpn", decision="error", rule="start", error=self.last_error)
            raise

    async def _connect_with_failover(self, *, otp: str | None = None, is_push_mfa: bool = False) -> None:
        if not self.gateways:
            raise TunnelError(f"fortinet ({self.name}): список gateways пуст")
        user, password = self._load_credentials()
        servercert = self._load_servercert()
        wait_timeout = float(
            self.mfa.timeout_s if is_push_mfa and self.mfa is not None
            else self.options.get("start_timeout_s", 30.0)
        )
        errors: list[str] = []

        for gw in self.gateways:
            await self._terminate_proc()
            self._discovered_dns = []
            self.dns = list(self._configured_dns)
            socks_port: int | None = None
            dns_file_str: str | None = None
            if self.mode == "userspace":
                socks_port = int(self.options.get("socks_port") or pick_free_port())
                self._socks_host, self._socks_port = "127.0.0.1", socks_port
                if not str(self.options.get("script_tun_cmd") or "").strip():
                    self._tmp_dir = tempfile.mkdtemp(prefix=f"netgw-ft-{self.name}-")
                    os.chmod(self._tmp_dir, 0o700)
                    self._dns_file = Path(self._tmp_dir) / "dns.txt"
                    dns_file_str = str(self._dns_file)
            cmd = self.build_command(
                gw,
                socks_port=socks_port,
                user=user,
                servercert=servercert,
                auth_timeout_s=wait_timeout if is_push_mfa else None,
                dns_file=dns_file_str,
            )
            self._last_cmd = list(cmd)
            stdin_data = self.build_stdin_payload(password, otp)
            try:
                proc = await self._spawn(cmd, stdin_data)
                self._proc = proc
                await self._wait_connected(proc, timeout=wait_timeout)
                self._load_discovered_dns()
                self.active_gateway = gw
                if is_push_mfa and self.mfa is not None:
                    self.mfa.mark_approved(self.name, reason="push-approved")
                self.state = TunnelState.CONNECTED
                self.connected_at = time.time()
                self.last_error = ""
                return
            except Exception as e:  # noqa: BLE001
                errors.append(f"{gw}: {e}")
                await self._terminate_proc()
                self._emit("vpn", decision="alert", rule="failover", gateway=gw, error=str(e)[:200])

        if is_push_mfa and self.mfa is not None:
            self.mfa.invalidate("push_failed")
        raise TunnelError(f"fortinet ({self.name}): не удалось подключиться ни к одному шлюзу: {'; '.join(errors)}")

    async def _spawn(self, cmd: list[str], stdin_data: bytes) -> Any:
        if self._runner is not None:
            return await self._runner(cmd, stdin_data, None)
        exe = shutil.which(cmd[0])
        if not exe:
            raise TunnelError(
                f"fortinet ({self.name}): не найден бинарник '{cmd[0]}'; установите openconnect или "
                "задайте options.socks_addr на контейнер openconnect-sidecar"
            )
        real_cmd = [exe, *cmd[1:]]
        proc = await asyncio.create_subprocess_exec(
            *real_cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        if stdin_data and proc.stdin is not None:
            proc.stdin.write(stdin_data)
            await proc.stdin.drain()
            proc.stdin.close()
        return proc

    async def _wait_connected(self, proc: Any, timeout: float) -> None:
        # 1) Инжектированный mock-процесс может реализовать wait_connected(timeout)
        wait_fn = getattr(proc, "wait_connected", None)
        if callable(wait_fn):
            ok = await asyncio.wait_for(wait_fn(timeout), timeout)
            if ok is False:
                raise TunnelError("openconnect: отказ подключения")
            return

        deadline = time.time() + max(timeout, 0.2)
        probe_socks = (
            self.mode == "userspace"
            and self._socks_host is not None
            and self._socks_port is not None
            and not bool(self.options.get("skip_socks_probe", False))
        )
        while time.time() < deadline:
            if getattr(proc, "returncode", None) is not None:
                raise TunnelError(f"openconnect завершился с кодом {proc.returncode}")
            if probe_socks and self._socks_host and self._socks_port:
                try:
                    _, w = await asyncio.wait_for(
                        asyncio.open_connection(self._socks_host, self._socks_port), 0.25
                    )
                    w.close()
                    return
                except OSError:
                    pass
            stdout = getattr(proc, "stdout", None)
            if stdout is not None:
                try:
                    raw = await asyncio.wait_for(stdout.readline(), 0.2)
                    if raw:
                        low = raw.decode("utf-8", "replace").lower()
                        if any(m in low for m in _CONNECTED_MARKERS):
                            return
                        if "failed" in low or "login failed" in low or "authentication error" in low:
                            raise TunnelError(f"openconnect: {raw.decode('utf-8', 'replace').strip()[:160]}")
                except asyncio.TimeoutError:
                    pass
            else:
                await asyncio.sleep(0.05)
        raise TunnelError(f"openconnect: истёк таймаут ожидания подключения ({int(timeout)} с)")

    async def on_mfa_authenticated(self, credential: str | None = None) -> None:
        if self._proc is None and not self.options.get("socks_addr") and self.gateways:
            await self._connect_with_failover(otp=credential, is_push_mfa=False)
            return
        await super().on_mfa_authenticated(credential)

    def _cleanup_tmp_dir(self) -> None:
        if self._tmp_dir:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = None
        self._dns_file = None

    def _load_discovered_dns(self) -> list[str]:
        """Считать DNS-серверы из файла `INTERNAL_IP4_DNS`, записанного `--script`, и слить в `self.dns`."""
        if self._dns_file is None or not self._dns_file.is_file():
            return list(self._discovered_dns)
        try:
            raw = self._dns_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return list(self._discovered_dns)
        found: list[str] = []
        for tok in re.split(r"[\s,;]+", raw):
            tok = tok.strip()
            if not tok:
                continue
            try:
                dip, dport = parse_dns_server(tok)
            except ValueError:
                continue
            if ":" in dip and dport != 53:
                norm = f"[{dip}]:{dport}"
            elif dport != 53:
                norm = f"{dip}:{dport}"
            else:
                norm = dip
            if norm not in found:
                found.append(norm)
        if found:
            self._discovered_dns = found
            merged = list(self._configured_dns)
            for srv in found:
                if srv not in merged:
                    merged.append(srv)
            self.dns = merged
        return list(self._discovered_dns)

    async def _terminate_proc(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                proc.terminate()
                wait_coro = proc.wait()
                if asyncio.iscoroutine(wait_coro):
                    await asyncio.wait_for(wait_coro, 3.0)
            except (ProcessLookupError, asyncio.TimeoutError):
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
            except Exception:  # noqa: BLE001
                pass
        self._cleanup_tmp_dir()

    async def stop(self) -> None:
        await self._terminate_proc()
        self.active_gateway = None
        self._discovered_dns = []
        self.dns = list(self._configured_dns)
        self.state = TunnelState.STOPPED
        self._emit("vpn", decision="allow", rule="stop", state=self.state.value)

    async def health(self) -> bool:
        if not await super().health():
            return False
        if self._proc is not None and getattr(self._proc, "returncode", None) is not None:
            self.state = TunnelState.DEGRADED
            self.last_error = f"openconnect завершился (код {self._proc.returncode})"
            return False
        if self._socks_host and self._socks_port and not bool(self.options.get("skip_socks_probe", False)):
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(self._socks_host, self._socks_port), 2.0)
                w.close()
                if not self._discovered_dns:
                    self._load_discovered_dns()
                return True
            except OSError:
                self.state = TunnelState.DEGRADED
                return False
        if not self._discovered_dns:
            self._load_discovered_dns()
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
        if self.mode in ("tun", "kernel") and hasattr(socket, "SO_BINDTODEVICE"):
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
        st["gateways"] = list(self.gateways)
        if self.active_gateway:
            st["active_gateway"] = self.active_gateway
        if self._socks_host and self._socks_port:
            st["socks"] = f"{self._socks_host}:{self._socks_port}"
        if self._discovered_dns:
            st["discovered_dns"] = list(self._discovered_dns)
        return st
