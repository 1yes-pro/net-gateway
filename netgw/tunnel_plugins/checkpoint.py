"""Плагин туннеля Check Point SSL VPN / SNX (`kind: checkpoint`).

Возможности:
- Поддержка шлюза Check Point (`gateway: "mfgvpn.melonfashion.ru"` или `host:port`, порт по умолчанию 443).
- Настраиваемый бэкенд (`backend` или `options.backend`):
  - `snx-rs` (по умолчанию) – открытый клиент SNX на Rust;
  - `snx` – классический консольный клиент Check Point SNX;
  - `custom` – произвольная команда (`options.command` / `options.binary` + `options.args`).
  - Также поддерживается sidecar-режим через `options.socks_addr`.
- Учётные данные (`credentials_env`, формат `user\\npass` или `user:pass`) передаются через stdin и никогда не
  попадают в аргументы командной строки, логи и `status()`.
- Per-tunnel внутренние DNS-серверы (`dns: ["10.10.10.10"]`) для разрешения корпоративных имён за VPN.
- Опциональный MFA (`totp`, `decision`, `webhook`, `push`).
"""
from __future__ import annotations

import asyncio
import base64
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
    parse_host_port,
    streams_from_socket,
)

CHECKPOINT_BACKENDS = ("snx-rs", "snx", "custom")
_SNX_CONNECTED_MARKERS = (
    "snx - connected",
    "connected",
    "session established",
    "tunnel is up",
    "interface up",
    "assigned ip",
    "got ip",
    "ip address:",
    "tun0",
    "tunsnx",
)
_SNX_ERROR_MARKERS = (
    "failed",
    "authentication error",
    "denied",
    "unauthorized",
    "rejected",
    "panic",
    "error:",
    " err ",
    "io error",
    "os error",
)


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _clean_log_line(raw: bytes) -> str:
    return _ANSI_RE.sub("", raw.decode("utf-8", "replace")).strip()


def _strip_log_ts(low: str) -> str:
    s = low.lstrip()
    parts = s.split(None, 2)
    if len(parts) >= 2 and parts[0][:4].isdigit() and ("t" in parts[0] or "-" in parts[0]):
        return " ".join(parts[1:])
    return s


def _is_warn_line(low: str) -> bool:
    s = _strip_log_ts(low)
    return s.startswith(("warn ", "warn:", "[warn]", "warning:"))


def _is_info_line(low: str) -> bool:
    s = _strip_log_ts(low)
    return s.startswith(("info ", "info:", "[info]", "debug ", "debug:", "[debug]", "trace ", "trace:"))


def _extract_gateway(cfg: dict[str, Any]) -> tuple[str, int] | None:
    opts = cfg.get("options") or {}
    raw = cfg.get("gateway") if cfg.get("gateway") is not None else opts.get("gateway")
    if raw is None or not str(raw).strip():
        return None
    default_port = int(cfg.get("ssl_port") or opts.get("ssl_port") or 443)
    return parse_host_port(str(raw), default_port=default_port)


class CheckPointPlugin(TunnelPlugin):
    kind = "checkpoint"

    def __init__(self, name: str, cfg: dict[str, Any], audit: Any = None, mfa: Any = None,
                 runner: SubprocessRunner | None = None):
        super().__init__(name, cfg, audit=audit, mfa=mfa)
        self.mode: str = str(cfg.get("mode") or "userspace").strip().lower()
        self.options: dict[str, Any] = dict(cfg.get("options") or {})
        self.backend: str = str(cfg.get("backend") or self.options.get("backend") or "snx-rs").strip().lower()
        gw = _extract_gateway(cfg)
        self.gateway_host: str = gw[0] if gw else ""
        self.gateway_port: int = gw[1] if gw else 443
        self._runner: SubprocessRunner | None = runner or self.options.get("runner")
        self._proc: Any = None
        self._socks_host: str | None = None
        self._socks_port: int | None = None
        self._iface: str = str(self.options.get("interface") or "tunsnx")
        self._last_cmd: list[str] = []
        self._tmp_dir: str | None = None
        self._config_path: Path | None = None

    @classmethod
    def validate_config(cls, cfg: dict[str, Any]) -> None:
        opts = cfg.get("options") or {}
        if not isinstance(opts, dict):
            raise ValueError("checkpoint: options должен быть объектом")
        backend = str(cfg.get("backend") or opts.get("backend") or "snx-rs").strip().lower()
        if backend not in CHECKPOINT_BACKENDS:
            raise ValueError(f"checkpoint: backend должен быть одним из {', '.join(CHECKPOINT_BACKENDS)}")
        socks_addr = opts.get("socks_addr")
        if socks_addr:
            parse_host_port(str(socks_addr))
        gw = _extract_gateway(cfg)
        if gw is None and not socks_addr:
            raise ValueError("checkpoint: укажите gateway (например, mfgvpn.melonfashion.ru) или options.socks_addr")
        if backend == "custom" and not socks_addr and not opts.get("command") and not opts.get("binary"):
            raise ValueError("checkpoint: для backend=custom укажите options.command или options.binary")

    def _load_credentials(self) -> tuple[str, str]:
        env_name = str(self.cfg.get("credentials_env") or "")
        user_cfg = str(self.cfg.get("user") or self.options.get("user") or "")
        if not env_name:
            return user_cfg, ""
        raw = os.environ.get(env_name, "")
        if not raw.strip():
            raise TunnelError(f"checkpoint ({self.name}): не задана переменная окружения {env_name}")
        u, p = parse_credentials(raw)
        if not p and user_cfg and u:
            return user_cfg, u
        return u or user_cfg, p

    def _cleanup_tmp_dir(self) -> None:
        if self._tmp_dir:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = None
        self._config_path = None

    def _write_snx_rs_config(self, user: str, password: str, otp: str | None = None) -> str:
        """Записать 0600-файл конфигурации `snx-rs` во временном каталоге 0700 (пароль в base64, не в argv)."""
        self._cleanup_tmp_dir()
        tmp_dir = tempfile.mkdtemp(prefix=f"netgw-cp-{self.name}-")
        os.chmod(tmp_dir, 0o700)
        self._tmp_dir = tmp_dir
        cfg_path = Path(tmp_dir) / "snx-rs.conf"
        server_name = self.gateway_host if self.gateway_port == 443 else f"{self.gateway_host}:{self.gateway_port}"
        login_type = str(self.options.get("login_type") or "vpn").strip()
        lines: list[str] = [
            f"server-name={server_name}",
            f"login-type={login_type}",
        ]
        if user:
            lines.append(f"user-name={user}")
        if password:
            pw_b64 = base64.b64encode(password.encode("utf-8")).decode("ascii")
            lines.append(f"password={pw_b64}")
        if otp:
            lines.append(f"mfa-code={otp}")
        lines.extend([
            "no-dns=true",
            "no-split-dns=true",
            "default-route=false",
        ])
        tunnel_type = str(self.options.get("tunnel_type") or "").strip().lower()
        if tunnel_type == "ssl":
            lines.append("tunnel-type=ssl")
        else:
            transport_type = str(self.options.get("transport_type") or "tcpt").strip()
            lines.append(f"transport-type={transport_type}")
        if self.dns:
            lines.append(f"dns-servers={','.join(self.dns)}")
        if self.options.get("ignore_server_cert") is True:
            lines.append("ignore-server-cert=true")

        content = ("\n".join(lines) + "\n").encode("utf-8")
        fd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, content)
        finally:
            os.close(fd)
        os.chmod(cfg_path, 0o600)
        self._config_path = cfg_path
        return str(cfg_path)

    def build_command(self, *, user: str = "", config_path: str | None = None) -> list[str]:
        """Собрать безопасную командную строку для выбранного бэкенда (`snx-rs` / `snx` / `custom`, без пароля)."""
        host = self.gateway_host
        port = self.gateway_port
        gw_full = f"{host}:{port}"
        dns_str = ",".join(self.dns)

        if self.backend == "snx-rs":
            binary = str(self.options.get("binary") or "snx-rs")
            if config_path:
                log_level = str(self.options.get("log_level") or "info").strip()
                cmd = [binary, "-c", str(config_path), "-m", "standalone", "-l", log_level]
            else:
                cmd = [binary, "--server", host]
                if port != 443:
                    cmd.extend(["--port", str(port)])
                if user:
                    cmd.extend(["--username", user])
                login_type = str(self.options.get("login_type") or "").strip()
                if login_type:
                    cmd.extend(["--login-type", login_type])
                if self.mode == "userspace" and self.options.get("snx_mode"):
                    cmd.extend(["--mode", str(self.options["snx_mode"])])
        elif self.backend == "snx":
            binary = str(self.options.get("binary") or "snx")
            cmd = [binary, "-s", host]
            if user:
                cmd.extend(["-u", user])
            if port != 443:
                cmd.extend(["-p", str(port)])
            if self.options.get("reauth"):
                cmd.append("-r")
        else:
            raw_cmd = self.options.get("command")
            if isinstance(raw_cmd, str):
                parts = shlex.split(raw_cmd)
            elif isinstance(raw_cmd, list):
                parts = [str(x) for x in raw_cmd]
            else:
                parts = [str(self.options.get("binary") or "snx-rs")]
            mapping = {
                "gateway": gw_full,
                "host": host,
                "port": str(port),
                "user": user,
                "dns": dns_str,
            }
            cmd = [p.format(**mapping) for p in parts]

        for extra in (self.options.get("args") or self.options.get("extra_args") or []):
            s = str(extra).strip()
            if s:
                cmd.append(s)
        return cmd

    @staticmethod
    def build_stdin_payload(password: str, otp: str | None = None) -> bytes:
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
                self._emit("vpn", decision="allow", rule=f"start:{self.backend}", state=self.state.value,
                           gateway=self.gateway_host)
                return

            otp: str | None = None
            is_push_mfa = self.mfa is not None and self.mfa.kind == "push"
            if self.mfa is not None and self.mfa.needs_auth():
                if self.mfa.kind == "totp":
                    res = await self.request_mfa(reason="initial_connect")
                    otp = self.mfa.pop_secret_credential() if res.get("status") == "authenticated" else None
                elif is_push_mfa:
                    self.state = TunnelState.PENDING_MFA
                    await self.request_mfa(reason="connect")
                else:
                    self.state = TunnelState.NEEDS_MFA
                    res = await self.request_mfa(reason="initial_connect")
                    if res.get("status") == "authenticated":
                        otp = self.mfa.pop_secret_credential()
                    else:
                        self.state = TunnelState.PENDING_MFA
                        self._emit("vpn", decision="allow", rule="mfa-pending", state=self.state.value)
                        return

            await self._launch(otp=otp, is_push_mfa=is_push_mfa)
            self._emit("vpn", decision="allow", rule=f"start:{self.backend}", state=self.state.value,
                       gateway=self.gateway_host)
        except Exception as e:
            self.state = TunnelState.ERROR
            self.last_error = str(e)[:2000]
            self._emit("vpn", decision="error", rule="start", error=self.last_error)
            raise

    async def _launch(self, *, otp: str | None = None, is_push_mfa: bool = False) -> None:
        user, password = self._load_credentials()
        use_cfg = self.backend == "snx-rs" and (
            self._runner is None or bool(self.options.get("use_config_file", False))
        )
        if use_cfg:
            config_path = self._write_snx_rs_config(user, password, otp)
            cmd = self.build_command(user=user, config_path=config_path)
            stdin_data = b""
        else:
            cmd = self.build_command(user=user)
            stdin_data = self.build_stdin_payload(password, otp)
        self._last_cmd = list(cmd)
        wait_timeout = float(
            self.mfa.timeout_s if is_push_mfa and self.mfa is not None
            else self.options.get("start_timeout_s", 30.0)
        )
        try:
            proc = await self._spawn(cmd, stdin_data)
            self._proc = proc
            await self._wait_connected(proc, timeout=wait_timeout)
        except Exception:
            await self._terminate_proc()
            if is_push_mfa and self.mfa is not None:
                self.mfa.invalidate("push_failed")
            raise
        if is_push_mfa and self.mfa is not None:
            self.mfa.mark_approved(self.name, reason="push-approved")
        self.state = TunnelState.CONNECTED
        self.connected_at = time.time()
        self.last_error = ""

    async def _spawn(self, cmd: list[str], stdin_data: bytes) -> Any:
        if self._runner is not None:
            return await self._runner(cmd, stdin_data, None)
        exe = shutil.which(cmd[0])
        if not exe:
            raise TunnelError(
                f"checkpoint ({self.name}): не найден бинарник '{cmd[0]}' (backend={self.backend}); "
                "установите snx-rs / snx или задайте options.socks_addr на sidecar-контейнер"
            )
        real_cmd = [exe, *cmd[1:]]
        env = dict(os.environ)
        env["NO_COLOR"] = "1"
        proc = await asyncio.create_subprocess_exec(
            *real_cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
        )
        if stdin_data and proc.stdin is not None:
            proc.stdin.write(stdin_data)
            await proc.stdin.drain()
            proc.stdin.close()
        return proc

    async def _wait_connected(self, proc: Any, timeout: float) -> None:
        wait_fn = getattr(proc, "wait_connected", None)
        if callable(wait_fn):
            ok = await asyncio.wait_for(wait_fn(timeout), timeout)
            if ok is False:
                raise TunnelError(f"checkpoint ({self.backend}): отказ подключения")
            return
        deadline = time.time() + max(timeout, 0.2)
        recent_lines: list[str] = []
        while time.time() < deadline:
            stdout = getattr(proc, "stdout", None)
            if getattr(proc, "returncode", None) is not None:
                if stdout is not None:
                    for _ in range(30):
                        try:
                            rem = await asyncio.wait_for(stdout.readline(), 0.05)
                        except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                            break
                        if not rem:
                            break
                        txt = _clean_log_line(rem)
                        if txt:
                            recent_lines.append(txt)
                tail = " | ".join(recent_lines[-12:])[:1800]
                detail = f": {tail}" if tail else ""
                raise TunnelError(f"checkpoint ({self.backend}) завершился с кодом {proc.returncode}{detail}")
            if stdout is not None:
                try:
                    raw = await asyncio.wait_for(stdout.readline(), 0.2)
                    if raw:
                        txt = _clean_log_line(raw)
                        if txt:
                            recent_lines.append(txt)
                            if len(recent_lines) > 30:
                                recent_lines = recent_lines[-30:]
                        low = txt.lower()
                        warn_line = _is_warn_line(low)
                        info_line = _is_info_line(low)
                        if not warn_line and not info_line and (any(m in low for m in _SNX_ERROR_MARKERS) or low.startswith("error")):
                            for _ in range(15):
                                try:
                                    rem = await asyncio.wait_for(stdout.readline(), 0.05)
                                except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                                    break
                                if not rem:
                                    break
                                extra = _clean_log_line(rem)
                                if extra:
                                    recent_lines.append(extra)
                            full = " | ".join(recent_lines[-10:])[:1800]
                            raise TunnelError(f"checkpoint: {full}")
                        if not warn_line and any(m in low for m in _SNX_CONNECTED_MARKERS):
                            return
                except asyncio.TimeoutError:
                    pass
            else:
                await asyncio.sleep(0.05)
        tail = " | ".join(recent_lines[-10:])[:1500]
        detail = f" ({tail})" if tail else ""
        raise TunnelError(f"checkpoint ({self.backend}): истёк таймаут подключения ({int(timeout)} с){detail}")

    async def on_mfa_authenticated(self, credential: str | None = None) -> None:
        if self._proc is None and not self.options.get("socks_addr") and self.gateway_host:
            await self._launch(otp=credential, is_push_mfa=False)
            return
        await super().on_mfa_authenticated(credential)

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
        self.state = TunnelState.STOPPED
        self._emit("vpn", decision="allow", rule="stop", state=self.state.value)

    async def health(self) -> bool:
        if not await super().health():
            return False
        if self._proc is not None and getattr(self._proc, "returncode", None) is not None:
            self.state = TunnelState.DEGRADED
            self.last_error = f"checkpoint ({self.backend}) завершился с кодом {self._proc.returncode}"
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
        st["backend"] = self.backend
        if self.gateway_host:
            st["gateway"] = f"{self.gateway_host}:{self.gateway_port}"
        if self._socks_host and self._socks_port:
            st["socks"] = f"{self._socks_host}:{self._socks_port}"
        return st
