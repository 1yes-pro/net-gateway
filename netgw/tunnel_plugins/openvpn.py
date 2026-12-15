"""Плагин туннеля OpenVPN (`kind: openvpn`) с поддержкой MFA (TOTP, 1Yes «Решения», webhook).

Возможности:
- Разбор и проверка `.ovpn`-профиля из переменной окружения `profile_env` (включая проверку безопасности:
  запрет опасных директив `up`, `down`, `route-up`, `script-security 2+`, `plugin`, если явно не разрешено).
- Статические учётные данные (`credentials_env`, формат `user\\npass` или `user:pass`) – никогда не логируются.
- Интеграция с интерфейсом управления OpenVPN (`--management 127.0.0.1 <port>`):
  - автоматическая передача `username` / `password` через `auth-user-pass`;
  - обработка динамических и статических MFA-запросов OpenVPN (`CRV1:...` / `>PASSWORD:Need 'Auth'`):
    - при `mfa.kind: totp` автоматически вычисляет код RFC 6238 и отправляет в OpenVPN (поддерживаются
      режимы `challenge_mode: dynamic | static | append`);
    - при `mfa.kind: decision` или `webhook` переводит туннель в `pending_mfa`, отправляет запрос в 1Yes
      «Решения» (или webhook), и при получении ответа через `/_tunnels/<name>/mfa` сразу передаёт его в
      management-сокет OpenVPN!
- Поддержка внешнего sidecar SOCKS5 (`options.socks_addr`) для полностью беспривилегированного режима.
"""
from __future__ import annotations

import asyncio
import base64
import os
import re
import shutil
import socket
import tempfile
import time
from pathlib import Path
from typing import Any

from .base import MfaRequiredError, TunnelError, TunnelPlugin, TunnelState, dial_socks5

OVPN_UNSAFE_DIRECTIVES = {
    "up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify",
    "client-connect", "client-disconnect", "learn-address", "auth-user-pass-verify",
    "plugin", "setenv-safe",
}
CHALLENGE_MODES = ("dynamic", "static", "append")
CRV1_RE = re.compile(r"CRV1:([^:]+):([^:]+):([^:]+):(.*)")


def parse_ovpn_profile(text: str, allow_scripts: bool = False) -> dict[str, Any]:
    """Разобрать и проверить `.ovpn`-профиль. Возвращает безопасные метаданные (без ключей и сертификатов)."""
    remotes: list[str] = []
    proto = "udp"
    dev = ""
    has_auth_user_pass = False
    has_static_challenge = False
    inline_blocks: set[str] = set()
    in_block: str | None = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if in_block:
            if line == f"</{in_block}>":
                in_block = None
            continue
        if line.startswith("<") and line.endswith(">") and not line.startswith("</"):
            tag = line[1:-1].strip().lower()
            inline_blocks.add(tag)
            in_block = tag
            continue
        parts = line.split()
        directive = parts[0].lower()
        if not allow_scripts:
            if directive in OVPN_UNSAFE_DIRECTIVES:
                raise TunnelError(f"OpenVPN: директива '{directive}' запрещена политикой безопасности шлюза")
            if directive == "script-security" and len(parts) > 1 and parts[1].isdigit() and int(parts[1]) >= 2:
                raise TunnelError("OpenVPN: script-security >= 2 запрещён политикой безопасности шлюза")
        if directive == "remote" and len(parts) >= 2:
            remotes.append(" ".join(parts[1:3]))
        elif directive == "proto" and len(parts) >= 2:
            proto = parts[1].lower()
        elif directive == "dev" and len(parts) >= 2:
            dev = parts[1].lower()
        elif directive == "auth-user-pass":
            has_auth_user_pass = True
        elif directive == "static-challenge":
            has_static_challenge = True

    if in_block:
        raise TunnelError(f"OpenVPN: незакрытый блок <{in_block}> в профиле")
    if not remotes:
        raise TunnelError("OpenVPN: в профиле не указан ни один remote")
    return {
        "remotes": remotes,
        "proto": proto,
        "dev": dev or "tun",
        "auth_user_pass": has_auth_user_pass,
        "static_challenge": has_static_challenge,
        "inline_blocks": sorted(inline_blocks),
    }


def _parse_credentials(raw: str) -> tuple[str, str]:
    text = raw.strip()
    if "\n" in text:
        lines = [ln.rstrip("\r") for ln in text.splitlines()]
        return lines[0], lines[1] if len(lines) > 1 else ""
    if ":" in text:
        u, p = text.split(":", 1)
        return u, p
    return text, ""


def _ovpn_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _pick_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def _parse_host_port(addr: str) -> tuple[str, int]:
    host, _, ps = addr.rpartition(":")
    host = host.strip("[]")
    if not host or not ps.isdigit() or not 0 < int(ps) < 65536:
        raise ValueError(f"ожидается host:port, получено {addr}")
    return host, int(ps)


class OpenVPNPlugin(TunnelPlugin):
    kind = "openvpn"

    def __init__(self, name: str, cfg: dict[str, Any], audit: Any = None, mfa: Any = None):
        super().__init__(name, cfg, audit=audit, mfa=mfa)
        self.mode: str = str(cfg.get("mode") or "userspace")
        self.options: dict[str, Any] = dict(cfg.get("options") or {})
        self.profile_meta: dict[str, Any] = {}
        self._proc: asyncio.subprocess.Process | None = None
        self._tmp_dir: Path | None = None
        self._mgmt_port: int | None = None
        self._mgmt_r: asyncio.StreamReader | None = None
        self._mgmt_w: asyncio.StreamWriter | None = None
        self._mgmt_task: asyncio.Task[None] | None = None
        self._socks_host: str | None = None
        self._socks_port: int | None = None
        self._pending_cr_state_id: str | None = None
        self._pending_auth_type: str = "Auth"

    @classmethod
    def validate_config(cls, cfg: dict[str, Any]) -> None:
        opts = cfg.get("options") or {}
        if not isinstance(opts, dict):
            raise ValueError("openvpn: options должен быть объектом")
        socks_addr = opts.get("socks_addr")
        if socks_addr:
            _parse_host_port(str(socks_addr))
        if not cfg.get("profile_env") and not socks_addr:
            raise ValueError("openvpn: нужен profile_env или options.socks_addr")
        mfa_cfg = cfg.get("mfa") or {}
        if isinstance(mfa_cfg, dict) and mfa_cfg.get("challenge_mode"):
            cm = str(mfa_cfg["challenge_mode"])
            if cm not in CHALLENGE_MODES:
                raise ValueError(f"openvpn: mfa.challenge_mode – {', '.join(CHALLENGE_MODES)}")

    def _load_profile(self) -> str | None:
        env_name = str(self.cfg.get("profile_env") or "")
        if not env_name:
            return None
        raw = os.environ.get(env_name, "")
        if not raw.strip():
            raise TunnelError(f"openvpn ({self.name}): не задана переменная окружения {env_name}")
        text = raw.strip()
        if "remote " not in text and "\n" not in text:
            try:
                decoded = base64.b64decode(text).decode("utf-8")
                if "remote " in decoded:
                    text = decoded
            except Exception:  # noqa: BLE001
                pass
        self.profile_meta = parse_ovpn_profile(text, allow_scripts=bool(self.options.get("allow_scripts", False)))
        return text

    def _load_credentials(self) -> tuple[str, str]:
        env_name = str(self.cfg.get("credentials_env") or "")
        if not env_name:
            return "", ""
        raw = os.environ.get(env_name, "")
        if not raw.strip():
            raise TunnelError(f"openvpn ({self.name}): не задана переменная окружения {env_name}")
        return _parse_credentials(raw)

    def _challenge_mode(self) -> str:
        if self.mfa is None:
            return "dynamic"
        return str(self.mfa.cfg.get("challenge_mode") or "dynamic")

    async def start(self) -> None:
        self.state = TunnelState.STARTING
        self.started_at = time.time()
        self.last_error = ""
        try:
            profile_text = self._load_profile()
            socks_addr = self.options.get("socks_addr")
            if socks_addr:
                self._socks_host, self._socks_port = _parse_host_port(str(socks_addr))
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
            else:
                await self._start_openvpn_process(profile_text or "")
            self._emit("vpn", decision="allow", rule="start", state=self.state.value)
        except Exception as e:
            self.state = TunnelState.ERROR
            self.last_error = str(e)[:300]
            self._emit("vpn", decision="error", rule="start", error=self.last_error)
            raise

    async def _start_openvpn_process(self, profile_text: str) -> None:
        binary = str(self.options.get("binary") or "openvpn")
        exe = shutil.which(binary)
        if not exe:
            raise TunnelError(
                f"openvpn ({self.name}): не найден бинарник '{binary}'; установите openvpn или "
                "задайте options.socks_addr на контейнер openvpn-sidecar"
            )
        self._tmp_dir = Path(tempfile.mkdtemp(prefix=f"netgw-ovpn-{self.name}-"))
        os.chmod(self._tmp_dir, 0o700)
        ovpn_file = self._tmp_dir / "client.ovpn"
        fd = os.open(str(ovpn_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, profile_text.encode("utf-8"))
        finally:
            os.close(fd)

        self._mgmt_port = int(self.options.get("management_port") or _pick_free_port())
        cmd = [
            exe, "--config", str(ovpn_file),
            "--management", "127.0.0.1", str(self._mgmt_port),
            "--management-hold",
            "--management-query-passwords",
            "--auth-nocache",
            "--verb", "1",
        ]
        self._proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        # подключаемся к management-сокету
        deadline = time.time() + float(self.options.get("start_timeout_s", 5.0))
        while time.time() < deadline:
            if self._proc.returncode is not None:
                raise TunnelError(f"openvpn завершился с кодом {self._proc.returncode}")
            try:
                self._mgmt_r, self._mgmt_w = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", self._mgmt_port), 0.5
                )
                break
            except OSError:
                await asyncio.sleep(0.1)
        if self._mgmt_w is None:
            raise TunnelError(f"openvpn не открыл management-порт 127.0.0.1:{self._mgmt_port}")

        await self._mgmt_send("state on")
        await self._mgmt_send("hold release")
        self._mgmt_task = asyncio.create_task(self._mgmt_loop())

    async def _mgmt_send(self, line: str) -> None:
        if self._mgmt_w is not None:
            self._mgmt_w.write((line + "\r\n").encode("utf-8"))
            await self._mgmt_w.drain()

    async def _mgmt_loop(self) -> None:
        """Фоновый цикл протокола управления OpenVPN: состояние, auth-user-pass и MFA challenge-response."""
        assert self._mgmt_r is not None
        try:
            while True:
                raw = await self._mgmt_r.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", "replace").strip()
                if line.startswith(">STATE:"):
                    parts = line[7:].split(",")
                    if len(parts) >= 2:
                        st = parts[1].upper()
                        if st == "CONNECTED":
                            self.state = TunnelState.CONNECTED
                            self.connected_at = time.time()
                            self.last_error = ""
                        elif st in ("AUTH", "CONNECTING", "RECONNECTING", "GET_CONFIG", "ASSIGN_IP"):
                            if self.state not in (TunnelState.PENDING_MFA, TunnelState.NEEDS_MFA):
                                self.state = TunnelState.STARTING
                        elif st == "EXITING":
                            self.state = TunnelState.STOPPED
                elif line.startswith(">PASSWORD:Need '"):
                    await self._handle_password_prompt(line)
                elif line.startswith(">PASSWORD:Verification Failed"):
                    if self.mfa is not None:
                        self.mfa.invalidate("openvpn_auth_failed")
                    self.state = TunnelState.NEEDS_MFA
        except (asyncio.CancelledError, ConnectionError):
            pass

    async def _handle_password_prompt(self, line: str) -> None:
        """Обработать запрос `>PASSWORD:Need 'Auth' ...` (включая CRV1 dynamic challenge для MFA)."""
        m_type = re.search(r"Need '([^']+)'", line)
        auth_type = m_type.group(1) if m_type else "Auth"
        self._pending_auth_type = auth_type
        user, password = self._load_credentials()

        # 1) Динамический challenge CRV1 (OpenVPN MFA)
        cr = CRV1_RE.search(line)
        if cr:
            _flags, state_id, _user_b64, prompt_text = cr.groups()
            self._pending_cr_state_id = state_id
            if self.mfa is None:
                self.state = TunnelState.NEEDS_MFA
                self.last_error = "OpenVPN запросил MFA challenge, но секция mfa не настроена"
                return
            self.state = TunnelState.PENDING_MFA
            res = await self.request_mfa(reason="openvpn_challenge")
            if res.get("status") != "authenticated":
                # для decision/webhook ждём submit_mfa() -> on_mfa_authenticated(code)
                return
            return

        # 2) Обычный запрос логина/пароля (плюс TOTP/MFA в режиме append или static challenge)
        self._pending_cr_state_id = None
        if self.mfa is not None and self._challenge_mode() in ("append", "static"):
            if self.mfa.kind == "totp":
                code = self.mfa.compute_totp()
                # зафиксируем сессию в MfaHandler
                await self.mfa.request(self.name, reason="openvpn_auth")
                self.mfa.pop_secret_credential()
                await self._send_auth_with_otp(auth_type, user, password, code)
                return
            # interactive MFA (decision / webhook)
            self.state = TunnelState.PENDING_MFA
            await self.request_mfa(reason="openvpn_auth")
            return

        if user:
            await self._mgmt_send(f'username "{_ovpn_escape(auth_type)}" "{_ovpn_escape(user)}"')
        if password:
            await self._mgmt_send(f'password "{_ovpn_escape(auth_type)}" "{_ovpn_escape(password)}"')

    async def _send_auth_with_otp(self, auth_type: str, user: str, password: str, otp: str) -> None:
        mode = self._challenge_mode()
        if self._pending_cr_state_id:
            resp_b64 = base64.b64encode(otp.encode("utf-8")).decode("ascii")
            await self._mgmt_send(
                f'username "{_ovpn_escape(auth_type)}" "{_ovpn_escape(user)}"'
            )
            await self._mgmt_send(
                f'password "{_ovpn_escape(auth_type)}" "CRV1:::{self._pending_cr_state_id}::{resp_b64}"'
            )
            self._pending_cr_state_id = None
            return
        if mode == "static":
            pwd_b64 = base64.b64encode(password.encode("utf-8")).decode("ascii")
            otp_b64 = base64.b64encode(otp.encode("utf-8")).decode("ascii")
            combined = f"SCRV1:{pwd_b64}:{otp_b64}"
        else:
            combined = password + otp
        if user:
            await self._mgmt_send(f'username "{_ovpn_escape(auth_type)}" "{_ovpn_escape(user)}"')
        await self._mgmt_send(f'password "{_ovpn_escape(auth_type)}" "{_ovpn_escape(combined)}"')

    async def on_mfa_authenticated(self, credential: str | None = None) -> None:
        if self._mgmt_w is not None and credential:
            user, password = self._load_credentials()
            await self._send_auth_with_otp(self._pending_auth_type, user, password, credential)
            return
        await super().on_mfa_authenticated(credential)

    async def stop(self) -> None:
        if self._mgmt_task is not None:
            self._mgmt_task.cancel()
            try:
                await self._mgmt_task
            except asyncio.CancelledError:
                pass
            self._mgmt_task = None
        if self._mgmt_w is not None:
            try:
                self._mgmt_w.close()
            except Exception:  # noqa: BLE001
                pass
            self._mgmt_w = None
            self._mgmt_r = None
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
        return await asyncio.wait_for(asyncio.open_connection(target_host, port), timeout)

    def status(self) -> dict[str, Any]:
        st = super().status()
        if self.profile_meta:
            st["remotes"] = self.profile_meta.get("remotes", [])
            st["proto"] = self.profile_meta.get("proto")
        if self._socks_host and self._socks_port:
            st["socks"] = f"{self._socks_host}:{self._socks_port}"
        return st
