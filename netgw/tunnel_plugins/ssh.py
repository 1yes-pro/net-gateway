"""Плагин управляемого SSH-бастиона / jump-туннеля (`kind: ssh`).

Приложения и агенты НИКОГДА не хранят приватные SSH-ключи и не подключаются напрямую на TCP/22:
весь SSH-туннель живёт внутри сетевого шлюза (`net-gateway`), а каждое обращение (и `CONNECT vpn:<имя>/...`,
и проброс локальных портов `ports: {5432: "haproxy-internal:5001"}`) проходит `allow`, аудит и политики Cedar.

Возможности:
- Прямой SSH jump-host (для заказчиков без VPN) и цепочка поверх другого туннеля (`via: <имя_туннеля>`,
  например SSH-бастион внутри Check Point SNX для доступа к внутренней БД `haproxy-internal:5001`).
- Секреты (`key_env` / `profile_env` с приватным ключом, `credentials_env` с user/passphrase/known_hosts,
  `known_hosts_env`) хранятся только в окружении/Secret шлюза, пишутся во временные файлы `0600` внутри
  каталога `0700`, удаляются при `stop()` и никогда не попадают в логи, `status()` или аргументы CLI.
- Динамический SOCKS5 (`-D 127.0.0.1:<port>`) и/или явные локальные форварды (`-L 127.0.0.1:<port>:host:port`)
  для всех `ports:` и `CONNECT`; поддержка `ProxyCommand` и автоматического локального моста для `via:`.
- Строгая проверка ключа хоста (`StrictHostKeyChecking=yes`) при наличии `known_hosts`.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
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
    pick_free_port,
)


def _extract_ssh_target(cfg: dict[str, Any]) -> tuple[str, int] | None:
    opts = cfg.get("options") or {}
    raw = (
        cfg.get("host")
        if cfg.get("host") is not None
        else cfg.get("gateway")
        if cfg.get("gateway") is not None
        else opts.get("host")
        if opts.get("host") is not None
        else opts.get("gateway")
    )
    if raw is None or not str(raw).strip():
        return None
    default_port = int(cfg.get("port") or opts.get("port") or 22)
    return parse_host_port(str(raw), default_port=default_port)


def _decode_private_key(raw: str) -> str:
    text = raw.strip()
    if "PRIVATE KEY" in text:
        return text + "\n"
    try:
        decoded = base64.b64decode(text).decode("utf-8")
        if "PRIVATE KEY" in decoded:
            return decoded.strip() + "\n"
    except Exception:  # noqa: BLE001
        pass
    return text + "\n"


def _parse_ssh_credentials(raw: str) -> dict[str, str]:
    text = raw.strip()
    if not text:
        return {}
    if text.startswith("{"):
        data = json.loads(text)
        if not isinstance(data, dict):
            raise TunnelError("ssh: credentials_env JSON должен быть объектом")
        return {
            "user": str(data.get("user") or data.get("username") or "").strip(),
            "passphrase": str(data.get("passphrase") or data.get("password") or ""),
            "known_hosts": str(data.get("known_hosts") or "").strip(),
        }
    user, secret = parse_credentials(text)
    return {"user": user.strip(), "passphrase": secret, "known_hosts": ""}


class SshPlugin(TunnelPlugin):
    kind = "ssh"

    def __init__(self, name: str, cfg: dict[str, Any], audit: Any = None, mfa: Any = None,
                 runner: SubprocessRunner | None = None):
        super().__init__(name, cfg, audit=audit, mfa=mfa)
        self.mode: str = str(cfg.get("mode") or "userspace").strip().lower()
        self.options: dict[str, Any] = dict(cfg.get("options") or {})
        tgt = _extract_ssh_target(cfg)
        self.ssh_host: str = tgt[0] if tgt else ""
        self.ssh_port: int = tgt[1] if tgt else 22
        self._runner: SubprocessRunner | None = runner or self.options.get("runner")
        self._proc: Any = None
        self._tmp_dir: Path | None = None
        self._socks_host: str | None = None
        self._socks_port: int | None = None
        self._local_forwards: dict[tuple[str, int], int] = {}
        self._via_bridge_server: asyncio.AbstractServer | None = None
        self.via_bridge_addr: tuple[str, int] | None = None
        self._last_cmd: list[str] = []

    @classmethod
    def validate_config(cls, cfg: dict[str, Any]) -> None:
        opts = cfg.get("options") or {}
        if not isinstance(opts, dict):
            raise ValueError("ssh: options должен быть объектом")
        socks_addr = opts.get("socks_addr")
        if socks_addr:
            parse_host_port(str(socks_addr))
        tgt = _extract_ssh_target(cfg)
        if tgt is None and not socks_addr:
            raise ValueError("ssh: укажите host / gateway (бастион host[:port]) или options.socks_addr")
        if not socks_addr and not (
            cfg.get("key_env") or cfg.get("profile_env") or cfg.get("credentials_env") or opts.get("key_file")
        ):
            raise ValueError("ssh: укажите key_env / profile_env (приватный ключ) или credentials_env")

    def _load_private_key(self) -> str | None:
        env_name = str(self.cfg.get("key_env") or self.cfg.get("profile_env") or "")
        if not env_name:
            return None
        raw = os.environ.get(env_name, "")
        if not raw.strip():
            raise TunnelError(f"ssh ({self.name}): не задана переменная окружения {env_name}")
        return _decode_private_key(raw)

    def _load_credentials(self) -> dict[str, str]:
        user_cfg = str(self.cfg.get("user") or self.options.get("user") or "").strip()
        kh_cfg = str(self.cfg.get("known_hosts") or self.options.get("known_hosts") or "").strip()
        kh_env = str(self.cfg.get("known_hosts_env") or self.options.get("known_hosts_env") or "").strip()
        if kh_env:
            kh_val = os.environ.get(kh_env, "").strip()
            if kh_val:
                kh_cfg = kh_val
        out = {"user": user_cfg, "passphrase": "", "known_hosts": kh_cfg}
        env_name = str(self.cfg.get("credentials_env") or "")
        if env_name:
            raw = os.environ.get(env_name, "")
            if not raw.strip():
                raise TunnelError(f"ssh ({self.name}): не задана переменная окружения {env_name}")
            parsed = _parse_ssh_credentials(raw)
            if parsed.get("user"):
                out["user"] = parsed["user"]
            if parsed.get("passphrase"):
                out["passphrase"] = parsed["passphrase"]
            if parsed.get("known_hosts") and not out["known_hosts"]:
                out["known_hosts"] = parsed["known_hosts"]
        return out

    def build_command(
        self,
        *,
        user: str = "",
        key_path: str | None = None,
        known_hosts_path: str | None = None,
        socks_port: int | None = None,
        local_forwards: dict[tuple[str, int], int] | None = None,
        via_bridge_port: int | None = None,
        has_passphrase: bool = False,
    ) -> list[str]:
        """Собрать безопасную команду `ssh -N` (без ключей и паролей в аргументах)."""
        binary = str(self.options.get("binary") or "ssh")
        cmd: list[str] = [
            binary,
            "-N",
            "-T",
            "-o", "ExitOnForwardFailure=yes",
            "-o", f"ServerAliveInterval={int(self.options.get('server_alive_interval', 30))}",
            "-o", f"ServerAliveCountMax={int(self.options.get('server_alive_count_max', 3))}",
            "-o", f"ConnectTimeout={int(self.options.get('connect_timeout_s', 15))}",
        ]
        if not has_passphrase:
            cmd.extend(["-o", "BatchMode=yes"])
        if key_path:
            cmd.extend(["-i", key_path, "-o", "IdentitiesOnly=yes"])

        if known_hosts_path:
            cmd.extend([
                "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={known_hosts_path}",
            ])
        else:
            strict = str(self.options.get("strict_host_key_checking") or "accept-new")
            cmd.extend(["-o", f"StrictHostKeyChecking={strict}"])
            if strict == "no":
                cmd.extend(["-o", "UserKnownHostsFile=/dev/null"])

        proxy_cmd = str(self.options.get("proxy_command") or "").strip()
        if proxy_cmd:
            cmd.extend(["-o", f"ProxyCommand={proxy_cmd}"])
        elif via_bridge_port is not None:
            # Цепочка `via: <parent>`: ssh соединяется с локальным asyncio-мостом, но проверяет ключ хоста
            # по реальному имени бастиона через HostKeyAlias.
            cmd.extend([
                "-o", f"HostKeyAlias={self.ssh_host}",
                "-o", "Hostname=127.0.0.1",
                "-p", str(via_bridge_port),
            ])
        else:
            cmd.extend(["-p", str(self.ssh_port)])

        if socks_port is not None:
            cmd.extend(["-D", f"127.0.0.1:{socks_port}"])

        for (thost, tport), lport in (local_forwards or {}).items():
            cmd.extend(["-L", f"127.0.0.1:{lport}:{thost}:{tport}"])

        for extra in (self.options.get("extra_args") or []):
            s = str(extra).strip()
            if s:
                cmd.append(s)

        target = f"{user}@{self.ssh_host}" if user else self.ssh_host
        cmd.append(target)
        return cmd

    async def _start_via_bridge(self) -> int:
        """Запустить локальный loopback-мост `127.0.0.1:<port>` → `via_tunnel.dial(ssh_host, ssh_port)`."""
        if self.via_tunnel is None:
            raise TunnelError(f"ssh ({self.name}): родительский туннель via='{self.via}' не подключён")
        parent = self.via_tunnel

        async def _handle_bridge(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            up_w: asyncio.StreamWriter | None = None
            try:
                up_r, up_w = await parent.dial(self.ssh_host, self.ssh_port, timeout=15.0)

                async def _pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                    try:
                        while True:
                            chunk = await src.read(65536)
                            if not chunk:
                                break
                            dst.write(chunk)
                            await dst.drain()
                    except (ConnectionError, OSError, asyncio.CancelledError):
                        pass
                    finally:
                        try:
                            dst.close()
                        except Exception:  # noqa: BLE001
                            pass

                await asyncio.gather(_pump(reader, up_w), _pump(up_r, writer))
            except Exception:  # noqa: BLE001
                pass
            finally:
                for w in (up_w, writer):
                    if w is not None:
                        try:
                            w.close()
                        except Exception:  # noqa: BLE001
                            pass

        srv = await asyncio.start_server(_handle_bridge, "127.0.0.1", 0)
        port = int(srv.sockets[0].getsockname()[1])
        self._via_bridge_server = srv
        self.via_bridge_addr = ("127.0.0.1", port)
        return port

    async def _stop_via_bridge(self) -> None:
        if self._via_bridge_server is not None:
            self._via_bridge_server.close()
            try:
                await self._via_bridge_server.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            self._via_bridge_server = None
        self.via_bridge_addr = None

    def _prepare_local_forwards(self) -> dict[tuple[str, int], int]:
        use_local = bool(self.options.get("local_forwards", False)) or not bool(self.options.get("dynamic_socks", True))
        if not use_local:
            return {}
        forwards: dict[tuple[str, int], int] = {}
        for pspec in (self.cfg.get("ports") or {}).values():
            target = pspec["target"] if isinstance(pspec, dict) else str(pspec)
            thost, tport = parse_host_port(target)
            key = (thost.lower(), tport)
            if key not in forwards:
                forwards[key] = pick_free_port()
        return forwards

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
                self._emit("vpn", decision="allow", rule="start:socks", state=self.state.value, host=self.ssh_host)
                return

            if self.mfa is not None and self.mfa.needs_auth():
                if self.mfa.kind == "totp":
                    await self.request_mfa(reason="initial_connect")
                    self.mfa.pop_secret_credential()
                elif self.mfa.kind == "push":
                    self.state = TunnelState.PENDING_MFA
                    await self.request_mfa(reason="connect")
                else:
                    self.state = TunnelState.NEEDS_MFA
                    res = await self.request_mfa(reason="initial_connect")
                    if res.get("status") != "authenticated":
                        self.state = TunnelState.PENDING_MFA
                        self._emit("vpn", decision="allow", rule="mfa-pending", state=self.state.value)
                        return

            await self._launch_ssh()
            if self.mfa is not None and self.mfa.kind == "push":
                self.mfa.mark_approved(self.name, reason="push-approved")
            self._emit("vpn", decision="allow", rule="start:ssh", state=self.state.value,
                       host=self.ssh_host, via=self.via)
        except Exception as e:
            await self._cleanup_runtime()
            self.state = TunnelState.ERROR
            self.last_error = str(e)[:300]
            self._emit("vpn", decision="error", rule="start", error=self.last_error)
            raise

    async def _launch_ssh(self) -> None:
        creds = self._load_credentials()
        key_text = self._load_private_key()

        self._tmp_dir = Path(os.path.join(os.environ.get("TMPDIR", "/tmp"), f"netgw-ssh-{self.name}-{os.getpid()}-{int(time.time() * 1000)}"))
        self._tmp_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self._tmp_dir, 0o700)

        key_path: str | None = None
        if key_text:
            kf = self._tmp_dir / "id_key"
            fd = os.open(str(kf), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, key_text.encode("utf-8"))
            finally:
                os.close(fd)
            key_path = str(kf)
        elif self.options.get("key_file"):
            key_path = str(self.options["key_file"])

        known_hosts_path: str | None = None
        kh_val = creds.get("known_hosts") or ""
        if kh_val:
            if "\n" not in kh_val and Path(kh_val).is_file():
                known_hosts_path = kh_val
            else:
                khf = self._tmp_dir / "known_hosts"
                fd = os.open(str(khf), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, (kh_val.strip() + "\n").encode("utf-8"))
                finally:
                    os.close(fd)
                known_hosts_path = str(khf)

        proc_env: dict[str, str] | None = None
        has_passphrase = bool(creds.get("passphrase"))
        if has_passphrase:
            askpass = self._tmp_dir / "askpass.sh"
            fd = os.open(str(askpass), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o700)
            try:
                os.write(fd, b"#!/bin/sh\nprintf '%s\\n' \"$NETGW_SSH_PASSPHRASE\"\n")
            finally:
                os.close(fd)
            proc_env = {
                **os.environ,
                "NETGW_SSH_PASSPHRASE": creds["passphrase"],
                "SSH_ASKPASS": str(askpass),
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": "none",
            }

        via_bridge_port: int | None = None
        if self.via and not self.options.get("proxy_command"):
            via_bridge_port = await self._start_via_bridge()

        use_socks = bool(self.options.get("dynamic_socks", True))
        socks_port: int | None = None
        if use_socks:
            socks_port = int(self.options.get("socks_port") or pick_free_port())
            self._socks_host, self._socks_port = "127.0.0.1", socks_port
        self._local_forwards = self._prepare_local_forwards()

        cmd = self.build_command(
            user=creds.get("user", ""),
            key_path=key_path,
            known_hosts_path=known_hosts_path,
            socks_port=socks_port,
            local_forwards=self._local_forwards,
            via_bridge_port=via_bridge_port,
            has_passphrase=has_passphrase,
        )
        self._last_cmd = list(cmd)
        proc = await self._spawn(cmd, proc_env)
        self._proc = proc
        await self._wait_ready(proc, timeout=float(self.options.get("start_timeout_s", 15.0)))
        self.state = TunnelState.CONNECTED
        self.connected_at = time.time()
        self.last_error = ""

    async def _spawn(self, cmd: list[str], env: dict[str, str] | None) -> Any:
        if self._runner is not None:
            return await self._runner(cmd, None, env)
        exe = shutil.which(cmd[0])
        if not exe:
            raise TunnelError(
                f"ssh ({self.name}): не найден бинарник '{cmd[0]}'; установите openssh-client или "
                "задайте options.socks_addr на sidecar-контейнер"
            )
        real_cmd = [exe, *cmd[1:]]
        return await asyncio.create_subprocess_exec(
            *real_cmd,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )

    async def _wait_ready(self, proc: Any, timeout: float) -> None:
        wait_fn = getattr(proc, "wait_connected", None)
        if callable(wait_fn):
            ok = await asyncio.wait_for(wait_fn(timeout), timeout)
            if ok is False:
                raise TunnelError("ssh: отказ подключения")
            return
        probe_ports: list[int] = []
        if self._socks_port is not None and not bool(self.options.get("skip_socks_probe", False)):
            probe_ports.append(self._socks_port)
        elif self._local_forwards:
            probe_ports.extend(self._local_forwards.values())

        deadline = time.time() + max(timeout, 0.2)
        while time.time() < deadline:
            if getattr(proc, "returncode", None) is not None:
                raise TunnelError(f"ssh завершился с кодом {proc.returncode}")
            if not probe_ports:
                return
            all_open = True
            for pt in probe_ports:
                try:
                    _, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", pt), 0.25)
                    w.close()
                except OSError:
                    all_open = False
                    break
            if all_open:
                return
            await asyncio.sleep(0.05)
        raise TunnelError(f"ssh ({self.name}): не открылся локальный форвард за {int(timeout)} с")

    async def on_mfa_authenticated(self, credential: str | None = None) -> None:
        if self._proc is None and not self.options.get("socks_addr") and self.ssh_host:
            await self._launch_ssh()
            return
        await super().on_mfa_authenticated(credential)

    async def _cleanup_runtime(self) -> None:
        if self._proc is not None:
            proc = self._proc
            self._proc = None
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
        await self._stop_via_bridge()
        self._local_forwards.clear()
        if self._tmp_dir is not None:
            shutil.rmtree(self._tmp_dir, ignore_errors=True)
            self._tmp_dir = None

    async def stop(self) -> None:
        await self._cleanup_runtime()
        self.state = TunnelState.STOPPED
        self._emit("vpn", decision="allow", rule="stop", state=self.state.value)

    async def health(self) -> bool:
        if not await super().health():
            return False
        if self._proc is not None and getattr(self._proc, "returncode", None) is not None:
            self.state = TunnelState.DEGRADED
            self.last_error = f"ssh завершился с кодом {self._proc.returncode}"
            return False
        if self.via_tunnel is not None and not await self.via_tunnel.health():
            self.state = TunnelState.DEGRADED
            self.last_error = f"родительский туннель {self.via} недоступен"
            return False
        if self._socks_host and self._socks_port and not bool(self.options.get("skip_socks_probe", False)):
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

        key = (host.strip().lower(), int(port))
        if key in self._local_forwards:
            return await asyncio.wait_for(asyncio.open_connection("127.0.0.1", self._local_forwards[key]), timeout)
        if self._socks_host and self._socks_port:
            target_host = host
            if self.dns and bool(self.options.get("resolve_locally", False)):
                target_host = await self.resolve_host(host, timeout=min(timeout, 5.0))
            return await dial_socks5(self._socks_host, self._socks_port, target_host, port, timeout=timeout)
        raise TunnelError(f"ssh ({self.name}): не настроен SOCKS5 (-D) или локальный форвард (-L) для {host}:{port}")

    def status(self) -> dict[str, Any]:
        st = super().status()
        if self.ssh_host:
            st["host"] = f"{self.ssh_host}:{self.ssh_port}"
        if self._socks_host and self._socks_port:
            st["socks"] = f"{self._socks_host}:{self._socks_port}"
        if self.via_bridge_addr:
            st["via_bridge"] = f"{self.via_bridge_addr[0]}:{self.via_bridge_addr[1]}"
        if self._local_forwards:
            st["local_forwards"] = [f"{h}:{p}" for h, p in sorted(self._local_forwards)]
        return st
