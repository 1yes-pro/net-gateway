"""Изолированный sidecar-демон туннеля (`python -m netgw tunnel-sidecar`).

Запускается в отдельном привилегированном Kubernetes-поде (например, в пространстве имён `oaf-tunnels`)
для TUN-туннелей (`checkpoint` / `snx-rs`, `fortinet` в режиме `tun`, `openvpn` и т.п.):
1. Поднимает HTTP-сервер здоровья на `0.0.0.0:8081` (`GET /healthz` → 200 JSON с состоянием туннеля:
   `waiting_secrets` / `starting` / `connected` / `degraded` / `error`, без утечки секретов).
2. Поднимает минимальный stdlib asyncio SOCKS5-сервер на `0.0.0.0:1080` (RFC 1928, no-auth, только CONNECT):
   - проверяет список разрешённых целей `allow` через `target_allowed` из `netgw.tunnels`;
   - если туннель не в состоянии `connected`, отвечает ошибкой SOCKS5 `0x04` (host unreachable);
   - доменные имена (`ATYP=0x03`) разрешает через `plugin.resolve_host(host)` (внутренний DNS поверх TUN)
     и соединяется через `plugin.dial(dial_host, port)`.
3. В фоне управляет жизненным циклом туннеля:
   - проверяет наличие обязательных секретов в окружении (`credentials_env` / `profile_env` / `key_env` / `token_env`);
     при отсутствии переходит в `waiting_secrets` (без crash-loop), логирует один раз и ждёт появления;
   - при наличии секретов запускает плагин (`plugin.start()`), мониторит `plugin.health()` и
     переподключается с экспоненциальной задержкой (5 с → 60 с) при разрыве.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import signal
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any

from .audit import Audit
from .config import ConfigError, load as load_gateway_config
from .tunnel_plugins import (
    TunnelError,
    TunnelPlugin,
    TunnelState,
    create_mfa_handler,
    get_plugin_class,
)
from .tunnels import check_tunnels, target_allowed

_SECRET_ENV_FIELDS = ("credentials_env", "profile_env", "key_env", "token_env")


def _parse_yaml_or_json(text: str) -> Any:
    try:
        import yaml
        return yaml.safe_load(text)
    except ImportError:
        return json.loads(text)


def load_sidecar_config(
    *,
    tunnel_config: str | None = None,
    config_path: str | None = None,
    tunnel_name: str | None = None,
) -> tuple[str, dict[str, Any], set[int]]:
    """Загрузить и провалидировать конфигурацию одного туннеля для sidecar.

    Поддерживает:
    - `NETGW_TUNNEL_CONFIG` (строка JSON/YAML или путь к файлу с описанием туннеля или секцией `tunnels`);
    - `NETGW_CONFIG` + `NETGW_TUNNEL_NAME` (обычный `gateway.yaml`).
    """
    raw_tc = tunnel_config if tunnel_config is not None else os.environ.get("NETGW_TUNNEL_CONFIG", "")
    raw_tc = str(raw_tc).strip()
    req_name = (tunnel_name if tunnel_name is not None else os.environ.get("NETGW_TUNNEL_NAME", "")).strip().lower()

    if raw_tc:
        text = raw_tc
        if not raw_tc.startswith(("{", "[")) and "\n" not in raw_tc and len(raw_tc) < 255:
            try:
                p = Path(raw_tc)
                if p.is_file():
                    text = p.read_text(encoding="utf-8")
            except OSError:
                pass
        try:
            data = _parse_yaml_or_json(text)
        except Exception as e:  # noqa: BLE001
            raise ConfigError(f"NETGW_TUNNEL_CONFIG: не удалось разобрать JSON/YAML: {e}") from None
        if not isinstance(data, dict):
            raise ConfigError("NETGW_TUNNEL_CONFIG: ожидается объект конфигурации туннеля")

        if isinstance(data.get("tunnels"), dict):
            tunnels_raw = data["tunnels"]
            dports_list = list((data.get("egress") or {}).get("ports") or [443])
            name = req_name
            if not name:
                if len(tunnels_raw) == 1:
                    name = str(next(iter(tunnels_raw))).strip().lower()
                else:
                    raise ConfigError("NETGW_TUNNEL_CONFIG содержит несколько туннелей — укажите NETGW_TUNNEL_NAME")
            norm_map = {str(k).strip().lower(): v for k, v in tunnels_raw.items()}
            if name not in norm_map:
                raise ConfigError(f"туннель '{name}' не найден в NETGW_TUNNEL_CONFIG")
            checked = check_tunnels({name: norm_map[name]}, dports_list)
            return name, checked[name], set(dports_list)

        name = str(data.get("name") or req_name or "tunnel").strip().lower()
        tcfg_raw = {k: v for k, v in data.items() if k != "name"}
        dports_list = [443]
        checked = check_tunnels({name: tcfg_raw}, dports_list)
        return name, checked[name], set(dports_list)

    cfg_file = config_path or os.environ.get("NETGW_CONFIG", "/etc/netgw/gateway.yaml")
    gw_cfg = load_gateway_config(cfg_file)
    tunnels = gw_cfg.get("tunnels") or {}
    if not tunnels:
        raise ConfigError(f"{cfg_file}: секция tunnels пуста")
    name = req_name
    if not name:
        if len(tunnels) == 1:
            name = next(iter(tunnels))
        else:
            raise ConfigError(f"{cfg_file}: несколько туннелей — укажите NETGW_TUNNEL_NAME")
    if name not in tunnels:
        raise ConfigError(f"{cfg_file}: туннель '{name}' не найден (доступны: {', '.join(sorted(tunnels))})")
    dports = set((gw_cfg.get("egress") or {}).get("ports") or [443])
    return name, tunnels[name], dports


def required_secret_envs(tcfg: dict[str, Any]) -> list[str]:
    """Вернуть имена переменных окружения с секретами, объявленных в конфигурации туннеля."""
    opts = tcfg.get("options") or {}
    found: list[str] = []
    for field in _SECRET_ENV_FIELDS:
        val = str(tcfg.get(field) or opts.get(field) or "").strip()
        if val and val not in found:
            found.append(val)
    return found


def missing_secret_envs(tcfg: dict[str, Any]) -> list[str]:
    """Вернуть имена отсутствующих или пустых обязательных переменных окружения туннеля."""
    return [env for env in required_secret_envs(tcfg) if not os.environ.get(env, "").strip()]


def _socks5_reply(rep: int, bind_port: int = 0) -> bytes:
    return b"\x05" + bytes([rep & 0xFF]) + b"\x00\x01\x00\x00\x00\x00" + struct.pack("!H", bind_port & 0xFFFF)




def _ensure_pod_return_routing() -> None:
    """Сохранить обратный маршрут для eth0 пода (healthz/SOCKS5) и CoreDNS до VPN-таблиц (например snx-rs table 18000 с 10.0.0.0/8).

    Работает best-effort: при отсутствии `ip` или прав (в локальных юнит-тестах) тихо пропускается.
    """
    ip_bin = shutil.which("ip")
    if not ip_bin or not Path("/proc/sys/net/ipv4/conf/eth0").exists():
        return
    try:
        out = subprocess.run(
            [ip_bin, "-4", "-o", "addr", "show", "dev", "eth0"],
            capture_output=True, text=True, timeout=3, check=False,
        ).stdout
        pod_ip = ""
        for line in out.splitlines():
            parts = line.split()
            if "inet" in parts:
                idx = parts.index("inet")
                if idx + 1 < len(parts):
                    pod_ip = parts[idx + 1].split("/", 1)[0].strip()
                    break
        existing = subprocess.run(
            [ip_bin, "rule", "show"], capture_output=True, text=True, timeout=3, check=False,
        ).stdout
        if pod_ip and f"from {pod_ip} lookup main" not in existing:
            subprocess.run(
                [ip_bin, "rule", "add", "priority", "100", "from", f"{pod_ip}/32", "lookup", "main"],
                capture_output=True, timeout=3, check=False,
            )
        resolv = Path("/etc/resolv.conf")
        if resolv.exists():
            for line in resolv.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    ns = parts[1].strip()
                    if ns and ":" not in ns and f"to {ns} lookup main" not in existing:
                        subprocess.run(
                            [ip_bin, "rule", "add", "priority", "100", "to", f"{ns}/32", "lookup", "main"],
                            capture_output=True, timeout=3, check=False,
                        )
        for rp in ("/proc/sys/net/ipv4/conf/all/rp_filter", "/proc/sys/net/ipv4/conf/eth0/rp_filter"):
            p = Path(rp)
            if p.exists():
                try:
                    p.write_text("2\n", encoding="ascii")
                except OSError:
                    pass
    except Exception:  # noqa: BLE001
        pass


class TunnelSidecar:
    """Sidecar для одного туннеля: HTTP /healthz + SOCKS5-сервер + фоновый цикл переподключения."""

    def __init__(
        self,
        name: str,
        tcfg: dict[str, Any],
        *,
        plugin: TunnelPlugin | None = None,
        default_ports: set[int] | None = None,
        audit: Audit | None = None,
        socks_host: str = "0.0.0.0",
        socks_port: int = 1080,
        health_host: str = "0.0.0.0",
        health_port: int = 8081,
        secret_poll_s: float = 5.0,
        health_interval_s: float = 10.0,
        backoff_initial_s: float = 5.0,
        backoff_max_s: float = 60.0,
        idle_timeout_s: float = 300.0,
    ):
        self.name = name
        self.tcfg = dict(tcfg)
        self.allow: list[str] = list(tcfg.get("allow") or [])
        self.default_ports: set[int] = set(default_ports or {443})
        self.audit = audit or Audit({}, "")
        self.socks_host = socks_host
        self.socks_port = int(socks_port)
        self.health_host = health_host
        self.health_port = int(health_port)
        self.secret_poll_s = float(secret_poll_s)
        self.health_interval_s = float(health_interval_s)
        self.backoff_initial_s = float(backoff_initial_s)
        self.backoff_max_s = float(backoff_max_s)
        self.idle_timeout_s = float(idle_timeout_s)

        if plugin is not None:
            self.plugin = plugin
        else:
            cls = get_plugin_class(
                kind=tcfg.get("kind"),
                plugin=tcfg.get("plugin"),
                plugins_dir=tcfg.get("plugins_dir"),
            )
            mfa = create_mfa_handler(tcfg["mfa"], org="", audit=self.audit) if tcfg.get("mfa") else None
            self.plugin = cls(name, tcfg, audit=self.audit, mfa=mfa)

        self._waiting_secrets: bool = bool(missing_secret_envs(self.tcfg))
        self._secrets_ready: bool = not self._waiting_secrets
        self._socks_server: asyncio.AbstractServer | None = None
        self._health_server: asyncio.AbstractServer | None = None
        self.socks_bound_port: int | None = None
        self.health_bound_port: int | None = None
        self._lifecycle_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event = asyncio.Event()

    @property
    def sidecar_state(self) -> str:
        if self._waiting_secrets:
            return "waiting_secrets"
        return self.plugin.state.value

    def healthz_payload(self) -> dict[str, Any]:
        """Безопасный снимок состояния sidecar для GET /healthz (никогда не содержит секретов)."""
        st = self.plugin.status()
        state = self.sidecar_state
        return {
            **st,
            "ok": True,
            "tunnel": self.name,
            "state": state,
            "connected": self.plugin.state == TunnelState.CONNECTED and not self._waiting_secrets,
            "secrets_ready": self._secrets_ready,
        }

    # --- HTTP /healthz -------------------------------------------------------------------------------------------

    async def _handle_health(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5.0)
        except Exception:  # noqa: BLE001
            try:
                raw = await asyncio.wait_for(reader.read(4096), 0.2)
            except Exception:  # noqa: BLE001
                raw = b""
        try:
            first_line = raw.split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = first_line.split()
            method = parts[0].upper() if parts else "GET"
            path = (parts[1] if len(parts) > 1 else "/").split("?", 1)[0]
            if method in ("GET", "HEAD") and path in ("/healthz", "/health", "/"):
                body = json.dumps(self.healthz_payload(), ensure_ascii=False).encode("utf-8")
                hdr = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/json; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(hdr if method == "HEAD" else hdr + body)
            else:
                body = b'{"error":"not_found"}\n'
                hdr = (
                    f"HTTP/1.1 404 Not Found\r\n"
                    f"Content-Type: application/json; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(hdr + body)
            await writer.drain()
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    # --- RFC 1928 SOCKS5 (no-auth, CONNECT only) -----------------------------------------------------------------

    async def _handle_socks5(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("?",))[0]
        up_w: asyncio.StreamWriter | None = None
        counted = False
        t0 = time.time()
        dest_str = ""
        try:
            # 1) Приветствие: VER(1) NMETHODS(1) METHODS(N)
            hdr = await asyncio.wait_for(reader.readexactly(2), 10.0)
            ver, nmethods = hdr[0], hdr[1]
            if ver != 5 or nmethods == 0:
                return
            methods = await asyncio.wait_for(reader.readexactly(nmethods), 10.0)
            if 0x00 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x00")
            await writer.drain()

            # 2) Запрос: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
            req = await asyncio.wait_for(reader.readexactly(4), 10.0)
            rver, cmd, _rsv, atyp = req[0], req[1], req[2], req[3]
            if rver != 5:
                return
            if atyp == 0x01:
                raw_addr = await asyncio.wait_for(reader.readexactly(4), 10.0)
                host = socket.inet_ntop(socket.AF_INET, raw_addr)
            elif atyp == 0x03:
                ln = (await asyncio.wait_for(reader.readexactly(1), 10.0))[0]
                raw_host = await asyncio.wait_for(reader.readexactly(ln), 10.0)
                host = raw_host.decode("utf-8", "replace").strip().rstrip(".")
            elif atyp == 0x04:
                raw_addr = await asyncio.wait_for(reader.readexactly(16), 10.0)
                host = socket.inet_ntop(socket.AF_INET6, raw_addr)
            else:
                writer.write(_socks5_reply(0x08))
                await writer.drain()
                return

            port = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 10.0))[0]
            dest_str = f"{host}:{port}"

            if cmd != 0x01:
                writer.write(_socks5_reply(0x07))
                await writer.drain()
                return

            # 3) Проверка allow-листа туннеля
            matched = target_allowed(self.allow, host, port, self.default_ports)
            if matched is None:
                self.audit.emit(
                    "sidecar_socks", tunnel=self.name, peer=peer, dest=dest_str,
                    decision="deny", rule="allow",
                )
                writer.write(_socks5_reply(0x02))
                await writer.drain()
                return

            # 4) Проверка состояния туннеля
            if self._waiting_secrets or self.plugin.state != TunnelState.CONNECTED:
                self.audit.emit(
                    "sidecar_socks", tunnel=self.name, peer=peer, dest=dest_str,
                    decision="deny", rule="not-connected", state=self.sidecar_state,
                )
                writer.write(_socks5_reply(0x04))
                await writer.drain()
                return

            # 5) Разрешение доменного имени (ATYP=0x03) через внутренний DNS плагина и dial()
            dial_host = host
            try:
                if atyp == 0x03:
                    dial_host = await self.plugin.resolve_host(host, timeout=5.0)
                up_r, up_w = await self.plugin.dial(dial_host, port, timeout=15.0)
            except ConnectionRefusedError as e:
                self.audit.emit(
                    "sidecar_socks", tunnel=self.name, peer=peer, dest=dest_str,
                    decision="error", rule="refused", error=str(e)[:200],
                )
                writer.write(_socks5_reply(0x05))
                await writer.drain()
                return
            except (TunnelError, OSError, asyncio.TimeoutError) as e:
                self.audit.emit(
                    "sidecar_socks", tunnel=self.name, peer=peer, dest=dest_str,
                    decision="error", rule="connect", error=str(e)[:200],
                )
                writer.write(_socks5_reply(0x04))
                await writer.drain()
                return

            self.plugin.active_connections += 1
            self.plugin.total_connections += 1
            counted = True
            self.audit.emit(
                "sidecar_socks", phase="open", tunnel=self.name, peer=peer,
                dest=dest_str, resolved=dial_host if dial_host != host else None,
                decision="allow", rule=matched,
            )

            writer.write(_socks5_reply(0x00))
            await writer.drain()

            counts = {"up": 0, "down": 0}

            async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, key: str) -> None:
                try:
                    while True:
                        chunk = await asyncio.wait_for(src.read(65536), self.idle_timeout_s)
                        if not chunk:
                            break
                        counts[key] += len(chunk)
                        dst.write(chunk)
                        await dst.drain()
                except (ConnectionError, asyncio.TimeoutError, OSError):
                    pass
                finally:
                    try:
                        dst.close()
                    except Exception:  # noqa: BLE001
                        pass

            await asyncio.gather(pump(reader, up_w, "up"), pump(up_r, writer, "down"))
            self.audit.emit(
                "sidecar_socks", phase="close", tunnel=self.name, peer=peer, dest=dest_str,
                decision="allow", rule=matched,
                bytes_up=counts["up"], bytes_down=counts["down"],
                ms=int((time.time() - t0) * 1000),
            )
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError, OSError):
            pass
        finally:
            if counted and self.plugin.active_connections > 0:
                self.plugin.active_connections -= 1
            for w in (up_w, writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:  # noqa: BLE001
                        pass

    # --- Фоновый цикл жизненного цикла туннеля -------------------------------------------------------------------

    async def _sleep_or_stop(self, delay: float) -> bool:
        try:
            await asyncio.wait_for(self._stop_event.wait(), max(delay, 0.01))
            return True
        except asyncio.TimeoutError:
            return False

    async def _lifecycle_loop(self) -> None:
        backoff = self.backoff_initial_s
        logged_waiting = False
        while not self._stop_event.is_set():
            missing = missing_secret_envs(self.tcfg)
            if missing:
                self._secrets_ready = False
                self._waiting_secrets = True
                if self.plugin.state not in (TunnelState.STOPPED,):
                    try:
                        await self.plugin.stop()
                    except Exception:  # noqa: BLE001
                        pass
                if not logged_waiting:
                    print(
                        f"tunnel-sidecar ({self.name}): ожидание секретов в окружении (waiting_secrets)",
                        file=sys.stderr,
                    )
                    self.audit.emit(
                        "sidecar", tunnel=self.name, decision="allow",
                        rule="waiting_secrets", state="waiting_secrets",
                    )
                    logged_waiting = True
                if await self._sleep_or_stop(self.secret_poll_s):
                    break
                continue

            self._secrets_ready = True
            self._waiting_secrets = False
            logged_waiting = False

            if self.plugin.state != TunnelState.CONNECTED:
                try:
                    _ensure_pod_return_routing()
                    await self.plugin.start()
                    if self.plugin.state == TunnelState.CONNECTED:
                        backoff = self.backoff_initial_s
                        self.audit.emit(
                            "sidecar", tunnel=self.name, decision="allow",
                            rule="connected", state=self.plugin.state.value,
                        )
                    else:
                        if await self._sleep_or_stop(backoff):
                            break
                        backoff = min(backoff * 2.0, self.backoff_max_s)
                        continue
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # noqa: BLE001
                    self.plugin.state = TunnelState.ERROR
                    self.plugin.last_error = str(e)[:2000]
                    print(
                        f"tunnel-sidecar ({self.name}): ошибка запуска ({self.plugin.last_error}); "
                        f"повтор через {int(backoff)} с",
                        file=sys.stderr,
                    )
                    self.audit.emit(
                        "sidecar", tunnel=self.name, decision="error",
                        rule="start", error=self.plugin.last_error, backoff_s=int(backoff),
                    )
                    if await self._sleep_or_stop(backoff):
                        break
                    backoff = min(backoff * 2.0, self.backoff_max_s)
                    continue

            if await self._sleep_or_stop(self.health_interval_s):
                break

            try:
                healthy = await self.plugin.health()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                healthy = False
                self.plugin.last_error = str(e)[:2000]

            if not healthy:
                print(
                    f"tunnel-sidecar ({self.name}): потеряно соединение; переподключение через {int(backoff)} с",
                    file=sys.stderr,
                )
                self.audit.emit(
                    "sidecar", tunnel=self.name, decision="alert",
                    rule="reconnect", state=self.plugin.state.value, backoff_s=int(backoff),
                )
                try:
                    await self.plugin.stop()
                except Exception:  # noqa: BLE001
                    pass
                if await self._sleep_or_stop(backoff):
                    break
                backoff = min(backoff * 2.0, self.backoff_max_s)

    # --- Запуск и остановка --------------------------------------------------------------------------------------

    async def start_servers(self) -> None:
        self._health_server = await asyncio.start_server(self._handle_health, self.health_host, self.health_port)
        self.health_bound_port = int(self._health_server.sockets[0].getsockname()[1])
        self._socks_server = await asyncio.start_server(self._handle_socks5, self.socks_host, self.socks_port)
        self.socks_bound_port = int(self._socks_server.sockets[0].getsockname()[1])

    async def start(self, *, start_lifecycle: bool = True) -> None:
        self._stop_event.clear()
        await self.start_servers()
        if start_lifecycle and self._lifecycle_task is None:
            self._lifecycle_task = asyncio.create_task(self._lifecycle_loop())

    async def stop(self) -> None:
        self._stop_event.set()
        if self._lifecycle_task is not None:
            self._lifecycle_task.cancel()
            try:
                await self._lifecycle_task
            except asyncio.CancelledError:
                pass
            self._lifecycle_task = None
        for srv in (self._socks_server, self._health_server):
            if srv is not None:
                srv.close()
                try:
                    await srv.wait_closed()
                except Exception:  # noqa: BLE001
                    pass
        self._socks_server = None
        self._health_server = None
        try:
            await self.plugin.stop()
        except Exception:  # noqa: BLE001
            pass

    async def serve_forever(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self._stop_event.set)
            except (NotImplementedError, RuntimeError):
                pass
        await self.start(start_lifecycle=True)
        try:
            await self._stop_event.wait()
        finally:
            await self.stop()


def run_sidecar_cli(argv: list[str] | None = None) -> int:
    """Точка входа CLI `python -m netgw tunnel-sidecar`."""
    args = list(argv or [])
    tunnel_name: str | None = None
    socks_port = int(os.environ.get("NETGW_SIDECAR_SOCKS_PORT", "1080"))
    health_port = int(os.environ.get("NETGW_SIDECAR_HEALTH_PORT", "8081"))
    i = 0
    while i < len(args):
        if args[i] in ("--tunnel", "-t") and i + 1 < len(args):
            tunnel_name = args[i + 1]
            i += 2
        elif args[i] == "--socks-port" and i + 1 < len(args):
            socks_port = int(args[i + 1])
            i += 2
        elif args[i] == "--health-port" and i + 1 < len(args):
            health_port = int(args[i + 1])
            i += 2
        else:
            i += 1
    try:
        name, tcfg, dports = load_sidecar_config(tunnel_name=tunnel_name)
    except (OSError, ConfigError, ValueError) as e:
        print(f"tunnel-sidecar: ошибка конфигурации: {e}", file=sys.stderr)
        return 2
    sidecar = TunnelSidecar(
        name,
        tcfg,
        default_ports=dports,
        socks_host=os.environ.get("NETGW_SIDECAR_SOCKS_HOST", "0.0.0.0"),
        socks_port=socks_port,
        health_host=os.environ.get("NETGW_SIDECAR_HEALTH_HOST", "0.0.0.0"),
        health_port=health_port,
        secret_poll_s=float(os.environ.get("NETGW_SIDECAR_SECRET_POLL_S", "5")),
        health_interval_s=float(os.environ.get("NETGW_SIDECAR_HEALTH_INTERVAL_S", "10")),
    )
    asyncio.run(sidecar.serve_forever())
    return 0


__all__ = [
    "TunnelSidecar",
    "load_sidecar_config",
    "missing_secret_envs",
    "required_secret_envs",
    "run_sidecar_cli",
]
