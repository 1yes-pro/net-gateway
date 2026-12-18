"""Менеджер туннелей во внутренние сети: реестр плагинов, проверка конфигурации, TCP-проброс портов,
повышение класса данных сессии и фоновый контроль MFA/здоровья.

Поддерживает:
- встроенные плагины (`wireguard`, `openvpn`, `relay`) и сторонние плагины (`plugin: "pkg.mod:Class"` или
  каталог `tunnel_plugins_dir`);
- правила `vpn:<туннель>/<хост>:<порт>` в `egress.clients.blocks.<блок>.allow` и `.network` (блок может только
  сужать `tunnels.<туннель>.allow`, никогда не расширять);
- TCP-проброс `tunnels.<туннель>.ports` (`<порт_шлюза>: <хост>:<порт>`) для БД, 1С, Redis и других не-HTTP протоколов;
- повышение класса данных сессии клиента до `tunnels.<туннель>.data_class` для правил Cedar и маршрута к моделям;
- управление MFA (TOTP, 1Yes «Решения», webhook): проактивное продление до истечения `session_ttl` и API управления.
"""
from __future__ import annotations

import asyncio
import socket
import ipaddress
import re
import time
from pathlib import Path
from typing import Any, Callable

from .audit import Audit
from .tunnel_plugins import (
    CedarDeniedError,
    MfaHandler,
    MfaRequiredError,
    PushMfaProvider,
    TunnelError,
    TunnelPlugin,
    TunnelState,
    create_mfa_handler,
    get_plugin_class,
    list_plugins,
    load_plugin,
    load_plugins_dir,
    parse_dns_server,
    register_plugin,
)
from .tunnel_plugins.mfa import DECISION_ROUTES, MFA_KINDS, MFA_MODES, TOTP_ALGORITHMS, parse_duration

TUNNEL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
CLASS_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,30}$")
INTERNAL_HOST_RE = re.compile(
    r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.?$|^\*$"
)


# разбор и проверка адресов за туннелем (включая CIDR и строгое сужение блоками) --------------------------------------

def split_target(pattern: str) -> tuple[str, int | None]:
    """Разбить `host[:port]` или `cidr[:port]` на `(host_or_cidr, port | None)`."""
    s = pattern.strip().lower()
    if s.startswith("["):
        end = s.find("]")
        if end < 0:
            raise ValueError(f"незакрытая скобка IPv6: {pattern}")
        host = s[1:end]
        rest = s[end + 1:]
        if not rest:
            return host, None
        if rest.startswith(":") and rest[1:].isdigit():
            p = int(rest[1:])
            if 0 < p < 65536:
                return host, p
        raise ValueError(f"некорректный порт в {pattern}")
    # IPv6 без скобок и без порта
    if s.count(":") > 1:
        return s, None
    if ":" in s:
        host, ps = s.rsplit(":", 1)
        if not ps.isdigit() or not 0 < int(ps) < 65536:
            raise ValueError(f"некорректный порт в {pattern}")
        return host, int(ps)
    return s, None


def parse_tunnel_target(raw: Any, where: str, require_port: bool = False) -> str:
    """Проверить и нормализовать цель за туннелем: хост, `*.домен`, IP, CIDR, опционально `:порт`."""
    from .config import ConfigError
    s = str(raw).strip().lower()
    if not s:
        raise ConfigError(f"{where}: пустой адрес")
    try:
        host, port = split_target(s)
    except ValueError as e:
        raise ConfigError(f"{where}: {e}") from None
    if require_port and port is None:
        raise ConfigError(f"{where}: {raw} – укажите порт (хост:порт)")

    norm_host: str
    if "/" in host:
        try:
            norm_host = str(ipaddress.ip_network(host, strict=False))
        except ValueError:
            raise ConfigError(f"{where}: {raw} – некорректная сеть CIDR") from None
    else:
        try:
            norm_host = str(ipaddress.ip_address(host))
        except ValueError:
            if not INTERNAL_HOST_RE.match(host):
                raise ConfigError(f"{where}: {raw} – хост (1c.corp.local), *.домен, IP или CIDR")
            norm_host = host.rstrip(".")

    if ":" in norm_host and port is not None:
        return f"[{norm_host}]:{port}"
    return f"{norm_host}:{port}" if port is not None else norm_host


def is_vpn_ref(raw: Any) -> bool:
    return isinstance(raw, str) and raw.strip().lower().startswith("vpn:")


def parse_vpn_ref(raw: Any, where: str) -> tuple[str, str]:
    """Разобрать `vpn:<туннель>/<хост>[:порт]` → `(туннель, нормализованная_цель)`."""
    from .config import ConfigError
    s = str(raw).strip()
    if not s.lower().startswith("vpn:") or "/" not in s[4:]:
        raise ConfigError(f"{where}: {raw} – формат vpn:<туннель>/<хост>:<порт>")
    rest = s[4:]
    tname, target = rest.split("/", 1)
    tname = tname.strip().lower()
    if not TUNNEL_NAME_RE.match(tname):
        raise ConfigError(f"{where}: некорректное имя туннеля '{tname}'")
    norm = parse_tunnel_target(target, where)
    return tname, norm


def _as_network(host: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        if "/" in host:
            return ipaddress.ip_network(host, strict=False)
        ip = ipaddress.ip_address(host)
        return ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}", strict=False)
    except ValueError:
        return None


def match_tunnel_target(pattern: str, host: str, port: int, default_ports: set[int] | None = None) -> bool:
    """Совпадает ли `(host, port)` с шаблоном цели за туннелем (хост, `*.домен`, IP, CIDR, `*`)."""
    p_host, p_port = split_target(pattern)
    if p_port is not None:
        if p_port != port:
            return False
    elif port not in (default_ports or {443}):
        return False

    h = host.strip().lower().rstrip(".")
    if p_host == "*":
        return True
    p_net = _as_network(p_host)
    if p_net is not None:
        try:
            a = ipaddress.ip_address(h)
            if getattr(a, "ipv4_mapped", None):
                a = a.ipv4_mapped
            return a.version == p_net.version and a in p_net
        except ValueError:
            return False
    if p_host.startswith("*."):
        return h.endswith(p_host[1:]) and h != p_host[2:]
    return h == p_host


def target_allowed(allow: list[str], host: str, port: int, default_ports: set[int] | None = None) -> str | None:
    """Вернуть совпавший шаблон из списка `allow` туннеля или None."""
    dports = default_ports or {443}
    for pat in allow or []:
        if match_tunnel_target(pat, host, port, dports):
            return pat
    return None


def _host_is_subset(child_host: str, parent_host: str) -> bool:
    """True, если любое имя/IP, попадающее под `child_host`, гарантированно попадает под `parent_host`."""
    if parent_host == "*":
        return True
    if child_host == "*":
        return False
    p_net = _as_network(parent_host)
    c_net = _as_network(child_host)
    if p_net is not None or c_net is not None:
        if p_net is None or c_net is None:
            return False
        return c_net.version == p_net.version and c_net.subnet_of(p_net)
    if parent_host.startswith("*."):
        if child_host.startswith("*."):
            return child_host == parent_host or child_host[2:].endswith(parent_host[1:])
        return child_host.endswith(parent_host[1:]) and child_host != parent_host[2:]
    # parent_host – конкретный хост: child не может быть wildcard
    if child_host.startswith("*."):
        return False
    return child_host == parent_host


def pattern_is_subset(child: str, parents: list[str], default_ports: set[int] | None = None) -> bool:
    """Проверить, что шаблон `child` не шире списка `parents` (блок может только сужать туннель)."""
    dports = default_ports or {443}
    c_host, c_port = split_target(child)
    c_ports = {c_port} if c_port is not None else set(dports)
    for pt in c_ports:
        covered = False
        for parent in parents:
            p_host, p_port = split_target(parent)
            p_ports = {p_port} if p_port is not None else set(dports)
            if pt in p_ports and _host_is_subset(c_host, p_host):
                covered = True
                break
        if not covered:
            return False
    return True


# проверка конфигурации tunnels и mfa ---------------------------------------------------------------------------------

def check_mfa_config(raw: Any, where: str) -> dict[str, Any]:
    from .config import ConfigError
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: mfa должен быть объектом")
    m = dict(raw)
    kind = str(m.get("kind") or "").strip().lower()
    if kind not in MFA_KINDS:
        raise ConfigError(f"{where}.kind: нужен один из {', '.join(MFA_KINDS)}")
    m["kind"] = kind

    default_mode = "push_notify" if kind == "push" else "code"
    mode = str(m.get("mode") or default_mode).strip().lower()
    if mode not in MFA_MODES:
        raise ConfigError(f"{where}.mode: {', '.join(MFA_MODES)}")
    m["mode"] = mode

    try:
        ttl = parse_duration(m.get("session_ttl"), 28800.0)
        reauth = parse_duration(m.get("reauth_before_s"), 300.0)
        timeout_s = parse_duration(m.get("timeout_s"), 180.0)
        due = parse_duration(m.get("due"), timeout_s if kind == "push" else 600.0)
    except ValueError as e:
        raise ConfigError(f"{where}: {e}") from None
    if ttl <= 0:
        raise ConfigError(f"{where}.session_ttl: должен быть > 0")
    if timeout_s <= 0:
        raise ConfigError(f"{where}.timeout_s: должен быть > 0")
    if due <= 0:
        raise ConfigError(f"{where}.due: должен быть > 0")
    m["session_ttl"] = ttl
    m["reauth_before_s"] = reauth
    m["timeout_s"] = timeout_s
    m["due_s"] = due

    if kind == "totp":
        if not str(m.get("secret_env") or "").strip():
            raise ConfigError(f"{where}.secret_env: укажите имя переменной окружения с секретом TOTP")
        digits = int(m.get("digits", 6))
        if not 6 <= digits <= 10:
            raise ConfigError(f"{where}.digits: от 6 до 10")
        period = int(m.get("period", 30))
        if period <= 0:
            raise ConfigError(f"{where}.period: больше 0")
        alg = str(m.get("algorithm", "sha1")).lower()
        if alg not in TOTP_ALGORITHMS:
            raise ConfigError(f"{where}.algorithm: {', '.join(TOTP_ALGORITHMS)}")
        m["digits"], m["period"], m["algorithm"] = digits, period, alg
    elif kind in ("decision", "push"):
        durl = str(m.get("decision_url") or "").strip()
        if durl and not durl.startswith(("http://", "https://")):
            raise ConfigError(f"{where}.decision_url: нужен адрес http:// или https://")
        route = str(m.get("route") or "any").strip().lower()
        if route not in DECISION_ROUTES:
            raise ConfigError(f"{where}.route: {', '.join(DECISION_ROUTES)}")
        m["route"] = route
        deciders = m.get("deciders") or []
        if isinstance(deciders, str):
            deciders = [deciders]
        if not isinstance(deciders, list):
            raise ConfigError(f"{where}.deciders: список ответственных")
        m["deciders"] = [str(x).strip() for x in deciders if str(x).strip()]
        purl = str(m.get("poll_url") or "").strip()
        if purl and not purl.startswith(("http://", "https://")):
            raise ConfigError(f"{where}.poll_url: нужен адрес http:// или https://")
        m["poll_interval_s"] = float(m.get("poll_interval_s", 5.0))
        if m.get("prompt") is not None:
            m["prompt"] = str(m["prompt"]).strip()
    elif kind == "webhook":
        wurl = str(m.get("webhook_url") or "").strip()
        if not wurl.startswith(("http://", "https://")):
            raise ConfigError(f"{where}.webhook_url: нужен адрес http:// или https://")
    return m


def check_tunnels(raw: Any, default_ports: list[int], global_plugins_dir: str | None = None) -> dict[str, dict[str, Any]]:
    """Проверить и нормализовать секцию `tunnels:` из gateway.yaml."""
    from .config import ConfigError
    if not raw:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError("tunnels – словарь <имя_туннеля>: {kind, allow, ...}")

    dports = set(default_ports or [443])
    out: dict[str, dict[str, Any]] = {}
    used_listen_ports: dict[int, str] = {}

    for raw_name, raw_cfg in raw.items():
        name = str(raw_name).strip().lower()
        if not TUNNEL_NAME_RE.match(name):
            raise ConfigError(f"tunnels.{raw_name}: имя туннеля латиницей")
        if not isinstance(raw_cfg, dict):
            raise ConfigError(f"tunnels.{name}: описание туннеля должно быть объектом")
        t = dict(raw_cfg)
        kind = str(t.get("kind") or "").strip().lower() or None
        plugin_spec = str(t.get("plugin") or "").strip() or None
        pdir = str(t.get("plugins_dir") or global_plugins_dir or "").strip() or None
        if not kind and not plugin_spec:
            raise ConfigError(f"tunnels.{name}: укажите kind ({', '.join(list_plugins())}) или plugin ('pkg.mod:Class')")

        try:
            cls = get_plugin_class(kind=kind, plugin=plugin_spec, plugins_dir=pdir)
        except TunnelError as e:
            raise ConfigError(f"tunnels.{name}: {e}") from None

        t["kind"] = kind or cls.kind
        if plugin_spec:
            t["plugin"] = plugin_spec
        if pdir:
            t["plugins_dir"] = pdir
        t.setdefault("mode", "userspace")
        t["options"] = dict(t.get("options") or {})

        allow_raw = t.get("allow")
        if not allow_raw or not isinstance(allow_raw, list):
            raise ConfigError(f"tunnels.{name}.allow: обязателен непустой список разрешённых целей за туннелем")
        t["allow"] = [parse_tunnel_target(item, f"tunnels.{name}.allow") for item in allow_raw]

        dc = t.get("data_class")
        if dc is not None and str(dc).strip():
            dc_s = str(dc).strip().lower()
            if not CLASS_ID_RE.match(dc_s):
                raise ConfigError(f"tunnels.{name}.data_class: некорректный id класса '{dc}'")
            t["data_class"] = dc_s
        else:
            t["data_class"] = None

        if t.get("mfa") is not None:
            t["mfa"] = check_mfa_config(t["mfa"], f"tunnels.{name}.mfa")

        # per-tunnel custom DNS resolvers: dns: ["10.10.10.10"] или ["10.10.10.10:53"]
        dns_raw = t.get("dns")
        dns_list: list[str] = []
        if dns_raw is not None:
            if isinstance(dns_raw, str):
                dns_raw = [dns_raw]
            if not isinstance(dns_raw, list):
                raise ConfigError(f"tunnels.{name}.dns: список IP-адресов DNS-серверов")
            for srv in dns_raw:
                try:
                    dip, dport = parse_dns_server(str(srv))
                except ValueError as e:
                    raise ConfigError(f"tunnels.{name}.dns: {e}") from None
                if ":" in dip and dport != 53:
                    dns_list.append(f"[{dip}]:{dport}")
                elif dport != 53:
                    dns_list.append(f"{dip}:{dport}")
                else:
                    dns_list.append(dip)
        t["dns"] = dns_list

        # цепочка туннелей: via: "<имя родительского туннеля>"
        via_raw = t.get("via")
        if via_raw is not None and str(via_raw).strip():
            via_name = str(via_raw).strip().lower()
            if not TUNNEL_NAME_RE.match(via_name):
                raise ConfigError(f"tunnels.{name}.via: некорректное имя родительского туннеля '{via_raw}'")
            if via_name == name:
                raise ConfigError(f"tunnels.{name}.via: туннель не может ссылаться сам на себя")
            t["via"] = via_name
        else:
            t["via"] = None

        # проверка ports: {15433: "sql.corp.local:1433"} или {15433: {"target": "...", "clients": [...], "bind": "..."}}
        ports_out: dict[int, dict[str, Any]] = {}
        for lport_raw, pspec in (t.get("ports") or {}).items():
            try:
                lport = int(lport_raw)
            except (TypeError, ValueError):
                raise ConfigError(f"tunnels.{name}.ports: порт '{lport_raw}' должен быть числом") from None
            if not 0 <= lport < 65536:
                raise ConfigError(f"tunnels.{name}.ports: порт {lport} вне диапазона 0..65535")
            if lport != 0:
                if lport in used_listen_ports:
                    raise ConfigError(f"tunnels.{name}.ports: порт {lport} уже занят туннелем {used_listen_ports[lport]}")
                used_listen_ports[lport] = name
            if isinstance(pspec, dict):
                target = parse_tunnel_target(pspec.get("target", ""), f"tunnels.{name}.ports.{lport}", require_port=True)
                bind = str(pspec.get("bind") or t["options"].get("ports_bind") or "0.0.0.0")
                clients = [str(c) for c in (pspec.get("clients") or [])]
                port_client = str(pspec.get("client") or "").strip() or None
            else:
                target = parse_tunnel_target(pspec, f"tunnels.{name}.ports.{lport}", require_port=True)
                bind = str(t["options"].get("ports_bind") or "0.0.0.0")
                clients = []
                port_client = None
            if not pattern_is_subset(target, t["allow"], dports):
                raise ConfigError(
                    f"tunnels.{name}.ports.{lport}: цель {target} не разрешена списком tunnels.{name}.allow"
                )
            pentry: dict[str, Any] = {"target": target, "bind": bind, "clients": clients}
            if port_client:
                pentry["client"] = port_client
            if isinstance(pspec, dict) and pspec.get("idle_timeout_s") is not None:
                try:
                    ito = float(pspec["idle_timeout_s"])
                except (TypeError, ValueError):
                    raise ConfigError(f"tunnels.{name}.ports.{lport}.idle_timeout_s должен быть числом (>= 0)") from None
                if ito < 0:
                    raise ConfigError(f"tunnels.{name}.ports.{lport}.idle_timeout_s не может быть отрицательным")
                pentry["idle_timeout_s"] = ito
            ports_out[lport] = pentry
        t["ports"] = ports_out

        # валидация специфичных опций самого плагина
        try:
            cls.validate_config(t)
        except ConfigError:
            raise
        except Exception as e:
            raise ConfigError(f"tunnels.{name}: {e}") from None

        out[name] = t

    # проверка ссылок `via:` и отсутствия циклов
    for name, t in out.items():
        parent = t.get("via")
        if parent and parent not in out:
            raise ConfigError(f"tunnels.{name}.via: родительский туннель '{parent}' не описан в секции tunnels")
        seen = {name}
        cur = parent
        while cur:
            if cur in seen:
                raise ConfigError(f"tunnels.{name}.via: обнаружен цикл цепочки туннелей через '{cur}'")
            seen.add(cur)
            cur = out[cur].get("via")

    return out


# менеджер туннелей, TCP-проброс и повышение data_class сессии ---------------------------------------------------------

class TunnelManager:
    """Управляет жизненным циклом всех плагинов туннелей, TCP-пробросами `ports:`, MFA, Cedar и классами сессий."""

    def __init__(self, cfg: dict[str, Any], audit: Audit,
                 mfa_http_post: Any = None, mfa_http_get: Any = None, clock: Callable[[], float] | None = None,
                 cedar_policy: Any = None):
        self.cfg = cfg
        self.audit = audit
        self._mfa_http_post = mfa_http_post
        self._mfa_http_get = mfa_http_get
        self._clock = clock or time.time
        self._explicit_cedar = cedar_policy is not None
        self.cedar: Any = cedar_policy if cedar_policy is not None else self._make_cedar(cfg)

        self.plugins: dict[str, TunnelPlugin] = {}
        self._forwarders: dict[tuple[str, int], asyncio.AbstractServer] = {}
        self.bound_ports: dict[tuple[str, int], int] = {}
        self._supervisor_task: asyncio.Task[None] | None = None
        self._retry_backoff: dict[str, float] = {}
        self._next_retry_at: dict[str, float] = {}
        # сессии клиентов: client -> {"data_class": str, "sources": set[str], "updated_at": float}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._class_rank = {c["id"]: i for i, c in enumerate(cfg.get("classes") or [])}
        self._build_plugins(cfg)

    @staticmethod
    def _make_cedar(cfg: dict[str, Any]) -> Any:
        if not cfg.get("cedar"):
            return None
        from .cedar import Policy as CedarPolicy
        return CedarPolicy(cfg["cedar"])

    @staticmethod
    def _ordered_names(tunnels_cfg: dict[str, dict[str, Any]]) -> list[str]:
        """Топологический порядок туннелей: родительские (`via:`) раньше дочерних."""
        order: list[str] = []
        visited: set[str] = set()

        def visit(n: str) -> None:
            if n in visited or n not in tunnels_cfg:
                return
            visited.add(n)
            parent = tunnels_cfg[n].get("via")
            if parent and parent in tunnels_cfg:
                visit(parent)
            order.append(n)

        for name in tunnels_cfg:
            visit(name)
        return order

    def _build_plugins(self, cfg: dict[str, Any]) -> None:
        tunnels_cfg = cfg.get("tunnels") or {}
        org = str(cfg.get("org") or "")
        for name in self._ordered_names(tunnels_cfg):
            tcfg = tunnels_cfg[name]
            cls = get_plugin_class(kind=tcfg.get("kind"), plugin=tcfg.get("plugin"),
                                   plugins_dir=tcfg.get("plugins_dir"))
            mfa_handler = None
            if tcfg.get("mfa"):
                mfa_handler = create_mfa_handler(
                    tcfg["mfa"], org=org, audit=self.audit,
                    http_post=self._mfa_http_post, http_get=self._mfa_http_get, clock=self._clock,
                )
            plugin = cls(name, tcfg, audit=self.audit, mfa=mfa_handler)
            self.plugins[name] = plugin
        self._link_via_tunnels(tunnels_cfg)

    def _link_via_tunnels(self, tunnels_cfg: dict[str, dict[str, Any]]) -> None:
        for name, tcfg in tunnels_cfg.items():
            plugin = self.plugins.get(name)
            if plugin is None:
                continue
            parent_name = tcfg.get("via")
            plugin.set_via_tunnel(self.plugins.get(parent_name) if parent_name else None)

    async def start(self, start_supervisor: bool = True) -> None:
        """Запустить все настроенные туннели (в топологическом порядке `via:`) и TCP-пробросы `ports:`."""
        tunnels_cfg = self.cfg.get("tunnels") or {}
        for name in self._ordered_names(tunnels_cfg):
            plugin = self.plugins.get(name)
            if plugin is None:
                continue
            try:
                await plugin.start()
            except Exception as e:  # noqa: BLE001 – падение одного туннеля не роняет шлюз
                plugin.state = TunnelState.ERROR
                plugin.last_error = str(e)[:300]
                self.audit.emit("vpn", tunnel=name, plugin=plugin.kind, decision="error", rule="start",
                                error=plugin.last_error)
            await self._start_forwarders_for(name)
        if start_supervisor and self._supervisor_task is None and self.plugins:
            self._supervisor_task = asyncio.create_task(self._supervise())

    async def stop(self) -> None:
        if self._supervisor_task is not None:
            self._supervisor_task.cancel()
            try:
                await self._supervisor_task
            except asyncio.CancelledError:
                pass
            self._supervisor_task = None
        for key, srv in list(self._forwarders.items()):
            srv.close()
            try:
                await srv.wait_closed()
            except Exception:  # noqa: BLE001
                pass
            self._forwarders.pop(key, None)
        self.bound_ports.clear()
        # останавливаем дочерние туннели раньше родительских
        tunnels_cfg = self.cfg.get("tunnels") or {}
        ordered = list(reversed(self._ordered_names(tunnels_cfg)))
        for name in self.plugins:
            if name not in ordered:
                ordered.append(name)
        for name in ordered:
            plugin = self.plugins.get(name)
            if plugin is None:
                continue
            try:
                await plugin.stop()
            except Exception:  # noqa: BLE001
                pass

    async def reload(self, new_cfg: dict[str, Any]) -> None:
        """Перечитать секцию `tunnels:` (и `cedar:`) без перезапуска шлюза."""
        old_tunnels = self.cfg.get("tunnels") or {}
        new_tunnels = new_cfg.get("tunnels") or {}
        self.cfg = new_cfg
        self._class_rank = {c["id"]: i for i, c in enumerate(new_cfg.get("classes") or [])}
        if not self._explicit_cedar:
            self.cedar = self._make_cedar(new_cfg)

        # остановить удалённые и изменившиеся (сначала дочерние)
        old_order = list(reversed(self._ordered_names(old_tunnels)))
        for name in list(self.plugins):
            if name not in old_order:
                old_order.append(name)
        for name in old_order:
            if name not in self.plugins:
                continue
            if name not in new_tunnels or new_tunnels[name] != old_tunnels.get(name):
                await self._stop_forwarders_for(name)
                try:
                    await self.plugins[name].stop()
                except Exception:  # noqa: BLE001
                    pass
                self.plugins.pop(name, None)

        # запустить новые и изменившиеся (сначала родительские)
        org = str(new_cfg.get("org") or "")
        for name in self._ordered_names(new_tunnels):
            tcfg = new_tunnels[name]
            if name in self.plugins:
                continue
            cls = get_plugin_class(kind=tcfg.get("kind"), plugin=tcfg.get("plugin"),
                                   plugins_dir=tcfg.get("plugins_dir"))
            mfa_handler = (
                create_mfa_handler(tcfg["mfa"], org=org, audit=self.audit,
                                   http_post=self._mfa_http_post, http_get=self._mfa_http_get, clock=self._clock)
                if tcfg.get("mfa") else None
            )
            plugin = cls(name, tcfg, audit=self.audit, mfa=mfa_handler)
            parent_name = tcfg.get("via")
            if parent_name:
                plugin.set_via_tunnel(self.plugins.get(parent_name))
            self.plugins[name] = plugin
            try:
                await plugin.start()
            except Exception as e:  # noqa: BLE001
                plugin.state = TunnelState.ERROR
                plugin.last_error = str(e)[:300]
            await self._start_forwarders_for(name)
        self._link_via_tunnels(new_tunnels)

    def get(self, name: str) -> TunnelPlugin | None:
        return self.plugins.get(name)

    def evaluate_cedar(
        self,
        client: str,
        tunnel_name: str,
        host: str,
        port: int,
        *,
        port_forward: bool = False,
        status: str = "active",
        untrusted: bool = False,
    ) -> tuple[bool, str, list[str]]:
        """Проверить политику Cedar для подключения к туннелю.

        Возвращает `(proceed, decision, rules)`:
        - без Cedar или при allow → `(True, "allow", rules)`;
        - при запрете в `mode: enforce` → `(False, "deny", rules)`;
        - при запрете в `mode: monitor` → `(True, "would_deny", rules)`.
        """
        if self.cedar is None:
            return True, "allow", []
        tcfg = (self.cfg.get("tunnels") or {}).get(tunnel_name) or {}
        plugin = self.plugins.get(tunnel_name)
        tkind = plugin.kind if plugin is not None else str(tcfg.get("kind") or "custom")
        dc = str(tcfg.get("data_class") or "public")
        dest = f"{host}:{port}"
        res = self.cedar.decide_tunnel(
            client=client,
            tunnel=tunnel_name,
            tunnel_kind=tkind,
            dest=dest,
            data_class=dc,
            status=status,
            via=tcfg.get("via"),
            port_forward=port_forward,
            untrusted=untrusted,
        )
        if res.allow:
            return True, "allow", list(res.rules)
        if getattr(self.cedar, "mode", "monitor") == "enforce":
            return False, "deny", list(res.rules)
        return True, "would_deny", list(res.rules)

    def target_allowed(self, tunnel_name: str, host: str, port: int) -> str | None:
        """Вернуть совпавший шаблон из `tunnels.<name>.allow` или None."""
        tcfg = (self.cfg.get("tunnels") or {}).get(tunnel_name)
        if not tcfg:
            return None
        dports = set((self.cfg.get("egress") or {}).get("ports") or [443])
        return target_allowed(tcfg.get("allow") or [], host, port, dports)

    async def dial(self, tunnel_name: str, host: str, port: int, client: str = "-",
                   timeout: float = 15.0, *, check_cedar: bool = True,
                   port_forward: bool = False) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Установить соединение `(host, port)` через плагин туннеля с проверкой allow, Cedar и MFA."""
        plugin = self.plugins.get(tunnel_name)
        if plugin is None:
            raise TunnelError(f"туннель {tunnel_name} не найден")
        if self.target_allowed(tunnel_name, host, port) is None:
            raise TunnelError(f"адрес {host}:{port} не разрешён списком allow туннеля {tunnel_name}")

        if check_cedar and self.cedar is not None:
            proceed, cdec, crules = self.evaluate_cedar(client, tunnel_name, host, port, port_forward=port_forward)
            tcfg = (self.cfg.get("tunnels") or {}).get(tunnel_name) or {}
            if not proceed:
                self.audit.emit("tunnel", client=client, tunnel=tunnel_name, plugin=plugin.kind,
                                dest=f"{host}:{port}", data_class=tcfg.get("data_class"),
                                decision="deny", rule="cedar", rules=crules)
                raise CedarDeniedError(tunnel_name, f"{host}:{port}", rules=crules)
            if cdec == "would_deny":
                self.audit.emit("tunnel", client=client, tunnel=tunnel_name, plugin=plugin.kind,
                                dest=f"{host}:{port}", data_class=tcfg.get("data_class"),
                                decision="would_deny", rule="cedar", rules=crules)

        # если нужен MFA: для TOTP он сразу переавторизуется, для decision/webhook создаст запрос и вернёт MfaRequiredError
        if plugin.needs_mfa():
            res = await plugin.request_mfa(reason="dial")
            if res.get("status") != "authenticated":
                raise MfaRequiredError(
                    tunnel_name,
                    state=str(res.get("status") or plugin.mfa_state),
                    challenge_id=res.get("challenge_id"),
                )

        # проактивное обновление MFA до истечения TTL (не блокирует текущее соединение)
        if plugin.mfa is not None and plugin.mfa.needs_proactive_reauth():
            try:
                await plugin.request_mfa(reason="session_expiring")
            except Exception:  # noqa: BLE001
                pass

        streams = await plugin.dial(host, port, timeout=timeout)
        plugin.active_connections += 1
        plugin.total_connections += 1
        self.record_client_access(client, tunnel_name)
        return streams

    def release_connection(self, tunnel_name: str) -> None:
        plugin = self.plugins.get(tunnel_name)
        if plugin is not None and plugin.active_connections > 0:
            plugin.active_connections -= 1

    # повышение класса данных сессии ----------------------------------------------------------------------------------

    def _pick_higher_class(self, a: str | None, b: str | None) -> str | None:
        if not a:
            return b
        if not b:
            return a
        ra = self._class_rank.get(a)
        rb = self._class_rank.get(b)
        if ra is not None and rb is not None:
            return a if ra >= rb else b
        # если класс туннеля (например `internal`) не перечислен в classes – он строже `public`, но не понижает
        # более строгий известный класс; если оба неизвестны – оставляем b
        if ra is None and rb is not None:
            return a if rb == 0 else b
        if rb is None and ra is not None:
            return b if ra == 0 else a
        return b

    def record_client_access(self, client: str, tunnel_name: str) -> str | None:
        """Зафиксировать обращение клиента в туннель и повысить класс его сессии до `data_class` туннеля."""
        if not client or client == "-":
            return None
        tcfg = (self.cfg.get("tunnels") or {}).get(tunnel_name) or {}
        dc = tcfg.get("data_class")
        if not dc:
            return None
        rec = self._sessions.setdefault(client, {"data_class": None, "sources": set(), "updated_at": 0.0})
        rec["data_class"] = self._pick_higher_class(rec["data_class"], dc)
        rec["sources"].add(f"vpn:{tunnel_name}:{dc}")
        rec["updated_at"] = self._clock()
        return rec["data_class"]

    def client_session(self, client: str) -> dict[str, Any] | None:
        """Получить повышенный `data_class` и источники для клиента (учитывает `org/block#run` и `block`)."""
        if not client:
            return None
        candidates = [client]
        base = client.split("#", 1)[0]
        if base != client:
            candidates.append(base)
        if "/" in base:
            candidates.append(base.split("/", 1)[1])
        best_cls: str | None = None
        sources: set[str] = set()
        for key in candidates:
            rec = self._sessions.get(key)
            if rec:
                best_cls = self._pick_higher_class(best_cls, rec.get("data_class"))
                sources.update(rec.get("sources") or ())
        if not best_cls:
            return None
        return {"data_class": best_cls, "sources": sorted(sources)}

    def elevate_headers(self, client: str, existing_class: str | None,
                        existing_sources: str | None) -> tuple[str | None, str | None]:
        """Повысить `X-Netgw-Data-Class` и дополнить `X-Netgw-Data-Sources` для запроса к модели."""
        sess = self.client_session(client)
        if not sess:
            return existing_class, existing_sources
        new_cls = self._pick_higher_class(existing_class, sess["data_class"])
        parts = [p.strip() for p in (existing_sources or "").split(",") if p.strip()]
        for s in sess["sources"]:
            if s not in parts:
                parts.append(s)
        return new_cls, ",".join(parts) if parts else existing_sources

    # TCP-проброс портов `tunnels.<name>.ports` -----------------------------------------------------------------------

    async def _start_forwarders_for(self, tunnel_name: str) -> None:
        tcfg = (self.cfg.get("tunnels") or {}).get(tunnel_name) or {}
        for lport, pspec in (tcfg.get("ports") or {}).items():
            key = (tunnel_name, int(lport))
            if key in self._forwarders:
                continue
            target_host, target_port = split_target(pspec["target"])
            assert target_port is not None
            bind = str(pspec.get("bind") or "0.0.0.0")

            async def _on_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                               _tname: str = tunnel_name, _lport: int = int(lport),
                               _thost: str = target_host, _tport: int = target_port) -> None:
                await self._handle_port_conn(_tname, _lport, _thost, _tport, reader, writer)

            srv = await asyncio.start_server(_on_conn, bind, int(lport))
            actual_port = int(srv.sockets[0].getsockname()[1])
            self._forwarders[key] = srv
            self.bound_ports[key] = actual_port
            self.audit.emit("tunnel_port", phase="listen", tunnel=tunnel_name, listen_port=actual_port,
                            dest=f"{target_host}:{target_port}", decision="allow", rule="port-forward")

    async def _stop_forwarders_for(self, tunnel_name: str) -> None:
        for key in [k for k in self._forwarders if k[0] == tunnel_name]:
            srv = self._forwarders.pop(key)
            self.bound_ports.pop(key, None)
            srv.close()
            try:
                await srv.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    async def _handle_port_conn(self, tunnel_name: str, listen_port: int, target_host: str, target_port: int,
                                reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("?",))[0]
        dest = f"{target_host}:{target_port}"
        tcfg = (self.cfg.get("tunnels") or {}).get(tunnel_name) or {}
        pspec = (tcfg.get("ports") or {}).get(listen_port) or {}
        port_client = str(pspec.get("client") or f"port:{listen_port}")
        dc = tcfg.get("data_class")
        plugin = self.plugins.get(tunnel_name)
        t0 = time.time()
        up_w: asyncio.StreamWriter | None = None
        connected = False

        # проверка политики Cedar на каждом локальном TCP-пробросе
        port_decision = "allow"
        port_rule = f"port:{listen_port}"
        cedar_extra: dict[str, Any] = {}
        if self.cedar is not None:
            proceed, cdec, crules = self.evaluate_cedar(
                port_client, tunnel_name, target_host, target_port, port_forward=True
            )
            if not proceed:
                self.audit.emit("tunnel_port", client=port_client, tunnel=tunnel_name,
                                plugin=plugin.kind if plugin else None,
                                mfa_state=plugin.mfa_state if plugin else "none",
                                peer=peer, listen_port=listen_port, dest=dest, data_class=dc,
                                decision="deny", rule="cedar", rules=crules)
                writer.close()
                return
            if cdec == "would_deny":
                port_decision = "would_deny"
                port_rule = "cedar"
                cedar_extra["rules"] = crules

        try:
            up_r, up_w = await self.dial(
                tunnel_name, target_host, target_port, client=port_client, check_cedar=False, port_forward=True
            )
            connected = True
        except MfaRequiredError as e:
            self.audit.emit("tunnel_port", client=port_client, tunnel=tunnel_name,
                            plugin=plugin.kind if plugin else None,
                            mfa_state=e.state, peer=peer, listen_port=listen_port, dest=dest, data_class=dc,
                            decision="deny", rule="mfa-required")
            writer.close()
            return
        except (TunnelError, OSError, asyncio.TimeoutError) as e:
            self.audit.emit("tunnel_port", client=port_client, tunnel=tunnel_name,
                            plugin=plugin.kind if plugin else None,
                            mfa_state=plugin.mfa_state if plugin else "none", peer=peer, listen_port=listen_port,
                            dest=dest, data_class=dc, decision="error", rule="connect", error=str(e)[:200])
            writer.close()
            return

        self.audit.emit("tunnel_port", phase="open", client=port_client, tunnel=tunnel_name,
                        plugin=plugin.kind if plugin else None,
                        mfa_state=plugin.mfa_state if plugin else "none", peer=peer, listen_port=listen_port,
                        dest=dest, data_class=dc, decision=port_decision, rule=port_rule, **cedar_extra)
        default_idle = float(((self.cfg.get("egress") or {}).get("limits") or {}).get("idle_timeout_s", 300))
        idle = float(pspec["idle_timeout_s"]) if pspec.get("idle_timeout_s") is not None else default_idle
        for w in (writer, up_w):
            try:
                sock = w.get_extra_info("socket") if w is not None else None
                if sock is not None:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
        counts = {"up": 0, "down": 0}

        async def pump(src: asyncio.StreamReader, dst: asyncio.StreamWriter, key: str) -> None:
            try:
                while True:
                    chunk = await (asyncio.wait_for(src.read(65536), idle) if idle > 0 else src.read(65536))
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

        try:
            await asyncio.gather(pump(reader, up_w, "up"), pump(up_r, writer, "down"))
        finally:
            if connected:
                self.release_connection(tunnel_name)
            for w in (up_w, writer):
                try:
                    if w:
                        w.close()
                except Exception:  # noqa: BLE001
                    pass
            self.audit.emit("tunnel_port", phase="close", client=port_client, tunnel=tunnel_name,
                            plugin=plugin.kind if plugin else None,
                            mfa_state=plugin.mfa_state if plugin else "none", peer=peer, listen_port=listen_port,
                            dest=dest, data_class=dc, decision=port_decision, rule=port_rule,
                            bytes_up=counts["up"], bytes_down=counts["down"], ms=int((time.time() - t0) * 1000),
                            **cedar_extra)

    # фоновый контроль MFA и здоровья ---------------------------------------------------------------------------------

    async def check_once(self) -> None:
        """Один проход проверки здоровья, опроса MFA и проактивной переавторизации (удобно вызывать и в тестах)."""
        for name, plugin in list(self.plugins.items()):
            mfa = plugin.mfa
            if mfa is not None:
                # 1) опрос poll_url, если ожидаем ответ
                if mfa.pending is not None and mfa.cfg.get("poll_url"):
                    try:
                        res = await mfa.poll_once(name)
                        if res and res.get("status") == "authenticated":
                            await plugin.on_mfa_authenticated(mfa.pop_secret_credential())
                    except Exception as e:  # noqa: BLE001
                        self.audit.emit("tunnel_mfa", tunnel=name, decision="error", rule="poll", error=str(e)[:200])
                # 2) истекла сессия → перевести в needs_mfa и запросить новую
                if mfa.needs_auth():
                    if plugin.state == TunnelState.CONNECTED:
                        plugin.state = TunnelState.NEEDS_MFA
                    if mfa.pending is None:
                        try:
                            await plugin.request_mfa(reason="session_expired")
                        except Exception as e:  # noqa: BLE001
                            self.audit.emit("tunnel_mfa", tunnel=name, decision="error", rule="reauth",
                                            error=str(e)[:200])
                # 3) проактивное продление до истечения TTL
                elif mfa.needs_proactive_reauth():
                    try:
                        await plugin.request_mfa(reason="session_expiring")
                    except Exception as e:  # noqa: BLE001
                        self.audit.emit("tunnel_mfa", tunnel=name, decision="error", rule="proactive-reauth",
                                        error=str(e)[:200])
            if plugin.state == TunnelState.CONNECTED:
                try:
                    ok = await plugin.health()
                except Exception:  # noqa: BLE001
                    ok = False
                if ok:
                    self._retry_backoff.pop(name, None)
                    self._next_retry_at.pop(name, None)
            if plugin.state in (TunnelState.DEGRADED, TunnelState.ERROR):
                if mfa is not None and mfa.needs_auth():
                    continue
                now = self._clock()
                if now < self._next_retry_at.get(name, 0.0):
                    continue
                if plugin.via_tunnel is not None and plugin.via_tunnel.state != TunnelState.CONNECTED:
                    continue
                backoff = self._retry_backoff.get(name, 5.0)
                try:
                    await plugin.stop()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    await plugin.start()
                    if plugin.state == TunnelState.CONNECTED:
                        self._retry_backoff.pop(name, None)
                        self._next_retry_at.pop(name, None)
                    else:
                        self._next_retry_at[name] = now + backoff
                        self._retry_backoff[name] = min(backoff * 2.0, 60.0)
                except Exception as e:  # noqa: BLE001
                    plugin.state = TunnelState.ERROR
                    plugin.last_error = str(e)[:2000]
                    self._next_retry_at[name] = now + backoff
                    self._retry_backoff[name] = min(backoff * 2.0, 60.0)

    async def _supervise(self) -> None:
        while True:
            await asyncio.sleep(5)
            try:
                await self.check_once()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                pass

    # API состояния и управления --------------------------------------------------------------------------------------

    async def submit_mfa(self, tunnel_name: str, payload: str | dict[str, Any]) -> dict[str, Any]:
        plugin = self.plugins.get(tunnel_name)
        if plugin is None:
            raise KeyError(tunnel_name)
        res = await plugin.submit_mfa(payload)
        return {"ok": res.get("status") == "authenticated", "tunnel": tunnel_name, "mfa": res, "status": plugin.status()}

    async def request_mfa(self, tunnel_name: str, reason: str = "manual") -> dict[str, Any]:
        plugin = self.plugins.get(tunnel_name)
        if plugin is None:
            raise KeyError(tunnel_name)
        res = await plugin.request_mfa(reason=reason)
        return {"ok": True, "tunnel": tunnel_name, "mfa": res, "status": plugin.status()}

    def status_all(self) -> dict[str, Any]:
        tunnels = {}
        for name, plugin in self.plugins.items():
            st = plugin.status()
            ports = {str(lp): {"bound": self.bound_ports.get((name, lp), lp), "target": pspec["target"]}
                     for lp, pspec in ((self.cfg.get("tunnels") or {}).get(name, {}).get("ports") or {}).items()}
            if ports:
                st["ports"] = ports
            tunnels[name] = st
        sessions = {
            c: {"data_class": r["data_class"], "sources": sorted(r["sources"])}
            for c, r in self._sessions.items()
        }
        return {"tunnels": tunnels, "plugins": list_plugins(), "sessions": sessions}

    def policy_summary(self) -> dict[str, Any]:
        """Безопасная сводка секции `tunnels` для GET /v1/policy (без секретов и имён переменных)."""
        out: dict[str, Any] = {}
        for name, tcfg in (self.cfg.get("tunnels") or {}).items():
            entry: dict[str, Any] = {
                "kind": tcfg.get("kind"),
                "mode": tcfg.get("mode"),
                "allow": tcfg.get("allow", []),
                "data_class": tcfg.get("data_class"),
                "ports": {str(lp): ps["target"] for lp, ps in (tcfg.get("ports") or {}).items()},
                "mfa": {"kind": tcfg["mfa"]["kind"], "mode": tcfg["mfa"]["mode"],
                        "session_ttl": int(tcfg["mfa"]["session_ttl"])} if tcfg.get("mfa") else None,
            }
            if tcfg.get("dns"):
                entry["dns"] = list(tcfg["dns"])
            if tcfg.get("via"):
                entry["via"] = tcfg["via"]
            out[name] = entry
        return out

    def metrics(self) -> str:
        """Метрики Prometheus по туннелям."""
        if not self.plugins:
            return ""
        lines = [
            "# TYPE netgw_tunnel_up gauge",
            "# TYPE netgw_tunnel_connections_active gauge",
            "# TYPE netgw_tunnel_connections_total counter",
        ]
        for name, plugin in sorted(self.plugins.items()):
            up = 1 if plugin.state == TunnelState.CONNECTED else 0
            lines.append(f'netgw_tunnel_up{{tunnel="{name}",kind="{plugin.kind}",state="{plugin.state.value}"}} {up}')
            lines.append(f'netgw_tunnel_connections_active{{tunnel="{name}"}} {plugin.active_connections}')
            lines.append(f'netgw_tunnel_connections_total{{tunnel="{name}"}} {plugin.total_connections}')
        return "\n".join(lines) + "\n"


__all__ = [
    "CedarDeniedError",
    "MfaHandler",
    "MfaRequiredError",
    "PushMfaProvider",
    "TunnelError",
    "TunnelManager",
    "TunnelPlugin",
    "TunnelState",
    "check_mfa_config",
    "check_tunnels",
    "get_plugin_class",
    "is_vpn_ref",
    "list_plugins",
    "load_plugin",
    "load_plugins_dir",
    "match_tunnel_target",
    "parse_tunnel_target",
    "parse_vpn_ref",
    "pattern_is_subset",
    "register_plugin",
    "split_target",
    "target_allowed",
]
