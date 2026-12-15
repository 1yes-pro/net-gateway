"""Конфигурация шлюза: один файл gateway.yaml (или JSON – облако пишет его само) и секреты из окружения.

Секреты в файле не хранятся: только имена переменных окружения (*_env), значения – в Secret Kubernetes или .env.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any

MODES = ("monitor", "enforce")
HOST = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$|^\*$")
NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")


class ConfigError(ValueError):
    pass


def load(path: str | os.PathLike[str]) -> dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        raw = json.loads(text)
    except ValueError:
        import yaml   # есть в образе LiteLLM; для JSON-конфигурации не нужен
        raw = yaml.safe_load(text)
    raw = raw or {}
    base_dir = Path(path).resolve().parent
    ced = raw.get("cedar") if isinstance(raw, dict) else None
    if isinstance(ced, dict) and ced.get("file") and not Path(str(ced["file"])).is_absolute():
        raw["cedar"] = {**ced, "file": str(base_dir / str(ced["file"]))}
    if isinstance(raw, dict) and raw.get("tunnel_plugins_dir"):
        pdir = Path(str(raw["tunnel_plugins_dir"]))
        if not pdir.is_absolute():
            raw["tunnel_plugins_dir"] = str(base_dir / pdir)
    if isinstance(raw, dict) and isinstance(raw.get("tunnels"), dict):
        tuns = {}
        for k, v in raw["tunnels"].items():
            if isinstance(v, dict) and v.get("plugins_dir") and not Path(str(v["plugins_dir"])).is_absolute():
                v = {**v, "plugins_dir": str(base_dir / str(v["plugins_dir"]))}
            tuns[k] = v
        raw["tunnels"] = tuns
    return check(raw)


def host_pattern(x: Any, where: str) -> str:
    s = str(x).strip().lower()
    port = ""
    if ":" in s and not s.startswith("["):
        s, port = s.rsplit(":", 1)
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise ConfigError(f"{where}: {x} – порт числом")
    try:
        ipaddress.ip_address(s)
        return s + (f":{port}" if port else "")
    except ValueError:
        pass
    if not HOST.match(s):
        raise ConfigError(f"{where}: {x} – имя хоста (api.example.com), *.example.com или IP")
    return s.rstrip(".") + (f":{port}" if port else "")


def check(c: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(c, dict):
        raise ConfigError("конфигурация – объект")
    mode = c.get("mode", "monitor")
    if mode not in MODES:
        raise ConfigError("mode – monitor (только записывать) или enforce (запрещать)")
    e = dict(c.get("egress") or {})
    e.setdefault("mode", mode)
    if e["mode"] not in MODES:
        raise ConfigError("egress.mode – monitor или enforce")
    e["allow"] = [host_pattern(h, "egress.allow") for h in e.get("allow") or []]
    e["deny"] = [host_pattern(h, "egress.deny") for h in e.get("deny") or []]
    e["ports"] = [int(p) for p in e.get("ports") or [443]]
    e.setdefault("allow_plain_http", False)
    e.setdefault("allow_non_tls", False)
    nets = []
    for n in e.get("internal_allow") or []:
        try:
            nets.append(str(ipaddress.ip_network(str(n), strict=False)))
        except ValueError:
            raise ConfigError(f"egress.internal_allow: {n} – сеть CIDR") from None
    e["internal_allow"] = nets
    from .tunnels import check_tunnels, is_vpn_ref, parse_vpn_ref, pattern_is_subset
    c["tunnels"] = check_tunnels(c.get("tunnels"), e["ports"], global_plugins_dir=c.get("tunnel_plugins_dir"))
    cl = dict(e.get("clients") or {})
    cl.setdefault("auth", "token")
    if cl["auth"] not in ("token", "none"):
        raise ConfigError("egress.clients.auth – token (у каждого клиента свой токен) или none")
    blocks = {}
    dports = set(e["ports"])
    for name, b in (cl.get("blocks") or {}).items():
        if not NAME.match(str(name)):
            raise ConfigError(f"egress.clients.blocks: {name} – имя латиницей")
        b = dict(b or {})
        raw_entries = list(b.get("allow") or []) + list(b.get("network") or [])
        plain_allow: list[str] = []
        vpn_allow: list[dict[str, str]] = []
        for entry in raw_entries:
            where = f"egress.clients.blocks.{name}.network" if entry in (b.get("network") or []) else f"egress.clients.blocks.{name}.allow"
            if is_vpn_ref(entry):
                tname, target = parse_vpn_ref(entry, where)
                if tname not in c["tunnels"]:
                    raise ConfigError(f"{where}: туннель '{tname}' не описан в секции tunnels")
                if not pattern_is_subset(target, c["tunnels"][tname]["allow"], dports):
                    raise ConfigError(
                        f"{where}: {entry} выходит за пределы tunnels.{tname}.allow – блок может только сужать список туннеля"
                    )
                vpn_allow.append({"tunnel": tname, "target": target})
            else:
                plain_allow.append(host_pattern(entry, where))
        b["allow"] = plain_allow
        b["vpn"] = vpn_allow
        blocks[str(name)] = b
    cl["blocks"] = blocks
    e["clients"] = cl
    lim = dict(e.get("limits") or {})
    lim.setdefault("upload_mb_per_hour", 100)
    lim.setdefault("connections_per_client", 64)
    lim.setdefault("idle_timeout_s", 300)
    lim.setdefault("max_body_mb", 10)
    e["limits"] = lim
    c["egress"] = e

    d = dict(c.get("dlp") or {})
    d.setdefault("mode", mode)
    if d["mode"] not in MODES:
        raise ConfigError("dlp.mode – monitor или enforce")
    c["dlp"] = d
    from .dlp import Scanner
    Scanner(d)   # проверить правила сразу, а не на первом запросе

    c["classes"] = check_classes(c.get("classes"))
    llm = dict(c.get("llm") or {})
    ups = []
    for u in llm.get("upstreams") or [{"name": "oneyes", "api_base": "https://llm.1yes.pro", "provider": "anthropic",
                                       "key": "client"}]:
        u = dict(u)
        if not NAME.match(str(u.get("name", ""))):
            raise ConfigError("llm.upstreams[].name – имя латиницей")
        if not str(u.get("api_base", "")).startswith("https://"):
            raise ConfigError(f"llm.upstreams.{u['name']}.api_base – адрес https")
        u.setdefault("provider", "anthropic")
        u.setdefault("models", ["*"])
        u.setdefault("location", "cloud")
        if u["location"] not in LOCATIONS:
            raise ConfigError(f"llm.upstreams.{u['name']}.location – cloud (облако провайдера), contour (сервер "
                              "компании) или device (компьютер сотрудника)")
        if u.get("model") is not None and not str(u["model"]).strip():
            raise ConfigError(f"llm.upstreams.{u['name']}.model – имя модели у провайдера (или не задавать)")
        key = u.setdefault("key", "client")
        if key != "client" and not str(key).startswith("env:"):
            raise ConfigError(f"llm.upstreams.{u['name']}.key – client (ключ приходит с запросом от облака) или "
                              "env:<ПЕРЕМЕННАЯ> – ключ компании из окружения")
        ups.append(u)
    llm["upstreams"] = ups
    llm.setdefault("max_request_mb", 32)
    c["llm"] = llm
    c["routing"] = check_routing(c.get("routing"), c["classes"], [u["name"] for u in ups], mode)
    from .cedar import CedarError, check_cedar   # движок Cedar – только если секция задана
    try:
        c["cedar"] = check_cedar(c.get("cedar"), c["routing"]["mode"])
    except CedarError as e:
        raise ConfigError(str(e)) from None
    c.setdefault("audit", {})
    return c


LOCATIONS = ("cloud", "contour", "device")
DEFAULT_CLASSES = [{"id": "public", "title": "Обычные"}, {"id": "commercial", "title": "Коммерческие"},
                   {"id": "personal", "title": "Персональные"}, {"id": "salary", "title": "Зарплата"}]


def check_classes(raw: Any) -> list[dict[str, str]]:
    """Классы данных по возрастанию строгости (agentic-enterprise, глава 10). Нет – четыре по умолчанию."""
    if not raw:
        return [dict(x) for x in DEFAULT_CLASSES]
    if not isinstance(raw, list) or len(raw) > 12:
        raise ConfigError("classes – список классов по возрастанию строгости (до 12): {id, title}")
    out, seen = [], set()
    for x in raw:
        x = {"id": x} if isinstance(x, str) else dict(x)
        cid = str(x.get("id", ""))
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,30}", cid) or cid in seen:
            raise ConfigError(f"classes: {cid or '(пусто)'} – id латиницей, без повторов")
        seen.add(cid)
        out.append({"id": cid, "title": str(x.get("title") or cid)[:60]})
    return out


def check_routing(raw: Any, classes: list[dict[str, str]], upstreams: list[str], mode: str) -> dict[str, Any]:
    """Маршрут по классу: какие провайдеры моделей видят данные какого класса.

        mode: monitor | enforce          по умолчанию – общий mode
        default_class: public            класс запроса, если ни сессия, ни агент, ни фильтр не сказали другого
        routes: {класс: [провайдер, …]}  по порядку предпочтения; класса нет в routes – любой провайдер
        raise: {правило|категория: класс} находки фильтра повышают класс запроса
        dictionary: {класс: [слово, …]}   словарь компании: слово в запросе повышает класс
    """
    r = dict(raw or {})
    ids = [x["id"] for x in classes]
    r.setdefault("mode", mode)
    if r["mode"] not in MODES:
        raise ConfigError("routing.mode – monitor или enforce")
    r.setdefault("default_class", ids[0])
    if r["default_class"] not in ids:
        raise ConfigError(f"routing.default_class – один из классов: {', '.join(ids)}")
    routes = {}
    for cls, ups in (r.get("routes") or {}).items():
        if cls not in ids:
            raise ConfigError(f"routing.routes: класса {cls} нет в classes")
        ups = [ups] if isinstance(ups, str) else list(ups or [])
        bad = [u for u in ups if u not in upstreams]
        if bad:
            raise ConfigError(f"routing.routes.{cls}: нет провайдера {', '.join(bad)} в llm.upstreams")
        routes[cls] = ups
    r["routes"] = routes
    rz = {}
    for k, cls in (r.get("raise") or {}).items():
        if cls not in ids:
            raise ConfigError(f"routing.raise.{k}: класса {cls} нет в classes")
        rz[str(k)] = cls
    r["raise"] = rz
    dic = {}
    for cls, words in (r.get("dictionary") or {}).items():
        if cls not in ids:
            raise ConfigError(f"routing.dictionary: класса {cls} нет в classes")
        words = [str(w).strip() for w in (words or []) if str(w).strip()]
        if len(words) > 500:
            raise ConfigError(f"routing.dictionary.{cls}: до 500 слов")
        dic[cls] = words
    r["dictionary"] = dic
    return r


def upstream_hosts(c: dict[str, Any]) -> list[str]:
    from urllib.parse import urlsplit
    return sorted({urlsplit(u["api_base"]).hostname or "" for u in c["llm"]["upstreams"]} - {""})


# токены клиентов прокси: HMAC от общего секрета – шлюзу не нужен список токенов -------------------------------------

def client_token(secret: str, client: str) -> str:
    return hmac.new(secret.encode(), f"netgw-client:{client}".encode(), hashlib.sha256).hexdigest()[:40]


def client_secret() -> str:
    return os.environ.get("NETGW_CLIENT_SECRET", "")


def salt() -> bytes:
    return (os.environ.get("NETGW_SALT") or client_secret() or "netgw").encode()
