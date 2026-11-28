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
    return check(raw or {})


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
    cl = dict(e.get("clients") or {})
    cl.setdefault("auth", "token")
    if cl["auth"] not in ("token", "none"):
        raise ConfigError("egress.clients.auth – token (у каждого клиента свой токен) или none")
    blocks = {}
    for name, b in (cl.get("blocks") or {}).items():
        if not NAME.match(str(name)):
            raise ConfigError(f"egress.clients.blocks: {name} – имя латиницей")
        b = dict(b or {})
        b["allow"] = [host_pattern(h, f"egress.clients.blocks.{name}.allow") for h in b.get("allow") or []]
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
        key = u.setdefault("key", "client")
        if key != "client" and not str(key).startswith("env:"):
            raise ConfigError(f"llm.upstreams.{u['name']}.key – client (ключ приходит с запросом от облака) или "
                              "env:<ПЕРЕМЕННАЯ> – ключ компании из окружения")
        ups.append(u)
    llm["upstreams"] = ups
    llm.setdefault("max_request_mb", 32)
    c["llm"] = llm
    c.setdefault("audit", {})
    return c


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
