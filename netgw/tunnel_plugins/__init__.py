"""Реестр и загрузчик плагинов туннелей сетевого шлюза.

Поддерживает:
- встроенные плагины: `wireguard`, `openvpn`, `relay`, `fortinet`, `checkpoint`, `ssh`;
- регистрацию в рантайме: `register_plugin(kind, cls)`;
- динамическую загрузку по спецификации `plugin: "pkg.mod:Class"` или `"path/to/adapter.py:Class"`;
- загрузку каталога сторонних плагинов `load_plugins_dir(directory)` (или `tunnel_plugins_dir` в gateway.yaml /
  `NETGW_TUNNEL_PLUGINS_DIR` в окружении).
"""
from __future__ import annotations

import importlib
import importlib.util
import inspect
import os
import sys
from pathlib import Path
from typing import Any

from .base import (
    CedarDeniedError,
    MfaRequiredError,
    TunnelError,
    TunnelPlugin,
    TunnelState,
    dial_socks5,
    parse_dns_server,
    resolve_via_dns,
    streams_from_socket,
)
from .checkpoint import CheckPointPlugin
from .fortinet import FortinetPlugin
from .mfa import MfaHandler, PushMfaProvider, create_mfa_handler, generate_totp, parse_duration, verify_totp
from .openvpn import OpenVPNPlugin
from .relay import RelayAgent, RelayPlugin
from .ssh import SshPlugin
from .wireguard import WireGuardPlugin

_REGISTRY: dict[str, type[TunnelPlugin]] = {}
_LOADED_DIRS: set[str] = set()


def register_plugin(kind: str, cls: type[TunnelPlugin]) -> None:
    """Зарегистрировать класс плагина туннеля под именем `kind`."""
    key = str(kind).strip().lower()
    if not key:
        raise ValueError("имя плагина (kind) не может быть пустым")
    if not (inspect.isclass(cls) and issubclass(cls, TunnelPlugin)):
        raise TypeError(f"плагин {cls!r} должен наследоваться от TunnelPlugin")
    _REGISTRY[key] = cls


def unregister_plugin(kind: str) -> None:
    _REGISTRY.pop(str(kind).strip().lower(), None)


def list_plugins() -> list[str]:
    return sorted(_REGISTRY)


def load_plugins_dir(directory: str | os.PathLike[str]) -> list[str]:
    """Импортировать все `*.py`-файлы из каталога сторонних плагинов и зарегистрировать найденные `TunnelPlugin`."""
    p = Path(directory).resolve()
    if not p.is_dir():
        raise TunnelError(f"каталог плагинов туннелей не найден: {p}")
    key = str(p)
    loaded: list[str] = []
    for py in sorted(p.glob("*.py")):
        if py.name.startswith("_"):
            continue
        mod_name = f"netgw_ext_tunnel_{py.stem}_{abs(hash(str(py))) % 1000000}"
        spec = importlib.util.spec_from_file_location(mod_name, py)
        if spec is None or spec.loader is None:
            continue
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        # если модуль сам не вызвал register_plugin, регистрируем классы TunnelPlugin с заданным kind
        for _, obj in inspect.getmembers(mod, inspect.isclass):
            if obj is not TunnelPlugin and issubclass(obj, TunnelPlugin) and obj.__module__ == mod_name:
                k = str(getattr(obj, "kind", "")).strip().lower()
                if k and k != "custom":
                    register_plugin(k, obj)
                    loaded.append(k)
    _LOADED_DIRS.add(key)
    return sorted(set(loaded))


def load_plugin(spec: str, base_dir: str | os.PathLike[str] | None = None) -> type[TunnelPlugin]:
    """Загрузить класс плагина из спецификации `"pkg.mod:Class"` или `"/path/adapter.py:Class"`."""
    if ":" not in spec:
        raise TunnelError(f"plugin '{spec}' – ожидается формат 'pkg.mod:Class' или 'file.py:Class'")
    mod_part, cls_name = spec.rsplit(":", 1)
    mod_part, cls_name = mod_part.strip(), cls_name.strip()
    if not mod_part or not cls_name:
        raise TunnelError(f"plugin '{spec}' – укажите модуль и имя класса через ':'")
    if mod_part.endswith(".py") or "/" in mod_part or os.sep in mod_part:
        p = Path(mod_part)
        if not p.is_absolute() and base_dir is not None:
            p = Path(base_dir) / p
        p = p.resolve()
        if not p.is_file():
            raise TunnelError(f"файл плагина не найден: {p}")
        mod_name = f"netgw_plugin_{p.stem}_{abs(hash(str(p))) % 1000000}"
        file_spec = importlib.util.spec_from_file_location(mod_name, p)
        if file_spec is None or file_spec.loader is None:
            raise TunnelError(f"не удалось загрузить модуль плагина: {p}")
        mod = importlib.util.module_from_spec(file_spec)
        sys.modules[mod_name] = mod
        file_spec.loader.exec_module(mod)
    else:
        try:
            mod = importlib.import_module(mod_part)
        except ImportError as e:
            raise TunnelError(f"не удалось импортировать плагин '{spec}': {e}") from None
    cls = getattr(mod, cls_name, None)
    if not (inspect.isclass(cls) and issubclass(cls, TunnelPlugin)):
        raise TunnelError(f"'{spec}': {cls_name} должен наследоваться от TunnelPlugin")
    return cls


def get_plugin_class(kind: str | None = None, plugin: str | None = None,
                     plugins_dir: str | os.PathLike[str] | None = None) -> type[TunnelPlugin]:
    """Получить класс плагина по `plugin` (`pkg.mod:Class`) или `kind` (с подгрузкой `plugins_dir`)."""
    env_dir = os.environ.get("NETGW_TUNNEL_PLUGINS_DIR", "").strip()
    if env_dir and env_dir not in _LOADED_DIRS and Path(env_dir).is_dir():
        load_plugins_dir(env_dir)
    if plugins_dir:
        load_plugins_dir(plugins_dir)
    if plugin:
        return load_plugin(plugin, base_dir=plugins_dir)
    key = str(kind or "").strip().lower()
    if key in _REGISTRY:
        return _REGISTRY[key]
    raise TunnelError(f"неизвестный тип туннеля '{kind}'; доступны: {', '.join(list_plugins())} "
                      "или укажите plugin: 'pkg.mod:Class'")


# Регистрация встроенных плагинов
register_plugin("wireguard", WireGuardPlugin)
register_plugin("openvpn", OpenVPNPlugin)
register_plugin("relay", RelayPlugin)
register_plugin("fortinet", FortinetPlugin)
register_plugin("checkpoint", CheckPointPlugin)
register_plugin("ssh", SshPlugin)

__all__ = [
    "CedarDeniedError",
    "CheckPointPlugin",
    "FortinetPlugin",
    "MfaHandler",
    "MfaRequiredError",
    "OpenVPNPlugin",
    "PushMfaProvider",
    "RelayAgent",
    "RelayPlugin",
    "SshPlugin",
    "TunnelError",
    "TunnelPlugin",
    "TunnelState",
    "WireGuardPlugin",
    "create_mfa_handler",
    "dial_socks5",
    "generate_totp",
    "get_plugin_class",
    "list_plugins",
    "load_plugin",
    "load_plugins_dir",
    "parse_dns_server",
    "parse_duration",
    "register_plugin",
    "resolve_via_dns",
    "streams_from_socket",
    "unregister_plugin",
    "verify_totp",
]
