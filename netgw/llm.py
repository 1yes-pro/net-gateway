"""Конфигурация LiteLLM из gateway.yaml – с настройками безопасности по умолчанию:

- без базы: ключ один (LITELLM_MASTER_KEY), им ходит только облако или ваш внутренний клиент; агенты к LiteLLM напрямую
  не ходят (NetworkPolicy пускает к порту только облако);
- содержимое сообщений не журналируется (turn_off_message_logging), сведения о ключах скрыты, журнал – JSON;
- LiteLLM слушает только 127.0.0.1: снаружи пода к нему ведёт вход шлюза (8080) – только пути запросов к моделям, без
  админки, UI, /routes и управления ключами; кроме того выключены DISABLE_ADMIN_UI, NO_DOCS, NO_OPENAPI;
- DLP шлюза – guardrail pre_call, включён всегда (default_on);
- к провайдерам LiteLLM ходит через прокси выхода того же пода (клиент llm – только адреса провайдеров).
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .config import client_secret, client_token

SAFE_ENV = {
    "LITELLM_MODE": "PRODUCTION", "NO_DOCS": "True", "NO_OPENAPI": "True", "DISABLE_ADMIN_UI": "True",
    "LITELLM_LOG": "ERROR", "JSON_LOGS": "True", "LITELLM_DONT_SHOW_FEEDBACK_BOX": "True",
    "DISABLE_AIOHTTP_TRANSPORT": "True",   # httpx: идёт через HTTPS_PROXY пода
    "LITELLM_TELEMETRY": "False", "TELEMETRY": "False",
    "LITELLM_LOCAL_MODEL_COST_MAP": "True",   # не тянуть карту цен с GitHub при старте
}


def render(cfg: dict[str, Any]) -> dict[str, Any]:
    models = []
    for i, u in enumerate(cfg["llm"]["upstreams"]):
        key = "os.environ/NETGW_UPSTREAM_PLACEHOLDER" if u["key"] == "client" else f"os.environ/{u['key'][4:]}"
        names = [(f"{u['name']}/*", "*")] + [(n, n) for n in u["models"] if n != "*" or i == 0]
        for name, target_name in names:   # <провайдер>/<модель> – для маршрута по классам; у первого – и без префикса
            target = f"{u['provider']}/{u['model']}" if u.get("model") else f"{u['provider']}/{target_name}"
            params: dict[str, Any] = {"model": target, "api_base": u["api_base"], "api_key": key}
            if u["key"] == "client":
                params["configurable_clientside_auth_params"] = ["api_key"]
            models.append({"model_name": name, "litellm_params": params,
                           "model_info": {"netgw_upstream": u["name"], "netgw_location": u["location"]}})
    return {
        "model_list": models,
        "litellm_settings": {"turn_off_message_logging": True, "redact_user_api_key_info": True, "json_logs": True,
                             "request_timeout": int(cfg["llm"].get("timeout_s", 900)), "drop_params": False,
                             "num_retries": 0},
        "guardrails": [{"guardrail_name": "netgw-dlp",
                        "litellm_params": {"guardrail": "netgw.guardrail.NetGwGuardrail", "mode": "pre_call",
                                           "default_on": True}}],
        "general_settings": {"master_key": "os.environ/LITELLM_MASTER_KEY",
                             "max_request_size_mb": int(cfg["llm"]["max_request_mb"]),
                             "disable_spend_logs": True, "disable_error_logs": True,
                             "disable_master_key_return": True},
    }


def env(listen_proxy: str = "127.0.0.1:3128") -> dict[str, str]:
    out = dict(SAFE_ENV)
    sec = client_secret()
    if sec:
        out["HTTPS_PROXY"] = out["HTTP_PROXY"] = f"http://llm:{client_token(sec, 'llm')}@{listen_proxy}"
        out["NO_PROXY"] = "localhost,127.0.0.1"
    out.setdefault("NETGW_UPSTREAM_PLACEHOLDER", "netgw-client-key")
    return out


def write(cfg: dict[str, Any], dest: Path) -> Path:
    import json
    dest.mkdir(parents=True, exist_ok=True)
    p = dest / "litellm.json"
    p.write_text(json.dumps(render(cfg), ensure_ascii=False, indent=1))
    return p


def exec_litellm(cfg: dict[str, Any], port: int, workdir: Path) -> None:
    p = write(cfg, workdir)
    os.environ.update({k: v for k, v in env().items() if k not in os.environ or k.endswith("_PROXY")})
    if not os.environ.get("LITELLM_MASTER_KEY", "").startswith("sk-"):
        raise SystemExit("LITELLM_MASTER_KEY – ключ шлюза, начинается с sk- (Secret)")
    os.execvp("litellm", ["litellm", "--config", str(p), "--host", "127.0.0.1", "--port", str(port),
                          "--num_workers", os.environ.get("NETGW_LLM_WORKERS", "1")])
