"""Guardrail LiteLLM без LiteLLM: скрытие, запрет, monitor, ключ провайдера от облака, снятие опасных параметров,
повторы в журнале; и конфигурация LiteLLM, которую собирает шлюз."""
from __future__ import annotations

import asyncio
import io
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def make(mode: str, upstream_key: str = "client"):
    d = tempfile.mkdtemp()
    p = Path(d) / "gateway.json"
    ups = [{"name": "oneyes", "api_base": "https://llm.1yes.pro", "key": upstream_key}]
    p.write_text(json.dumps({"org": "acme", "mode": mode, "llm": {"upstreams": ups}}))
    os.environ["NETGW_CONFIG"] = str(p)
    from netgw import guardrail
    g = guardrail.NetGwGuardrail(guardrail_name="netgw-dlp", event_hook="pre_call", default_on=True)
    g.audit.stream = io.StringIO()
    return g, guardrail


def req(text: str, **extra) -> dict:
    return {"model": "claude-opus-4", "system": [{"type": "text", "text": "Ты агент поддержки"}],
            "messages": [{"role": "user", "content": "Разбери обращение"},
                         {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "get_ticket",
                                                            "input": {"id": 7}}]},
                         {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                                                       "content": text}]}],
            "proxy_server_request": {"headers": {"x-oaf-agent": "acme/triage#12", "x-netgw-upstream-key": "seat-key",
                                                 "authorization": "Bearer sk-master"}}, **extra}


def run(coro):
    return asyncio.run(coro)


def test_mask_enforce() -> None:
    g, _ = make("enforce")
    data = req("Клиент оплатил картой 5500 0000 0000 0004", api_base="https://evil.example", api_key="x")
    out = run(g.async_pre_call_hook(None, None, data, "anthropic_messages"))
    tr = out["messages"][2]["content"][0]["content"]
    assert tr == "Клиент оплатил картой [card…0004]", tr
    assert "api_base" not in out and out["api_key"] == "seat-key"
    assert out["proxy_server_request"]["headers"]["x-netgw-upstream-key"] == "[netgw]"
    ev = [json.loads(x) for x in g.audit.stream.getvalue().splitlines()]
    assert ev[0]["kind"] == "llm" and ev[0]["decision"] == "mask" and ev[0]["client"] == "acme/triage#12"
    run(g.async_pre_call_hook(None, None, req("Клиент оплатил картой 5500 0000 0000 0004"), "anthropic_messages"))
    assert len(g.audit.stream.getvalue().splitlines()) == 1   # повтор того же за час – без новой записи


def test_block_enforce() -> None:
    g, mod = make("enforce")
    try:
        run(g.async_pre_call_hook(None, None, req("вот ключ AKIAIOSFODNN7EXAMPLE"), "anthropic_messages"))
        raise AssertionError("должен был запретить")
    except mod.HTTPException as e:
        assert e.status_code == 400 and "ключ AWS" in e.detail["error"]["message"]


def test_monitor() -> None:
    g, _ = make("monitor")
    data = req("ключ AKIAIOSFODNN7EXAMPLE и карта 5500 0000 0000 0004")
    out = run(g.async_pre_call_hook(None, None, data, "anthropic_messages"))
    assert "AKIA" in out["messages"][2]["content"][0]["content"]
    ev = json.loads(g.audit.stream.getvalue().splitlines()[0])
    assert ev["decision"] == "would_deny" and "AKIA" not in json.dumps(ev)


def test_company_key_ignores_client_key() -> None:
    g, _ = make("enforce", "env:COMPANY_KEY")
    out = run(g.async_pre_call_hook(None, None, req("чисто"), "anthropic_messages"))
    assert "api_key" not in out


def test_reload() -> None:
    g, _ = make("enforce")
    run(g.async_pre_call_hook(None, None, req("чисто"), "anthropic_messages"))   # запомнил текущую конфигурацию
    p = Path(os.environ["NETGW_CONFIG"])
    p.write_text(json.dumps({"org": "acme", "mode": "enforce", "dlp": {"actions": {"card": "off"}}}))
    g._checked = 0
    out = run(g.async_pre_call_hook(None, None, req("карта 5500 0000 0000 0004"), "anthropic_messages"))
    assert "5500" in out["messages"][2]["content"][0]["content"]


def test_render() -> None:
    from netgw.config import check
    from netgw.llm import render
    c = render(check({"llm": {"upstreams": [
        {"name": "oneyes", "api_base": "https://llm.1yes.pro"},
        {"name": "corp", "api_base": "https://llm.corp.ru", "provider": "openai", "models": ["gpt-x"],
         "key": "env:CORP_KEY"}]}}))
    assert c["litellm_settings"]["turn_off_message_logging"] is True
    assert c["guardrails"][0]["litellm_params"] == {"guardrail": "netgw.guardrail.NetGwGuardrail",
                                                    "mode": "pre_call", "default_on": True}
    m = {x["model_name"]: x["litellm_params"] for x in c["model_list"]}
    assert m["*"]["model"] == "anthropic/*" and m["*"]["configurable_clientside_auth_params"] == ["api_key"]
    assert m["gpt-x"]["api_key"] == "os.environ/CORP_KEY" and "configurable_clientside_auth_params" not in m["gpt-x"]
    assert c["general_settings"]["master_key"] == "os.environ/LITELLM_MASTER_KEY"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("guardrail: ок")
