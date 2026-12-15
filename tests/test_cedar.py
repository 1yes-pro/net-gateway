"""Правила Cedar для запросов к моделям: схема и проверка конфигурации, переадресация к разрешённому провайдеру,
отказ, monitor, черновик агента, недоверенный вход в правилах компании. Нужен пакет cedarpy."""
from __future__ import annotations

import asyncio
import io
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    import cedarpy  # noqa: F401
except ImportError:   # pragma: no cover
    print("cedar: cedarpy не установлен – проверки пропущены")
    sys.exit(0)
from netgw.config import ConfigError, check  # noqa: E402

UPS = [{"name": "oneyes", "api_base": "https://llm.1yes.pro", "key": "client"},
       {"name": "contour", "api_base": "https://llm.acme.local", "provider": "openai", "model": "qwen3-72b",
        "location": "contour", "key": "env:CONTOUR_KEY"}]

# Правила компании: персональные и зарплата – только моделям в контуре; после недоверенного входа зарплата – никому.
POLICIES = """
@id("acme.personal-contour")
forbid (principal, action == Action::"infer", resource)
when { ["personal", "salary"].contains(context.dataClass) && context.model.location != "contour" };

@id("acme.untrusted-salary")
forbid (principal, action == Action::"infer", resource)
when { context.untrusted && context.dataClass == "salary" };
"""


def make(mode: str, policies: str = POLICIES):
    d = Path(tempfile.mkdtemp())
    (d / "policy.cedar").write_text(policies)
    p = d / "gateway.json"
    p.write_text(json.dumps({"org": "acme", "mode": mode, "llm": {"upstreams": UPS},
                             "cedar": {"mode": mode, "file": "policy.cedar"}}))
    os.environ["NETGW_CONFIG"] = str(p)
    from netgw import guardrail
    g = guardrail.NetGwGuardrail()
    g.audit.stream = io.StringIO()
    return g, guardrail


def req(cls: str, untrusted: str | None = "0", status: str | None = None, model: str = "claude-opus-5-5") -> dict:
    h = {"x-oaf-agent": "acme/hr-bot#7", "x-netgw-upstream-key": "seat-key", "x-netgw-data-class": cls}
    if untrusted is not None:
        h["x-netgw-untrusted"] = untrusted
    if status:
        h["x-netgw-agent-status"] = status
    return {"model": model, "messages": [{"role": "user", "content": "сводка"}], "proxy_server_request": {"headers": h}}


def run(g, data):
    return asyncio.run(g.async_pre_call_hook(None, None, data, "anthropic_messages"))


def events(g) -> list[dict]:
    return [json.loads(x) for x in g.audit.stream.getvalue().splitlines()]


def test_config() -> None:
    c = check({"llm": {"upstreams": UPS}, "cedar": {"policies": POLICIES}})
    assert c["cedar"]["mode"] == "monitor" and "acme.personal-contour" in c["cedar"]["policies"]
    assert check({"llm": {"upstreams": UPS}})["cedar"] is None   # без секции – как раньше
    for bad in ({"policies": "forbid (principal, action, resource) when { context.nope };"},
                {"policies": "permit (principal,"}, {"mode": "strict"}, {"file": "/nope/policy.cedar"}):
        try:
            check({"llm": {"upstreams": UPS}, "cedar": bad})
            raise AssertionError(bad)
        except ConfigError:
            pass


def test_enforce() -> None:
    g, mod = make("enforce")
    out = run(g, req("public"))
    assert out["model"] == "oneyes/claude-opus-5-5" and out["api_key"] == "seat-key", out   # обычное – куда шло
    out = run(g, req("personal"))
    assert out["model"] == "contour/qwen3-72b" and "api_key" not in out, out          # персональное – в контур
    ev = [e for e in events(g) if e.get("rule") == "cedar"]
    assert ev and ev[-1]["decision"] == "reroute" and "acme.personal-contour" in ev[-1]["rules"], ev
    try:   # зарплата после недоверенного входа – ни одной модели
        run(g, req("salary", untrusted="1"))
        raise AssertionError("зарплата после недоверенного входа должна остановиться")
    except mod.HTTPException as e:
        assert e.status_code == 403 and "Cedar" in e.detail["error"]["message"], e.detail
    try:   # заголовка нет – вход считается недоверенным
        run(g, req("salary", untrusted=None))
        raise AssertionError("неизвестно – недоверенный")
    except mod.HTTPException:
        pass
    assert run(g, req("salary", untrusted="0"))["model"] == "contour/qwen3-72b"
    try:   # черновик агента – только обычные данные
        run(g, req("commercial", status="draft"))
        raise AssertionError("черновик с коммерческими данными должен остановиться")
    except mod.HTTPException as e:
        assert "gateway.draft" in e.detail["error"]["message"], e.detail
    assert run(g, req("public", status="draft"))["model"] == "oneyes/claude-opus-5-5"
    try:
        run(g, req("public", status="suspended"))
        raise AssertionError("приостановленный – ничего")
    except mod.HTTPException:
        pass


def test_monitor() -> None:
    g, _ = make("monitor")
    out = run(g, req("salary", untrusted="1"))
    assert out["model"] == "oneyes/claude-opus-5-5", out   # monitor – запрос идёт, куда шёл
    ev = [e for e in events(g) if e.get("rule") == "cedar"]
    assert ev and ev[-1]["decision"] == "would_deny" and "acme.untrusted-salary" in ev[-1]["rules"], ev
    out = run(g, req("personal"))
    assert out["model"] == "oneyes/claude-opus-5-5"
    assert events(g)[-1]["decision"] == "would_reroute" and events(g)[-1]["upstream"] == "contour"


def test_tunnel_cedar() -> None:
    from netgw.cedar import Policy as CedarPolicy
    pol_text = """
@id("route.personal")
forbid (principal, action, resource)
when { context.dataClass == "personal" && !(["contour", "none"].contains(context.model.location)) };

@id("mfg.ssh-only-analytics")
forbid (principal, action == Action::"tunnel", resource == Tunnel::"mfg-db")
when { principal != Agent::"analytics" };
"""
    c = check({"llm": {"upstreams": UPS}, "cedar": {"mode": "enforce", "policies": pol_text}})
    pol = CedarPolicy(c["cedar"])
    d_ok = pol.decide_tunnel("analytics", "mfg-db", "ssh", "haproxy-internal.mfg.local:5001", "personal", via="mfg-vpn")
    assert d_ok.allow, d_ok
    d_no = pol.decide_tunnel("other-bot", "mfg-db", "ssh", "haproxy-internal.mfg.local:5001", "personal", via="mfg-vpn")
    assert not d_no.allow and "mfg.ssh-only-analytics" in d_no.rules, d_no
    d_susp = pol.decide_tunnel("analytics", "mfg-db", "ssh", "haproxy-internal.mfg.local:5001", "personal",
                               status="suspended")
    assert not d_susp.allow and "gateway.suspended" in d_susp.rules, d_susp


if __name__ == "__main__":
    test_config()
    test_enforce()
    test_monitor()
    test_tunnel_cedar()
    print("cedar: схема, конфигурация, переадресация, отказ, monitor, черновик, недоверенный вход, туннели – ок")
