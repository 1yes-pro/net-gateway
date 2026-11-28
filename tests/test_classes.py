"""Классы данных и маршрут к моделям: метка сессии, заявленный класс, фильтр и словарь, переадресация, отказ,
monitor, сигнал стюарду, ключ провайдера только тому, кому он нужен."""
from __future__ import annotations

import asyncio
import io
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netgw.classes import Classifier  # noqa: E402
from netgw.config import ConfigError, check  # noqa: E402

UPS = [{"name": "oneyes", "api_base": "https://llm.1yes.pro", "key": "client"},
       {"name": "contour", "api_base": "https://llm.acme.local", "provider": "openai", "model": "qwen3-72b",
        "location": "contour", "key": "env:CONTOUR_KEY"}]
ROUTING = {"routes": {"public": ["oneyes", "contour"], "commercial": ["oneyes", "contour"], "personal": ["contour"],
                      "salary": ["contour"]},
           "raise": {"pii": "personal", "marker": "commercial"}, "dictionary": {"salary": ["оклад", "премия"]}}


def make(mode: str, routing: dict | None = None):
    p = Path(tempfile.mkdtemp()) / "gateway.json"
    p.write_text(json.dumps({"org": "acme", "mode": mode, "llm": {"upstreams": UPS}, "routing": routing or ROUTING}))
    os.environ["NETGW_CONFIG"] = str(p)
    from netgw import guardrail
    g = guardrail.NetGwGuardrail()
    g.audit.stream = io.StringIO()
    return g, guardrail


def req(text: str, cls: str | None = None, sources: str | None = None) -> dict:
    h = {"x-oaf-agent": "acme/hr-bot#3", "x-netgw-upstream-key": "seat-key"}
    if cls:
        h["x-netgw-data-class"] = cls
    if sources:
        h["x-netgw-data-sources"] = sources
    return {"model": "claude-opus-5-5", "messages": [{"role": "user", "content": text}],
            "proxy_server_request": {"headers": h}}


def run(g, data):
    return asyncio.run(g.async_pre_call_hook(None, None, data, "anthropic_messages"))


def events(g) -> list[dict]:
    return [json.loads(x) for x in g.audit.stream.getvalue().splitlines()]


def test_config() -> None:
    c = check({"llm": {"upstreams": UPS}, "routing": ROUTING})
    assert [x["id"] for x in c["classes"]] == ["public", "commercial", "personal", "salary"]
    for bad in ({"routes": {"secret": ["oneyes"]}}, {"routes": {"public": ["nope"]}}, {"raise": {"pii": "x"}}):
        try:
            check({"llm": {"upstreams": UPS}, "routing": bad})
            raise AssertionError(bad)
        except ConfigError:
            pass


def test_decide() -> None:
    cl = Classifier(check({"llm": {"upstreams": UPS}, "routing": ROUTING}))
    assert cl.decide(None, None, [], []).source == "default"
    d = cl.decide("commercial", "public", [], [])
    assert d.cls == "commercial" and d.source == "session"          # заявленный не понижает
    assert cl.decide("public", "salary", [], []).cls == "salary"     # и повышает
    d = cl.decide("public", None, [], ["Оклад за ноябрь"])
    assert d.cls == "salary" and d.source == "dictionary" and d.signal


def test_route_enforce() -> None:
    g, mod = make("enforce")
    # чистый коммерческий запрос – идёт в облако, ключ места – ему
    out = run(g, req("сводка продаж", "commercial", "tracker:commercial"))
    assert out["model"] == "oneyes/claude-opus-5-5" and out["api_key"] == "seat-key"
    # СНИЛС → персональные → только контур; ключ места модели в контуре не уходит
    out = run(g, req("сотрудник СНИЛС 112-233-445 95", "commercial", "tracker:commercial"))
    assert out["model"] == "contour/qwen3-72b" and "api_key" not in out, out
    ev = events(g)
    sig = [e for e in ev if e["kind"] == "class_signal"]
    assert sig and sig[0]["found_class"] == "personal" and sig[0]["sources"] == "tracker:commercial", ev
    rr = [e for e in ev if e.get("decision") == "reroute"]
    assert rr and rr[0]["class"] == "personal" and rr[0]["location"] == "contour" and "112-233" not in json.dumps(ev)
    # словарь: оклад → зарплата → контур
    assert run(g, req("оклад и премия отдела"))["model"] == "contour/qwen3-72b"


def test_deny_when_no_model() -> None:
    g, mod = make("enforce", {**ROUTING, "routes": {**ROUTING["routes"], "salary": []}})
    try:
        run(g, req("оклад директора"))
        raise AssertionError("должен был отказать")
    except mod.HTTPException as e:
        assert e.status_code == 403 and "Зарплата" in e.detail["error"]["message"]


def test_monitor() -> None:
    g, _ = make("monitor")
    out = run(g, req("СНИЛС 112-233-445 95", "public"))
    assert out["model"] == "claude-opus-5-5" and out["api_key"] == "seat-key"   # идёт, куда шёл
    assert any(e.get("decision") == "would_reroute" for e in events(g))


def test_render_routes() -> None:
    from netgw.llm import render
    c = render(check({"llm": {"upstreams": UPS}, "routing": ROUTING}))
    m = {x["model_name"]: x["litellm_params"] for x in c["model_list"]}
    assert m["oneyes/*"]["model"] == "anthropic/*" and m["*"]["model"] == "anthropic/*"
    assert m["contour/*"]["model"] == "openai/qwen3-72b" and m["contour/*"]["api_key"] == "os.environ/CONTOUR_KEY"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("классы: ок")
