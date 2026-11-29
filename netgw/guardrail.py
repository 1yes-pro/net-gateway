"""Проверка запросов к моделям внутри LiteLLM: guardrail `netgw.guardrail.NetGwGuardrail` (mode pre_call,
default_on). Каждый запрос к модели – /v1/messages (Anthropic), /chat/completions (OpenAI) – проходит DLP шлюза:

- block – запрос не уходит, клиент получает 400 с причиной (секрет в тексте);
- mask – найденное заменяется меткой ([card…1234]) и запрос уходит;
- alert – уходит как есть, в журнал – событие.
В режиме monitor ничего не меняется, в журнал – would_deny / would_mask.

Ещё guardrail: снимает с запроса параметры, которыми клиент мог бы увести ключ провайдера (api_base, base_url и т. п.),
и подставляет ключ провайдера из заголовка X-Netgw-Upstream-Key – так облако передаёт место служебной учётки, когда у
компании нет своего ключа (upstream key: client). LiteLLM доступен только облаку: агенты к нему не ходят.

Агент пересылает модели всю переписку каждый ход – одно и то же сообщение проверяется один раз (кеш по отпечатку
сообщения), а в журнал одно и то же срабатывание попадает раз в час на клиента.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from collections import OrderedDict
from typing import Any

from .audit import Audit
from .classes import Classifier
from .config import load, salt
from .dlp import RANK, Finding, Scanner, Verdict

try:   # в образе LiteLLM; в проверках шлюза без LiteLLM – заглушка
    from fastapi import HTTPException
    from litellm.integrations.custom_guardrail import CustomGuardrail
except ImportError:   # pragma: no cover - проверки подменяют
    class CustomGuardrail:  # type: ignore[no-redef]
        def __init__(self, **kwargs: Any) -> None:
            self.guardrail_name = kwargs.get("guardrail_name")

    class HTTPException(Exception):  # type: ignore[no-redef]
        def __init__(self, status_code: int, detail: Any) -> None:
            super().__init__(detail)
            self.status_code, self.detail = status_code, detail

STRIP = ("api_base", "base_url", "api_version", "aws_access_key_id", "aws_secret_access_key", "vertex_credentials",
         "azure_ad_token", "client_secret", "tenant_id", "organization", "extra_headers", "model_list")
UPSTREAM_HEADER = "x-netgw-upstream-key"
CLASS_HEADER, SOURCES_HEADER, DECLARED_HEADER = "x-netgw-data-class", "x-netgw-data-sources", "x-netgw-declared-class"
CLIENT_HEADERS = ("x-oaf-agent", "x-netgw-client")
UNTRUSTED_HEADER, STATUS_HEADER = "x-netgw-untrusted", "x-netgw-agent-status"


class NetGwGuardrail(CustomGuardrail):
    def __init__(self, **kwargs: Any) -> None:
        cfg = load(os.environ.get("NETGW_CONFIG", "/etc/netgw/gateway.yaml"))
        self.cfg = cfg
        self.scanner = Scanner(cfg["dlp"], salt())
        self.audit = Audit(cfg.get("audit"), cfg.get("org", ""))
        self.client_keys = any(u["key"] == "client" for u in cfg["llm"]["upstreams"])
        self.classifier = Classifier(cfg)
        self.policy = self.make_policy(cfg)
        self.cache: OrderedDict[str, list[Finding]] = OrderedDict()
        self.seen: dict[tuple[str, str], float] = {}
        kwargs.setdefault("guardrail_name", "netgw-dlp")
        super().__init__(**kwargs)

    @staticmethod
    def make_policy(cfg: dict[str, Any]) -> Any:
        """Правила Cedar для запросов к моделям – если в конфигурации есть секция cedar."""
        if not cfg.get("cedar"):
            return None
        from .cedar import Policy
        return Policy(cfg["cedar"])

    # проверка ---------------------------------------------------------------------------------------------------------

    def _part(self, part: Any) -> tuple[Any, list[Finding]]:
        key = hashlib.sha256(json.dumps(part, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()
        hit = self.cache.get(key)
        if hit is not None:
            self.cache.move_to_end(key)
            if not any(f.action == "mask" for f in hit):
                return part, hit
        v, out = self.scanner.scan_json(part)
        self.cache[key] = v.findings
        while len(self.cache) > 20000:
            self.cache.popitem(last=False)
        return out, v.findings

    def check(self, data: dict[str, Any]) -> tuple[Verdict, dict[str, Any]]:
        found: list[Finding] = []
        changes: dict[str, Any] = {}
        for field in ("system", "messages", "input", "prompt", "tools"):
            val = data.get(field)
            if not val or field == "tools":   # описания инструментов – от разработчика, не данные
                continue
            if isinstance(val, list):
                out, any_mask = [], False
                for item in val:
                    new, fs = self._part(item)
                    found += fs
                    any_mask |= any(f.action == "mask" for f in fs)
                    out.append(new)
                if any_mask:
                    changes[field] = out
            else:
                new, fs = self._part(val)
                found += fs
                if any(f.action == "mask" for f in fs):
                    changes[field] = new
        if not found:
            return Verdict("allow", [], None, self.scanner.mode == "enforce"), changes
        top = max((f.action for f in found), key=lambda a: RANK[a])
        return Verdict(top, found, None, self.scanner.mode == "enforce"), changes

    def client(self, data: dict[str, Any], user_api_key_dict: Any) -> str:
        h = {str(k).lower(): v for k, v in ((data.get("proxy_server_request") or {}).get("headers") or {}).items()}
        for k in CLIENT_HEADERS:
            if h.get(k):
                return str(h[k])[:120]
        md = data.get("metadata") or {}
        return str(md.get("user_api_key_alias") or getattr(user_api_key_dict, "key_alias", None) or
                   data.get("user") or "-")[:120]

    def fresh(self, client: str, v: Verdict) -> bool:
        """Есть ли срабатывания, которых у этого клиента за час не было (иначе в журнал не писать повтор)."""
        now = time.time()
        new = False
        for f in v.findings:
            k = (client, f.fingerprint)
            if now - self.seen.get(k, 0) > 3600:
                new = True
                self.seen[k] = now
        if len(self.seen) > 100000:
            self.seen = {k: t for k, t in self.seen.items() if now - t < 3600}
        return new

    # хук LiteLLM -----------------------------------------------------------------------------------------------------

    def maybe_reload(self) -> None:
        now = time.time()
        if now - getattr(self, "_checked", 0) < 10:
            return
        self._checked = now
        path = os.environ.get("NETGW_CONFIG", "/etc/netgw/gateway.yaml")
        try:
            stamp = hashlib.sha256(open(path, "rb").read()).digest()
        except OSError:
            return
        if stamp == getattr(self, "_stamp", None):
            return
        first = getattr(self, "_stamp", None) is None
        self._stamp = stamp
        if first:
            return
        try:
            cfg = load(path)
        except Exception as e:  # noqa: BLE001 – прежняя политика остаётся
            self.audit.emit("config", decision="error", error=str(e)[:300])
            return
        self.cfg, self.scanner = cfg, Scanner(cfg["dlp"], salt())
        self.client_keys = any(u["key"] == "client" for u in cfg["llm"]["upstreams"])
        self.classifier = Classifier(cfg)
        self.policy = self.make_policy(cfg)
        self.cache.clear()

    async def async_pre_call_hook(self, user_api_key_dict: Any, cache: Any, data: dict[str, Any],
                                  call_type: Any) -> dict[str, Any]:
        self.maybe_reload()
        for k in STRIP:
            data.pop(k, None)
        headers = {str(k).lower(): v for k, v in ((data.get("proxy_server_request") or {}).get("headers") or {}).items()}
        upstream = headers.get(UPSTREAM_HEADER)
        data.pop("api_key", None)
        for hk in (UPSTREAM_HEADER, "authorization", "x-api-key"):   # в журналы LiteLLM ключи не попадают
            if (data.get("proxy_server_request") or {}).get("headers"):
                for real in [x for x in data["proxy_server_request"]["headers"] if str(x).lower() == hk]:
                    data["proxy_server_request"]["headers"][real] = "[netgw]"
        client = self.client(data, user_api_key_dict)
        v, changes = self.check(data)
        model = str(data.get("model") or "")[:80]
        if v.findings:
            act = v.action
            if act == "block":
                decision = "deny" if v.enforced else "would_deny"
            elif act == "mask":
                decision = "mask" if v.enforced else "would_mask"
            else:
                decision = "alert"
            if self.fresh(client, v) or decision == "deny":
                self.audit.emit("llm", client=client, dest=model, decision=decision, rule="dlp", call=str(call_type),
                                dlp=v.summary())
            if v.enforced and act == "block":
                raise HTTPException(status_code=400, detail={"error": {
                    "type": "netgw_blocked", "message": f"Сетевой шлюз компании не пропустил запрос к модели: в нём "
                                                        f"{v.reason()}. Уберите это из переписки или обратитесь в "
                                                        "службу безопасности."}})
            if v.enforced and act == "mask":
                data.update(changes)
        self.apply_route(data, headers, client, v, model, upstream)
        return data

    # класс данных и маршрут ---------------------------------------------------------------------------------------

    def texts(self, data: dict[str, Any]) -> list[str]:
        out: list[str] = []

        def walk(x: Any) -> None:
            if isinstance(x, str):
                out.append(x)
            elif isinstance(x, list):
                for i in x:
                    walk(i)
            elif isinstance(x, dict):
                for k, i in x.items():
                    if k not in ("type", "id", "tool_use_id", "cache_control", "signature"):
                        walk(i)
        for f in ("system", "messages", "input", "prompt"):
            walk(data.get(f))
        return out

    def apply_route(self, data: dict[str, Any], headers: dict[str, Any], client: str, v: Verdict, model: str,
                    upstream_key: str | None) -> None:
        cl = self.classifier
        if not cl.active and self.policy is None:
            if upstream_key and self.client_keys:
                data["api_key"] = upstream_key
            return
        d = cl.decide(headers.get(CLASS_HEADER), headers.get(DECLARED_HEADER), v.findings,
                      self.texts(data) if cl.words else [])
        r = cl.route(d.cls, model)
        enforce = cl.mode == "enforce"
        sources = str(headers.get(SOURCES_HEADER) or "")[:300] or None
        info = {"class": d.cls, "class_from": d.source, "session_class": d.session, "sources": sources}
        if d.signal and self._fresh_key((client.split("#")[0], sources or "", d.found or "")):
            self.audit.emit("class_signal", client=client, decision="alert", rule="label-too-low",
                            found_class=d.found, reasons=d.reasons, **info)
        if r.upstream is None:
            self.audit.emit("llm", client=client, dest=model, decision="deny" if enforce else "would_deny",
                            rule="class-route", **info)
            if enforce:
                raise HTTPException(status_code=403, detail={"error": {
                    "type": "netgw_data_class", "message": f"Сетевой шлюз компании: {cl.explain(d.cls)} – такой модели "
                                                           "нет, запрос не отправлен. Обратитесь в службу безопасности."}})
            target = None
        elif r.rerouted:
            self.audit.emit("llm", client=client, dest=model, decision="reroute" if enforce else "would_reroute",
                            rule="class-route", upstream=r.upstream, location=r.location, **info)
            target = r if enforce else None
        else:
            target = r
            if d.source != "default" and self._fresh_key((client, d.cls, r.upstream or "")):
                self.audit.emit("llm", client=client, dest=model, decision="allow", rule="class-route",
                                upstream=r.upstream, location=r.location, **info)
        if target:
            data["model"] = target.model
            up = target.upstream
        else:   # запрос идёт, куда шёл
            head = model.split("/", 1)[0]
            up = head if head in cl.ups else cl.primary
        if self.policy is not None:
            up = self.apply_cedar(data, headers, client, d.cls, model, up, r.allowed, info)
        if upstream_key and cl.ups.get(up, {}).get("key") == "client":
            data["api_key"] = upstream_key

    def apply_cedar(self, data: dict[str, Any], headers: dict[str, Any], client: str, cls: str, model: str, up: str,
                    allowed: list[str], info: dict[str, Any]) -> str:
        """Правила Cedar к провайдеру, куда идёт запрос: запрет – другой разрешённый провайдер класса, нет такого –
        отказ (enforce) или would_deny (monitor). Возвращает провайдера, к которому запрос уходит."""
        cl, pol = self.classifier, self.policy
        status = str(headers.get(STATUS_HEADER) or "active")[:20]
        untrusted = str(headers.get(UNTRUSTED_HEADER, "1")).lower() not in ("0", "false", "no")
        base_model = model.split("/", 1)[1] if model.split("/", 1)[0] in cl.ups else model

        def ask(u: str) -> Any:
            loc = cl.ups[u].get("location", "cloud")
            return pol.decide(client, status, cls, u, loc, cl.ups[u].get("model") or base_model, untrusted)
        got = ask(up)
        if got.allow:
            return up
        enforce = pol.mode == "enforce"
        alt = next((u for u in (allowed or list(cl.ups)) if u != up and ask(u).allow), None)
        extra = {**info, "untrusted": untrusted, "agent_status": status}
        if alt:
            self.audit.emit("llm", client=client, dest=model, decision="reroute" if enforce else "would_reroute",
                            rule="cedar", rules=got.rules, upstream=alt, location=cl.ups[alt].get("location"),
                            **extra)
            if enforce:
                data["model"] = cl.model_for(alt, base_model)
                return alt
            return up
        self.audit.emit("llm", client=client, dest=model, decision="deny" if enforce else "would_deny",
                        rule="cedar", rules=got.rules, **extra)
        if enforce:
            why = ", ".join(got.rules) or "ни одно правило не разрешает"
            raise HTTPException(status_code=403, detail={"error": {
                "type": "netgw_cedar", "message": f"Сетевой шлюз компании: правила Cedar не разрешают отправить "
                                                  f"данные класса «{cl.titles.get(cls, cls)}» ни одной модели ({why}). "
                                                  "Обратитесь в службу безопасности."}})
        return up

    def _fresh_key(self, key: tuple[str, ...]) -> bool:
        now = time.time()
        k = ("route",) + key
        if now - self.seen.get(k, 0) > 3600:   # type: ignore[arg-type]
            self.seen[k] = now                  # type: ignore[index]
            return True
        return False
