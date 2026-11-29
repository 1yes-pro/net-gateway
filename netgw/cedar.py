"""Правила Cedar для запросов к моделям (Agentic Enterprise, spec/policy).

Необязательная часть шлюза: включается секцией `cedar` конфигурации и требует пакет `cedarpy` (в образе шлюза он
есть; без секции `cedar` шлюз работает на стандартной библиотеке, как раньше). Движок детерминированный: на одни и те
же входные данные – один и тот же ответ, без модели.

Запрос к модели – действие `infer`:
- principal – клиент шлюза: `Agent::"<блок>"` (из X-OAF-Agent / X-Netgw-Client, без номера запуска);
- resource – провайдер моделей: `Model::"<имя провайдера>"` с его `location`;
- context – как у операций в spec/policy: dataClass (класс запроса шлюза), model.location и model.name, untrusted
  (X-Netgw-Untrusted; неизвестно – true), agent со статусом (X-Netgw-Agent-Status; неизвестно – active).

Правила: базовые (`infer` разрешён, если его не запрещают; черновик агента – только обычные данные; приостановленный –
ничего) + правила компании из `cedar.policies` / `cedar.file`. Запрет всегда сильнее разрешения: маршрут по классам
компания пишет запретами `forbid … when { context.dataClass == "personal" && … }`.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA = """// Схема правил шлюза: Agentic Enterprise spec/policy + провайдер моделей и действие infer.
entity Group in [Group];
entity User in [Group] {
  department?: String,
};
entity Agent in [Group] {
  kind: String,
  location: String,
  sponsor: User,
  status: String,
};
entity Domain in [Domain];
entity Operation in [Domain] {
  dataClass: String,
  status: String,
  system: String,
};
// Провайдер моделей шлюза: location "cloud" | "contour" | "device".
entity Model {
  location: String,
};
type RequestContext = {
  dataClass: String,
  model: {
    location: String,
    name?: String,
  },
  channel: {
    external: Bool,
    name?: String,
  },
  untrusted: Bool,
  agent: Agent,
  subject?: User,
};
action read, createDraft, command, send appliesTo {
  principal: [User, Agent],
  resource: [Operation],
  context: RequestContext,
};
// Отправить данные модели: resource – провайдер моделей.
action infer appliesTo {
  principal: [User, Agent],
  resource: [Model],
  context: RequestContext,
};
"""

BASE = """// Базовые правила шлюза для запросов к моделям.

// Модели доступны, если их не запрещает правило компании (маршрут по классам – запретами).
@id("gateway.infer")
permit (principal, action == Action::"infer", resource is Model);

// Приостановленный или выведенный агент – ничего.
@id("gateway.suspended")
forbid (principal, action, resource)
when { !["active", "draft"].contains(context.agent.status) };

// Черновик агента – модели только с обычными данными.
@id("gateway.draft")
forbid (principal, action == Action::"infer", resource)
when { context.agent.status == "draft" && context.dataClass != "public" };

// Агент на компьютере сотрудника не получает персональные данные и зарплату.
@id("gateway.device")
forbid (principal, action == Action::"infer", resource)
when { context.agent.location == "device" && ["personal", "salary"].contains(context.dataClass) };
"""

MODES = ("monitor", "enforce")


class CedarError(ValueError):
    pass


def engine() -> Any:
    try:
        import cedarpy
    except ImportError:
        raise CedarError("секция cedar требует пакет cedarpy (в образе шлюза он есть)") from None
    return cedarpy


def check_cedar(raw: Any, mode: str, base_dir: Path | None = None) -> dict[str, Any] | None:
    """cedar: {mode, policies: "<текст>" | file: <путь>} → проверенная секция; нет – None."""
    if not raw:
        return None
    if not isinstance(raw, dict):
        raise CedarError("cedar – {mode, policies | file}")
    c = {"mode": str(raw.get("mode") or mode)}
    if c["mode"] not in MODES:
        raise CedarError("cedar.mode – monitor или enforce")
    text = str(raw.get("policies") or "")
    if raw.get("file"):
        p = Path(str(raw["file"]))
        if not p.is_absolute() and base_dir:
            p = base_dir / p
        try:
            text += "\n" + p.read_text(encoding="utf-8")
        except OSError as e:
            raise CedarError(f"cedar.file: {e}") from None
    ced = engine()
    full = BASE + "\n" + text
    try:
        v = ced.validate_policies(full, SCHEMA)
    except Exception as e:  # noqa: BLE001 – ошибка разбора
        raise CedarError(f"cedar: правила не разбираются: {str(e)[:300]}") from None
    if not v.validation_passed:
        raise CedarError("cedar: правила не проходят схему: "
                         + "; ".join(str(getattr(x, "error", x)) for x in v.errors[:3])[:400])
    c["policies"] = text
    return c


@dataclass
class CedarDecision:
    allow: bool
    rules: list[str] = field(default_factory=list)


class Policy:
    def __init__(self, section: dict[str, Any]):
        self.mode = section["mode"]
        self.text = BASE + "\n" + section["policies"]
        ced = engine()
        pol = json.loads(ced.policies_to_json_str(self.text)).get("staticPolicies") or {}
        self.names = {pid: (p.get("annotations") or {}).get("id") or pid for pid, p in pol.items()}

    def decide(self, client: str, status: str, cls: str, upstream: str, location: str, model: str | None,
               untrusted: bool) -> CedarDecision:
        ced = engine()
        agent = client.split("#")[0] or "-"
        ents = [{"uid": {"type": "User", "id": "-"}, "attrs": {}, "parents": []},
                {"uid": {"type": "Agent", "id": agent},
                 "attrs": {"kind": "agent", "location": "cloud", "status": status,
                           "sponsor": {"__entity": {"type": "User", "id": "-"}}}, "parents": []},
                {"uid": {"type": "Model", "id": upstream}, "attrs": {"location": location}, "parents": []}]
        ctx = {"dataClass": cls, "model": {"location": location, **({"name": model} if model else {})},
               "channel": {"external": False}, "untrusted": untrusted,
               "agent": {"__entity": {"type": "Agent", "id": agent}}}
        req = {"principal": f'Agent::"{agent}"', "action": 'Action::"infer"', "resource": f'Model::"{upstream}"',
               "context": ctx}
        r = ced.is_authorized(req, self.text, ents, SCHEMA)
        allow = str(r.decision).endswith("Allow")
        return CedarDecision(allow, [self.names.get(x, x) for x in r.diagnostics.reasons])
