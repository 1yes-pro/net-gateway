"""Классы данных и маршрут к моделям (agentic-enterprise, глава 10 и spec/llm-gateway).

Класс запроса – самый строгий из:
1. метки сессии – облако передаёт заголовком X-Netgw-Data-Class класс всех данных, которые агент получил от систем в
   этом запуске (у каждой системы – метка, её утверждает служба безопасности); источники – X-Netgw-Data-Sources;
2. класса, который заявил агент (X-Netgw-Declared-Class) – может повысить, не понизить;
3. находок фильтра: правило или категория DLP → класс (routing.raise), слова словаря компании → класс.

Маршрут: класс → провайдеры моделей по порядку (routing.routes). Запрос идёт к первому разрешённому; если тот, к
которому он шёл, не разрешён – шлюз переводит запрос к разрешённому; если разрешённых нет – отказ с причиной.
Если фильтр поднял класс выше метки сессии – сигнал стюарду: метка системы, скорее всего, занижена.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from .dlp import Finding


@dataclass
class ClassDecision:
    cls: str
    source: str                          # session | declared | filter | dictionary | default
    session: str | None = None
    found: str | None = None             # класс по находкам фильтра и словарю
    reasons: list[str] = field(default_factory=list)
    signal: bool = False                 # фильтр поднял класс выше метки сессии


@dataclass
class Route:
    upstream: str | None                 # None – разрешённых провайдеров нет
    model: str | None
    rerouted: bool
    allowed: list[str]
    location: str | None = None


class Classifier:
    def __init__(self, cfg: dict[str, Any]):
        self.classes = [c["id"] for c in cfg["classes"]]
        self.titles = {c["id"]: c["title"] for c in cfg["classes"]}
        self.rank = {c: i for i, c in enumerate(self.classes)}
        r = cfg["routing"]
        self.mode = r["mode"]
        self.default = r["default_class"]
        self.routes: dict[str, list[str]] = r["routes"]
        self.raise_: dict[str, str] = r["raise"]
        self.words = {cls: re.compile(r"(?i)(?<![\w])(?:" + "|".join(re.escape(w) for w in words) + r")(?![\w])")
                      for cls, words in r["dictionary"].items() if words}
        self.ups = {u["name"]: u for u in cfg["llm"]["upstreams"]}
        self.primary = cfg["llm"]["upstreams"][0]["name"]

    @property
    def active(self) -> bool:
        """Маршрут по классам задан – иначе шлюз работает как без классов."""
        return bool(self.routes)

    def valid(self, cls: str | None) -> str | None:
        return cls if cls in self.rank else None

    def top(self, items: Iterable[str | None]) -> str | None:
        got = [c for c in items if c in self.rank]
        return max(got, key=lambda c: self.rank[c]) if got else None

    def decide(self, session: str | None, declared: str | None, findings: list[Finding],
               texts: Iterable[str]) -> ClassDecision:
        session, declared = self.valid(session), self.valid(declared)
        by_filter = [(self.raise_.get(f.rule) or self.raise_.get(f.category), f.rule) for f in findings]
        by_filter = [(c, why) for c, why in by_filter if c]
        by_dict: list[tuple[str, str]] = []
        if self.words:
            for t in texts:
                for cls, rx in self.words.items():
                    if (not by_dict or self.rank[cls] > max(self.rank[c] for c, _ in by_dict)) and rx.search(t):
                        by_dict.append((cls, "dictionary"))
        found = self.top([c for c, _ in by_filter + by_dict])
        cands = [(session, "session"), (declared, "declared"),
                 (self.top([c for c, _ in by_filter]), "filter"), (self.top([c for c, _ in by_dict]), "dictionary")]
        best = self.top([c for c, _ in cands])
        if not best:
            return ClassDecision(self.default, "default", session, found)
        source = next(s for c, s in cands if c == best)
        reasons = sorted({why for c, why in by_filter + by_dict if c == best})
        signal = bool(found and session and self.rank[found] > self.rank[session])
        return ClassDecision(best, source, session, found, reasons, signal)

    def route(self, cls: str, requested: str) -> Route:
        """Куда идёт запрос класса cls, который просил модель requested ("<провайдер>/<модель>" или "<модель>")."""
        up, model = (requested.split("/", 1) if requested.split("/", 1)[0] in self.ups else (self.primary, requested))
        allowed = self.routes.get(cls, list(self.ups))
        if up in allowed:
            return Route(up, self.model_for(up, model), False, allowed, self.ups[up].get("location"))
        if not allowed:
            return Route(None, None, False, allowed)
        new = allowed[0]
        return Route(new, self.model_for(new, model), True, allowed, self.ups[new].get("location"))

    def model_for(self, up: str, model: str) -> str:
        fixed = self.ups[up].get("model")
        return f"{up}/{fixed or model}"

    def explain(self, cls: str) -> str:
        allowed = self.routes.get(cls, list(self.ups))
        where = ", ".join(f"{u} ({self.ups[u].get('location', 'cloud')})" for u in allowed) or "ни одной модели"
        return f"данные класса «{self.titles.get(cls, cls)}» разрешено отправлять: {where}"
