"""Проверка исходящего содержимого (DLP): что в тексте похоже на секрет, персональные данные или пометку
конфиденциальности, и что с этим делать.

Только стандартная библиотека. Один и тот же разбор работает в трёх местах шлюза: запросы к моделям (LiteLLM),
открытый HTTP через прокси выхода и API проверки (облако проверяет им вызовы коннекторов).

Ложные срабатывания дороже пропусков только в режиме block, поэтому числа с контрольной суммой (карта – Луна, ИНН,
СНИЛС) проверяются по сумме, а паспорт и счёт – только рядом с поясняющим словом.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

ACTIONS = ("off", "alert", "mask", "block")   # по возрастанию строгости
RANK = {a: i for i, a in enumerate(ACTIONS)}


# контрольные суммы ---------------------------------------------------------------------------------------------------

def digits(s: str) -> str:
    return "".join(c for c in s if c.isdigit())


def luhn(num: str) -> bool:
    d = [int(c) for c in num]
    total = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x *= 2
            if x > 9:
                x -= 9
        total += x
    return total % 10 == 0


def inn10(n: str) -> bool:
    """ИНН юрлица: 10 цифр, контрольная – сумма с весами 2,4,10,3,5,9,4,6,8 по модулю 11, затем 10."""
    if len(n) != 10 or not n.isdigit():
        return False
    w = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    return sum(int(n[i]) * w[i] for i in range(9)) % 11 % 10 == int(n[9])


def inn12(n: str) -> bool:
    """ИНН физлица и ИП: 12 цифр, две контрольные (11-я и 12-я)."""
    if len(n) != 12 or not n.isdigit():
        return False
    w1 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w2 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    c1 = sum(int(n[i]) * w1[i] for i in range(10)) % 11 % 10
    c2 = sum(int(n[i]) * w2[i] for i in range(11)) % 11 % 10
    return c1 == int(n[10]) and c2 == int(n[11])


def snils(n: str) -> bool:
    """СНИЛС: 9 цифр номера и 2 контрольные. Сумма цифр с весами 9..1: меньше 100 – она и есть, 100 и 101 – 00,
    больше – остаток от деления на 101 (100 → 00). Номера до 001-001-998 сумму не проверяют – их не берём."""
    if len(n) != 11 or not n.isdigit() or int(n[:9]) <= 1001998:
        return False
    s = sum(int(n[i]) * (9 - i) for i in range(9))
    if s > 101:
        s %= 101
    cs = 0 if s in (100, 101) else s
    return cs == int(n[9:])


def ogrn(n: str) -> bool:
    if len(n) == 13 and n.isdigit():
        return int(n[:12]) % 11 % 10 == int(n[12])
    if len(n) == 15 and n.isdigit():
        return int(n[:14]) % 13 % 10 == int(n[14])
    return False


# правила -------------------------------------------------------------------------------------------------------------

@dataclass
class Rule:
    id: str
    category: str              # secret | pii | finance | marker | custom
    title: str
    pattern: re.Pattern[str]
    check: Callable[[str], bool] | None = None
    context: re.Pattern[str] | None = None   # слово рядом (±60 символов), без него совпадение не считается
    keep: int = 0                             # сколько последних символов оставить при скрытии
    default: str = "alert"


def _r(p: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(p, flags)


B = r"(?<![\w-])"   # граница слева: не продолжение слова/токена
E = r"(?![\w-])"

BUILTIN: list[Rule] = [
    # секреты: ключи и токены сервисов – в модель и наружу не уходят
    Rule("private_key", "secret", "закрытый ключ", _r(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE "
                                                       r"KEY(?: BLOCK)?-----[\s\S]{0,8000}?-----END[^-]{0,40}-----|"
                                                       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE "
                                                       r"KEY(?: BLOCK)?-----"), default="block"),
    Rule("aws_key", "secret", "ключ AWS", _r(B + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + E), default="block"),
    Rule("github_token", "secret", "токен GitHub", _r(B + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})"
                                                     + E), default="block"),
    Rule("gitlab_token", "secret", "токен GitLab", _r(B + r"gl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_-]{20,}" + E),
         default="block"),
    Rule("anthropic_key", "secret", "ключ Anthropic", _r(B + r"sk-ant-[a-z0-9]{2,8}-[A-Za-z0-9_-]{40,}" + E),
         default="block"),
    Rule("openai_key", "secret", "ключ OpenAI", _r(B + r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ"
                                                  r"[A-Za-z0-9_-]{20,}" + E + "|" + B + r"sk-proj-[A-Za-z0-9_-]{40,}" + E),
         default="block"),
    Rule("google_key", "secret", "ключ Google API", _r(B + r"AIza[0-9A-Za-z_-]{35}" + E), default="block"),
    Rule("slack_token", "secret", "токен Slack", _r(B + r"xox[abposr]-[A-Za-z0-9-]{10,}" + E), default="block"),
    Rule("telegram_bot", "secret", "токен бота Telegram", _r(B + r"\d{8,10}:AA[A-Za-z0-9_-]{33}" + E), default="block"),
    Rule("yc_iam", "secret", "IAM-токен Yandex Cloud", _r(B + r"t1\.[A-Za-z0-9_-]+={0,2}\.[A-Za-z0-9_-]{86}={0,2}"),
         default="block"),
    Rule("yc_api_key", "secret", "API-ключ Yandex Cloud", _r(B + r"AQVN[A-Za-z0-9_-]{35,38}" + E), default="block"),
    Rule("yc_static_key", "secret", "статический ключ Yandex Cloud", _r(B + r"YC[A-Za-z0-9_-]{38}" + E),
         context=_r(r"(?i)secret|ключ|key|yandex|yc"), default="block"),
    Rule("oneyes_token", "secret", "токен 1Yes", _r(B + r"(?:1ya|oafw|oafa|oafr|oafs)_[A-Za-z0-9_-]{20,}" + E),
         default="block"),
    Rule("jwt", "secret", "JWT", _r(B + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}" + E),
         default="block"),
    Rule("password_assign", "secret", "пароль в тексте", _r(r"(?i)(?:password|passwd|pwd|пароль|secret|api[_-]?key|"
                                                            r"access[_-]?token)[\"']?\s*[:=]\s*[\"']?"
                                                            r"(?=[^\s\"']*[A-Za-z])(?=[^\s\"']*\d)[^\s\"']{8,}"),
         default="alert"),
    # персональные данные (152-ФЗ): по контрольной сумме или рядом с поясняющим словом
    Rule("card", "finance", "номер банковской карты", _r(r"(?<![\d-])(?<!\d[.,])(?:[2-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{4}"
                                                         r"(?:[ -]?\d{1,3})?)(?![\d-])(?![.,]\d)"),
         check=lambda s: 16 <= len(digits(s)) <= 19 and luhn(digits(s)), keep=4, default="mask"),
    Rule("snils", "pii", "СНИЛС", _r(r"(?<![\d-])\d{3}-?\d{3}-?\d{3}[ -]?\d{2}(?![\d-])"),
         check=lambda s: snils(digits(s)), default="alert"),
    Rule("inn_person", "pii", "ИНН физлица", _r(r"(?<!\d)\d{12}(?!\d)"), check=lambda s: inn12(s), default="alert"),
    Rule("passport_ru", "pii", "паспорт РФ", _r(r"(?<!\d)\d{2}[ ]?\d{2}[ №N]{1,3}\d{6}(?!\d)"),
         context=_r(r"(?i)паспорт|серия|passport|удостоверени"), default="alert"),
    Rule("account_ru", "finance", "банковский счёт физлица", _r(r"(?<!\d)40817\d{15}(?!\d)"), keep=4, default="alert"),
    Rule("inn_org", "org", "ИНН организации", _r(r"(?<!\d)\d{10}(?!\d)"), check=lambda s: inn10(s),
         context=_r(r"(?i)инн|inn"), default="off"),
    Rule("email", "contact", "адрес почты", _r(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+"), default="off"),
    Rule("phone_ru", "contact", "телефон", _r(r"(?<![\d+])(?:\+7|8)[ (-]{0,2}9\d{2}[ )-]{0,2}\d{3}[ -]?\d{2}[ -]?\d{2}"
                                              r"(?!\d)"), keep=2, default="off"),
    # пометки конфиденциальности – документ с грифом
    Rule("marker", "marker", "гриф конфиденциальности", _r(r"(?i)коммерческая тайна|для служебного пользования|"
                                                           r"строго конфиденциально|\bДСП\b|\bconfidential\b|"
                                                           r"\binternal use only\b"), default="alert"),
]


@dataclass
class Finding:
    rule: str
    category: str
    title: str
    action: str
    start: int
    end: int
    fingerprint: str
    sample: str = ""   # скрытый вид (для отладки и сообщения): никогда не исходный текст

    def public(self) -> dict[str, Any]:
        return {"rule": self.rule, "category": self.category, "title": self.title, "action": self.action,
                "fingerprint": self.fingerprint}


@dataclass
class Verdict:
    action: str                       # итог: allow | alert | mask | block
    findings: list[Finding] = field(default_factory=list)
    text: str | None = None           # текст со скрытым (если были mask)
    enforced: bool = True             # monitor – решение не применено, только записано

    @property
    def would(self) -> str:
        return self.action

    def summary(self) -> dict[str, Any]:
        by: dict[str, int] = {}
        for f in self.findings:
            by[f.rule] = by.get(f.rule, 0) + 1
        return {"action": self.action, "enforced": self.enforced, "rules": by,
                "fingerprints": sorted({f.fingerprint for f in self.findings})[:20]}

    def reason(self) -> str:
        names = sorted({f.title for f in self.findings if f.action == "block"}) or sorted({f.title for f in self.findings})
        return ", ".join(names)


class Scanner:
    """Правила и что с ними делать. policy – раздел dlp конфигурации шлюза:

        mode: enforce | monitor
        actions: {<правило или категория>: off|alert|mask|block}
        rules: [{id, pattern, action, title, category, context}]   свои правила
        allow: [<регулярное выражение>]                               не считать (тестовые данные и т. п.)
        max_scan_bytes: 2000000
    """

    def __init__(self, policy: dict[str, Any] | None = None, salt: bytes = b""):
        p = policy or {}
        self.mode = p.get("mode", "enforce")
        self.salt = salt or b"netgw"
        self.max = int(p.get("max_scan_bytes", 2_000_000))
        # YAML 1.1 читает «off» как false – это и значит «выключено»
        acts = {str(k): ("off" if v is False else str(v)) for k, v in (p.get("actions") or {}).items()}
        for v in acts.values():
            if v not in ACTIONS:
                raise ValueError(f"dlp.actions: {v} – одно из {', '.join(ACTIONS)}")
        self.rules: list[tuple[Rule, str]] = []
        custom = [Rule(str(r["id"]), str(r.get("category", "custom")), str(r.get("title") or r["id"]),
                       re.compile(str(r["pattern"])), context=re.compile(r["context"]) if r.get("context") else None,
                       default=str(r.get("action", "alert"))) for r in p.get("rules") or []]
        for r in BUILTIN + custom:
            act = acts.get(r.id) or acts.get(r.category) or r.default
            if act not in ACTIONS:
                raise ValueError(f"правило {r.id}: действие {act} – одно из {', '.join(ACTIONS)}")
            if act != "off":
                self.rules.append((r, act))
        self.allow = [re.compile(x) for x in p.get("allow") or []]

    def fingerprint(self, value: str) -> str:
        norm = re.sub(r"[\s-]", "", value).lower()
        return hmac.new(self.salt, norm.encode(), hashlib.sha256).hexdigest()[:16]

    def find(self, text: str) -> list[Finding]:
        if len(text) > self.max:
            text = text[: self.max]
        out: list[Finding] = []
        taken: list[tuple[int, int]] = []
        for r, act in self.rules:
            for m in r.pattern.finditer(text):
                s, e = m.span()
                val = m.group(0)
                if r.check and not r.check(digits(val) if r.id not in ("card",) else val):
                    continue
                if r.context and not r.context.search(text[max(0, s - 60): e + 60]):
                    continue
                if any(a.search(val) for a in self.allow):
                    continue
                if any(s < te and ts < e for ts, te in taken):   # уже нашли более строгим правилом
                    continue
                taken.append((s, e))
                tail = digits(val)[-r.keep:] if r.keep and digits(val) else ""
                out.append(Finding(r.id, r.category, r.title, act, s, e, self.fingerprint(val),
                                   f"[{r.id}{'…' + tail if tail else ''}]"))
        out.sort(key=lambda f: f.start)
        return out

    def scan(self, text: str) -> Verdict:
        found = self.find(text)
        if not found:
            return Verdict("allow", [], None, self.mode == "enforce")
        top = max((f.action for f in found), key=lambda a: RANK[a])
        masked = None
        if top == "mask":
            masked = self.mask(text, found)
        return Verdict(top, found, masked, self.mode == "enforce")

    @staticmethod
    def mask(text: str, found: Iterable[Finding]) -> str:
        parts, pos = [], 0
        for f in sorted(found, key=lambda f: f.start):
            if f.action != "mask" or f.start < pos:
                continue
            parts += [text[pos:f.start], f.sample]
            pos = f.end
        parts.append(text[pos:])
        return "".join(parts)

    # структуры: JSON запросов к моделям и коннекторам ----------------------------------------------------------------

    def scan_json(self, obj: Any) -> tuple[Verdict, Any]:
        """Проверить все строки структуры; при mask – вернуть копию со скрытым."""
        found: list[Finding] = []

        def walk(x: Any) -> Any:
            if isinstance(x, str):
                v = self.scan(x)
                found.extend(v.findings)
                return v.text if v.text is not None else x
            if isinstance(x, list):
                return [walk(i) for i in x]
            if isinstance(x, dict):
                return {k: walk(v) for k, v in x.items()}
            return x
        out = walk(obj)
        if not found:
            return Verdict("allow", [], None, self.mode == "enforce"), obj
        top = max((f.action for f in found), key=lambda a: RANK[a])
        return Verdict(top, found, None, self.mode == "enforce"), out

    def scan_body(self, body: bytes, ctype: str = "") -> Verdict:
        """Тело HTTP: JSON – по строкам (иначе \\u-экранирование прячет кириллицу), остальное – как текст."""
        raw = body[: self.max]
        text = raw.decode("utf-8", "replace")
        if "json" in ctype.lower() or text.lstrip()[:1] in ("{", "["):
            try:
                return self.scan_json(json.loads(text))[0]
            except ValueError:
                pass
        if "x-www-form-urlencoded" in ctype.lower():
            import urllib.parse
            text = urllib.parse.unquote_plus(text)
        return self.scan(text)
