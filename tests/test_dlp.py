"""DLP: контрольные суммы, правила, скрытие, режим monitor, JSON."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from netgw.dlp import Scanner, inn10, inn12, luhn, ogrn, snils  # noqa: E402


def test_checksums() -> None:
    assert luhn("4111111111111111") and not luhn("4111111111111112")
    assert inn10("7707083893") and not inn10("7707083894")          # Сбербанк
    assert inn12("500100732259") and not inn12("500100732258")
    assert snils("11223344595") and not snils("11223344596")
    assert ogrn("1027700132195") and not ogrn("1027700132196")


def test_rules() -> None:
    s = Scanner()
    text = ("Ключ sk-ant-api03-" + "A" * 90 + " и карта 4111 1111 1111 1111, СНИЛС 112-233-445 95, "
            "паспорт серия 45 08 № 123456, просто число 1234567812345678.")
    found = {f.rule: f for f in s.find(text)}
    assert set(found) >= {"anthropic_key", "card", "snils", "passport_ru"}, found.keys()
    assert "1234567812345678" not in [text[f.start:f.end] for f in found.values()]   # не проходит Луна
    v = s.scan(text)
    assert v.action == "block" and "ключ Anthropic" in v.reason()
    # без слова «паспорт» 10 цифр – не паспорт
    assert not [f for f in s.find("заказ 4508 123456 отгружен") if f.rule == "passport_ru"]


def test_mask_and_actions() -> None:
    s = Scanner({"actions": {"secret": "alert"}})
    v = s.scan("оплата картой 5500 0000 0000 0004 прошла")
    assert v.action == "mask" and v.text == "оплата картой [card…0004] прошла", v.text
    assert "5500" not in json.dumps(v.summary())
    off = Scanner({"actions": {"card": "off"}}).scan("5500 0000 0000 0004")
    assert off.action == "allow"


def test_monitor_and_custom() -> None:
    s = Scanner({"mode": "monitor", "rules": [{"id": "project", "pattern": r"ПРОЕКТ-[0-9]{4}", "action": "block",
                                               "title": "код проекта"}],
                 "allow": [r"4111 ?1111 ?1111 ?1111"]})
    v = s.scan("по ПРОЕКТ-1234 тестовая карта 4111 1111 1111 1111")
    assert v.action == "block" and not v.enforced and [f.rule for f in v.findings] == ["project"]


def test_json_cyrillic_escaped() -> None:
    s = Scanner()
    body = json.dumps({"text": "Коммерческая тайна: план"}).encode()   # ensure_ascii – \u-экранирование
    assert s.scan_body(body, "application/json").findings[0].rule == "marker"
    v, out = s.scan_json({"a": ["карта 5500 0000 0000 0004"], "n": 5})
    assert v.action == "mask" and out == {"a": ["карта [card…0004]"], "n": 5}


def test_fingerprint_stable_without_value() -> None:
    s = Scanner(salt=b"x")
    a = s.find("4111 1111 1111 1111")[0].fingerprint
    b = s.find("4111-1111-1111-1111")[0].fingerprint
    assert a == b and "4111" not in a and Scanner(salt=b"y").find("4111111111111111")[0].fingerprint != a


def test_secrets_variety() -> None:
    s = Scanner()
    samples = {
        "aws_key": "AKIAIOSFODNN7EXAMPLE",
        "github_token": "ghp_" + "a1B2" * 9,
        "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----",
        "oneyes_token": "oafa_" + "x" * 30,
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "telegram_bot": "123456789:AA" + "b" * 33,
        "password_assign": "password=Sup3rSecretPw",
    }
    for rule, text in samples.items():
        got = [f.rule for f in s.find(f"смотри: {text} .")]
        assert rule in got, (rule, got)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("dlp: ок")
