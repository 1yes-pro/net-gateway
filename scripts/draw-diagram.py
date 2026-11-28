"""Схема сетевого шлюза в стиле agentic-enterprise: светлая и тёмная."""
LIGHT = dict(bg="#ffffff", card="#f2f6f7", line="#cfdbe1", text="#262d30", muted="#4d5a62", gfill="#ebffd4",
             gline="#9fdf57", core="#262d30", coretext="#ffffff", accent="#abee5e", no="#e5484d", nofill="#fff1f1")
DARK = dict(bg="#111516", card="#1c2123", line="#353e43", text="#e4eaed", muted="#aebbc2", gfill="#1f2a14",
            gline="#abee5e", core="#e4eaed", coretext="#111516", accent="#abee5e", no="#ff6b6b", nofill="#2a1617")
F = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"


def svg(c):
    o = []
    a = o.append
    a(f'<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="640" viewBox="0 0 1200 640" font-family="{F}">')
    a(f'<rect width="1200" height="640" rx="24" fill="{c["bg"]}"/>')

    def card(x, y, w, h, title, sub, fill=None, stroke=None, tc=None):
        a(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill or c["card"]}" stroke="{stroke or c["line"]}"/>')
        a(f'<text x="{x + w / 2}" y="{y + h / 2 - 3}" text-anchor="middle" font-size="15" font-weight="600" fill="{tc or c["text"]}">{title}</text>')
        a(f'<text x="{x + w / 2}" y="{y + h / 2 + 16}" text-anchor="middle" font-size="12.5" fill="{c["muted"]}">{sub}</text>')

    def dash(x1, y1, x2, y2, col=None, dot=True):
        a(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col or c["line"]}" stroke-width="2" stroke-dasharray="4 5"/>')
        if dot:
            a(f'<circle cx="{x2}" cy="{y2}" r="7" fill="{c["core"]}" stroke="{c["bg"]}" stroke-width="3"/>')

    # заголовки колонок
    for x, t in ((110, "ОРГАНИЗАЦИЯ"), (600, "СЕТЕВОЙ ШЛЮЗ"), (1060, "НАРУЖУ")):
        a(f'<text x="{x}" y="52" text-anchor="middle" font-size="14" font-weight="600" letter-spacing="2" fill="{c["muted"]}">{t}</text>')

    # слева: кто ходит наружу
    left = [(120, "Агент разбора", "по событиям"), (215, "Агент сотрудника", "в приложении 1Yes"),
            (310, "Приложение", "основное · веб"), (405, "Коннектор", "вызов из агента")]
    for y, t, s in left:
        card(30, y - 30, 160, 60, t, s)
    # облако – тонкая подложка под агентами
    a(f'<text x="110" y="500" text-anchor="middle" font-size="13" fill="{c["muted"]}">HTTPS_PROXY с токеном блока,</text>')
    a(f'<text x="110" y="518" text-anchor="middle" font-size="13" fill="{c["muted"]}">модель – через облако</text>')

    # центр: шлюз
    gx, gy, gw, gh = 330, 80, 540, 420
    a(f'<rect x="{gx}" y="{gy}" width="{gw}" height="{gh}" rx="28" fill="{c["gfill"]}" stroke="{c["gline"]}" stroke-width="3"/>')
    for y, _, _ in left:
        dash(190, y, gx, min(max(y, gy + 60), gy + gh - 60), dot=True)

    def part(y, h, n, title, lines):
        a(f'<rect x="{gx + 28}" y="{y}" width="{gw - 56}" height="{h}" rx="16" fill="{c["bg"]}" stroke="{c["line"]}"/>')
        a(f'<circle cx="{gx + 60}" cy="{y + 30}" r="15" fill="none" stroke="{c["text"]}" stroke-width="2"/>')
        a(f'<text x="{gx + 60}" y="{y + 36}" text-anchor="middle" font-size="15" font-weight="700" fill="{c["text"]}">{n}</text>')
        a(f'<text x="{gx + 88}" y="{y + 36}" font-size="19" font-weight="700" fill="{c["text"]}">{title}</text>')
        for i, ln in enumerate(lines):
            a(f'<text x="{gx + 88}" y="{y + 60 + i * 20}" font-size="14" fill="{c["muted"]}">{ln}</text>')

    part(gy + 26, 116, 1, "Прокси выхода", ["только адреса из списка службы безопасности",
                                            "имя в TLS = адрес · внутренние сети закрыты всегда",
                                            "предел выгрузки в час на агента и адрес"])
    part(gy + 156, 116, 2, "LiteLLM + проверка содержимого", ["секреты – не уходят · карта – [card…1234]",
                                                               "СНИЛС, ИНН, паспорт, грифы – в журнал",
                                                               "без журнала текста · админка закрыта"])
    part(gy + 286, 108, 3, "Журнал решений", ["кто, куда, правило – без значений",
                                              "stdout · HTTP · syslog → ваша SIEM"])
    # режимы
    a(f'<rect x="{gx + gw / 2 - 150}" y="{gy + gh - 16}" width="300" height="32" rx="16" fill="{c["core"]}"/>')
    a(f'<text x="{gx + gw / 2}" y="{gy + gh + 5}" text-anchor="middle" font-size="14" font-weight="600" fill="{c["coretext"]}">monitor  →  enforce</text>')

    # справа: куда
    right = [(140, "Модели", "llm.1yes.pro · провайдер компании", True),
             (240, "Разрешённые адреса", "api.atlassian.com · *.bitrix24.ru", True),
             (340, "Остальной интернет", "403 · would_deny в журнале", False),
             (440, "Внутренние сети", "10/8 · 169.254.169.254 – никогда", False)]
    for y, t, s, ok in right:
        x = 945
        if ok:
            dash(gx + gw, y, x, y)
            card(x, y - 32, 228, 64, t, s, fill=c["gfill"], stroke=c["gline"])
        else:
            a(f'<line x1="{gx + gw}" y1="{y}" x2="{x}" y2="{y}" stroke="{c["no"]}" stroke-width="2" stroke-dasharray="4 5"/>')
            mx = (gx + gw + x) / 2
            a(f'<circle cx="{mx}" cy="{y}" r="13" fill="{c["bg"]}" stroke="{c["no"]}" stroke-width="2"/>')
            a(f'<path d="M{mx - 5} {y - 5} L{mx + 5} {y + 5} M{mx + 5} {y - 5} L{mx - 5} {y + 5}" stroke="{c["no"]}" stroke-width="2.4" stroke-linecap="round"/>')
            card(x, y - 32, 228, 64, t, s, fill=c["nofill"], stroke=c["no"])

    # SIEM снизу
    dash(gx + gw / 2, gy + gh + 16, gx + gw / 2, 560, dot=False)
    card(gx + gw / 2 - 100, 560, 200, 56, "SIEM компании", "журнал безопасности")
    a(f'<text x="1065" y="560" text-anchor="middle" font-size="13" fill="{c["muted"]}">в режиме enforce сетевое правило</text>')
    a(f'<text x="1065" y="578" text-anchor="middle" font-size="13" fill="{c["muted"]}">закрывает прямой выход –</text>')
    a(f'<text x="1065" y="596" text-anchor="middle" font-size="13" fill="{c["muted"]}">обойти шлюз нельзя</text>')
    a("</svg>")
    return "\n".join(o)


for name, pal in (("light", LIGHT), ("dark", DARK)):
    open(__import__("pathlib").Path(__file__).resolve().parents[1] / "assets" / f"gateway-{name}.svg", "w").write(svg(pal))
print("ok")
