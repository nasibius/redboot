import re
from datetime import datetime, timezone
from html import escape

from telegram import InlineKeyboardButton as Button
from telegram import InlineKeyboardMarkup


def button(label, action):
    return Button(label, callback_data=action)


def nav(t):
    return [button(t("‹ Меню", "‹ Menu"), "home")]


def panel(title, *rows):
    return title, InlineKeyboardMarkup([row for row in rows if row])


def mode_names(t):
    return {
        "simple": t("Коротко", "Brief"),
        "learn": t("Учусь", "Learn"),
        "pro": t("Специалист", "Pro"),
    }


def home(p):
    t = p.t
    title = f"🐺 <b>RedBoot</b>  ·  {mode_names(t)[p.mode]}\n\n"
    return panel(
        title
        + t(
            "Перешлите подозрительное сообщение или пришлите ссылку. Я покажу, на что обратить внимание, не открывая сайт.\n\n"
            "Можно сразу прислать <code>CVE-2021-44228</code> или задать вопрос о защите.\n\n<i>Вопросы обрабатывает Gemini. Не присылайте секреты.</i>",
            "Forward a suspicious message or paste a link. I’ll flag warning signs without opening the site.\n\n"
            "Send <code>CVE-2021-44228</code> for a risk report, or ask how to protect your accounts.\n\n<i>Gemini processes questions. Keep secrets out of chat.</i>",
        ),
        [
            button(t("🔍 Проверить", "🔍 Check a link"), "check"),
            button(t("🛡 Уязвимости", "🛡 CVE lookup"), "cve"),
        ],
        [
            button(t("🎯 Практика", "🎯 Practice"), "quiz"),
            button(t("🗞 Новости", "🗞 News"), "news"),
        ],
        [
            button(t("💬 Спросить ИИ", "💬 Ask AI"), "ask"),
            button(t("⚙ Настройки", "⚙ Settings"), "settings"),
        ],
    )


def settings(p):
    t = p.t
    return panel(
        t(
            "<b>Как вам отвечать?</b>\n\nКоротко — что делать сейчас.\nУчусь — объяснение на примере.\nСпециалист — метрики, приоритет и проверка результата.",
            "<b>How should I respond?</b>\n\nBrief gives your next step.\nLearn explains with examples.\nPro adds metrics, priority and verification.",
        ),
        [button(("✓ " if p.mode == k else "") + v, "mode:" + k) for k, v in mode_names(t).items()],
        [
            button(("✓ " if p.lang == lang else "") + label, "lang:" + lang)
            for lang, label in [("en", "English"), ("ru", "Русский")]
        ],
        [
            button(
                t("Рассылка", "Digest")
                + " · "
                + (f"{p.hour:02}:00 UTC" if p.subscribed else t("выкл.", "off")),
                "digest",
            )
        ],
        [
            button(t("Мои данные", "My data"), "privacy"),
            button(t("Справка", "Help"), "help"),
        ],
        nav(t),
    )


def privacy(t):
    return panel(
        t(
            "<b>Ваши данные</b>\n\nВ базе хранятся Telegram ID, настройки, подписка, прогресс и выбранные CVE. Последние 5 пар вопросов и ответов доступны в оперативной памяти до 30 минут бездействия.\n\nВопросы и контекст получает Gemini. При поиске CVE номер уходит в NVD, FIRST и при необходимости CVE.org. VirusTotal получает только подтверждённый индикатор и может сделать его публичным.\n\nУдаление не затрагивает историю в Telegram и у внешних сервисов.",
            "<b>Your data</b>\n\nWe store Telegram ID, settings, subscription, practice progress and saved CVEs. The last 5 exchanges are available in memory for 30 minutes of inactivity.\n\nGemini receives questions and context. NVD, FIRST and optionally CVE.org receive CVE IDs. VirusTotal gets only confirmed indicators and may share them publicly.\n\nDeletion does not affect Telegram or third-party records.",
        ),
        [button(t("Очистить диалог", "Clear chat memory"), "clear")],
        [button(t("Удалить мой профиль", "Delete my profile"), "forget")],
        nav(t),
    )


def digest(p):
    t = p.t
    status = t("Включена", "On") if p.subscribed else t("Отключена", "Off")
    return panel(
        t("<b>Ежедневная подборка</b>", "<b>Daily briefing</b>")
        + f"  ·  {status}\n\n"
        + t(
            "До пяти новостей при обновлении ленты. Заголовки на английском. Выберите время в UTC.",
            "Up to five stories when headlines change. Choose a delivery time in UTC.",
        ),
        [
            button(("✓ " if h == p.hour else "") + f"{h:02}:00", "hour:" + str(h))
            for h in (4, 7, 12, 17)
        ],
        [
            button(t("Отключить", "Turn off"), "unsubscribe")
            if p.subscribed
            else button(t("Подписаться", "Subscribe"), "subscribe")
        ],
        nav(t),
    )


def news(p, items):
    t = p.t
    lines = [t("🗞 <b>Новости безопасности</b>", "🗞 <b>Security briefing</b>")]
    for stamp, source, title, url in items:
        date = datetime.fromtimestamp(stamp, timezone.utc).strftime("%d.%m") if stamp else ""
        lines.append(f'<a href="{escape(url)}">{escape(title)}</a>\n<i>{source}  ·  {date}</i>')
    return panel(
        "\n\n".join(lines),
        [button(t("Настроить рассылку", "Manage digest"), "digest")],
        nav(t),
    )


def report(p, item, stats, date):
    t = p.t
    bad = stats.get("malicious", 0)
    unsure = stats.get("suspicious", 0)
    total = bad + unsure + stats.get("harmless", 0) + stats.get("undetected", 0)
    if bad + unsure:
        verdict = t("🔴 Есть срабатывания", "🔴 Detections reported")
        advice = t(
            "Не открывайте ресурс. Проверьте запрос через независимый канал.",
            "Avoid opening it. Verify the request independently.",
        )
    elif total:
        verdict = t("⚪ Срабатываний нет", "⚪ No detections")
        advice = t(
            "Это не гарантия безопасности. Проверьте отправителя.",
            "This is no guarantee of safety. Verify the sender.",
        )
    else:
        verdict = t("⚪ Недостаточно данных", "⚪ Insufficient data")
        advice = t(
            "Не принимайте решение по этому отчёту.",
            "Do not rely on this report alone.",
        )
    text = f"<b>{verdict}</b>\n<code>{escape(item.value)}</code>\n\n{advice}\n\n"
    text += t(
        f"Вредоносно — {bad}  ·  Подозрительно — {unsure}\nВсего ответов — {total}",
        f"Malicious · {bad}  /  Suspicious · {unsure}\nResponses · {total}",
    )
    if date:
        text += "\nVirusTotal  ·  " + datetime.fromtimestamp(date, timezone.utc).strftime(
            "%d.%m.%Y %H:%M UTC"
        )
    if item.kind != "files":
        text += "\n\n" + t(
            "Проверен только адрес узла. Содержимое страницы не анализировалось.",
            "Host reputation only. Page contents were not checked.",
        )
    if p.mode == "learn":
        text += "\n\n" + t(
            "Новые угрозы могут ещё не попасть в базы. Сверяйте адрес с официальным сайтом.",
            "New threats may not appear in databases yet. Compare the address to the official site.",
        )
    if p.mode == "pro":
        text += "\n\n" + " · ".join(
            f"{escape(k)} {v}" for k, v in stats.items() if k not in ("malicious", "suspicious")
        )
    kind = {"domains": "domain", "ip_addresses": "ip-address", "files": "file"}[item.kind]
    return panel(
        text,
        [
            Button(
                "VirusTotal ↗",
                url=f"https://www.virustotal.com/gui/{kind}/{item.value}",
            )
        ],
        [button(t("Уже открыл ссылку", "Already clicked"), "incident")]
        if item.kind != "files"
        else [],
        nav(t),
    )


def record(p, r, saved, full=False):
    t = p.t
    full = full or p.mode == "pro"
    if r.kev:
        lead = t(
            "🔴 CISA подтверждает применение в атаках. Сверьте версию и в первую очередь проверьте доступные извне системы.",
            "🔴 CISA confirms exploitation. Check versions and prioritize exposed systems.",
        )
    else:
        lead = t(
            "Сверьте установленную версию с бюллетенем производителя.",
            "Compare your installed version with the vendor advisory.",
        )
    lines = [f"<b>{r.id}</b>  ·  {r.source}  {escape(r.published)}", lead]
    metrics = []
    if r.cvss is not None:
        metrics.append(f"<b>CVSS {escape(r.version)}</b>   {r.cvss:g} / 10")
    if r.epss is not None:
        percent = (
            f"{r.epss * 100:.2f}%"
            if 0.0001 <= r.epss <= 0.9999
            else ("&lt;0.01%" if r.epss < 0.0001 else "&gt;99.99%")
        )
        metrics.append(f"<b>EPSS</b>   {percent}  ·  {escape(r.as_of)}")
    if r.kev:
        metrics.append(f"<b>CISA KEV</b>   {escape(r.kev)}")
    if metrics:
        lines.append("\n".join(metrics))
    if p.mode == "learn" or full:
        lines.append(
            t(
                "CVSS показывает тяжесть, EPSS — вероятность эксплуатации в ближайшие 30 дней. KEV отмечает уже зафиксированные атаки.",
                "CVSS measures severity. EPSS estimates exploitation probability over 30 days. KEV lists observed exploitation.",
            )
        )
    if r.summary:
        limit = 1300 if full else 340
        lines.append(
            "<blockquote>"
            + escape(r.summary[:limit])
            + ("…" if len(r.summary) > limit else "")
            + "</blockquote>"
        )
    links = [
        Button("NVD ↗", url="https://nvd.nist.gov/vuln/detail/" + r.id),
        Button("CVE.org ↗", url="https://www.cve.org/CVERecord?id=" + r.id),
    ]
    if r.epss is not None:
        links.append(Button("FIRST ↗", url="https://api.first.org/data/v1/epss?cve=" + r.id))
    return panel(
        "\n\n".join(lines),
        [
            button(t("Объяснить с ИИ", "Explain with AI"), "explain:" + r.id),
            button(t("Подробнее", "Details"), "details:" + r.id),
        ]
        if not full
        else [button(t("План защиты с ИИ", "AI mitigation plan"), "explain:" + r.id)],
        [
            button(t("Убрать из избранного", "Unsave"), "remove:" + r.id)
            if saved
            else button(t("☆ Сохранить", "☆ Save"), "save:" + r.id),
            button(t("Избранное", "Saved"), "saved"),
        ],
        links,
        nav(t),
    )


def chunks(text):
    # Keep each Telegram message below 4096 UTF-16 units, including astral symbols.
    while len(text) > 1900:
        split = max(text.rfind("\n", 0, 1900), text.rfind(" ", 0, 1900))
        if split < 900:
            split = 1900
        yield text[:split]
        text = text[split:].lstrip()
    if text:
        yield text


def rich(text):
    def replace(m):
        value = m[0]
        if value.startswith("~~~"):
            return "<pre>" + value[3:-3] + "</pre>"
        if value.startswith("**"):
            return "<b>" + value[2:-2] + "</b>"
        return "<code>" + value[1:-1] + "</code>"

    tick = chr(96)
    text = escape(text).replace(tick * 3, "~~~")
    return re.sub(r"~~~[\s\S]+?~~~|\*\*[^*\n]+\*\*|\x60[^\x60\n]+\x60", replace, text)
