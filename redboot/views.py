import asyncio
import re
from datetime import datetime, timezone
from html import escape

from telegram import InlineKeyboardButton as Button
from telegram import InlineKeyboardMarkup

from .services import Unavailable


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
    return panel(
        t(
            "<b>RedBoot</b> · Помощь с безопасностью\n\nПерешлите подозрительное сообщение, ссылку или скриншот. Проверю признаки обмана, не открывая сайт.\n\nИли просто напишите, что случилось. Например, «В Telegram появился чужой сеанс».\n\n<i>На вопросы отвечает ИИ Google. Не присылайте пароли и коды.</i>",
            "<b>RedBoot</b> · Security help\n\nForward a suspicious message, link or screenshot. I’ll check for warning signs without opening the site.\n\nOr just tell me what happened. Try “I found a strange session in Telegram.”\n\n<i>Google AI answers questions. Keep passwords and codes out of chat.</i>",
        ),
        [
            button(t("Проверить", "Check a message"), "check"),
            button(t("Уже ответил", "I already responded"), "incident"),
        ],
    )


def settings(p):
    t = p.t
    return panel(
        t(
            "<b>Как вам отвечать?</b>\n\nКоротко — что делать сейчас.\nУчусь — объяснение на примере.\nСпециалист — метрики, приоритет и проверка результата.\n\n/privacy — данные   /digest — рассылка   /help — помощь",
            "<b>How should I respond?</b>\n\nBrief gives your next step.\nLearn explains with examples.\nPro adds metrics, priority and verification.\n\n/privacy · Data    /digest · Briefing    /help · Help",
        ),
        [button(("✓ " if p.mode == k else "") + v, "mode:" + k) for k, v in mode_names(t).items()],
        [
            button(("✓ " if p.lang == lang else "") + label, "lang:" + lang)
            for lang, label in [("en", "English"), ("ru", "Русский")]
        ],
    )


def privacy(t):
    return panel(
        t(
            "<b>Ваши данные</b>\n\nВ базе остаются Telegram ID, настройки, подписки, избранные CVE и старый учебный прогресс. Память диалога — до 8 пар реплик в ОЗУ на 30 минут бездействия. Сброс — /clear.\n\nПересылки, снимки и ввод /check проверяются локально. При следующем вопросе ИИ Google может получить категории признаков, без исходного сообщения и адреса. Вопросы и контекст получают Gemma или Gemini через бесплатный API Google. В очереди вопрос остаётся в оперативной памяти до 25 минут. Google может использовать их для улучшения продуктов. Не присылайте секреты.\n\nНомера CVE получают NVD, FIRST и при необходимости CVE.org. VirusTotal получает только выбранный адрес узла или хеш и может его опубликовать. Удаление профиля не затрагивает Telegram и внешние сервисы. Копии сменяются за семь успешных обновлений.",
            "<b>Your data</b>\n\nStorage includes Telegram ID, settings, subscriptions, saved CVEs and legacy learning progress. Up to eight exchanges stay in RAM for 30 minutes of inactivity. Reset with /clear.\n\nForwards, images and /check input are checked locally. Follow-ups can include signal categories without the original message or address. Free-tier Gemma or Gemini receives questions and context through Google. Queued questions stay in RAM for up to 25 minutes. Google may use them to improve products. Keep secrets out of chat.\n\nNVD, FIRST and optionally CVE.org receive CVE IDs. VirusTotal only gets a selected host or hash and may publish it. Profile deletion excludes Telegram and external services. Backups rotate after seven successful releases.",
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
        [button(t("Уже открыл ссылку", "Already clicked"), "step:link:0")]
        if item.kind != "files"
        else [],
        nav(t),
    )


def sources(code):
    links = [
        f'<a href="https://nvd.nist.gov/vuln/detail/{code}">NVD ↗</a>',
        f'<a href="https://www.cve.org/CVERecord?id={code}">CVE.org ↗</a>',
    ]
    if code == "CVE-2021-44228":
        links.append('<a href="https://logging.apache.org/log4j/2.x/security.html">Apache ↗</a>')
    return "   ·   ".join(links)


def verification(p, code):
    t = p.t
    steps = [
        t(
            "Определите компонент и версию, которые действительно загружены в рабочей среде. Сверьте с бюллетенем производителя для вашей ветки.",
            "Identify the component and version actually loaded in production. Compare with the vendor advisory for your release branch.",
        ),
        t(
            "Проверьте применимость исправления к вашей сборке, включая перенесённые патчи. После обновления проверьте каждый работающий экземпляр.",
            "Check that the fix applies to your build, including vendor backports. After rollout verify every running instance.",
        ),
        t(
            "Повторите проверку зависимостей и убедитесь, что сервис работает штатно. Сохраните номера сборок и результаты.",
            "Repeat the dependency check and confirm service health. Keep the build IDs and results.",
        ),
    ]
    if code == "CVE-2021-44228":
        steps[0] = t(
            "Проверьте версию log4j-core в развёрнутом приложении, включая вложенные JAR. Наличие одного класса не показывает, применено ли исправление. Сверьтесь с бюллетенем Apache для вашей версии Java.",
            "Inventory log4j-core inside the deployed application, including nested JARs. One class cannot establish patch status. Check the Apache advisory for your Java branch.",
        )
    return panel(
        f"<b>{code}</b>\n\n"
        + "\n\n".join(f"{i}. {step}" for i, step in enumerate(steps, 1))
        + "\n\n"
        + sources(code)
    )


def record(p, r, saved, full=False, watching=False):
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
    if r.ransomware:
        metrics.append(
            t(
                "CISA отмечает использование в атаках программ-вымогателей.",
                "CISA reports use in ransomware campaigns.",
            )
        )
    if metrics:
        lines.append("\n".join(metrics))
    if p.mode == "learn" or full:
        lines.append(
            t(
                "CVSS показывает тяжесть, EPSS — вероятность эксплуатации в ближайшие 30 дней. KEV отмечает уже зафиксированные атаки.",
                "CVSS measures severity. EPSS estimates exploitation probability over 30 days. KEV lists observed exploitation.",
            )
        )
    if full and r.action:
        lines.append(
            t("<b>Рекомендация CISA</b>", "<b>CISA guidance</b>") + "\n" + escape(r.action)
        )
    if r.summary:
        limit = 1300 if full else 340
        lines.append(
            "<blockquote>"
            + escape(r.summary[:limit])
            + ("…" if len(r.summary) > limit else "")
            + "</blockquote>"
        )
    lines.append(sources(r.id))
    actions = [button(t("План защиты", "Mitigation plan"), "explain:" + r.id)]
    if not full:
        actions.append(button(t("Подробнее", "Details"), "details:" + r.id))
    else:
        actions.append(
            button(t("Убрать", "Unsave"), "remove:" + r.id)
            if saved
            else button(t("Сохранить", "Save"), "save:" + r.id)
        )
        if not r.kev:
            actions.append(
                button(t("Оповещения", "Alerts"), "watch" if watching else "follow:" + r.id)
            )
    return panel("\n\n".join(lines), actions)


async def compare(p, api, codes):
    t = p.t

    async def lookup(code):
        try:
            return await api.cve(code)
        except Unavailable:
            return None

    results = await asyncio.gather(*(lookup(code) for code in codes))
    records = sorted(
        (r for r in results if r),
        key=lambda r: (
            bool(r.kev),
            r.epss if r.epss is not None else -1,
            r.cvss if r.cvss is not None else -1,
        ),
        reverse=True,
    )
    lines = [
        t("<b>Порядок проверки CVE</b>", "<b>CVE review order</b>"),
        t(
            "Сначала подтверждённые атаки, затем EPSS и CVSS. Уточните свои версии и доступность систем.",
            "Known exploitation comes first, then EPSS and CVSS. Check your versions and exposure before prioritizing fixes.",
        ),
    ]
    rows = []
    for i, r in enumerate(records, 1):
        measures = []
        if r.kev:
            measures.append("🔴 KEV")
        if r.epss is not None:
            measures.append(f"EPSS {r.epss * 100:.3g}%" if r.epss < 0.9995 else "EPSS &gt;99.9%")
        if r.cvss is not None:
            measures.append(f"CVSS {r.cvss:g}")
        lines.append(
            f"<b>{i} · {r.id}</b>  /  {r.source}\n"
            + ("  ·  ".join(measures) or t("Метрики недоступны", "No metrics available"))
        )
        rows.append([button(f"{i} · {r.id}", "details:" + r.id)])
    missing = [code for code, r in zip(codes, results, strict=True) if not r]
    if missing:
        lines.append(t("Нет данных · ", "No data · ") + ", ".join(missing))
    return panel("\n\n".join(lines), *rows, nav(t))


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
