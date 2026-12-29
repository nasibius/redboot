"""CISA KEV catalogue, per-user subscriptions and change-only delivery."""

import asyncio
import hashlib
import re
from html import escape

from telegram.error import Forbidden, RetryAfter, TelegramError

from .inspect import CVE
from .services import Unavailable
from .views import Button, button, nav, panel

CATALOGUE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
VENDORS = {
    v.lower(): v
    for v in (
        "Microsoft",
        "Apple",
        "Google",
        "Mozilla",
        "Linux",
        "Android",
        "Cisco",
        "Fortinet",
        "VMware",
        "Apache",
        "WordPress",
        "Adobe",
    )
}


def product_topic(row):
    return f"prod:{row.vendor} · {row.product}"


def product_id(topic):
    return hashlib.sha256(topic.encode()).hexdigest()[:20]


def matches(entries, topic):
    if topic.startswith("prod:"):
        name = topic.casefold()
        return {code for code, row in entries.items() if product_topic(row).casefold() == name}
    if topic in VENDORS:
        return {
            code
            for code, row in entries.items()
            if row.vendor.casefold() == topic
            or (topic == "android" and "android" in row.product.casefold())
        }
    return {topic} if topic in entries else set()


def main_panel(p, topics):
    t = p.t
    lines = [
        t("🔔 <b>Оповещения CISA</b>", "🔔 <b>Exploitation alerts</b>"),
        t(
            "Отметьте поставщиков. Раз в час проверю новые записи CISA о применяемых в атаках уязвимостях. Снимите отметку для отключения.",
            "Choose vendors to follow. I check CISA’s Known Exploited Vulnerabilities catalog hourly and notify you of new matches. Tap again to stop.",
        ),
    ]
    products = sorted(k for k in topics if k.startswith("prod:"))
    codes = sorted(k for k in topics if CVE.fullmatch(k))
    if products:
        lines.append(
            t("Продукты · нажмите × для отключения", "Products · tap × to stop tracking")
            + "\n"
            + "\n".join(f"{i}. {escape(k[5:])}" for i, k in enumerate(products, 1))
        )
    if codes:
        lines.append(t("Отдельные CVE", "Individual CVEs") + "  ·  " + str(len(codes)))
    buttons = [
        button(("✓ " if k in topics else "") + name, ("off:" if k in topics else "follow:") + k)
        for k, name in VENDORS.items()
    ]
    return panel(
        "\n\n".join(lines),
        *[buttons[i : i + 3] for i in range(0, len(buttons), 3)],
        [button(t("🔎 Найти продукт", "🔎 Find a product"), "search")],
        *[
            [button(f"× {i}  " + k[5:42], "offprod:" + product_id(k))]
            for i, k in enumerate(products, 1)
        ],
        *[[button("× " + code, "off:" + code)] for code in codes],
        [
            button(t("Последние случаи", "Latest entries"), "kev:0"),
            button(t("По моим темам", "My matches"), "mine:0"),
        ],
        [button(t("Отключить всё", "Stop all alerts"), "stopwatch")] if topics else [],
        nav(t),
    )


def page(p, rows, index=0, scope="kev", alert=False):
    t = p.t
    lines = [
        t("🔔 <b>Новые совпадения</b>", "🔔 <b>New matches</b>")
        if alert
        else t("🛡 <b>Подтверждённые атаки</b>", "🛡 <b>Known exploitation</b>")
    ]
    lines.append(t("CISA KEV · Дата включения в каталог", "CISA KEV · Date added to the catalog"))
    buttons = []
    if not rows:
        lines.append(
            t(
                "Совпадений нет. Выберите поставщиков в оповещениях.",
                "No matches. Choose vendors under Alerts.",
            )
        )
    for i, row in enumerate(rows[index : index + 4], 1):
        lines.append(
            f"<b>{i}  {escape(row.vendor)} · {escape(row.product)}</b>\n<code>{row.code}</code>  ·  {row.added}"
        )
        buttons.append(button(f"{i} · {row.code}", "details:" + row.code))
    pages = []
    if index:
        pages.append(button("←", f"{scope}:{index - 4}"))
    if len(rows) > index + 4 and not alert:
        pages.append(button(t("Ещё →", "More →"), f"{scope}:{index + 4}"))
    return panel(
        "\n\n".join(lines),
        buttons[:2],
        buttons[2:],
        pages,
        [button(t("Оповещения", "Alerts"), "watch"), Button("CISA ↗", url=CATALOGUE)],
        nav(t),
    )


async def handle(router, uid, p, action):
    store = router.store
    topics = store.watches(uid)
    t = p.t
    if action == "stopwatch":
        return panel(
            t("Отключить все уведомления CISA?", "Turn off all CISA alerts?"),
            [
                button(t("Да, отключить", "Turn off"), "confirmstop"),
                button(t("Назад", "Back"), "watch"),
            ],
        )
    if action == "confirmstop":
        store.unwatch(uid)
    elif action.startswith("offprod:"):
        for topic in topics:
            if topic.startswith("prod:") and product_id(topic) == action.split(":", 1)[1]:
                store.unwatch(uid, topic)
                break
    elif action.startswith(("follow:", "off:")):
        op, topic = action.split(":", 1)
        if topic not in VENDORS and not CVE.fullmatch(topic):
            return main_panel(p, topics)
        if op == "off":
            store.unwatch(uid, topic)
        elif topic not in topics:
            if topic not in VENDORS and sum(bool(CVE.fullmatch(k)) for k in topics) >= 10:
                return panel(
                    t("Уже отслеживаете 10 CVE.", "You are already tracking 10 individual CVEs."),
                    [button(t("Оповещения", "Alerts"), "watch")],
                )
            entries = await router.api.catalogue()
            if topic in entries:
                return panel(
                    t(
                        "CISA уже внесла эту уязвимость в каталог.",
                        "CISA already lists this vulnerability.",
                    ),
                    [button(topic, "details:" + topic)],
                    nav(t),
                )
            store.follow(uid, topic, matches(entries, topic))
    elif re.fullmatch(r"(kev|mine):[0-9]{1,6}", action):
        scope, index = action.split(":")
        entries = await router.api.catalogue()
        if scope == "mine":
            chosen = set().union(*(matches(entries, k) for k in topics))
            rows = [row for code, row in entries.items() if code in chosen]
        else:
            rows = list(entries.values())
        return page(p, rows, int(index), scope)
    return main_panel(p, store.watches(uid))


async def deliver_alerts(router, bot):
    store = router.store
    users = store.watch_users()
    if not users:
        return
    try:
        entries = await router.api.catalogue()
    except Unavailable:
        return
    by_topic = {}
    product_index = {}
    for row in entries.values():
        product_index.setdefault(product_topic(row).casefold(), set()).add(row.code)
    for index, uid in enumerate(users):
        if index and index % 25 == 0:
            await asyncio.sleep(0)
        topics = store.watches(uid)
        pending = set()
        for topic, seen in topics.items():
            if topic not in by_topic:
                by_topic[topic] = (
                    product_index.get(topic.casefold(), set())
                    if topic.startswith("prod:")
                    else matches(entries, topic)
                )
            pending.update(by_topic[topic] - seen)
        if not pending:
            continue
        rows = [row for code, row in entries.items() if code in pending][:4]
        p = store.profile(uid)
        text, keys = page(p, rows, alert=True)
        try:
            await bot.send_message(uid, text, parse_mode="HTML", reply_markup=keys)
        except Forbidden:
            store.unwatch(uid)
        except RetryAfter:
            break
        except TelegramError:
            continue
        else:
            store.mark_alerts(uid, topics, {row.code for row in rows}, by_topic)
        await asyncio.sleep(0.12)
