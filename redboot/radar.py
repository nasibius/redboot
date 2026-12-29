"""Search the cached CISA catalog locally. Query text never leaves the bot."""

import re
import secrets
from dataclasses import dataclass
from html import escape

from cachetools import TTLCache

from . import watch
from .inspect import CVE, SECRET, SENSITIVE
from .views import Button, button, nav, panel


@dataclass
class Search:
    token: str
    words: tuple
    ransomware: bool = False
    offset: int = 0
    selection: str = ""


class Radar:
    def __init__(self):
        self.sessions = TTLCache(3000, ttl=600)

    async def handle(self, router, uid, p, action, query=""):
        t = p.t
        state = self.sessions.get(uid)
        cmd = ""
        if action.startswith("rd:"):
            _, token, cmd = action.split(":", 2)
            if not state or token != state.token:
                return panel(
                    t(
                        "Поиск устарел. Откройте каталог ещё раз.",
                        "This search expired. Reopen the catalog.",
                    ),
                    [button(t("Каталог", "Open catalog"), "radar")],
                    nav(t),
                )
        if cmd == "search" or action == "search":
            router.waiting[uid] = "radar"
            return panel(
                t(
                    "Напишите поставщика, продукт или CVE. Например, <code>Chrome</code>. Используйте английское название из CISA. Запрос обрабатывается на сервере бота.",
                    "Send a vendor, product or CVE ID. Try <code>Chrome</code>. Use the English catalog name. I search on the bot server.",
                ),
                [button(t("Последние записи", "Latest entries"), "radar")],
                nav(t),
            )
        if action == "radar":
            if (
                len(query) > 80
                or len(query.split()) > 8
                or SECRET.search(query)
                or SENSITIVE.search(query)
                or "://" in query
            ):
                return await self.handle(router, uid, p, "search")
            state = Search("", tuple(query.casefold().split()))
        entries = await router.api.catalogue()
        if cmd == "filter":
            state.ransomware = not state.ransomware
            state.offset = 0
            state.selection = ""
        if cmd == "list":
            state.selection = ""
        # Match component advisories too. A CVE ID must match the record
        # itself, even when another advisory cross-references it.
        exact = next((w.upper() for w in state.words if CVE.fullmatch(w)), None)
        rows = [
            r
            for r in entries.values()
            if (not state.ransomware or r.ransomware)
            and (not exact or r.code == exact)
            and all(w in (r.searchable if len(w) >= 3 else r.labels) for w in state.words)
        ]

        def mention(r):
            return next((w for w in state.words if w not in r.labels), None)

        if cmd == "prev":
            state.offset = max(0, state.offset - 4)
        if cmd == "next":
            state.offset += 4
        state.offset = min(state.offset, max(0, (len(rows) - 1) // 4 * 4))
        visible = rows[state.offset : state.offset + 4]
        if cmd.startswith("open-") and any(r.code == cmd[5:] for r in visible):
            state.selection = cmd[5:]
        state.token = secrets.token_hex(5)
        self.sessions[uid] = state

        def key(label, op):
            return button(label, f"rd:{state.token}:{op}")

        row = entries.get(state.selection)
        if row:
            topic = watch.product_topic(row)
            topics = router.store.watches(uid)
            existing = next((k for k in topics if k.casefold() == topic.casefold()), None)
            if cmd == "add" and existing is None:
                if sum(k.startswith("prod:") for k in topics) >= 10:
                    return panel(
                        t(
                            "Уже выбрано 10 продуктов. Уберите один в оповещениях.",
                            "Already tracking ten products. Remove one under Alerts.",
                        ),
                        [
                            button(t("Оповещения", "Alerts"), "watch"),
                            key(t("Назад", "Back"), "list"),
                        ],
                    )
                router.store.follow(uid, topic, watch.matches(entries, topic))
                existing = topic
            if cmd == "remove" and existing:
                router.store.unwatch(uid, existing)
                existing = None
            heading = f"<b>{escape(row.vendor)} · {escape(row.product)}</b>\n<code>{row.code}</code>   ·   {row.added}"
            risk = (
                t("CISA отмечает атаки вымогателей.", "CISA reports ransomware use.")
                if row.ransomware
                else t("Применение вымогателями неизвестно.", "Ransomware use is unknown.")
            )
            if word := mention(row):
                start = max(0, row.advisory.casefold().find(word) - 70)
                excerpt = (
                    ("…" if start else "")
                    + row.advisory[start : start + 240]
                    + ("…" if start + 240 < len(row.advisory) else "")
                )
                heading += (
                    "\n\n"
                    + t("Упоминание в описании CISA", "Mentioned in the CISA advisory")
                    + "\n<blockquote>"
                    + escape(excerpt)
                    + "</blockquote>"
                )
            return panel(
                heading
                + "\n"
                + risk
                + "\n\n<b>"
                + t("Рекомендация CISA", "CISA guidance")
                + "</b>\n"
                + escape(row.action)
                + "\n\n<i>"
                + t(
                    "Следить за новыми записями для этой пары поставщика и продукта. Название в каталоге может быть общим.",
                    "Follow new entries with this vendor and product label. Some catalog labels cover multiple versions.",
                )
                + "</i>",
                [
                    key(t("✓ Слежу · отключить", "✓ Following · Turn off"), "remove")
                    if existing
                    else key(t("🔔 Следить за продуктом", "🔔 Follow this product"), "add")
                ],
                [
                    button(t("Карточка CVE", "CVE report"), "details:" + row.code),
                    Button("CISA ↗", url=watch.CATALOGUE),
                ],
                [
                    key(t("← Результаты", "← Results"), "list"),
                    button(t("Оповещения", "Alerts"), "watch"),
                ],
                nav(t),
            )
        state.selection = ""
        title = t("<b>Каталог CISA KEV</b>", "<b>CISA KEV explorer</b>")
        lines = [
            title + "  ·  " + str(len(rows)),
            t(
                "Известные случаи эксплуатации по дате добавления. Выберите запись, чтобы следить за продуктом.",
                "Known exploitation by date added. Select an entry to follow the product.",
            ),
        ]
        if state.words:
            lines.append(
                t("Фильтр", "Search") + " · <code>" + escape(" ".join(state.words)) + "</code>"
            )
        if not rows:
            lines.append(
                t(
                    "Совпадений нет. Попробуйте более короткое название.",
                    "No matches. Try a shorter product name.",
                )
            )
        keys = []
        for i, row in enumerate(visible, 1):
            lines.append(
                f"<b>{i}   {escape(row.vendor)} · {escape(row.product)}</b>\n<code>{row.code}</code>  ·  {row.added}"
                + ("  ·  🔒" if row.ransomware else "")
                + (
                    "\n<i>" + t("Совпадение в описании", "Matched in advisory") + "</i>"
                    if mention(row)
                    else ""
                )
            )
            keys.append(key(f"{i} · {row.code}", "open-" + row.code))
        pages = []
        if state.offset:
            pages.append(key("←", "prev"))
        if state.offset + 4 < len(rows):
            pages.append(key(t("Ещё →", "More →"), "next"))
        return panel(
            "\n\n".join(lines),
            keys[:2],
            keys[2:],
            pages,
            [
                key(t("🔎 Поиск", "🔎 Search"), "search"),
                key(
                    ("✓ " if state.ransomware else "") + t("🔒 Вымогатели", "🔒 Ransomware"),
                    "filter",
                ),
            ],
            [button(t("Сбросить фильтры", "Reset filters"), "radar")]
            if state.words or state.ransomware
            else [],
            [
                button(t("Мои оповещения", "My alerts"), "watch"),
                Button("CISA ↗", url=watch.CATALOGUE),
            ],
            nav(t),
        )


ACTION = re.compile(
    r"rd:[a-f0-9]{10}:(?:search|filter|next|prev|open-CVE-\d{4}-\d{4,12}|list|add|remove)"
)
