import re
import secrets
from html import escape
from pathlib import Path

from cachetools import TTLCache
from telegram import MessageEntity

from . import views as v
from .inspect import CVE, SECRET, WEB, analyse, target
from .practice import grade, quiz
from .services import Limited
from .views import button, nav, panel


def version_title():
    title = "<b>RedBoot 2.0</b>"
    revision = Path(__file__).resolve().parent.parent / "REVISION"
    if revision.is_file():
        sha = revision.read_text().strip()
        if re.fullmatch("[0-9a-f]{40}", sha):
            title += f' · <a href="https://github.com/nasibius/redboot/commit/{sha}">{sha[:7]}</a>'
    return title


def extract(message, text):
    links = []
    for entity in message.entities or message.caption_entities:
        if entity.type == MessageEntity.TEXT_LINK:
            label = (
                message.parse_entity(entity)
                if message.text
                else message.parse_caption_entity(entity)
            )
            links.append((label, entity.url))
        elif entity.type == MessageEntity.URL:
            raw = (
                message.parse_entity(entity)
                if message.text
                else message.parse_caption_entity(entity)
            )
            links.append(("", raw))
    if not links:
        links = [("", m[0].rstrip(".,;!?)")) for m in WEB.finditer(text)]
    if not links and (
        target(text) or re.fullmatch(r"(?:[^\s]+\.[^\s]+|[0-9a-fA-F:]+:[0-9a-fA-F:]+)", text)
    ):
        links = [("", text)]
    return links


class Router:
    def __init__(self, store, services, owner):
        self.store, self.api, self.owner = store, services, owner
        self.history = TTLCache(2000, ttl=1800)
        self.pending = TTLCache(3000, ttl=600)
        self.waiting = TTLCache(3000, ttl=600)
        self.budget = TTLCache(10000, ttl=60)

    def clear(self, uid):
        self.history.pop(uid, None)
        self.waiting.pop(uid, None)
        self.pending.pop(uid, None)

    def limit(self, uid):
        used = self.budget.setdefault(uid, [])
        if len(used) >= 8:
            raise Limited
        used.append(None)

    def inspect(self, uid, p, text, links):
        t = p.t
        found, issues = analyse(text, links, t)
        lines = [
            t("⚠️ <b>Есть повод насторожиться</b>", "⚠️ <b>Warning signs</b>")
            if issues
            else t(
                "🔍 <b>Явных признаков не найдено</b>",
                "🔍 <b>No obvious warning signs</b>",
            )
        ]
        if issues:
            lines.extend("• " + s for s in issues)
        else:
            lines.append(
                t(
                    "Это не подтверждает безопасность сообщения.",
                    "This does not verify the message is safe.",
                )
            )
        lines.append(
            t(
                "\nНе переходите по ссылке из неожиданного сообщения. Откройте приложение напрямую.",
                "\nAvoid unexpected links. Open the official app directly.",
            )
        )
        if p.mode == "learn":
            lines.append(
                t(
                    "Сверьте имя сайта посимвольно. Даже одна заменённая буква может вести на другой сайт.",
                    "Compare the hostname letter by letter. One changed character can lead to a different site.",
                )
            )
        rows = []
        self.pending.pop(uid, None)
        if found:
            items = found[:3]
            key = secrets.token_hex(5)
            self.pending[uid] = (key, items)
            lines.append(t("\n<b>Проверить репутацию?</b>", "\n<b>Check reputation?</b>"))
            for i, item in enumerate(items, 1):
                lines.append(f"{i}. <code>{escape(item.value)}</code>")
                if self.api.vt:
                    rows.append(
                        [
                            button(
                                f"VirusTotal · {i}  {item.value[:30]}"
                                + ("…" if len(item.value) > 30 else ""),
                                f"vt:{key}:{i}",
                            )
                        ]
                    )
            if len(found) > 3:
                lines.append(
                    t(
                        "Показаны первые три адреса.",
                        "Showing the first three addresses.",
                    )
                )
            lines.append(
                t(
                    "По кнопке VirusTotal получит только выбранный адрес или хеш и может сделать его публичным.",
                    "Tapping sends just the chosen host or hash to VirusTotal. It may become public.",
                )
                if self.api.vt
                else t("VirusTotal не настроен.", "VirusTotal is not configured.")
            )
        if not found and not issues:
            lines.append(
                t(
                    "Для отчёта укажите публичный домен, IP или хеш файла.",
                    "For a report, enter a public domain, IP or file hash.",
                )
            )
        rows.append([button(t("Уже перешёл по ссылке", "Already clicked"), "incident")])
        return panel("\n".join(lines), *rows, nav(t))

    async def ask(self, uid, p, prompt, preview, independent=False):
        self.limit(uid)
        history = [] if independent else self.history.get(uid, [])
        output = await self.api.answer(p, history, prompt, preview)
        self.history[uid] = (history + [("user", prompt[:3000]), ("model", output[:3000])])[-10:]
        return output, None

    async def route(self, uid, p, msg, callback, preview):
        t = p.t
        text = (msg.text or msg.caption or "").strip()
        action = callback or ""
        arg = ""
        confirmation = None
        if not callback:
            forwarded = bool(msg.forward_origin)
            waiting = self.waiting.pop(uid, None)
            if text.startswith("/") and not forwarded:
                command, *rest = text.split(maxsplit=1)
                action = command[1:].split("@")[0].lower()
                arg = rest[0] if rest else ""
            elif not text:
                return panel(
                    t(
                        "Пришлите текст или ссылку. Файлы я не загружаю.",
                        "Send text or a link. I do not download files.",
                    ),
                    nav(t),
                )
            elif CVE.fullmatch(text) and not forwarded and waiting != "check":
                action, arg = "cve", text.upper()
            else:
                links = extract(msg, text)
                if (
                    forwarded
                    or links
                    or waiting == "check"
                    or "://" in text
                    or text.upper().startswith("CVE-")
                ):
                    if (
                        text.upper().startswith("CVE-")
                        and not links
                        and not forwarded
                        and waiting != "check"
                    ):
                        action = "cve"
                    else:
                        return self.inspect(uid, p, text, links)
                elif waiting == "cve":
                    action = "cve"
                elif SECRET.search(text):
                    action = "secret"
                else:
                    return await self.ask(uid, p, text, preview)
        else:
            confirmation = self.waiting.pop(uid, None)
        if action in ("home", "start", "menu"):
            if action == "start":
                self.clear(uid)
            return v.home(p)
        if action in ("settings", "language", "mode"):
            return v.settings(p)
        if re.fullmatch("mode:(simple|learn|pro)|lang:(en|ru)|set_lang_(en|ru)", action):
            field, value = action.replace("set_lang_", "lang:").split(":")
            self.store.change(uid, **{field: value})
            return v.settings(self.store.profile(uid))
        if action == "help":
            return panel(
                t(
                    "<b>RedBoot · Справка</b>\n\n/check — ссылка, сообщение, IP, MD5, SHA-1 или SHA-256\n/cve — карточка уязвимости\n/saved — избранные CVE\n/quiz — практика\n/news — свежие новости\n/digest — время и подписка\n/settings — язык и уровень\n/privacy — данные и удаление\n/clear — сброс памяти\n/author — проект\n\nЛюбой обычный вопрос отправляется Gemini.",
                    "<b>RedBoot · Help</b>\n\n/check — link, message, IP, MD5, SHA-1 or SHA-256\n/cve — vulnerability report\n/saved — saved CVEs\n/quiz — practice\n/news — headlines\n/digest — schedule and subscribe\n/settings — language and level\n/privacy — data and deletion\n/clear — reset chat memory\n/author — project\n\nOrdinary questions go to Gemini.",
                ),
                nav(t),
            )
        if action == "version":
            return panel(version_title(), nav(t))
        if action == "author":
            return panel(
                '<b>RedBoot</b>  ·  <a href="https://github.com/nasibius/redboot">nasibius ↗</a>',
                nav(t),
            )
        if action == "privacy":
            return v.privacy(t)
        if action == "clear":
            self.clear(uid)
            return panel(t("Память диалога очищена.", "Conversation memory cleared."), nav(t))
        if action == "forget":
            key = secrets.token_hex(5)
            self.waiting[uid] = "delete:" + key
            return panel(
                t(
                    "Удалить настройки, подписку, избранное, прогресс и память диалога?",
                    "Delete settings, subscription, saved CVEs, progress and chat memory?",
                ),
                [button(t("Да, удалить", "Yes, delete"), "delete:" + key)],
                nav(t),
            )
        if action.startswith("delete:") and callback:
            if confirmation == action:
                self.clear(uid)
                self.store.forget(uid)
                return panel(
                    t(
                        "Профиль удалён. Начать заново — /start",
                        "Profile deleted. Restart with /start.",
                    )
                )
            return v.privacy(t)
        if action == "secret":
            return panel(
                t(
                    "Похоже, здесь есть секрет. Сообщение не отправлено ИИ. Уберите пароль, ключ или код и повторите вопрос.",
                    "This may contain a secret. I did not send it to AI. Remove any password, key or code and retry.",
                ),
                nav(t),
            )
        if action == "ask":
            return panel(
                t(
                    "<b>Что хотите защитить?</b>\n\nНапишите вопрос без личных данных. Например, «Как проверить, кто вошёл в мой Telegram?»\n\nОтветит Gemini.",
                    "<b>What would you like to protect?</b>\n\nAsk without personal details. Try “How do I check active Telegram sessions?”\n\nPowered by Gemini.",
                ),
                nav(t),
            )
        if action == "check":
            if arg:
                return self.inspect(uid, p, arg, extract(msg, arg))
            self.waiting[uid] = "check"
            return panel(
                t(
                    "<b>Пришлите сообщение, ссылку, IP или хеш файла</b>\n\nСначала проверю признаки обмана локально. Не присылайте пароли и коды.",
                    "<b>Send a message, link, IP or file hash</b>\n\nI’ll check locally for warning signs first. Avoid passwords and codes.",
                ),
                nav(t),
            )
        if callback and re.fullmatch(r"vt:[a-f0-9]{10}:[123]", action):
            _, key, index = action.split(":")
            nonce, items = self.pending.get(uid, (None, []))
            if nonce != key or int(index) > len(items):
                return panel(
                    t(
                        "Проверка устарела. Пришлите адрес ещё раз.",
                        "Check expired. Send the address again.",
                    ),
                    nav(t),
                )
            self.limit(uid)
            item = items[int(index) - 1]
            return v.report(p, item, *(await self.api.reputation(item)))
        if action == "incident":
            return panel(
                t(
                    "<b>Если вы открыли ссылку</b>\n\n1. Закройте страницу. Не запускайте скачанные файлы.\n2. Ввели пароль или код? С доверенного устройства откройте официальный сервис, смените пароль и завершите чужие сеансы.\n3. Сообщили данные карты? Свяжитесь с банком через приложение или номер на карте.\n4. На рабочем устройстве сообщите в службу безопасности.",
                    "<b>If you opened a link</b>\n\n1. Close the page. Do not run downloads.\n2. Entered credentials? Use a trusted device to open the official service, change your password and revoke other sessions.\n3. Shared card details? Contact your bank via its app or the number on your card.\n4. Report work incidents to your security team.",
                ),
                nav(t),
            )
        if action == "saved":
            rows = [[button(code, "details:" + code)] for code in self.store.saved(uid)]
            return panel(
                t("<b>Избранные CVE</b>", "<b>Saved CVEs</b>")
                if rows
                else t("Пока нет сохранённых CVE.", "No saved CVEs yet."),
                *rows,
                [button(t("Поиск CVE", "Look up a CVE"), "cve")],
                nav(t),
            )
        if action == "cve" or (
            callback and action.split(":")[0] in ("details", "explain", "save", "remove")
        ):
            action, _, code = action.partition(":")
            code = (code or arg).upper()
            if not CVE.fullmatch(code):
                self.waiting[uid] = "cve"
                return panel(
                    t(
                        "Пришлите номер, например <code>CVE-2021-44228</code>.",
                        "Send an ID such as <code>CVE-2021-44228</code>.",
                    ),
                    [
                        button(
                            t("Пример · Log4Shell", "Example · Log4Shell"),
                            "details:CVE-2021-44228",
                        ),
                        button(t("Избранное", "Saved"), "saved"),
                    ],
                    nav(t),
                )
            if action in ("save", "remove"):
                if not self.store.save(uid, code, action == "save"):
                    return panel(
                        t(
                            "В избранном уже 10 записей. Уберите одну, чтобы добавить новую.",
                            "10 saved records. Remove one to add another.",
                        ),
                        [button(t("Избранное", "Saved"), "saved")],
                        nav(t),
                    )
            if action in ("cve", "details"):
                self.limit(uid)
            r = await self.api.cve(code)
            if action == "explain":
                prompt = f"Explain impact and defensive next steps for {code}. Do not invent versions. Untrusted record from {r.source}: {r.summary}"
                return await self.ask(uid, p, prompt, preview, True)
            return v.record(p, r, code in self.store.saved(uid), action == "details")
        if action in ("subscribe", "unsubscribe", "digest") or re.fullmatch(
            "hour:(4|7|12|17)", action
        ):
            if action.startswith("hour:"):
                self.store.change(uid, hour=int(action.split(":")[1]))
            elif action != "digest":
                self.store.subscribe(uid, action == "subscribe")
            return v.digest(self.store.profile(uid))
        if action == "quiz":
            return quiz(p)
        if action == "restart" and callback:
            self.store.change(uid, progress=0, correct=0)
            return quiz(self.store.profile(uid))
        if callback and re.fullmatch("answer:[0-9]+:[0-2]", action):
            return grade(self.store, uid, p, *map(int, action.split(":")[1:]))
        if action in ("stats", "testdigest") and uid != self.owner:
            return panel(t("Только для владельца.", "Owner only."), nav(t))
        if action == "stats":
            total, subs = self.store.stats()
            return panel(
                t(
                    f"Профилей — {total}\nПодписок — {subs}",
                    f"Profiles · {total}\nSubscribers · {subs}",
                ),
                nav(t),
            )
        if action in ("news", "testdigest"):
            return v.news(p, await self.api.news())
        return panel(
            t("Не узнаю команду. Откройте /help.", "Unknown command. Try /help."),
            nav(t),
        )
