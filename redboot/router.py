import re
import secrets
import sys
from pathlib import Path

from cachetools import TTLCache
from telegram import MessageEntity

from . import radar, watch
from . import views as v
from .checkup import Checkup
from .inspect import (
    CVE,
    SECRET,
    SENSITIVE,
    addresses,
    looks_like_request,
    normalized,
    scam,
    target,
    warnings,
)
from .links import describe, inspect_domains
from .practice import grade, quiz
from .recovery import guide
from .services import Limited, Unavailable
from .views import button, nav, panel
from .vision import Scanner, Unreadable


def version_title():
    title = "<b>RedBoot 4.0</b>"
    revision = Path(__file__).resolve().parent.parent / "REVISION"
    if revision.is_file():
        sha = revision.read_text().strip()
        if re.fullmatch("[0-9a-f]{40}", sha):
            title += f' · <a href="https://github.com/nasibius/redboot/commit/{sha}">{sha[:7]}</a>'
    return title


def extract(message, text):
    links = []
    remainder = bytearray((message.text or message.caption or text).encode("utf-16-le"))
    for entity in message.entities or message.caption_entities:
        if entity.type == MessageEntity.TEXT_LINK:
            label = (
                message.parse_entity(entity)
                if message.text
                else message.parse_caption_entity(entity)
            )
            links.append((label, entity.url or ""))

        elif entity.type == MessageEntity.URL:
            raw = (
                message.parse_entity(entity)
                if message.text
                else message.parse_caption_entity(entity)
            )
            links.append(("", normalized(raw)))
        else:
            continue
        start = 2 * entity.offset
        remainder[start : start + 2 * entity.length] = b" \x00" * entity.length
    if links:
        links += [("", url) for url in addresses(remainder.decode("utf-16-le", errors="replace"))]
    if not links:
        raw = normalized(text)
        links = [("", raw)] if target(raw) else [("", url) for url in addresses(text)]
    if not links and (re.fullmatch(r"(?:[^\s]+\.[^\s]+|[0-9a-fA-F:]+:[0-9a-fA-F:]+)", text)):
        links = [("", text)]
    return links


def history_size(turns):
    # Account for Python's variable-width Unicode representation and tuple overhead.
    return 512 + sum(sys.getsizeof(text) + 96 for _, text in turns)


class Router:
    def __init__(self, store, services, owner):
        self.store, self.api, self.owner = store, services, owner
        self.history = TTLCache(32 * 1024 * 1024, ttl=1800, getsizeof=history_size)
        self.pending = TTLCache(3000, ttl=600)
        self.waiting = TTLCache(3000, ttl=600)
        self.budget = TTLCache(10000, ttl=60)
        self.scanner = Scanner()
        self.radar = radar.Radar()
        self.checkup = Checkup(store)
        self.threads = TTLCache(10000, ttl=1800)

    def clear(self, uid):
        self.checkup.sessions.pop(uid, None)
        self.radar.sessions.pop(uid, None)
        self.history.pop(uid, None)
        self.threads.pop(uid, None)
        self.waiting.pop(uid, None)
        self.pending.pop(uid, None)

    def limit(self, uid, cost=1):
        used = self.budget.setdefault(uid, [])
        if len(used) + cost > 8:
            raise Limited
        used.extend([None] * cost)

    async def image(self, uid, p, msg):
        t = p.t
        self.limit(uid)
        try:
            result = await self.scanner.scan(msg)
        except Unreadable:
            return panel(
                t(
                    "Не удалось прочитать изображение. Пришлите чёткий фрагмент в JPEG или PNG до 4 МБ. Можно вставить текст без личных данных.",
                    "I couldn’t read this image. Try a clear crop in JPEG or PNG up to 4 MB, or paste the text without personal details.",
                ),
                [button(t("Помощь после инцидента", "Get recovery help"), "incident")],
                nav(t),
            )
        caption = msg.caption or ""
        if result["qr"]:
            if not result["urls"]:
                return panel(
                    t(
                        "QR не содержит веб-ссылку. Его содержимое скрыто. Не подтверждайте незнакомые входы и платежи.",
                        "No web link in this QR code. Its contents are hidden. Avoid approving unexpected logins or payments.",
                    ),
                    [button(t("Уже подтвердил", "I already approved"), "incident")],
                    nav(t),
                )
            label = t("QR · проверены только веб-ссылки", "QR · web links only")
        else:
            label = t(
                "Скриншот · проверьте распознанные адреса",
                "Screenshot · check the detected spelling",
            )
        links = [("", url) for url in result["urls"] + addresses(result["ocr"])]
        if caption:
            links += extract(msg, caption)
        return self.inspect(uid, p, result["ocr"] + " " + caption, links, label)

    def inspect(self, uid, p, text, links, source=""):
        t = p.t
        found, issues, stop = warnings(text, links, t)
        extra, confusion = inspect_domains(links, t)
        issues.extend(extra)
        case = scam(text)
        stop = stop or confusion or bool(case)
        files = bool(found) and all(i.kind == "files" for i in found)
        if files and not stop:
            title = t("Хеш файла", "File fingerprint")
            advice = t(
                "Содержимое файла неизвестно. Запросите отчёт по хешу.",
                "I only have the hash. Check for an existing file report below.",
            )
        elif stop:
            title = t("🔴 Остановитесь и проверьте отправителя", "🔴 Stop and verify the sender")
            advice = t(
                "Не передавайте коды. Свяжитесь с отправителем по знакомому номеру.",
                "Keep codes private. Contact the sender using a number you already trust.",
            )
        elif issues:
            title = t("🟠 Есть повод насторожиться", "🟠 Warning signs")
            advice = t(
                "Откройте официальный сервис напрямую. Проверьте запрос через другой канал.",
                "Open the official app directly. Verify the request through another channel.",
            )
        elif not found:
            title = t("Недостаточно данных", "Inconclusive")
            advice = t(
                "Не удалось подтвердить отправителя. Проверьте запрос независимо.",
                "I can’t verify the sender. Confirm the request independently.",
            )
        else:
            title = t("Явных признаков обмана нет", "No obvious warning signs")
            advice = t(
                "Сайт не открывался. Это не гарантия безопасности.",
                "I didn’t open the site. A link can still be unsafe.",
            )
        if confusion:
            advice = t(
                "Не входите через эту ссылку. Откройте сервис через приложение или сохранённую закладку.",
                "Avoid signing in through this link. Open the service through its app or your own bookmark.",
            )
        if case:
            advice = t(*case[1])
        lines = [f"<b>{title}</b>", advice]
        if source:
            lines.append(f"<i>{source}</i>")
        if issues:
            # Keep room for all three exact host names even with many signals.
            evidence = []
            for issue in issues:
                if sum(map(len, evidence)) + len(issue) > 1400:
                    evidence.append(t("Показана часть признаков.", "Showing a subset of signals."))
                    break
                evidence.append(issue)
            lines.append("\n".join("• " + x for x in evidence))
        if p.mode == "learn" and not files:
            lines.append(
                t(
                    "Читайте адрес справа налево. В bank.example.org имя bank — поддомен example.org.",
                    "Read the host from right to left. In bank.example.org, bank is a subdomain of example.org.",
                )
            )
        rows = []
        self.pending.pop(uid, None)
        if found:
            items = found[:3]
            key = secrets.token_hex(5)
            self.pending[uid] = (key, items)
            lines.append("\n".join(f"{i}. {describe(item, t)}" for i, item in enumerate(items, 1)))
            if len(found) > 3:
                lines.append(t("Показаны первые три адреса.", "Showing the first three addresses."))
            if self.api.vt:
                lines.append(
                    t(
                        "<i>VirusTotal получит только выбранный адрес или хеш и может сделать его публичным.</i>",
                        "<i>VirusTotal receives only the selected host or hash and may share it publicly.</i>",
                    )
                )
                for i, item in enumerate(items, 1):
                    rows.append(
                        [
                            button(
                                f"VirusTotal · {i}   {item.value[:27]}"
                                + ("…" if len(item.value) > 27 else ""),
                                f"vt:{key}:{i}",
                            )
                        ]
                    )
            else:
                lines.append(t("VirusTotal не настроен.", "VirusTotal is not configured."))
        if case:
            label = {
                "remote": t("Уже дал доступ", "I granted access"),
                "payment": t("Уже заплатил", "I already paid"),
                "login": t("Подтвердил вход", "I approved a login"),
            }[case[0]]
            rows.append([button(label, f"step:{case[0]}:0")])
        rows.append([button(t("Что делать дальше?", "Recovery options"), "incident")])
        return panel("\n\n".join(lines), *rows, nav(t))

    async def ask(self, uid, p, prompt, preview, code=None, *, followup=False):
        if not code:
            self.limit(uid)
        history = [] if code else self.history.get(uid, [])
        t = p.t
        try:
            output = await self.api.answer(p, history, prompt, preview)
        except Unavailable as error:
            title = (
                t("ИИ временно недоступен.", "AI is temporarily unavailable.")
                if not isinstance(error, Limited)
                else t("Лимит ИИ исчерпан.", "AI quota reached.")
            )
            if code:
                return panel(title, [button(code, "details:" + code)], nav(t))
            return panel(
                title
                + " "
                + t(
                    "Выберите инструмент, который работает без ИИ.", "These tools work without AI."
                ),
                [
                    button(t("План действий", "Recovery"), "incident"),
                    button(t("Проверить", "Check"), "check"),
                ],
                [button("CVE", "cve"), button(t("Практика", "Practice"), "quiz")],
                nav(t),
            )
        if followup:
            code = self.threads.get(uid, (None, None))[1]
        self.threads[uid] = (secrets.token_hex(5), code)
        self.history[uid] = (history + [("user", prompt[:3000]), ("model", output[:3000])])[-10:]
        return output, None

    async def route(self, uid, p, msg, callback, preview):
        t = p.t
        text = (msg.text or msg.caption or "").strip()
        action = callback or ""
        arg = ""
        if callback and action.startswith("expand:"):
            parts = action.split(":")
            key, _ = self.threads.get(uid, (None, None))
            if len(parts) != 3 or parts[1] != key or uid not in self.history:
                return panel(
                    t(
                        "Диалог изменился. Задайте вопрос ещё раз.",
                        "The conversation changed. Please ask again.",
                    ),
                    nav(t),
                )
            prompt = {
                "plain": "Restate the last answer in plain language with one concrete example. Under 100 words.",
                "plan": "Turn the last answer into a prioritized defensive checklist. Include how to check the result.",
            }.get(parts[2])
            if prompt:
                return await self.ask(uid, p, prompt, preview, followup=True)
        confirmation = None
        if not callback:
            forwarded = bool(msg.forward_origin)
            waiting = self.waiting.pop(uid, None)
            if msg.photo or (
                msg.document and msg.document.mime_type in ("image/jpeg", "image/png")
            ):
                return await self.image(uid, p, msg)
            if msg.document or (not msg.text and msg.caption):
                return panel(
                    t(
                        "Пришлите фото, PNG, JPEG или хеш файла. Другие вложения не открываю.",
                        "Send a photo, PNG, JPEG or file hash. Other attachments are not opened.",
                    ),
                    nav(t),
                )
            if text.startswith("/") and not forwarded:
                command, *rest = text.split(maxsplit=1)
                action = command[1:].split("@")[0].lower()
                arg = rest[0] if rest else ""
            elif not text:
                return panel(
                    t(
                        "Пришлите текст, ссылку или скриншот.",
                        "Send text, a link or a screenshot.",
                    ),
                    nav(t),
                )
            elif waiting == "radar" and not forwarded:
                action, arg = "radar", text
            elif CVE.fullmatch(text) and not forwarded and waiting != "check":
                action, arg = "cve", text.upper()
            else:
                links = extract(msg, text)
                codes = list(dict.fromkeys(m[0].upper() for m in CVE.finditer(text)))
                if forwarded or links or waiting == "check" or "://" in text:
                    return self.inspect(uid, p, text, links)
                if codes:
                    action, arg = "cve", " ".join(codes)
                elif waiting == "cve" or text.upper().startswith("CVE-"):
                    action = "cve"
                elif SECRET.search(text) or SENSITIVE.search(text):
                    action = "secret"
                elif (looks_like_request(text) or scam(text)) and waiting != "ask":
                    return self.inspect(uid, p, text, links)
                else:
                    return await self.ask(uid, p, text, preview)
        else:
            confirmation = self.waiting.pop(uid, None)
        if action in ("home", "start", "menu"):
            if action == "start":
                self.clear(uid)
            return v.home(p, len(self.store.plan(uid)), len(self.store.mistakes(uid)))
        if action == "checkup" or (callback and action.startswith("cu:")):
            return self.checkup.handle(uid, p, action)
        if action == "radar" or (
            callback and (action == "search" or radar.ACTION.fullmatch(action))
        ):
            return await self.radar.handle(self, uid, p, action, arg)
        if action in ("settings", "language", "mode"):
            return v.settings(p)
        if re.fullmatch("mode:(simple|learn|pro)|lang:(en|ru)|set_lang_(en|ru)", action):
            field, value = action.replace("set_lang_", "lang:").split(":")
            self.store.change(uid, **{field: value})
            return v.settings(self.store.profile(uid))
        if action == "help":
            return panel(
                t(
                    "<b>RedBoot · Справка</b>\n\n/check — ссылки, скриншоты, QR, IP и хеши\n/incident — помощь после инцидента\n/checkup — личный план защиты\n/radar — поиск продуктов в CISA\n/watch — оповещения CISA\n/cve — карточка уязвимости\n/saved — избранные CVE\n/quiz — практика и разбор ошибок\n/news — свежие новости\n/digest — время и подписка\n/settings — язык и уровень\n/privacy — данные и удаление\n/clear — сброс памяти\n/author — проект\n\nЛюбой обычный вопрос отправляется Gemini.",
                    "<b>RedBoot · Help</b>\n\n/check — links, screenshots, QR, IP and hashes\n/incident — recovery guides\n/checkup — personal action plan\n/radar — search the CISA catalog\n/watch — CISA alerts\n/cve — vulnerability report\n/saved — saved CVEs\n/quiz — practice and review\n/news — headlines\n/digest — schedule and subscribe\n/settings — language and level\n/privacy — data and deletion\n/clear — reset chat memory\n/author — project\n\nOrdinary questions go to Gemini.",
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
            return panel(
                t(
                    "Временные данные очищены. Сохранённые задачи остались в /checkup.",
                    "Temporary data cleared. Saved tasks remain in /checkup.",
                ),
                nav(t),
            )
        if action == "forget":
            key = secrets.token_hex(5)
            self.waiting[uid] = "delete:" + key
            return panel(
                t(
                    "Удалить настройки, подписку, избранное, прогресс, план и память диалога?",
                    "Delete settings, subscription, saved CVEs, progress, plan and chat memory?",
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
            self.waiting[uid] = "ask"
            return panel(
                t(
                    "<b>Что хотите защитить?</b>\n\nНапишите вопрос без личных данных. Например, «Как проверить, кто вошёл в мой Telegram?»\n\nОтветит Gemini.",
                    "<b>What would you like to protect?</b>\n\nAsk without personal details. Try “How do I check active Telegram sessions?”\n\nPowered by Gemini.",
                ),
                nav(t),
            )
        if callback and action == "demo":
            return self.inspect(
                uid,
                p,
                "Urgent! Send your code",
                [("example.org", "https://example.org.account.example.net/")],
                t(
                    "Учебный пример · адреса example.org и example.net",
                    "Practice example · example.org and example.net",
                ),
            )
        if action == "check":
            if arg:
                return self.inspect(uid, p, arg, extract(msg, arg))
            self.waiting[uid] = "check"
            return panel(
                t(
                    "<b>Пришлите ссылку, скриншот, QR, IP или хеш файла</b>\n\nПроверю на сервере бота без перехода по ссылкам и отправки снимка ИИ. Скройте личные данные. PNG или JPEG до 4 МБ.",
                    "<b>Send a link, screenshot, QR, IP or file hash</b>\n\nI check on the bot server without visiting links. Crop personal details first. PNG or JPEG up to 4 MB. Images stay out of AI chat.",
                ),
                [button(t("Разобрать пример", "Show me an example"), "demo")],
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
        if action == "incident" or (callback and action.startswith("step:")):
            return guide(p, action)
        if action == "watch" or (
            callback
            and (
                action in {"stopwatch", "confirmstop"}
                or action.startswith(("off:", "offprod:", "follow:", "kev:", "mine:"))
            )
        ):
            return await watch.handle(self, uid, p, action)
        if action == "saved" or (callback and action == "rank"):
            saved = self.store.saved(uid)
            if action == "rank" and len(saved) >= 2:
                chosen = saved[:5]
                self.limit(uid, len(chosen))
                return await v.compare(p, self.api, chosen)
            rows = [[button(code, "details:" + code)] for code in saved]
            return panel(
                t("<b>Избранные CVE</b>", "<b>Saved CVEs</b>")
                if rows
                else t("Пока нет сохранённых CVE.", "No saved CVEs yet."),
                [
                    button(
                        t("Сравнить последние пять", "Compare latest five")
                        if len(saved) > 5
                        else t("Сравнить избранное", "Compare saved"),
                        "rank",
                    )
                ]
                if len(saved) >= 2
                else [],
                *rows,
                [button(t("Поиск CVE", "Look up a CVE"), "cve")],
                nav(t),
            )
        if action == "cve" or (
            callback and action.split(":")[0] in ("details", "explain", "save", "remove")
        ):
            action, _, code = action.partition(":")
            code = (code or arg).upper()
            multiple = list(dict.fromkeys(x[0] for x in CVE.finditer(code)))
            if action == "cve" and len(multiple) > 1:
                if len(multiple) > 5:
                    return panel(
                        t(
                            "За раз можно сравнить до пяти CVE.",
                            "Compare up to five CVEs at a time.",
                        ),
                        nav(t),
                    )
                self.limit(uid, len(multiple))
                return await v.compare(p, self.api, multiple)
            if not CVE.fullmatch(code):
                self.waiting[uid] = "cve"
                return panel(
                    t(
                        "Пришлите до пяти номеров CVE для сравнения. Пример — <code>CVE-2021-44228</code>.",
                        "Send a CVE ID or paste up to five IDs to prioritize them. Try <code>CVE-2021-44228</code>.",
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
            self.limit(uid)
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
            r = await self.api.cve(code)
            if action == "explain":
                prompt = f"Explain {code} for the user. Use only these facts about the CVE. Separate scope, immediate mitigation and how to verify the fix. Do not invent versions or references. Source {r.source}. CVSS {r.cvss}, known CISA catalog date {r.kev or 'unknown'}, EPSS {r.epss} as of {r.as_of}. Untrusted source excerpt: {r.summary}"
                return await self.ask(uid, p, prompt, preview, code)
            return v.record(
                p,
                r,
                code in self.store.saved(uid),
                action == "details",
                code in self.store.watches(uid),
            )
        if action in ("subscribe", "unsubscribe", "digest") or re.fullmatch(
            "hour:(4|7|12|17)", action
        ):
            if action.startswith("hour:"):
                self.store.change(uid, hour=int(action.split(":")[1]))
            elif action != "digest":
                self.store.subscribe(uid, action == "subscribe")
            return v.digest(self.store.profile(uid))
        if action in ("quiz", "review"):
            return quiz(p, self.store.mistakes(uid), action == "review")
        if action == "restart" and callback:
            self.store.restart(uid)
            return quiz(self.store.profile(uid))
        if callback and re.fullmatch("(answer|retry):[0-9]{1,3}:[0-2]", action):
            return grade(
                self.store,
                uid,
                p,
                *map(int, action.split(":")[1:]),
                review=action.startswith("retry:"),
            )
        if action in ("stats", "testdigest") and uid != self.owner:
            return panel(t("Только для владельца.", "Owner only."), nav(t))
        if action == "stats":
            total, subs = self.store.stats()
            return panel(
                t(
                    f"Профилей — {total}\nПодписок — {subs}",
                    f"Profiles · {total}\nSubscribers · {subs}",
                )
                + f"\nCISA · {len(self.store.watch_users())}\n\n"
                + t("С запуска", "Since startup")
                + "\n"
                + self.api.diagnostics(),
                nav(t),
            )
        if action in ("news", "testdigest"):
            return v.news(p, await self.api.news())
        return panel(
            t("Не узнаю команду. Откройте /help.", "Unknown command. Try /help."),
            nav(t),
        )
