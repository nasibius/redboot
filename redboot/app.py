"""Telegram transport and daily delivery. Run a single polling worker per token."""

import asyncio
import hashlib
import logging
import os
import socket
import time
from contextlib import suppress
from datetime import datetime, timezone
from weakref import WeakValueDictionary

from dotenv import load_dotenv
from telegram import BotCommand, LinkPreviewOptions
from telegram.error import BadRequest, Forbidden, RetryAfter, TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    Defaults,
    MessageHandler,
    filters,
)

from . import views, watch
from .router import Router
from .services import Congested, Limited, Missing, Services, Unavailable
from .storage import Store
from .traffic import HANDLERS, Outbox, UpdateQueue

LOG = logging.getLogger("redboot")
COMMANDS = [
    ("start", "Начать новый диалог", "New conversation"),
    ("check", "Проверить сообщение без ИИ", "Check a message privately"),
    ("incident", "Помощь после инцидента", "Get recovery steps"),
    ("cve", "Проверить уязвимость", "Look up a vulnerability"),
    ("clear", "Забыть контекст", "Clear chat memory"),
    ("settings", "Язык, ответы и данные", "Language, replies and privacy"),
]


async def deliver(router, bot, now):
    day = now.date().isoformat()
    due = router.store.due(now.hour, day)
    if not due:
        return
    try:
        items = await router.api.news()
    except Unavailable:
        return
    signature = hashlib.sha256("\n".join(row[3] for row in items).encode()).hexdigest()
    for uid, last in due:
        if last == signature:
            continue
        if not router.store.subscribed(uid):
            continue
        p = router.store.profile(uid)
        if p.hour != now.hour:
            continue
        text, markup = views.news(p, items)
        try:
            await bot.send_message(uid, text, parse_mode="HTML", reply_markup=markup)
        except Forbidden:
            router.store.subscribe(uid, False)
        except RetryAfter:
            break
        except TelegramError:
            continue
        else:
            router.store.change(uid, last_news=signature, last_day=day)
        await asyncio.sleep(0.1)


class Interface:
    def __init__(self, router):
        self.router = router
        self.locks = WeakValueDictionary()

    def busy(self):
        queue = getattr(self.router.api, "queue", None)
        return isinstance(queue, UpdateQueue) and (queue.active >= 10 or queue.qsize() > 0)

    async def handle(self, update, context):
        chat = update.effective_chat
        user = update.effective_user
        msg = update.effective_message
        query = update.callback_query
        if not chat or not user or chat.type != "private" or chat.id != user.id or not msg:
            return
        if query:
            with suppress(TelegramError):
                await query.answer()
        uid = user.id
        async with self.locks.setdefault(uid, asyncio.Lock()):
            started = time.monotonic()
            outcome = "ok"
            profile = await self.router.store.load_profile(uid)
            t = profile.t

            async def typing():
                await asyncio.sleep(0.6)
                while not self.busy():
                    with suppress(TelegramError):
                        await context.bot.send_chat_action(uid, "typing", read_timeout=2)
                    await asyncio.sleep(4.5)

            indicator = None if self.busy() else asyncio.create_task(typing())
            try:
                text, markup = await self.router.route(
                    uid, profile, msg, query.data if query else None
                )
            except Missing:
                outcome = "missing"
                text, markup = views.panel(
                    t(
                        "Отчёт не найден. Проверьте адрес или номер.",
                        "Report not found. Check your input.",
                    ),
                    views.nav(t),
                )
            except Limited:
                outcome = "limited"
                text, markup = views.panel(
                    t(
                        "Лимит запросов. Повторите чуть позже.",
                        "Rate limit reached. Try again later.",
                    ),
                    views.nav(t),
                )
            except Unavailable:
                outcome = "error"
                text, markup = views.panel(
                    t(
                        "Сервис сейчас недоступен. Попробуйте позже или выберите другой инструмент.",
                        "Service unavailable. Please retry later or use another tool.",
                    ),
                    views.nav(t),
                )
            except Exception as exc:
                outcome = "error"
                LOG.error("Handler failed (%s)", type(exc).__name__)
                text, markup = views.panel(
                    t(
                        "Не удалось обработать запрос. Попробуйте /start.",
                        "Request failed. Try /start.",
                    ),
                    views.nav(t),
                )
            finally:
                if indicator is not None:
                    indicator.cancel()
                    await asyncio.gather(indicator, return_exceptions=True)
            if isinstance(self.router.api, Services):
                self.router.api.observe(started, outcome)
            if markup is None:
                await self.deliver_reply(context.bot, uid, text, markup)
                return
            if query and not query.data.startswith(("vt:", "explain:", "step:")):
                try:
                    await query.edit_message_text(text, parse_mode="HTML", reply_markup=markup)
                    return
                except BadRequest as exc:
                    if "not modified" in str(exc).lower():
                        return
            await self.deliver_reply(context.bot, uid, text, markup)

    @staticmethod
    async def deliver_reply(bot, uid, text, markup):
        if markup is None:
            for part in views.chunks(text):
                await bot.send_message(uid, views.rich(part), parse_mode="HTML")
        else:
            await bot.send_message(uid, text, parse_mode="HTML", reply_markup=markup)

    async def drain(self, context):
        # FIFO admission, bounded parallelism, separate from the PTB update
        # workers. Local checks and /clear remain responsive during a burst.
        pending = self.router.backlog
        if not pending:
            return
        capacity = 8 - sum(job.active for job in pending.values())
        now = time.monotonic()
        ready = self.router.api.retry_ready()
        for uid, job in pending.items():
            if capacity <= 0:
                break
            if job.active or (not ready and now < job.expires):
                continue
            job.active = True
            capacity -= 1
            context.application.create_task(self.resume(context.bot, uid, job))

    async def resume(self, bot, uid, job):
        router = self.router
        async with self.locks.setdefault(uid, asyncio.Lock()):
            if router.backlog.get(uid) is not job:
                return
            retry = False
            try:
                p = router.store.profile(uid)
                if time.monotonic() >= job.expires:
                    result = views.panel(
                        p.t(
                            "Время ожидания истекло. Повторите вопрос или используйте /check и /incident.",
                            "The queue timed out. Please resend your question or use /check and /incident.",
                        )
                    )
                    router.api.counters["expired"] += 1
                else:
                    result = await router.ask(uid, p, job.prompt, queued=True)
                await self.deliver_reply(bot, uid, *result)
                router.api.counters["deferred_sent"] += 1
            except Congested:
                retry = True
                job.active = False
                router.backlog.move_to_end(uid)
            except TelegramError:
                # Telegram may have accepted an ambiguous delivery. Never replay it.
                router.api.counters["deferred_failed"] += 1
            finally:
                if not retry:
                    router.backlog.pop(uid, None)


async def health(reader, writer):
    """Optional liveness probe for a web-service host. No bot data is exposed."""
    try:
        async with asyncio.timeout(3):
            request = (await reader.readuntil(b"\r\n\r\n")).split(b"\r\n", 1)[0].split()
            ok = (
                len(request) == 3
                and request[0] in (b"GET", b"HEAD")
                and request[1] in (b"/", b"/healthz")
            )
            status = b"200 OK" if ok else b"404 Not Found"
            writer.write(
                b"HTTP/1.1 " + status + b"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            )
            await writer.drain()
    except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
        pass
    finally:
        writer.close()


async def log_error(update, context):
    LOG.error("Update failed (%s)", type(context.error).__name__)


async def ready(context):
    """The job queue starts after Telegram polling has been initialized."""
    app = context.application
    if not (app.running and app.updater.running):
        return
    address = os.getenv("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"READY=1", address)
    LOG.warning("RedBoot ready")


def build(token, router):
    interface = Interface(router)
    router.api.queue = UpdateQueue()

    async def start(app):
        if os.getenv("PORT"):
            app.bot_data["health_server"] = await asyncio.start_server(
                health, host="0.0.0.0", port=int(os.environ["PORT"]), limit=4096
            )
        for language, index in [("", 2), ("ru", 1)]:
            with suppress(TelegramError):
                await app.bot.set_my_commands(
                    [BotCommand(row[0], row[index]) for row in COMMANDS],
                    language_code=language,
                )
        app.job_queue.run_once(ready, 1, job_kwargs={"misfire_grace_time": None})

    async def stop(app):
        if server := app.bot_data.get("health_server"):
            server.close()
            await server.wait_closed()
        await router.api.http.aclose()
        router.store.db.close()

    async def alerts(context):
        await watch.deliver_alerts(router, context.bot)

    async def scheduled(context):
        await deliver(router, context.bot, datetime.now(timezone.utc))

    app = (
        Application.builder()
        .token(token)
        .update_queue(router.api.queue)
        .concurrent_updates(HANDLERS)
        .rate_limiter(Outbox(router.api.counters))
        .defaults(Defaults(link_preview_options=LinkPreviewOptions(is_disabled=True)))
        .post_init(start)
        .post_shutdown(stop)
        .build()
    )
    app.add_handler(CallbackQueryHandler(interface.handle))
    app.add_handler(
        MessageHandler(filters.ChatType.PRIVATE & filters.UpdateType.MESSAGE, interface.handle)
    )
    app.add_error_handler(log_error)
    app.job_queue.run_repeating(
        interface.drain, interval=1, first=2, job_kwargs={"max_instances": 1}
    )
    app.job_queue.run_repeating(scheduled, interval=300, first=15, job_kwargs={"max_instances": 1})
    app.job_queue.run_repeating(alerts, interval=3600, first=90, job_kwargs={"max_instances": 1})
    return app


def main():
    load_dotenv(".env")
    token = os.getenv("TELEGRAM_TOKEN")
    if not token:
        raise SystemExit("Set TELEGRAM_TOKEN in .env")
    # Third-party exceptions may contain Bot API paths. Never print them.
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s %(message)s")
    for name in ("telegram", "httpx", "httpcore", "apscheduler"):
        logging.getLogger(name).disabled = True
        logging.getLogger(name).propagate = False
        logging.getLogger(name).addHandler(logging.NullHandler())
    try:
        store = Store(os.getenv("DB_PATH") or "subscribers.db")
        app = build(token, Router(store, Services(store=store), int(os.getenv("OWNER_ID") or 0)))
        app.run_polling(allowed_updates=["message", "callback_query"], drop_pending_updates=False)
    except Exception as exc:
        raise SystemExit(f"RedBoot startup failed ({type(exc).__name__})") from None
