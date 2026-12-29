import asyncio
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
from telegram import Message, Update
from telegram.error import Forbidden

from redboot import views
from redboot.app import Interface, deliver
from redboot.inspect import Target, analyse, target
from redboot.practice import QUESTIONS
from redboot.router import Router
from redboot.services import Limited, Record, Services, articles
from redboot.storage import Profile, Store


def message(text, **other):
    return Message.de_json(
        {
            "message_id": 3,
            "date": 1,
            "chat": {"id": 1, "type": "private"},
            "from": {"id": 1, "first_name": "Test", "is_bot": False, "language_code": "ru"},
            "text": text,
            **other,
        },
        None,
    )


class InputTests(unittest.TestCase):
    def test_hosts(self):
        for raw in (
            "127.0.0.1",
            "192.168.1.1",
            "localhost",
            "db.local",
            "example.internal",
            "224.0.0.1",
            "::1",
            "[::1]",
            "http://[broken",
            "http://a.co:99999",
            "file:///private",
            "1.2.3",
            "a.b/",
            "https://x.org\\@y.com",
        ):
            self.assertIsNone(target(raw), raw)
        self.assertEqual(
            target("https://demo:p@EXAMPLE.COM:443/a?id=xyz#t"), Target("domains", "example.com")
        )
        self.assertEqual(target("8.8.8.8").kind, "ip_addresses")
        self.assertEqual(target("2606:4700:4700::1111").kind, "ip_addresses")
        self.assertEqual(target("пример.рф").value, "xn--e1afmkfd.xn--p1ai")
        for size in (32, 40, 64):
            self.assertEqual(target("A" * size), Target("files", "a" * size))

    def test_hidden_destination(self):
        items, issues = analyse(
            "urgent OTP", [("bank.com", "http://bank.com@bit.ly/x")], Profile("en").t
        )
        self.assertEqual(items, [Target("domains", "bit.ly")])
        self.assertGreaterEqual(len(issues), 5)

    def test_no_clean_verdict(self):
        text, _ = views.report(Profile("ru"), target("example.com"), {"timeout": 1}, None)
        self.assertIn("Недостаточно данных", text)

    def test_render(self):
        self.assertNotIn("<script>", views.rich("**<script>**"))
        parts = list(views.chunks("😄" * 4300))
        self.assertTrue(all(len(s.encode("utf-16-le")) <= 8192 for s in parts))
        self.assertEqual("".join(parts), "😄" * 4300)

    def test_legacy_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.db"
            db = sqlite3.connect(path)
            db.executescript(
                "CREATE TABLE subscribers(user_id INTEGER PRIMARY KEY); INSERT INTO subscribers VALUES(9);"
            )
            db.close()
            s = Store(path)
            self.assertTrue(s.profile(9).subscribed)
            s.change(9, lang="ru", mode="pro")
            s.db.close()
            s = Store(path)
            self.assertEqual(s.profile(9).mode, "pro")
            self.assertEqual(s.stats(), (1, 1))
            s.db.close()


class Routing(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.s = Store(":memory:")
        self.addCleanup(self.s.db.close)
        self.api = AsyncMock()
        self.api.answer.return_value = "answer"
        self.api.vt = True
        self.api.reputation.return_value = ({"malicious": 1}, None)
        self.api.cve.return_value = Record(
            "CVE-2021-44228", "NVD", "<foo>", 10, "3.1", "2021-12-10", "2021", 0.8, "today"
        )
        self.api.news.return_value = [(1, "News", "<bad>", "https://thehackernews.com/1")]
        self.router = Router(self.s, self.api, 1)

    async def run_route(self, text="", cb=None, uid=1, **other):
        return await self.router.route(
            uid, self.s.profile(uid, "ru"), message(text, **other), cb, AsyncMock()
        )

    async def test_buttons(self):
        for action in (
            "home",
            "settings",
            "lang:ru",
            "mode:pro",
            "help",
            "privacy",
            "quiz",
            "saved",
            "cve",
            "news",
            "digest",
            "check",
            "ask",
            "incident",
        ):
            text, keyboard = await self.run_route(cb=action)
            self.assertTrue(text)
            for row in keyboard.inline_keyboard:
                for b in row:
                    self.assertLessEqual(len((b.callback_data or "").encode()), 64)
        self.assertEqual(self.s.profile(1).mode, "pro")

    async def test_external_opt_in(self):
        text, k = await self.run_route("https://example.com/private?token=X")
        self.assertNotIn("private", text)
        self.assertNotIn("token", k.to_json())
        self.api.answer.assert_not_awaited()
        self.api.reputation.assert_not_awaited()
        action = k.inline_keyboard[0][0].callback_data
        await self.run_route(cb=action, uid=2)
        self.api.reputation.assert_not_awaited()
        await self.run_route(cb=action)
        self.api.reputation.assert_awaited_once_with(Target("domains", "example.com"))
        await self.run_route("/clear")
        await self.run_route(cb=action)
        self.assertEqual(self.api.reputation.await_count, 1)

    async def test_secrets(self):
        for text in (
            "пароль: абв",
            "token=private",
            "код 012345",
            "192.168.1.1",
            "intranet.local",
            "::1",
        ):
            await self.run_route(text)
        self.api.answer.assert_not_awaited()

    async def test_forward(self):
        await self.run_route(
            "/subscribe", forward_origin={"type": "hidden_user", "sender_user_name": "x", "date": 1}
        )
        self.assertFalse(self.s.profile(1).subscribed)
        self.api.answer.assert_not_awaited()

    async def test_text_link_utf16(self):
        text, _ = await self.run_route(
            "😃 bank.com",
            entities=[{"type": "text_link", "offset": 3, "length": 8, "url": "https://other.com"}],
        )
        self.assertIn("не совпадает", text)
        self.assertIn("other.com", text)
        self.api.answer.assert_not_awaited()

    async def test_cve(self):
        text, _ = await self.run_route("cve-2021-44228")
        self.assertIn("CISA", text)
        self.assertIn("&lt;foo&gt;", text)
        await self.run_route(cb="save:CVE-2021-44228")
        self.assertEqual(self.s.saved(1), ["CVE-2021-44228"])
        self.assertEqual(self.s.saved(2), [])
        await self.run_route(cb="remove:CVE-2021-44228")
        self.assertFalse(self.s.saved(1))
        self.api.answer.assert_not_awaited()

    async def test_quiz_replay(self):
        for i, (_, _, right, _) in enumerate(QUESTIONS):
            for _ in range(2):
                await self.run_route(cb=f"answer:{i}:{right}")
        self.assertEqual(self.s.profile(1).correct, len(QUESTIONS))
        self.assertEqual(self.s.profile(1).progress, len(QUESTIONS))

    async def test_history_and_deletion(self):
        await self.run_route("Что такое фишинг?")
        await self.run_route("Подробнее")
        self.assertEqual(len(self.api.answer.await_args.args[1]), 2)
        await self.run_route("/subscribe")
        await self.run_route("/clear")
        self.assertFalse(self.router.history)
        self.assertTrue(self.s.profile(1).subscribed)
        _, keys = await self.run_route(cb="forget")
        await self.run_route(cb=keys.inline_keyboard[0][0].callback_data)
        self.assertEqual(self.s.stats(), (0, 0))

    async def test_owner_only_preview(self):
        await self.run_route("/testdigest", uid=2)
        self.api.news.assert_not_awaited()
        text, _ = await self.run_route("/testdigest")
        self.assertIn("&lt;bad&gt;", text)
        self.assertEqual(self.s.stats(), (2, 0))

    async def test_daily(self):
        await self.run_route("/subscribe")
        b = AsyncMock()
        for day, hour in [(1, 5), (1, 7), (1, 7), (2, 7)]:
            await deliver(self.router, b, datetime(2026, 1, day, hour, tzinfo=timezone.utc))
        b.send_message.assert_awaited_once()
        self.api.news.return_value = [(1, "News", "Updated", "https://thehackernews.com/2")]
        b.send_message.side_effect = Forbidden("blocked")
        await deliver(self.router, b, datetime(2026, 1, 2, 7, tzinfo=timezone.utc))
        self.assertFalse(self.s.profile(1).subscribed)

    async def test_transport(self):
        bot = AsyncMock()
        interface = Interface(self.router)
        for value in ("/start", "How do I enable MFA?"):
            await interface.handle(Update(1, message=message(value)), SimpleNamespace(bot=bot))
        self.assertEqual(bot.send_message.await_count, 2)
        self.assertEqual(bot.send_message.await_args.args, (1, "answer"))

    async def test_english_first(self):
        bot = AsyncMock()
        interface = Interface(self.router)
        await interface.handle(Update(1, message=message("/start")), SimpleNamespace(bot=bot))
        self.assertIn("Forward a suspicious", bot.send_message.await_args.args[1])
        await self.run_route(cb="lang:ru")
        await interface.handle(Update(2, message=message("/start")), SimpleNamespace(bot=bot))
        self.assertIn("Перешлите", bot.send_message.await_args.args[1])

    async def test_budget(self):
        for _ in range(8):
            await self.run_route("Explain MFA")
        with self.assertRaises(Limited):
            await self.run_route("Explain MFA")
        await self.run_route("/clear")


class Adapters(unittest.IsolatedAsyncioTestCase):
    async def test_fallback(self):
        def upstream(req):
            if req.url.host == "cveawg.mitre.org":
                return httpx.Response(
                    200,
                    json={
                        "cveMetadata": {"cveId": "CVE-2021-44228", "state": "PUBLISHED"},
                        "containers": {
                            "cna": {"descriptions": [{"lang": "en", "value": "Example"}]}
                        },
                    },
                )
            return httpx.Response(503)

        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
            r = await Services(client).cve("CVE-2021-44228")
            self.assertEqual(r.summary, "Example")
            self.assertIsNone(r.epss)
            self.assertIsNone(r.cvss)

    async def test_cache_and_ip(self):
        hits = []

        def upstream(req):
            hits.append(req.url.path)
            return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {}}}})

        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
            api = Services(client)
            api.vt = "test"
            await asyncio.gather(*(api.reputation(target("8.8.8.8")) for _ in range(4)))
            self.assertEqual(hits, ["/api/v3/ip_addresses/8.8.8.8"])

    async def test_feed_filter(self):
        data = b'<rss version="2.0"><channel><item><title>Test</title><link>https://elsewhere.com/x</link></item></channel></rss>'
        self.assertEqual(articles(data, "Test", "news.com"), [])

    async def test_sse(self):
        def upstream(req):
            return httpx.Response(
                200,
                text='data: {"candidates":[{"content":{"parts":[{"text":"hidden","thought":true},{"text":"ok"}]}}]}\n\n',
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
            api = Services(client)
            api.gemini = "test"
            self.assertEqual(await api.answer(Profile("ru"), [], "test", AsyncMock()), "ok")
