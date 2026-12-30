import asyncio
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx

from redboot import instant, models
from redboot.app import Interface
from redboot.router import MAX_QUEUED, Router, WaitingQuestion
from redboot.services import Congested, Limited, Services, Unavailable
from redboot.storage import Profile, Store
from tests.test_redboot import message


def success(text="Verified answer", tokens=320):
    data = {
        "candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": tokens},
    }
    return httpx.Response(200, text="data: " + json.dumps(data))


class PoolTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db = Store(":memory:")
        self.addCleanup(self.db.db.close)
        self.requests = []
        self.handler = lambda _: success()

        def upstream(req):
            self.assertEqual(req.url.host, "generativelanguage.googleapis.com")
            model = req.url.path.split("/")[-1].split(":")[0]
            self.assertIn(model, [m.name for m in models.POOL])
            self.assertNotIn("tools", json.loads(req.content))
            self.requests.append(model)
            return self.handler(model)

        client = httpx.AsyncClient(transport=httpx.MockTransport(upstream))
        self.addAsyncCleanup(client.aclose)
        self.api = Services(client, store=self.db)
        self.api.gemini = "offline"
        self.router = Router(self.db, self.api, 0)
        self.interface = Interface(self.router)
        self.tasks = []
        self.bot = AsyncMock()

    def create_task(self, coro):
        self.tasks.append(asyncio.create_task(coro))

    async def drain(self):
        await self.interface.drain(SimpleNamespace(application=self, bot=self.bot))
        await asyncio.gather(*self.tasks)
        self.tasks.clear()

    async def send(self, prompt, uid=1):
        return await self.router.route(uid, self.db.profile(uid), message(prompt), None)

    async def test_free_alternatives_and_usage(self):
        self.handler = lambda name: httpx.Response(503) if name.startswith("gemma") else success()
        await self.send("Explain passwordless login on an iPad")
        self.assertEqual(self.requests, [m.name for m in models.POOL[:3]])
        self.assertEqual(self.db.ai_usage(models.FLASH), (1, 320, 1))
        await self.send("How can I protect a shared computer?", 2)
        self.assertEqual(len(self.requests), 4)
        self.assertEqual(self.requests[-1], models.FLASH.name)

    async def test_token_reservation_before_sending(self):
        for model in models.POOL[:3]:
            self.db.reserve_ai(model, model.tpm - 1)
        await self.send("How do I make a recovery plan?")
        self.assertEqual(self.requests, [models.FLASH_BACKUP.name])

    async def test_no_failover_on_block_or_redirect(self):
        self.handler = lambda _: httpx.Response(
            200, text='data: {"promptFeedback":{"blockReason":"SAFETY"}}'
        )
        with self.assertRaises(Unavailable):
            await self.api.answer(Profile("en"), [], "Example")
        self.handler = lambda _: httpx.Response(307, headers={"location": "https://example.org"})
        with self.assertRaises(Unavailable):
            await self.api.answer(Profile("en"), [], "Example")
        self.assertEqual(len(self.requests), 2)
        self.assertFalse(self.router.backlog)

    async def test_old_db_migrates_without_reset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.db"
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE ai_calls(at REAL NOT NULL)")
            db.execute("INSERT INTO ai_calls VALUES(?)", (time.time(),))
            db.commit()
            db.close()
            for _ in range(2):
                store = Store(path)
                self.assertEqual(store.ai_usage(models.FLASH), (1, 4096, 1))
                store.db.close()

    async def test_queue_recovery_fifo_and_context(self):
        await self.send("I use an iPad")
        self.handler = lambda _: httpx.Response(429, headers={"Retry-After": "60"})
        for uid in (1, 2, 3):
            text, _ = await self.send("What should I review next?", uid)
            self.assertIn("busy", text)
        self.assertEqual(list(self.router.backlog), [1, 2, 3])
        await self.drain()
        self.assertEqual(len(self.requests), 1 + len(models.POOL))
        self.bot.send_message.assert_not_awaited()
        await self.send("/clear", uid=2)
        self.handler = lambda _: success()
        self.api.ai_resume.clear()
        await self.drain()
        self.assertFalse(self.router.backlog)
        self.assertEqual([c.args[0] for c in self.bot.send_message.await_args_list], [1, 3])
        self.assertIn("iPad", str(self.router.history[1]))
        self.assertNotIn("iPad", str(self.router.history[3]))
        self.assertNotIn(2, self.router.history)
        self.assertEqual(len(self.router.budget[1]), 2)

    async def test_new_request_cancels_stale_task(self):
        old = WaitingQuestion("Where should I store my backup?", time.monotonic() + 10)
        self.router.backlog[1] = old
        await self.send("/start")
        await self.interface.resume(self.bot, 1, old)
        self.bot.send_message.assert_not_awaited()
        self.assertFalse(self.requests)

    async def test_backlog_expiry_and_capacity(self):
        for i in range(MAX_QUEUED):
            self.router.backlog[i] = WaitingQuestion("an old question", 0)
        text, _ = await self.send("Explain a password reset", MAX_QUEUED + 2)
        self.assertIn("quota", text)
        self.assertEqual(len(self.router.backlog), MAX_QUEUED)
        await self.drain()
        self.assertEqual(self.api.counters["expired"], 8)
        self.assertFalse(self.requests)
        self.assertEqual(self.bot.send_message.await_count, 8)

    async def test_queue_again_on_transient_failure(self):
        self.router.backlog[1] = WaitingQuestion("What is zero trust?", time.monotonic() + 10)
        self.handler = lambda _: httpx.Response(503)
        await self.drain()
        self.assertFalse(self.router.backlog[1].active)
        self.bot.send_message.assert_not_awaited()

    async def test_daily_exhaustion_is_not_retryable(self):
        with patch.object(self.db, "ai_usage", side_effect=lambda m: (0, 0, m.daily)):
            with self.assertRaises(Limited) as raised:
                await self.api.answer(Profile("en"), [], "Example")
            self.assertNotIsInstance(raised.exception, Congested)
            self.assertFalse(self.requests)
            self.assertTrue(self.api.retry_ready())

    async def test_local_guide_is_available_without_quota(self):
        text, _ = await self.send("What is phishing?")
        self.assertIn("official app", text)
        self.api.gemini = None
        text, _ = await self.send("How can I secure my wifi at home?", 2)
        self.assertIn("WPA3", text)
        text, _ = await self.send("Как безопасно хранить все пароли?", 3)
        self.assertIn("менеджере", text)
        self.assertFalse(self.requests)
        self.assertFalse(self.router.backlog)
        for q in (
            "How do I update my NAS?",
            "I did not pay",
            "MFA rejected my code after migration",
            "I did not open the file",
        ):
            self.assertIsNone(instant.nearest(q), q)

    async def test_load_shedding_keeps_local_routes_available(self):
        self.router.backlog[2] = WaitingQuestion("Example", time.monotonic() + 60)
        await self.send("Explain backups in detail")
        self.assertIn(1, self.router.backlog)
        text, _ = await self.send("I gave them my Telegram code")
        self.assertIn("Telegram", text)
        self.assertNotIn(1, self.router.backlog)
        self.assertFalse(self.requests)
