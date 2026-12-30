import asyncio
import os
import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from telegram.error import RetryAfter, TimedOut

from ops.loadtest import Simulator
from redboot.models import POOL
from redboot.router import Router
from redboot.services import Limited, Services
from redboot.storage import Profile, Store
from redboot.traffic import Outbox, UpdateQueue


class QueueTests(unittest.IsolatedAsyncioTestCase):
    async def test_bounds_pending_and_dispatched_jobs(self):
        queue = UpdateQueue(capacity=1, workers=1)
        await queue.put(1)
        self.assertEqual(await queue.get(), 1)
        await queue.put(2)
        consumer = asyncio.create_task(queue.get())
        producer = asyncio.create_task(queue.put(3))
        await asyncio.sleep(0)
        self.assertFalse(consumer.done())
        self.assertFalse(producer.done())
        queue.task_done()
        self.assertEqual(await asyncio.wait_for(consumer, 1), 2)
        await asyncio.wait_for(producer, 1)
        queue.task_done()
        self.assertEqual(await queue.get(), 3)
        queue.task_done()
        await asyncio.wait_for(queue.join(), 1)
        self.assertEqual(queue.active, 0)

    async def test_real_dispatch_and_shutdown_with_simulated_transport(self):
        store = Store(":memory:")
        self.addCleanup(store.db.close)
        options = SimpleNamespace(scenario="mixed", rate=0, users=10, delay=0, strict=True)
        simulation = Simulator(options)
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(503))
        ) as client:
            api = Services(client)
            with patch("ops.loadtest.print"):
                await asyncio.wait_for(simulation.run(Router(store, api, 0)), timeout=8)
            self.assertIsInstance(api.queue, UpdateQueue)
            self.assertEqual(api.queue.active, 0)
            self.assertEqual(api.counters["sent"], 10)
            self.assertEqual(simulation.calls["sendChatAction"], 0)
            self.assertIn("Sent/edited · 10", api.diagnostics())

    async def test_cancel_when_idle_releases_permit(self):
        queue = UpdateQueue(workers=1)
        worker = asyncio.create_task(queue.get())
        await asyncio.sleep(0)
        worker.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await worker
        await queue.put(1)
        self.assertEqual(await asyncio.wait_for(queue.get(), 1), 1)
        queue.task_done()


class TrafficTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.outbox = Outbox(Counter())
        self.now = 100.0
        self.clock = patch("redboot.traffic.time")
        self.clock.start().monotonic.side_effect = lambda: self.now
        self.addCleanup(self.clock.stop)

        async def advance(delay):
            self.now += delay

        self.pace = patch("redboot.traffic.asyncio.sleep", side_effect=advance)
        self.pace.start()
        self.addCleanup(self.pace.stop)

    async def send(self, cb, uid=1, endpoint="sendMessage"):
        return await self.outbox.process_request(cb, (), {}, endpoint, {"chat_id": uid}, None)

    async def test_paces_edits_and_replies(self):
        cb = AsyncMock(return_value=True)
        await self.send(cb)
        await self.send(cb, 2, "editMessageText")
        self.assertAlmostEqual(self.now, 100 + 1 / 27)
        await self.send(cb)
        self.assertGreaterEqual(self.now, 101.0)
        self.assertEqual(self.outbox.counters["sent"], 3)

    @patch.dict(os.environ, PTB_TIMEDELTA="1")
    async def test_flood_wait_retries_once(self):
        cb = AsyncMock(side_effect=[RetryAfter(3), True])
        self.assertTrue(await self.send(cb))
        self.assertGreaterEqual(self.now, 103)
        self.assertEqual(self.outbox.counters["sent"], 1)
        self.assertEqual(self.outbox.counters["flood_waits"], 1)
        cb = AsyncMock(side_effect=RetryAfter(1))
        with self.assertRaises(RetryAfter):
            await self.send(cb)
        self.assertEqual(cb.await_count, 2)
        self.assertEqual(self.outbox.counters["send_failures"], 1)

    async def test_ambiguous_timeout_is_not_replayed(self):
        cb = AsyncMock(side_effect=TimedOut())
        with self.assertRaises(TimedOut):
            await self.send(cb)
        cb.assert_awaited_once()
        self.assertEqual(self.outbox.counters["send_failures"], 1)


class ResourceTests(unittest.IsolatedAsyncioTestCase):
    async def test_registration_is_durable_and_idempotent(self):
        with TemporaryDirectory() as root:
            path = Path(root) / "users.db"
            store = Store(path)
            try:
                store.profile(1, "ru")
                store.subscribe(1, True)
                results = await asyncio.gather(
                    *(store.load_profile(i) for i in range(1, 21)), store.load_profile(3)
                )
                self.assertEqual(results[0], Profile("ru", subscribed=True))
                self.assertEqual(results[1:], [Profile("en")] * 20)
            finally:
                store.db.close()
            store = Store(path)
            try:
                self.assertEqual(store.stats(), (20, 1))
            finally:
                store.db.close()

    async def test_provider_quota_stops_waiters(self):
        calls = []

        def upstream(req):
            calls.append(req.url.host)
            return httpx.Response(429, headers={"Retry-After": "60"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
            api = Services(client)
            api.gemini = "fake"
            for _ in range(10):
                with self.assertRaises(Limited):
                    await api.answer(Profile("en"), [], "Synthetic")
            self.assertEqual(len(calls), len(POOL))
            self.assertEqual(api.counters["ai_fallback"], 10)

    def test_context_cache_counts_unicode_bytes(self):
        router = Router(None, None, 0)
        turns = [("model", "🐺" * 3000)] * 10
        for uid in range(2000):
            router.history[uid] = turns
        self.assertNotIn(0, router.history)
        self.assertIn(1999, router.history)
        self.assertLessEqual(router.history.currsize, 32 * 1024 * 1024)
