import asyncio
import os
import unittest
from io import BytesIO
from unittest.mock import AsyncMock, patch

import httpx
import zxingcpp
from PIL import Image
from telegram.error import Forbidden, TimedOut

from redboot import kev, recovery, watch
from redboot.inspect import CVE, addresses, target
from redboot.router import Router
from redboot.services import Record, Services, Unavailable
from redboot.storage import Profile, Store
from redboot.vision import MAX_BYTES, Unreadable, decode
from tests.test_redboot import message


def qr(text):
    image = Image.fromarray(
        zxingcpp.write_barcode_to_image(zxingcpp.create_barcode(text, zxingcpp.QRCode), scale=6)
    )
    stream = BytesIO()
    image.save(stream, "PNG")
    return stream.getvalue()


def feed(*ids):
    return {
        "count": len(ids),
        "vulnerabilities": [
            dict(
                cveID=code,
                vendorProject="Google",
                product="Android",
                dateAdded="2026-01-01",
                requiredAction="Update.",
                knownRansomwareCampaignUse="Known",
            )
            for code in ids
        ],
    }


A, B, C = ("CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003")


class VisionTests(unittest.IsolatedAsyncioTestCase):
    @patch.dict(os.environ, REDBOOT_VISION_SOCKET="")
    async def test_qr(self):
        url = "https://example.com/login"
        self.assertEqual(await decode(qr(url)), {"qr": 1, "urls": [url], "ocr": ""})
        result = await decode(qr("otpauth://totp/Test?secret=TEST1234"))
        self.assertEqual(result, {"qr": 1, "urls": [], "ocr": ""})

    @patch.dict(os.environ, REDBOOT_VISION_SOCKET="")
    async def test_reject_before_ocr(self):
        wide = BytesIO()
        Image.new("L", (6001, 5)).save(wide, "PNG")
        for data in (wide.getvalue(), b"broken", bytes(MAX_BYTES + 1), b""):
            with self.assertRaises(Unreadable):
                await decode(data)


class Features(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.db.close)
        self.api = AsyncMock()
        self.api.vt = "fake"
        self.api.answer.return_value = "ok"
        self.router = Router(self.store, self.api, 1)
        self.p = self.store.profile(1)

    async def run_bot(self, text="", cb=None, **fields):
        return await self.router.route(1, self.p, message(text, **fields), cb)

    async def test_image_privacy(self):
        photo = [dict(file_id="x", file_unique_id="y", width=20, height=20, file_size=1024)]
        for payload in (
            dict(qr=1, urls=["https://example.com/SECRET?q=SECRET"], ocr=""),
            dict(qr=0, urls=[], ocr="URGENT! Send me your code at example.com/SECRET"),
        ):
            self.router.scanner.scan = AsyncMock(return_value=payload)
            text, keys = await self.run_bot(None, photo=photo)
            self.assertIn("example.com", text)
            self.assertNotIn("SECRET", text + str(keys))
            self.assertEqual(self.router.pending[1][1], [target("example.com")])
        self.assertIn("Stop", text)
        self.api.answer.assert_not_awaited()
        self.api.reputation.assert_not_awaited()

    async def test_defanged_and_masked(self):
        text, _ = await self.run_bot("hxxps://telegram[.]org.lo\u200bgin.example.com/x.exe")
        self.assertIn("Stop", text)
        self.assertIn("executable", text)
        self.assertIn("Invisible", text)
        self.assertEqual(
            addresses("Read example.com/path?ref=secret.org or https://example.org?a=xyz.org"),
            ["https://example.org?a=xyz.org", "example.com/path?ref=secret.org"],
        )
        self.api.answer.assert_not_awaited()

    async def test_sensitive(self):
        for text in (
            "432123",
            "my email is test@example.com",
            "1234 1234 1234 1234",
            "My password is abc123",
        ):
            await self.run_bot(text)
        self.api.answer.assert_not_awaited()

    async def test_priority_and_limits(self):
        self.assertIsNone(CVE.search("CVE-2025-1234567891234"))

        async def lookup(code):
            if code == C:
                raise Unavailable
            return Record(
                code,
                "NVD",
                "text",
                9.9,
                "3.1",
                "2025-01-01" if code == B else None,
                "",
                0.01 if code == B else 0.99,
            )

        self.api.cve.side_effect = lookup
        text, _ = await self.run_bot(f"/cve {A}, {B}, {C}, {A}")
        self.assertLess(text.index(B), text.index(A))
        self.assertIn("No data · " + C, text)
        text, _ = await self.run_bot(" ".join(f"CVE-2025-300{i}" for i in range(6)))
        self.assertIn("five", text)
        self.assertEqual(self.api.cve.await_count, 3)

    async def test_ai_followup_bound_to_answer(self):
        self.api.cve.return_value = Record(A, "NVD", "text", 9.9, "3.1", None, "")
        await self.run_bot(cb="explain:" + A)
        await self.run_bot("How do I verify the fix?")
        self.assertIn(A, str(self.api.answer.await_args.args[1]))
        self.assertEqual(self.api.answer.await_count, 2)
        await self.run_bot("/clear")
        await self.run_bot("How can I protect my email?")
        self.assertFalse(self.api.answer.await_args.args[1])
        self.api.answer.side_effect = Unavailable
        text, _ = await self.run_bot("What is MFA?")
        self.assertIn("authenticator", text)

    async def test_recovery_and_keyboard(self):
        for lang in ("en", "ru"):
            self.p = Profile(lang)
            panels = [await self.run_bot(cmd) for cmd in ("/start", "/incident", "/watch")]
            for path in recovery.PATHS:
                for i in range(4):
                    panels.append(await self.run_bot(cb=f"step:{path}:{i}"))
                    self.assertFalse(panels[-1][1].inline_keyboard)
                    self.assertIn(recovery.PATHS[path][1], panels[-1][0])
                    for step in recovery.PATHS[path][2]:
                        self.assertIn(self.p.t(*step), panels[-1][0])
            for text, keys in panels:
                self.assertLess(len(text), 4096)
                for row in keys.inline_keyboard:
                    for button in row:
                        self.assertLessEqual(len((button.callback_data or "").encode()), 64)
        self.api.answer.assert_not_awaited()

    @patch("redboot.watch.asyncio.sleep", new_callable=AsyncMock)
    async def test_watch_baseline_overlap_retry_and_deletion(self, _):
        bot = AsyncMock()
        self.api.catalogue.return_value = kev.parse(feed(A))
        for topic in ("google", "android", B):
            await self.run_bot(cb="follow:" + topic)
        await watch.deliver_alerts(self.router, bot)
        bot.send_message.assert_not_awaited()
        self.api.catalogue.return_value = kev.parse(feed(A, B))
        bot.send_message.side_effect = [TimedOut(), None]
        for _ in range(3):
            await watch.deliver_alerts(self.router, bot)
        self.assertEqual(bot.send_message.await_count, 2)
        text = bot.send_message.await_args.args[1]
        self.assertEqual(text.count(B), 1)
        self.assertNotIn(A, text)
        await self.run_bot(cb="off:google")
        self.assertEqual(set(self.store.watches(1)), {"android", B})
        self.store.forget(1)
        self.assertFalse(self.store.watch_users())

    @patch("redboot.watch.asyncio.sleep", new_callable=AsyncMock)
    async def test_batches_block_and_stop(self, _):
        bot = AsyncMock()
        self.store.follow(1, "google", set())
        self.api.catalogue.return_value = kev.parse(feed(*(f"CVE-2026-900{i}" for i in range(6))))
        await watch.deliver_alerts(self.router, bot)
        self.assertEqual(len(self.store.watches(1)["google"]), 4)
        bot.send_message.side_effect = Forbidden("blocked")
        await watch.deliver_alerts(self.router, bot)
        self.assertFalse(self.store.watch_users())
        self.store.follow(1, "google", set())
        await self.run_bot(cb="confirmstop")
        self.assertFalse(self.store.watch_users())


class ProviderTests(unittest.IsolatedAsyncioTestCase):
    async def test_cisa_fallback_and_validation(self):
        with self.assertRaises(ValueError):
            kev.parse(feed(A, A))

        async def fetch(req):
            if str(req.url) == kev.FEEDS[0]:
                return httpx.Response(200, json={**feed(B), "count": 5})
            self.assertEqual(str(req.url), kev.FEEDS[1])
            return httpx.Response(200, json=feed(A))

        async with httpx.AsyncClient(transport=httpx.MockTransport(fetch)) as client:
            data = await Services(client).catalogue()
            self.assertEqual(list(data), [A])
            self.assertTrue(data[A].ransomware)

    async def test_cold_lookup_uses_kev_even_when_nvd_lacks_data(self):
        async def provider(req):
            if str(req.url) == kev.FEEDS[0]:
                return httpx.Response(200, json=feed(A))
            return httpx.Response(200, json={"data": []})

        async with httpx.AsyncClient(transport=httpx.MockTransport(provider)) as client:
            api = Services(client)
            api._record = AsyncMock(
                return_value=Record(A, "CVE.org", "Example", None, "", None, "")
            )
            row = await api.cve(A)
            self.assertTrue(row.ransomware)
            self.assertEqual(row.kev, "2026-01-01")
            self.assertEqual(row.action, "Update.")

    async def test_burst_and_failure_cache(self):
        async with httpx.AsyncClient() as client:
            api = Services(client)

            async def fetch():
                await asyncio.sleep(0.01)
                return 42

            upstream = AsyncMock(side_effect=fetch)
            results = await asyncio.gather(*(api.cached("same", upstream) for _ in range(100)))
            self.assertEqual(results, [42] * 100)
            upstream.assert_awaited_once()
            failed = AsyncMock(side_effect=Unavailable)
            for _ in range(10):
                with self.assertRaises(Unavailable):
                    await api.cached("failed", failed)
            failed.assert_awaited_once()
            self.assertEqual(api.counters["hits"], 99)
