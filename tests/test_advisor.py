import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from redboot import advisor, recovery
from redboot.app import COMMANDS
from redboot.models import GEMMA_FAST, POOL, Model
from redboot.router import Router
from redboot.services import Limited, Record, Services, Unavailable
from redboot.storage import Profile, Store
from tests.test_redboot import message


class Assistance(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db = Store(":memory:")
        self.addCleanup(self.db.db.close)
        self.api = AsyncMock()
        self.api.answer.return_value = "A short response."
        self.api.vt = True
        self.router = Router(self.db, self.api, 0)

    async def send(self, text, uid=1, cb=None, **fields):
        return await self.router.route(uid, self.db.profile(uid), message(text, **fields), cb)

    async def test_light_home_and_chat(self):
        _, keys = await self.send("/start")
        self.assertEqual(
            [b.callback_data for row in keys.inline_keyboard for b in row], ["check", "incident"]
        )
        self.assertEqual(len(COMMANDS), 6)
        _, keys = await self.send("Help secure my iPhone")
        self.assertIsNone(keys)
        await self.send("How can I verify that?", uid=2)
        self.assertEqual(self.api.answer.await_args.args[1], [])
        await self.send("What about my iPad?")
        self.assertIn("iPhone", str(self.api.answer.await_args.args[1]))

    async def test_private_context_after_scan(self):
        await self.send(
            "Urgent! Send me your code https://private.example.com/?next=https%3A%2F%2Fother.org%2Fprivate-token",
            forward_origin={"type": "hidden_user", "sender_user_name": "nobody", "date": 1},
        )
        self.api.answer.assert_not_awaited()
        await self.send("Why is that suspicious?")
        history = str(self.api.answer.await_args.args[1])
        for forbidden in ("private", "example.com", "nobody", "other.org", "Send me your"):
            self.assertNotIn(forbidden, history)
        self.assertIn("Pressure", history)
        self.assertIn("asks for a secret", history)
        await self.send("/clear")
        self.assertFalse(self.router.history)

    async def test_reputation_context_omits_host(self):
        self.api.reputation.return_value = ({"malicious": 2}, None)
        _, keys = await self.send("example.com")
        await self.send("", cb=keys.inline_keyboard[0][0].callback_data)
        await self.send("Can I trust that result?")
        turns = str(self.api.answer.await_args.args[1])
        self.assertIn("Malicious: 2", turns)
        self.assertNotIn("example.com", turns)

    async def test_unfamiliar_device_uses_trusted_session(self):
        text, keys = await self.send(
            "I use Telegram on iPhone and see an unfamiliar laptop in Devices. What should I do first?"
        )
        self.assertIn("On your own trusted device", text)
        self.assertIn("Settings → Devices", text)
        self.assertFalse(keys.inline_keyboard)
        self.api.answer.assert_not_awaited()
        await self.send("I ended it. How do I verify?")
        context = str(self.api.answer.await_args.args[1])
        self.assertIn("iPhone", context)
        self.assertIn("laptop", context)
        self.assertIsNone(recovery.detect("I already terminated the unfamiliar Telegram session."))
        self.assertEqual(recovery.detect("В Telegram чужой сеанс"), "session")
        self.assertIsNone(recovery.detect("Я не могу завершить чужой сеанс Telegram"))

    async def test_local_recovery_with_context(self):
        await self.send("How do I secure Telegram on my iPhone?")
        text, keys = await self.send("I gave them the code")
        self.assertIn("Settings → Devices", text)
        self.assertFalse(keys.inline_keyboard)
        self.assertEqual(self.api.answer.await_count, 1)
        await self.send("I terminated it, now what?")
        turns = str(self.api.answer.await_args.args[1])
        self.assertIn("iPhone", turns)
        self.assertIn("Two-Step Verification", turns)
        await self.send("/start")
        text, _ = await self.send("I gave them the code")
        self.assertNotIn("Telegram", text)

    async def test_incident_is_not_a_questionnaire(self):
        for sentence, kind in [
            ("I clicked the link but I didn't enter anything", "link"),
            ("I clicked and entered my password", "login"),
            ("I typed my Gmail password", "google"),
            ("I shared my Telegram code", "telegram"),
            ("I opened the link and I already paid", "payment"),
            ("I granted remote access", "remote"),
            ("I opened the attachment", "file"),
            ("Я перешёл по ссылке, пароль не вводил", "link"),
            ("Я назвала им код из Telegram", "telegram"),
            ("Я уже ввёл пароль", "login"),
            ("Я перевёл им деньги", "payment"),
        ]:
            with self.subTest(sentence=sentence):
                text, keys = await self.send(sentence)
                self.assertIn(recovery.PATHS[kind][1], text)
                self.assertIn("<b>3.</b>", text)
                self.assertFalse(keys.inline_keyboard)
                await self.send("/clear")
        self.api.answer.assert_not_awaited()

    def test_no_false_confirmation(self):
        for q in [
            "I never paid",
            "I did not share my password",
            "Я не ввёл пароль",
            "What if I clicked the link?",
            "I paid attention",
            "Я перевёл текст",
            "I clicked Settings",
            "Если я ввёл пароль?",
        ]:
            self.assertIsNone(recovery.detect(q), q)

    async def test_secret_does_not_reach_model_or_cve_followup(self):
        for sensitive in [
            "CVE-2021-44228 password=topsecret",
            "my password is hidden",
            "мой пароль секрет",
            "code 123456",
            "My phone +1 555 123 4567",
        ]:
            await self.send(sensitive)
        self.api.answer.assert_not_awaited()
        self.api.cve.assert_not_awaited()
        self.assertFalse(self.router.history)

    async def test_unverified_versions_and_class_checks_are_replaced(self):
        code = "CVE-2021-44228"
        self.api.cve.return_value = Record(code, "NVD", "Test advisory", 10, "3.1", None, "2021")
        for bad in ("Install 23.4.567 immediately", "Check for JndiLookup"):
            self.api.answer.return_value = bad
            body, keys = await self.send("How do I verify the fix for " + code + "?")
            self.assertNotIn(bad, body)
            self.assertIn("logging.apache.org", body)
            self.assertIn("log4j-core", body)
            self.assertNotIn(bad, str(self.router.history[1]))
            self.assertFalse(keys.inline_keyboard)
        self.assertTrue(advisor.supported("Reported 1.2.3", "Version 1.2.3"))
        self.assertFalse(advisor.supported("Reported 1.2.30", "Version 1.2.3"))

    async def test_cve_preserves_question_and_evidence(self):
        record = Record(
            "CVE-2021-44228",
            "NVD",
            "Test advisory",
            10,
            "3.1",
            None,
            "2021",
            action="Update affected software",
        )
        self.api.cve.return_value = record
        question = "What should I check after fixing CVE-2021-44228?"
        await self.send(question)
        _, history, prompt = self.api.answer.await_args.args
        self.assertEqual(prompt, question)
        self.assertIn("Test advisory", str(history))
        await self.send("And if my system is offline?")
        self.assertIn(question, str(self.api.answer.await_args.args[1]))
        self.api.answer.side_effect = Limited
        text, _ = await self.send(question)
        self.assertIn("NVD", text)
        self.assertIn("Test advisory", text)


class ModelGuards(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.db.close)
        self.env = {
            "GEMINI_API_KEY": "test",
            "GEMINI_FREE_KEY_SHA256": hashlib.sha256(b"test").hexdigest(),
        }

    def test_pin_is_mandatory(self):
        with patch.dict(os.environ, self.env, clear=True):
            self.assertEqual(advisor.verified_key(), "test")
            os.environ["GEMINI_API_KEY"] = "other"
            self.assertIsNone(advisor.verified_key())
            del os.environ["GEMINI_FREE_KEY_SHA256"]
            self.assertIsNone(advisor.verified_key())

    def test_anchor_and_recent_turns_fit(self):
        history = []
        for i in range(22):
            history = advisor.remember(history, f"device-{i} " + "q" * 2800, "answer" * 500)
        self.assertEqual(len(history), 16)
        body = advisor.request(Profile("en"), history, "a" * 4096)
        chunks = [item["parts"][0]["text"] for item in body["contents"]]
        self.assertLessEqual(sum(map(len, chunks)), 12000)
        self.assertIn("device-0", chunks[0])
        self.assertIn("device-21", chunks[-3])
        self.assertEqual(chunks[-1], "a" * 4096)
        self.assertNotIn("tools", body)

    def test_persistent_rolling_quota(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            patch("redboot.storage.time.time", return_value=100000) as now,
        ):
            path = Path(folder) / "state.db"
            store = Store(path)
            model = Model("mock", 3, 1500, 8)
            for _ in range(model.rpm):
                self.assertTrue(store.reserve_ai(model, 500))
            store.db.close()
            store = Store(path)
            try:
                self.assertFalse(store.reserve_ai(model, 500))
                for _ in range(model.rpm, model.daily):
                    now.return_value += 61
                    self.assertTrue(store.reserve_ai(model, 500))
                self.assertFalse(store.reserve_ai(model, 500))
                now.return_value += 86401
                self.assertTrue(store.reserve_ai(model, 500))
                self.assertEqual(store.ai_usage(model), (1, 500, 1))
            finally:
                store.db.close()

    async def test_billing_failure_disables_no_retry(self):
        calls = []

        def upstream(req):
            calls.append(req)
            return httpx.Response(402)

        with patch.dict(os.environ, self.env):
            async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
                api = Services(client, store=self.store)
                for _ in range(3):
                    with self.assertRaises(Unavailable):
                        await api.answer(Profile("en"), [], "test")
        self.assertEqual(len(calls), 1)
        self.assertIn(GEMMA_FAST.name, calls[0].url.path)
        self.assertNotIn("tools", json.loads(calls[0].content))
        self.assertEqual(self.store.ai_usage(GEMMA_FAST)[2], 1)

    async def test_stop_before_network(self):
        with patch.dict(os.environ, self.env):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(lambda req: self.fail())
            ) as client:
                api = Services(client, store=self.store)
                for model in POOL:
                    self.store.reserve_ai(model, model.tpm)
                with self.assertRaises(Limited):
                    await api.answer(Profile("en"), [], "test")

    async def test_discard_incomplete_or_blocked_answer(self):
        for reason in (None, "SAFETY", "MAX_TOKENS"):
            event = {
                "candidates": [
                    {"content": {"parts": [{"text": "partial"}]}, "finishReason": reason}
                ]
            }
            data = "data: " + json.dumps(event)
            with patch.dict(os.environ, self.env):
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(lambda req, d=data: httpx.Response(200, text=d))
                ) as client:
                    with self.assertRaises(Unavailable):
                        await Services(client, store=self.store).answer(Profile("ru"), [], "test")
