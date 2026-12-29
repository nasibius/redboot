import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, patch

from redboot import kev, watch
from redboot.checkup import CHECKS
from redboot.links import base, redirect
from redboot.practice import QUESTIONS
from redboot.router import Router
from redboot.services import Record
from redboot.storage import Store
from tests.test_redboot import message


def buttons(markup):
    return [b.callback_data for row in markup.inline_keyboard for b in row if b.callback_data]


def find(markup, part):
    return next(k for k in buttons(markup) if part in k)


def catalogue(count=6):
    data = {}
    for i in range(count):
        code = f"CVE-2025-{1200 + i}"
        data[code] = kev.Entry(
            code,
            "Acme & Co",
            "Browser" if i != 1 else "Mail",
            "2025-03-01",
            "Install <fix>",
            i % 2 == 0,
        )
    return data


class UserFlows(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store = Store(":memory:")
        self.addCleanup(self.store.db.close)
        self.api = AsyncMock()
        self.api.vt = "mock"
        self.entries = catalogue()
        self.api.catalogue.return_value = self.entries
        self.router = Router(self.store, self.api, 1)

    async def run_bot(self, text="", cb=None, uid=1, **fields):
        result = await self.router.route(
            uid, self.store.profile(uid), message(text, **fields), cb, AsyncMock()
        )
        body, markup = result
        self.assertLessEqual(len(body.encode("utf-16-le")), 8192)
        for part in buttons(markup):
            self.assertLessEqual(len(part.encode()), 64)
        return result

    async def complete(self, answers="nyyuyy"):
        _, keys = await self.run_bot("/checkup")
        for choice in answers:
            body, keys = await self.run_bot(cb=find(keys, ":answer:" + choice))
        return body, keys

    async def test_self_check_is_private_and_resumable(self):
        self.assertEqual(len(CHECKS), 6)
        text, keys = await self.complete()
        self.assertIn("Open tasks · 2", text)
        self.assertEqual(self.store.plan(1), ())
        self.assertNotIn("answer", keys.to_json())
        _, keys = await self.run_bot(cb=find(keys, ":save:"))
        self.assertEqual(self.store.plan(1), ("mail", "telegram"))
        await self.run_bot("/clear")
        self.assertNotIn(1, self.router.checkup.sessions)
        self.router = Router(self.store, self.api, 1)
        text, keys = await self.run_bot("/checkup")
        self.assertIn("Saved.", text)
        text, keys = await self.run_bot(cb=find(keys, ":task:mail"))
        self.assertIn("How to verify", text)
        _, keys = await self.run_bot(cb=find(keys, ":done:mail"))
        self.assertEqual(self.store.plan(1), ("telegram",))
        await self.run_bot(cb=find(keys, ":erase:"))
        self.assertFalse(self.store.plan(1))
        self.api.answer.assert_not_awaited()
        self.api.catalogue.assert_not_awaited()

    async def test_taps_are_scoped_to_user_and_step(self):
        _, keys = await self.run_bot("/checkup")
        tap = find(keys, ":answer:n")
        await self.run_bot(cb=tap)
        text, keys = await self.run_bot(cb=tap)
        self.assertIn("2/6", text)
        self.assertIn("1/6", (await self.run_bot(cb=tap, uid=2))[0])
        self.assertIn("1/6", (await self.run_bot(cb=find(keys, ":back:")))[0])
        await self.run_bot("/clear")
        self.assertIn("1/6", (await self.run_bot(cb=tap))[0])

    async def test_restart_does_not_replace_plan_without_consent(self):
        self.store.set_plan(1, ("backup",))
        _, keys = await self.run_bot("/checkup")
        await self.run_bot(cb=find(keys, ":new:"))
        text, keys = await self.complete("yyyyyy")
        self.assertIn("No open tasks", text)
        self.assertEqual(self.store.plan(1), ("backup",))
        text, _ = await self.run_bot(cb=find(keys, ":restore:"))
        self.assertIn("Open tasks · 1", text)

    async def test_deletion_removes_tasks_and_practice(self):
        _, keys = await self.complete()
        await self.run_bot(cb=find(keys, ":save:"))
        await self.run_bot(cb="answer:0:0")
        self.assertEqual(self.store.mistakes(1), [0])
        await self.run_bot("/radar")
        _, keys = await self.run_bot("/forget")
        await self.run_bot(cb=find(keys, "delete:"))
        self.assertFalse(self.store.plan(1))
        self.assertFalse(self.store.mistakes(1))
        self.assertNotIn(1, self.router.radar.sessions)
        self.assertNotIn(1, self.router.checkup.sessions)
        self.assertEqual(self.store.stats(), (0, 0))

    async def test_review_keeps_first_score_and_survives_duplicate(self):
        self.assertEqual(len(QUESTIONS), 12)
        await self.run_bot(cb="answer:0:0")
        await self.run_bot(cb="answer:0:1")
        self.assertEqual(self.store.mistakes(1), [0])
        text, keys = await self.run_bot("/review")
        self.assertIn("Review", text)
        await self.run_bot(cb=find(keys, "retry:0:0"))
        self.assertEqual(self.store.mistakes(1), [0])
        for _ in range(2):
            await self.run_bot(cb=find(keys, "retry:0:1"))
        self.assertFalse(self.store.mistakes(1))
        p = self.store.profile(1)
        self.assertEqual((p.correct, p.progress), (0, 1))
        await self.run_bot(cb="answer:1:2")
        await self.run_bot(cb="restart")
        self.assertFalse(self.store.mistakes(1))
        self.assertEqual(self.store.profile(1).progress, 0)

    async def test_radar_filters_paging_and_stale_state(self):
        body, keys = await self.run_bot("/radar BrOwSer")
        self.assertIn("·  5", body)
        self.assertIn("Acme &amp; Co", body)
        self.assertNotIn("Mail", body)
        tap = find(keys, ":next")
        self.assertIn("expired", (await self.run_bot(cb=tap, uid=2))[0])
        body, keys = await self.run_bot(cb=tap)
        self.assertIn("1205", body)
        self.assertIn("expired", (await self.run_bot(cb=tap))[0])
        body, keys = await self.run_bot(cb=find(keys, ":filter"))
        self.assertIn("·  3", body)
        self.assertNotIn("1205", body)
        await self.run_bot(cb=find(keys, ":search"))
        text, _ = await self.run_bot("Mail")
        self.assertIn("1201", text)
        self.assertNotIn("1200", text)
        self.api.answer.assert_not_awaited()
        self.api.catalogue.assert_called_with()

    @patch("redboot.watch.asyncio.sleep", new_callable=AsyncMock)
    async def test_product_watch_and_overlap(self, _sleep):
        _, keys = await self.run_bot("/radar Browser")
        body, keys = await self.run_bot(cb=find(keys, ":open-"))
        self.assertIn("&lt;fix&gt;", body)
        _, keys = await self.run_bot(cb=find(keys, ":add"))
        saved = self.store.watches(1)
        topic = next(iter(saved))
        self.assertEqual(len(saved[topic]), 5)
        bot = AsyncMock()
        await watch.deliver_alerts(self.router, bot)
        bot.send_message.assert_not_awaited()
        self.store.follow(1, "CVE-2025-9999", set())
        self.entries["CVE-2025-9999"] = replace(
            next(iter(self.entries.values())), code="CVE-2025-9999", product="BROWSER"
        )
        for _ in range(2):
            await watch.deliver_alerts(self.router, bot)
        bot.send_message.assert_awaited_once()
        self.assertEqual(bot.send_message.await_args.args[1].count("CVE-2025-9999"), 1)
        _, keys = await self.run_bot("/watch")
        await self.run_bot(cb=find(keys, "offprod:"))
        self.assertEqual(set(self.store.watches(1)), {"CVE-2025-9999"})

    async def test_catalog_works_for_russian_and_html_sensitive_input(self):
        self.store.profile(1)
        self.store.change(1, lang="ru")
        for command in ("/start", "/quiz", "/checkup", "/watch", "/radar", "/incident"):
            await self.run_bot(command)
        text, _ = await self.run_bot("/radar <abc>")
        self.assertIn("&lt;abc&gt;", text)
        self.assertIn("Совпадений нет", text)
        text, _ = await self.run_bot("/radar token=secret")
        self.assertNotIn("secret", text)
        self.api.answer.assert_not_awaited()

    async def test_domain_boundary_redirect_and_masked_link(self):
        self.assertEqual(base("login.example.co.uk"), "example.co.uk")
        self.assertEqual(base("docs.user.github.io"), "user.github.io")
        self.assertIsNone(
            redirect("https://example.org/?next=https://a.example.org", "example.org")
        )
        body, keys = await self.run_bot(
            "/check https://id.example.co.uk/?next=https%253A%252F%252Fuser%253Apass%2540auth.example.org%252FSECRET"
        )
        self.assertIn("example.org", body)
        self.assertIn("Site domain · <code>example.co.uk", body)
        self.assertNotIn("SECRET", body + keys.to_json())
        self.assertNotIn("auth.", body)
        self.assertEqual(len(self.router.pending[1][1]), 1)
        self.api.reputation.assert_not_awaited()
        self.api.answer.assert_not_awaited()

    async def test_message_with_multiple_link_formats(self):
        body, _ = await self.run_bot(
            "🙂 bank.com and hxxps://example[.]net/pay",
            entities=[dict(type="text_link", offset=3, length=8, url="https://example.org")],
        )
        self.assertIn("example.org", body)
        self.assertIn("example.net", body)
        self.assertNotIn("bank.com", body)
        self.api.answer.assert_not_awaited()

    async def test_lookalikes_and_recovery_shortcuts(self):
        for host in ("раypal.com", "paypa1.com"):
            body, _ = await self.run_bot("/check https://" + host)
            self.assertIn("Stop", body)
            self.assertIn("paypal.com", body)
        text, _ = await self.run_bot("https://accounts.google.com/")
        self.assertNotIn("Stop", text)
        for sample, key in (
            ("Please install AnyDesk for a refund?", "remote"),
            ("Переведите деньги на безопасный счёт", "payment"),
            ("Approve my login request", "login"),
        ):
            text, keys = await self.run_bot(sample)
            self.assertIn("Stop", text)
            await self.run_bot(cb=find(keys, f"step:{key}:0"))
        self.api.answer.assert_not_awaited()

    async def test_saved_ranking_is_personal(self):
        async def lookup(code):
            return Record(code, "NVD", "text", 8, "3.1", None, "")

        self.api.cve.side_effect = lookup
        for code in self.entries:
            self.store.save(1, code, True)
        _, keys = await self.run_bot("/saved")
        text, _ = await self.run_bot(cb=find(keys, "rank"))
        self.assertNotIn("1200", text)
        self.assertIn("1205", text)
        self.assertEqual(self.api.cve.await_count, 5)
        text, _ = await self.run_bot(cb="rank", uid=2)
        self.assertIn("No saved", text)

    async def test_saved_tasks_and_review_survive_disk_reopen(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "state.db"
            store = Store(db)
            try:
                store.profile(1, "ru")
                store.subscribe(1, True)
                store.change(1, progress=6, correct=4, mode="learn")
                store.set_plan(1, ("telegram", "mail"))
                store.score(1, 6, False)
                store.follow(1, "prod:Google · Android", {"CVE-2025-1200"})
            finally:
                store.db.close()
            store = Store(db)
            try:
                self.assertEqual(store.plan(1), ("telegram", "mail"))
                self.assertEqual(store.mistakes(1), [6])
                self.assertEqual(store.profile(1).correct, 4)
                self.assertTrue(store.profile(1).subscribed)
                self.assertEqual(store.profile(1).lang, "ru")
                self.assertEqual(store.profile(1).mode, "learn")
                self.assertIn("prod:Google · Android", store.watches(1))
                store.forget(1)
                self.assertFalse(store.watches(1))
            finally:
                store.db.close()

    async def test_product_and_individual_limits_are_independent(self):
        for i in range(10):
            self.store.follow(1, f"prod:Vendor · App {i}", set())
        _, keys = await self.run_bot("/radar Mail")
        _, keys = await self.run_bot(cb=find(keys, ":open-"))
        text, _ = await self.run_bot(cb=find(keys, ":add"))
        self.assertIn("ten products", text)
        await self.run_bot(cb="follow:CVE-2025-9999")
        self.assertIn("CVE-2025-9999", self.store.watches(1))
        _, keys = await self.run_bot("/watch")
        self.assertEqual(len([b for b in buttons(keys) if b.startswith("offprod:")]), 10)

    async def test_deliberately_malformed_redirects_are_not_followed(self):
        for value in (
            "https%3A%2F%2F%5Bbroken",
            "tg://secret",
            "https%3A%2F%2F127.0.0.1%2Fx",
            "javascript%3Aalert",
        ):
            text, keys = await self.run_bot("/check https://example.org/?url=" + value)
            self.assertNotIn(value, text + keys.to_json())
            self.assertNotIn("redirect parameter", text)
        self.api.answer.assert_not_awaited()
        self.api.reputation.assert_not_awaited()

    async def test_component_match_is_labelled_and_alert_stays_specific(self):
        entry = replace(
            next(iter(self.entries.values())),
            vendor="Google",
            product="Chromium V8",
            advisory="Affects Chrome <component>. See CVE-2024-1234.",
        )
        self.api.catalogue.return_value = {entry.code: entry}
        body, keys = await self.run_bot("/radar Chrome")
        self.assertIn("Matched in advisory", body)
        text, keys = await self.run_bot(cb=find(keys, ":open-"))
        self.assertIn("&lt;component&gt;", text)
        await self.run_bot(cb=find(keys, ":add"))
        self.assertEqual(set(self.store.watches(1)), {"prod:Google · Chromium V8"})
        body, _ = await self.run_bot("/radar CVE-2024-1234")
        self.assertIn("No matches", body)

    async def test_feed_includes_name_and_description(self):
        row = {
            "cveID": "CVE-2026-8282",
            "vendorProject": "Vendor",
            "product": "Engine",
            "dateAdded": "2026-06-01",
            "requiredAction": "Update",
            "shortDescription": "A component in ExampleApp",
            "vulnerabilityName": "Runtime error",
        }
        data = kev.parse({"count": 1, "vulnerabilities": [row]})
        record = data[row["cveID"]]
        self.assertIn("exampleapp", record.searchable)
        self.assertIn("runtime", record.searchable)
        self.assertNotIn("exampleapp", record.labels)
