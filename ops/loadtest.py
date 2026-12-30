"""Offline load test. Run as python -m ops.loadtest. Never starts polling."""

import argparse
import asyncio
import json
import logging
import math
import resource
import sys
import tempfile
import time
from collections import Counter, deque
from pathlib import Path
from unittest.mock import patch

import httpx
from telegram import Update
from telegram.request import HTTPXRequest

from redboot import kev, watch
from redboot.app import build
from redboot.router import Router
from redboot.services import Services
from redboot.storage import Store

MIX = (
    "/start",
    "URGENT! Send your code to https://example.com/login",
    "/incident",
    "/settings",
    "I already entered my password",
    "/check https://example.com/",
    "/watch",
    "/privacy",
    "/saved",
    "/help",
)
PERSONAL = (
    "/radar Browser",
    "I clicked the link",
    "I already entered my password",
    "/watch",
    "/check https://telegram.org.signin.example.co.uk/?next=https%3A%2F%2Fexample.org",
    "/radar",
    "I clicked the link",
    "/start",
    "/check https://раypal.com/",
    "I gave them remote access",
)
clock = time.monotonic


def update(uid, text, bot):
    return Update.de_json(
        {
            "update_id": uid,
            "message": {
                "message_id": 1,
                "date": 1,
                "chat": {"id": uid, "type": "private"},
                "from": {"id": uid, "first_name": "Synthetic", "is_bot": False},
                "text": text,
            },
        },
        bot,
    )


class Simulator:
    def __init__(self, args):
        self.args = args
        self.sent = {}
        self.calls = Counter()
        self.ai_users = set()
        self.expected_cves = 0
        self.ai_answers = self.cve_answers = self.radar_answers = self.expected_radar = 0
        self.window = deque()
        self.arrivals = {}
        self.duplicates = self.rejected = self.peak_tasks = self.peak_queue = 0
        self.max_lag = 0.0

    async def request(self, url, method, request_data=None, **kwargs):
        name = url.rsplit("/", 1)[-1]
        self.calls[name] += 1
        result = True
        if name == "getMe":
            result = {"id": 10000000, "first_name": "Test", "username": "test_bot", "is_bot": True}
        elif name in ("sendMessage", "sendChatAction", "sendMessageDraft"):
            data = request_data.parameters
            uid = data["chat_id"]
            now = clock()
            limited = False
            if name == "sendMessage":
                while self.window and self.window[0] <= now - 1:
                    self.window.popleft()
                limited = len(self.window) >= 30
                if not limited:
                    self.window.append(now)
            await asyncio.sleep(self.args.delay / 1000)
            if limited:
                self.rejected += 1
                return (
                    429,
                    b'{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":1}}',
                )
            if name == "sendMessage":
                self.ai_answers += int(data["text"] == "Synthetic answer")
                if self.args.scenario == "personal":
                    self.radar_answers += int(
                        "CISA KEV explorer" in data["text"] and "CVE-2025-" in data["text"]
                    )
                else:
                    self.cve_answers += int("CVE-2025-" in data["text"])
                self.duplicates += int(uid in self.sent)
                self.sent[uid] = clock() - self.arrivals[uid]
                result = {
                    "message_id": 2,
                    "date": 2,
                    "chat": {"id": uid, "type": "private"},
                    "text": data["text"],
                }
        else:
            raise AssertionError(name)
        return 200, json.dumps({"ok": True, "result": result}).encode()

    async def sample(self, queue):
        while True:
            self.peak_tasks = max(self.peak_tasks, len(asyncio.all_tasks()))
            self.peak_queue = max(self.peak_queue, queue.qsize())
            start = clock()
            await asyncio.sleep(0.05)
            self.max_lag = max(self.max_lag, clock() - start - 0.05)

    def report(self, elapsed, profiles, api):
        lat = sorted(self.sent.values())

        def pct(n, lat=lat):
            return round(1000 * lat[math.ceil(len(lat) * n / 100) - 1]) if lat else None

        stats = {
            "scenario": self.args.scenario,
            "users": self.args.users,
            "rate": self.args.rate,
            "profiles": profiles,
            "replies": len(lat),
            "missing": self.args.users - len(lat),
            "duplicates": self.duplicates,
            "429": self.rejected,
            "calls": dict(self.calls),
            "seconds": round(elapsed, 2),
            "replies_s": round(len(lat) / elapsed, 1),
            "p50_ms": pct(50),
            "p95_ms": pct(95),
            "p99_ms": pct(99),
            "ai_requests": len(self.ai_users),
            "ai_answers": self.ai_answers,
            "cve_answers": self.cve_answers,
            "radar_answers": self.radar_answers,
            "non_ai_p95_ms": pct(
                95, sorted(v for k, v in self.sent.items() if k not in self.ai_users)
            ),
            "peak_tasks": self.peak_tasks,
            "peak_queue": self.peak_queue,
            "lag_max_ms": round(self.max_lag * 1000),
            "rss_peak_mib": round(
                resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                / (1024**2 if sys.platform == "darwin" else 1024),
                1,
            ),
            "counters": dict(api.counters),
        }
        print(json.dumps(stats), flush=True)
        if self.args.strict and (
            stats["missing"]
            or self.duplicates
            or profiles != self.args.users
            or self.ai_answers != len(self.ai_users)
            or self.radar_answers != self.expected_radar
            or self.cve_answers != self.expected_cves
            or api.counters["error"]
            or api.counters["limited"]
            or api.counters["send_failures"]
        ):
            raise SystemExit("Incomplete run, see metrics above.")

    async def run(self, router):
        app = build("123456:offline", router)
        queue = app.update_queue
        with patch.object(HTTPXRequest, "do_request", self.request):
            async with app:
                await app.start()
                sample = asyncio.create_task(self.sample(queue))
                start = clock()
                for i in range(self.args.users):
                    at = start + (i / self.args.rate if self.args.rate else 0)
                    if at > clock():
                        await asyncio.sleep(at - clock())
                    uid = i + 1
                    self.arrivals[uid] = at
                    text = MIX[i % len(MIX)]
                    if self.args.scenario == "personal":
                        text = PERSONAL[i % len(PERSONAL)]
                        self.expected_radar += int(text.startswith("/radar"))
                    if self.args.scenario == "ai" and i % 2 == 0:
                        text = "How do I enable MFA for my work account?"
                    if self.args.scenario == "regular":
                        if i % 5 == 0:
                            text = "How do I enable MFA for my work account?"
                        elif i % 5 == 1:
                            self.expected_cves += 1
                            text = f"CVE-2025-{1000 + i % 100}"
                    if text == "How do I enable MFA for my work account?":
                        self.ai_users.add(uid)
                    msg = update(uid, text, app.bot)
                    if self.args.scenario == "core":
                        await router.route(uid, router.store.profile(uid), msg.message, None)
                        self.sent[uid] = clock() - at
                    else:
                        await queue.put(msg)
                    if i % 32 == 31:
                        await asyncio.sleep(0)
                await queue.join()
                elapsed = clock() - start
                sample.cancel()
                await asyncio.gather(sample, return_exceptions=True)
                await app.stop()
                self.report(elapsed, router.store.stats()[0], router.api)


async def scan_subscriptions(router, users):
    rows = {
        f"CVE-2025-{i}": kev.Entry(
            f"CVE-2025-{i}", "Google", "Android", "2025-01-01", "Update", False
        )
        for i in range(1000, 1300)
    }
    db = router.store.db
    with db:
        db.executemany(
            "INSERT INTO profiles(user_id,lang) VALUES(?,'en')", ((i,) for i in range(1, users + 1))
        )
        db.execute(
            "INSERT INTO watches SELECT user_id,'google',? FROM profiles",
            (json.dumps(sorted(rows)),),
        )
    router.api.cache["cisa-kev"] = rows
    # No new entries. Any attempted send on the sentinel fails the run.
    ticks = []

    async def heartbeat():
        while True:
            last = clock()
            await asyncio.sleep(0.005)
            ticks.append(clock() - last)

    beat = asyncio.create_task(heartbeat())
    await asyncio.sleep(0)
    start = clock()
    await watch.deliver_alerts(router, None)
    elapsed = clock() - start
    await asyncio.sleep(0.01)
    beat.cancel()
    await asyncio.gather(beat, return_exceptions=True)
    print(
        json.dumps(
            {
                "scenario": "alerts",
                "users": users,
                "seen_each": len(rows),
                "seconds": round(elapsed, 3),
                "longest_tick_ms": round(max(ticks) * 1000),
            }
        ),
        flush=True,
    )


async def main(args):
    logging.disable(logging.CRITICAL)

    async def upstream(req):
        if args.scenario == "regular" and req.url.host in (
            "services.nvd.nist.gov",
            "api.first.org",
        ):
            await asyncio.sleep(0.15)
            if req.url.host == "api.first.org":
                return httpx.Response(200, json={"data": []})
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": req.url.params["cveId"],
                                "published": "2025-01-01",
                                "descriptions": [{"lang": "en", "value": "Synthetic advisory"}],
                            }
                        }
                    ]
                },
            )
        if (
            args.scenario not in ("ai", "regular")
            or req.url.host != "generativelanguage.googleapis.com"
        ):
            raise AssertionError("No upstream access")
        await asyncio.sleep(1)
        return httpx.Response(
            200,
            content=b'data: {"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"Synthetic answer"}]}}]}\n',
        )

    with tempfile.TemporaryDirectory() as tmp:
        store = Store(Path(tmp) / "test.db")
        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
            api = Services(client)
            api.gemini = "offline"
            api.vt = "offline"
            api.nvd = None
            router = Router(store, api, 0)
            if args.scenario == "alerts":
                await scan_subscriptions(router, args.users)
            else:
                api.cache["cisa-kev"] = {}
                if args.scenario == "personal":
                    api.cache["cisa-kev"] = {
                        f"CVE-2025-{i}": kev.Entry(
                            f"CVE-2025-{i}",
                            "Example",
                            "Browser" if i % 10 == 0 else "Mail",
                            "2025-01-01",
                            "Update",
                            False,
                        )
                        for i in range(1000, 3000)
                    }
                await Simulator(args).run(router)
        store.db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--users", type=int, default=3000)
    parser.add_argument(
        "--scenario",
        choices=("mixed", "core", "ai", "regular", "alerts", "personal"),
        default="mixed",
    )
    parser.add_argument("--rate", type=float, default=0, help="offered users/s, 0 for one burst")
    parser.add_argument("--delay", type=int, default=50, help="simulated Bot API latency in ms")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail on missing, duplicate, fallback or error replies",
    )
    options = parser.parse_args()
    if (
        options.users < 1
        or not math.isfinite(options.rate)
        or options.rate < 0
        or options.delay < 0
    ):
        parser.error("Choose positive users and nonnegative rate and delay")
    asyncio.run(main(options))
