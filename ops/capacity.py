"""Deterministic free-pool simulation. Virtual clock and mocked Google/Telegram."""

import argparse
import asyncio
import json
import re
import tempfile
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx

from redboot.app import Interface
from redboot.models import POOL
from redboot.router import Router
from redboot.services import Services
from redboot.storage import Store


class Simulation:
    def __init__(self, unavailable=False):
        self.now = 100_000
        self.unavailable = unavailable
        self.pending = []
        self.calls = Counter()
        self.results = Counter()
        self.returned = set()

    def upstream(self, request):
        model = request.url.path.split("/")[-1].split(":")[0]
        assert model in [m.name for m in POOL]
        self.calls[model] += 1
        if self.unavailable and model.startswith("gemma-"):
            return httpx.Response(503)
        turns = json.loads(request.content)["contents"]
        marker = turns[-1]["parts"][0]["text"].split()[-1]
        assert all(
            turn["parts"][0]["text"].split()[-1].split("-")[0] == marker.split("-")[0]
            for turn in turns
        )
        event = {
            "candidates": [
                {"content": {"parts": [{"text": "Answer " + marker}]}, "finishReason": "STOP"}
            ],
            "usageMetadata": {"promptTokenCount": 560 + 110 * (len(turns) - 1)},
        }
        return httpx.Response(200, text="data: " + json.dumps(event) + "\n")

    def create_task(self, coro):
        self.pending.append(coro)

    async def send_message(self, uid, text, **kwargs):
        self.verify(uid, text)

    def verify(self, uid, text):
        answer = re.fullmatch(r"Answer (\d+)-(\d+)", text)
        if answer:
            assert int(answer[1]) == uid and text not in self.returned
            self.returned.add(text)
            self.results["generated"] += 1
        elif "busy" in text:
            self.results["queued"] += 1
        elif "timed out" in text:
            self.results["expired"] += 1
        else:
            self.results["limited"] += 1

    async def run(self, db, users, turns, seconds):
        async with httpx.AsyncClient(transport=httpx.MockTransport(self.upstream)) as client:
            api = Services(client, store=db)
            api.gemini = "offline"
            router = Router(db, api, 0)
            interface = Interface(router)
            context = SimpleNamespace(application=self, bot=self)
            count = users * turns
            submitted = 0
            peak = 0
            # Patch only application module clocks, never asyncio's clock.
            clock = SimpleNamespace(time=lambda: self.now, monotonic=lambda: self.now)
            with (
                patch("redboot.storage.time", clock),
                patch("redboot.services.time", clock),
                patch("redboot.router.time", clock),
                patch("redboot.app.time", clock),
            ):
                for tick in range(seconds + 1550):
                    self.now = 100_000 + tick
                    # One user arrives every ~17s in the day run. Their three
                    # turns are ~6s apart, inside the real conversation TTL.
                    while submitted < count and submitted * seconds // count <= tick:
                        uid = submitted // turns + 1
                        question = f"Explain the warning on my work laptop, scenario {uid}-{submitted % turns}"
                        result = await router.ask(uid, db.profile(uid), question)
                        self.verify(uid, result[0])
                        submitted += 1
                    peak = max(peak, len(router.backlog))
                    if router.backlog:
                        await interface.drain(context)
                        await asyncio.gather(*self.pending)
                        self.pending.clear()
                    if submitted == count and not router.backlog:
                        break
            print(
                json.dumps(
                    {
                        "users": users,
                        "turns": turns,
                        "virtual_seconds": tick + 1,
                        "mock_gemma_down": self.unavailable,
                        "results": dict(self.results),
                        "peak_waiting": peak,
                        "model_attempts": dict(self.calls),
                    }
                )
            )
            assert sum(self.results[k] for k in ("generated", "limited", "expired")) == count
            assert all(self.calls[m.name] <= m.daily for m in POOL)
            if not self.unavailable:
                assert self.results["generated"] == count


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--disk", action="store_true")
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        for i, args in enumerate(((5000, 3, 86400), (1000, 1, 1), (1000, 1, 1))):
            store = Store(Path(folder) / f"test{i}.db" if opts.disk else ":memory:")
            try:
                asyncio.run(Simulation(i == 2).run(store, *args))
            finally:
                store.db.close()
