"""Async service adapters. Only fixed upstream endpoints receive requests."""

import asyncio
import calendar
import json
import os
import re
import time
from collections import Counter, deque
from dataclasses import dataclass
from urllib.parse import urlsplit
from weakref import WeakValueDictionary

import feedparser
import httpx
from cachetools import TTLCache

from . import advisor, kev, models
from .inspect import CVE, target
from .traffic import HANDLERS

FEEDS = (
    (
        "The Hacker News",
        "https://feeds.feedburner.com/TheHackersNews",
        "thehackernews.com",
    ),
    (
        "BleepingComputer",
        "https://www.bleepingcomputer.com/feed/",
        "bleepingcomputer.com",
    ),
)


class Unavailable(Exception):
    """Provider errors never include request URLs, API keys, or user data."""


class Limited(Unavailable):
    pass


class Congested(Limited):
    """An enabled model may have room later. Never retry a safety block."""


class Missing(Unavailable):
    pass


@dataclass
class Record:
    id: str
    source: str
    summary: str
    cvss: float | None
    version: str
    kev: str | None
    published: str
    epss: float | None = None
    as_of: str = ""
    action: str = ""
    ransomware: bool = False


def parse_record(code, data, nvd):
    if nvd:
        if not data.get("vulnerabilities"):
            raise Missing
        entry = data["vulnerabilities"][0]["cve"]
        if entry["id"] != code or entry.get("vulnStatus") == "Rejected":
            raise Missing
        rows = entry.get("metrics", {})
        scores = [
            m["cvssData"]
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")
            for m in sorted(rows.get(key, []), key=lambda m: m.get("type") != "Primary")
        ]
        date = entry["published"]
    else:
        meta = data["cveMetadata"]
        if meta["cveId"] != code or meta["state"] != "PUBLISHED":
            raise Missing
        entry = data["containers"]["cna"]
        scores = [
            m[key]
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0")
            for m in entry.get("metrics", [])
            if key in m
        ]
        date = meta.get("datePublished", "")
    score = next(iter(scores), {})
    summary = next((d["value"] for d in entry["descriptions"] if d["lang"].startswith("en")), "")
    return Record(
        code,
        "NVD" if nvd else "CVE.org",
        " ".join(summary.split())[:1600],
        score.get("baseScore"),
        score.get("version", ""),
        entry.get("cisaExploitAdd"),
        date[:10],
        action=" ".join(entry.get("cisaRequiredAction", "").split())[:400],
    )


def articles(content, source, domain):
    result = []
    for entry in feedparser.parse(content).entries[:20]:
        link = entry.get("link", "")
        loc = urlsplit(link)
        if (
            loc.scheme != "https"
            or loc.netloc not in (domain, "www." + domain)
            or not entry.get("title")
        ):
            continue
        stamp = calendar.timegm(entry.published_parsed) if entry.get("published_parsed") else 0
        result.append((stamp, source, entry.title[:180], link.split("?")[0][:500]))
    return result


class Services:
    def __init__(self, client=None, *, store=None):
        self.http = client or httpx.AsyncClient(timeout=httpx.Timeout(12, connect=5))
        self.store = store
        self.gemini = advisor.verified_key() if store is not None else None
        self.vt = os.getenv("VIRUSTOTAL_API_KEY")
        self.nvd = os.getenv("NVD_API_KEY")
        self.cache = TTLCache(512, ttl=900)
        self.locks = WeakValueDictionary()
        self.failures = TTLCache(512, ttl=20)
        self.http_slots = asyncio.Semaphore(8)
        self.counters = Counter()
        self.durations = deque(maxlen=500)
        self.ai_slots = asyncio.Semaphore(8)
        self.ai_admission = asyncio.Semaphore(HANDLERS - 8)
        self.ai_resume = {}
        self.last_failure = Counter()
        self.inflight = Counter()
        self.queue = None

    async def cached(self, key, fetch):
        async with self.locks.setdefault(key, asyncio.Lock()):
            if key in self.cache:
                self.counters["hits"] += 1
                return self.cache[key]
            if failure := self.failures.get(key):
                raise failure()
            self.counters["misses"] += 1
            try:
                async with asyncio.timeout(25):
                    self.cache[key] = await fetch()
            except Unavailable as exc:
                self.failures[key] = type(exc)
                raise
            except (
                TimeoutError,
                httpx.HTTPError,
                ValueError,
                KeyError,
                IndexError,
                TypeError,
                AttributeError,
            ):
                self.failures[key] = Unavailable
                raise Unavailable from None
            return self.cache[key]

    def observe(self, start, status):
        self.counters[status] += 1
        self.durations.append(time.monotonic() - start)

    def diagnostics(self):
        times = sorted(self.durations)
        p95 = f"{times[(95 * len(times) - 1) // 100]:.2f}s" if times else "—"
        queue = self.queue
        status = "AI off"
        if self.gemini and self.store:
            rows = []
            for model in models.POOL:
                minute, tokens, day = self.store.ai_usage(model)
                ok = self.counters["answers:" + model.name]
                rows.append(
                    f"{model.name} · {minute}/{model.rpm} RPM · {tokens}/{model.tpm} TPM · {day}/{model.daily} (24h) · ✓{ok}"
                )
            status = "\n".join(rows)
        return (
            status
            + "\n"
            + (
                f"Queued · {queue.qsize()}   Active · {queue.active}   Peak · {queue.high_water}\n"
                if queue
                else ""
            )
            + f"Sent/edited · {self.counters['sent']}   Send errors · {self.counters['send_failures']}   429 · {self.counters['flood_waits']}\n"
            f"Handler p95 · {p95}  /  n={len(times)}\n"
            f"Handled · {self.counters['ok']}   Limited · {self.counters['limited']}   Errors · {self.counters['error']}\n"
            f"AI fallbacks · {self.counters['ai_fallback']}\n"
            f"Cache hits · {self.counters['hits']} / {self.counters['hits'] + self.counters['misses']}"
        )

    async def get(self, url, **kwargs):
        async with self.http_slots:
            for attempt in range(2):
                try:
                    r = await self.http.get(url, **kwargs)
                    if r.status_code not in (502, 503, 504) or attempt:
                        break
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    if attempt:
                        raise
                await asyncio.sleep(0.25)
        if r.status_code == 429:
            raise Limited
        if r.status_code == 404:
            raise Missing
        r.raise_for_status()
        return r.json()

    async def reputation(self, item):
        if not self.vt or target(item.value) != item:
            raise Unavailable

        async def fetch():
            data = await self.get(
                f"https://www.virustotal.com/api/v3/{item.kind}/{item.value}",
                headers={"x-apikey": self.vt},
            )
            attrs = data["data"]["attributes"]
            return attrs["last_analysis_stats"], attrs.get("last_analysis_date")

        return await self.cached(item, fetch)

    async def _record(self, code):
        try:
            data = await self.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": code},
                headers={"apiKey": self.nvd} if self.nvd else {},
            )
            return parse_record(code, data, True)
        except (
            httpx.HTTPError,
            Unavailable,
            ValueError,
            KeyError,
            TypeError,
            IndexError,
        ):
            data = await self.get("https://cveawg.mitre.org/api/cve/" + code)
            return parse_record(code, data, False)

    async def catalogue(self):
        async def fetch():
            for url in kev.FEEDS:
                try:
                    resp = await self.http.get(url, timeout=10)
                    resp.raise_for_status()
                    if len(resp.content) > 12_000_000:
                        continue
                    return await asyncio.to_thread(lambda r=resp: kev.parse(r.json()))
                except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError):
                    continue
            raise Unavailable

        return await self.cached("cisa-kev", fetch)

    async def cve(self, code):
        if not CVE.fullmatch(code):
            raise Missing
        code = code.upper()

        async def fetch():
            record, prob, _ = await asyncio.gather(
                self._record(code),
                self.get("https://api.first.org/data/v1/epss", params={"cve": code}),
                self.catalogue(),
                return_exceptions=True,
            )
            if isinstance(record, Exception):
                raise record
            if isinstance(prob, dict) and prob.get("data"):
                try:
                    row = prob["data"][0]
                    if row["cve"] == code and 0 <= float(row["epss"]) <= 1:
                        record.epss = float(row["epss"])
                        record.as_of = row["date"]
                except (TypeError, ValueError, KeyError, IndexError):
                    pass
            return record

        record = await self.cached(code, fetch)
        listed = self.cache.get("cisa-kev", {}).get(code)
        if listed:
            record.kev, record.action = listed.added, listed.action
            record.ransomware = listed.ransomware
        return record

    async def news(self):
        async def read(source, url, domain):
            r = await self.http.get(url, follow_redirects=True)
            r.raise_for_status()
            return await asyncio.to_thread(articles, r.content, source, domain)

        async def fetch():
            batches = await asyncio.gather(*(read(*f) for f in FEEDS), return_exceptions=True)
            unique = {a[3]: a for batch in batches if isinstance(batch, list) for a in batch}
            if not unique:
                raise Unavailable
            return sorted(unique.values(), reverse=True)[:5]

        return await self.cached("news", fetch)

    def cooling(self, model):
        return self.ai_resume.get(model, 0) > time.monotonic()

    def pause(self, model, delay=None):
        self.last_failure[model] += 1
        wait = delay or min(300, 15 * 2 ** min(5, self.last_failure[model] - 1))
        self.ai_resume[model] = max(self.ai_resume.get(model, 0), time.monotonic() + wait)
        self.counters["paused:" + model.name] += 1

    def retry_ready(self):
        """Avoid polling the provider or every waiting chat when a pool is empty."""
        if not self.gemini or not self.store:
            return True
        temporary = False
        for model in models.POOL:
            rpm, tpm, day = self.store.ai_usage(model)
            if day >= model.daily:
                continue
            temporary = True
            if (
                not self.cooling(model)
                and rpm < model.rpm
                and tpm < model.tpm
                and self.inflight[model] < 3
            ):
                return True
        # Drain the queue with an explicit message on sustained daily exhaustion.
        return not temporary

    async def answer(self, profile, history, prompt):
        if not self.gemini or len(prompt) > 4096:
            raise Unavailable
        try:
            if self.ai_admission.locked():
                raise Congested
            async with self.ai_admission, asyncio.timeout(38), self.ai_slots:
                return await self._answer(profile, history, prompt)
        except TimeoutError:
            raise Congested from None
        except Unavailable:
            self.counters["ai_fallback"] += 1
            raise

    async def _answer(self, profile, history, prompt):
        body = advisor.request(profile, history, prompt)
        estimate = models.estimate(body)
        alternatives = models.preference(profile, history, estimate)
        temporary = False
        for model in alternatives:
            if not self.gemini:
                raise Unavailable
            if self.cooling(model) or self.inflight[model] >= 3:
                temporary = True
                continue
            if self.store is not None:
                reservation = self.store.reserve_ai(model, estimate)
                if reservation is None:
                    if estimate <= model.tpm and self.store.ai_usage(model)[2] < model.daily:
                        temporary = True
                    continue
            self.inflight[model] += 1
            try:
                async with asyncio.timeout(
                    9 if model in (models.GEMMA_FAST, models.GEMMA_LARGE) else 16
                ):
                    answer, actual = await self.generate(model, body)
            except Congested:
                temporary = True
                continue
            except (httpx.TransportError, TimeoutError):
                self.pause(model)
                temporary = True
                continue
            finally:
                self.inflight[model] -= 1
            if self.store is not None:
                self.store.measure_ai(reservation, actual)
            self.counters["answers:" + model.name] += 1
            self.last_failure[model] = 0
            return answer
        if temporary:
            raise Congested
        raise Limited

    async def generate(self, model, body):
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model.name}:streamGenerateContent?alt=sse"
        output = ""
        finished = False
        actual = None
        try:
            async with self.http.stream(
                "POST",
                url,
                headers={"x-goog-api-key": self.gemini},
                json=body,
                timeout=15,
                follow_redirects=False,
            ) as resp:
                if resp.status_code in (401, 402, 403):
                    self.gemini = None
                    raise Unavailable
                if resp.status_code in (429, 500, 502, 503, 504):
                    delay = resp.headers.get("Retry-After", "")
                    wait = max(1, int(delay)) if re.fullmatch(r"[0-9]{1,6}", delay) else None
                    self.pause(model, wait)
                    raise Congested
                if resp.status_code == 404:
                    self.pause(model, 3600)
                    raise Congested
                if not resp.is_success:
                    raise Unavailable
                async for line in resp.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    event = json.loads(line[5:])
                    if "error" in event or event.get("promptFeedback", {}).get("blockReason"):
                        raise Unavailable
                    actual = event.get("usageMetadata", {}).get("promptTokenCount", actual)
                    for c in event.get("candidates", [])[:1]:
                        if reason := c.get("finishReason"):
                            if reason != "STOP":
                                raise Unavailable
                            finished = True
                        output += "".join(
                            part.get("text", "")
                            for part in c.get("content", {}).get("parts", [])
                            if not part.get("thought")
                        )
                    if len(output) > 7200:
                        raise Unavailable
        except (ValueError, TypeError, AttributeError):
            raise Unavailable from None
        if not finished or not output.strip():
            raise Unavailable
        return output.strip(), actual
