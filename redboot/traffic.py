"""Backpressure at both boundaries of the polling worker."""

import asyncio
import time
from datetime import timedelta

from cachetools import TTLCache
from telegram.error import RetryAfter, TelegramError
from telegram.ext import BaseRateLimiter

HANDLERS = 32


class UpdateQueue(asyncio.Queue):
    """Keep queued updates AND dispatched PTB tasks bounded.

    PTB starts a task on every get, then applies its concurrency semaphore
    inside that task. It calls task_done after processing each update.
    """

    def __init__(self, capacity=128, workers=HANDLERS):
        super().__init__(maxsize=capacity)
        self.slots = asyncio.BoundedSemaphore(workers)
        self.active = 0
        self.high_water = 0

    async def get(self):
        await self.slots.acquire()
        try:
            update = await super().get()
        except BaseException:
            self.slots.release()
            raise
        self.active += 1
        self.high_water = max(self.high_water, self.qsize() + self.active)
        return update

    def task_done(self):
        super().task_done()
        self.active -= 1
        self.slots.release()


class Outbox(BaseRateLimiter):
    """Share the free outbound budget across replies, edits, alerts and digests."""

    def __init__(self, counters, rate=27):
        self.counters = counters
        self.spacing = 1 / rate
        self.gate = asyncio.Lock()
        self.next_send = 0.0
        self.resume = 0.0
        self.by_chat = TTLCache(2048, ttl=1.05)

    async def initialize(self):
        pass

    async def shutdown(self):
        pass

    async def reserve(self, chat):
        while True:
            # Never hold the shared gate while waiting on a single chat.
            until = self.by_chat.get(chat, 0)
            if until > time.monotonic():
                await asyncio.sleep(until - time.monotonic())
            async with self.gate:
                # A concurrent 429 can extend the deadline while asleep.
                while (delay := max(self.next_send, self.resume) - time.monotonic()) > 0:  # noqa: ASYNC110
                    await asyncio.sleep(delay)
                now = time.monotonic()
                if self.by_chat.get(chat, 0) > now:
                    continue
                self.next_send = now + self.spacing
                self.by_chat[chat] = now + 1.01
                return

    async def process_request(self, callback, args, kwargs, endpoint, data, rate_limit_args):
        if endpoint not in ("sendMessage", "editMessageText"):
            return await callback(*args, **kwargs)
        for attempt in range(2):
            await self.reserve(data["chat_id"])
            try:
                response = await callback(*args, **kwargs)
            except RetryAfter as exc:
                delay = exc.retry_after
                if isinstance(delay, timedelta):
                    delay = delay.total_seconds()
                self.resume = max(self.resume, time.monotonic() + delay + 0.1)
                self.counters["flood_waits"] += 1
                if attempt:
                    self.counters["send_failures"] += 1
                    raise
            except TelegramError:
                # Never replay a network timeout. Telegram may already have sent it.
                self.counters["send_failures"] += 1
                raise
            else:
                self.counters["sent"] += 1
                return response
