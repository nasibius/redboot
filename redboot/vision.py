"""One bounded decode at a time, with no AI or reputation lookup on upload."""

import asyncio
import json
import os
import sys
from pathlib import Path

from telegram.error import TelegramError

from .services import Limited

MAX_BYTES = 4 * 1024 * 1024
WORKER = Path(__file__).with_name("vision_worker.py")


class Unreadable(Exception):
    pass


async def decode(data):
    if not 0 < len(data) <= MAX_BYTES:
        raise Unreadable
    try:
        async with asyncio.timeout(14):
            if address := os.getenv("REDBOOT_VISION_SOCKET"):
                reader, writer = await asyncio.open_unix_connection(address)
                try:
                    writer.write(data)
                    await writer.drain()
                    writer.write_eof()
                    raw = await reader.readuntil(b"\n")
                finally:
                    writer.close()
                    await writer.wait_closed()
            else:
                proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-I",
                    str(WORKER),
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                    env={
                        "PATH": os.defpath + ":/usr/local/bin:/opt/homebrew/bin",
                        "OMP_THREAD_LIMIT": "1",
                        "LANG": "C.UTF-8",
                    },
                )
                try:
                    raw, _ = await proc.communicate(data)
                finally:
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
            result = json.loads(raw)
            if not isinstance(result, dict) or not (result.get("qr") or result.get("ocr")):
                raise Unreadable
            return result
    except (
        OSError,
        TimeoutError,
        ValueError,
        asyncio.IncompleteReadError,
        asyncio.LimitOverrunError,
    ):
        raise Unreadable from None


class Scanner:
    def __init__(self):
        self.slot = asyncio.Lock()

    async def scan(self, msg):
        if self.slot.locked():
            raise Limited
        async with self.slot:
            if msg.photo:
                options = [p for p in msg.photo if p.width * p.height <= 6_000_000]
                if not options:
                    raise Unreadable
                media = options[-1]
            else:
                media = msg.document
            if not media or not media.file_size or media.file_size > MAX_BYTES:
                raise Unreadable
            try:
                async with asyncio.timeout(15):
                    remote = await media.get_file()
                    if not remote.file_size or remote.file_size > MAX_BYTES:
                        raise Unreadable
                    data = await remote.download_as_bytearray()
            except (TelegramError, TimeoutError):
                raise Unreadable from None
            return await decode(data)
