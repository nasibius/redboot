import os
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from redboot.app import ready


class ReadinessTests(unittest.IsolatedAsyncioTestCase):
    async def test_waits_for_polling(self):
        app = SimpleNamespace(running=True, updater=SimpleNamespace(running=False))
        ctx = SimpleNamespace(application=app)
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            path = str(Path(directory) / "notify")
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
                receiver.bind(path)
                receiver.setblocking(False)
                with patch.dict(os.environ, {"NOTIFY_SOCKET": path}):
                    await ready(ctx)
                    with self.assertRaises(BlockingIOError):
                        receiver.recv(64)
                    app.updater.running = True
                    with self.assertLogs("redboot", level="WARNING"):
                        await ready(ctx)
                    self.assertEqual(receiver.recv(64), b"READY=1")
