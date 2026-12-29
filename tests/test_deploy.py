import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

if sys.platform != "win32":
    from ops import deploy as d


@unittest.skipIf(sys.platform == "win32", "systemd deployment targets Linux")
class DeploymentTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(
            patch.multiple(
                d,
                BASE=root,
                CURRENT=root / "current",
                STATE=root,
                FAILED=root / "failed",
                PENDING=root / "pending",
                RELEASES=root / "releases",
                DATA=root / "data",
            )
        )
        d.RELEASES.mkdir()
        d.DATA.mkdir()
        self.old = d.RELEASES / ("a" * 40 + "-old")
        self.old.mkdir()
        self.sha = "b" * 40
        self.new = d.RELEASES / (self.sha + "-new")
        self.new.mkdir()
        d.point_to(self.old)
        self.head = stack.enter_context(patch.object(d, "head", return_value=self.sha))
        self.build = stack.enter_context(patch.object(d, "build", return_value=self.new))
        self.cmd = stack.enter_context(patch.object(d, "run"))
        self.start = stack.enter_context(patch.object(d, "start_worker"))
        self.database = d.DATA / "subscribers.db"
        self.database.write_bytes(b"before")
        stack.enter_context(
            patch.object(
                d, "snapshot", side_effect=lambda p: p.write_bytes(self.database.read_bytes())
            )
        )
        stack.enter_context(patch.object(d.shutil, "chown"))

    def test_one_activation_per_revision(self):
        d.deploy()
        d.deploy()
        self.assertEqual(d.CURRENT.readlink(), self.new)
        self.build.assert_called_once()
        self.start.assert_called_once()
        self.assertEqual(self.database.read_bytes(), b"before")

    def test_failed_build_does_not_touch_worker(self):
        self.build.side_effect = RuntimeError("tests failed")
        with self.assertRaises(RuntimeError):
            d.deploy()
        d.deploy()
        self.build.assert_called_once()
        self.cmd.assert_not_called()
        self.assertEqual(d.CURRENT.readlink(), self.old)

    def test_newer_push_supersedes_build(self):
        self.head.side_effect = [self.sha, "c" * 40]
        d.deploy()
        self.assertEqual(d.CURRENT.readlink(), self.old)
        self.cmd.assert_not_called()

    def test_failed_start_restores_release_and_database(self):
        def start():
            if d.CURRENT.readlink() == self.new:
                self.database.write_bytes(b"failed migration")
                raise RuntimeError("no readiness signal")

        self.start.side_effect = start
        with self.assertRaisesRegex(RuntimeError, "no readiness"):
            d.deploy()
        self.assertEqual(self.start.call_count, 2)
        self.assertEqual(d.CURRENT.readlink(), self.old)
        self.assertEqual(self.database.read_bytes(), b"before")
        self.assertFalse(d.PENDING.exists())

    def test_interrupted_before_snapshot(self):
        d.write_state(d.PENDING, self.old.name + "\n\n")
        d.recover()
        self.start.assert_called_once()
        self.assertEqual(d.CURRENT.readlink(), self.old)
        self.assertFalse(d.PENDING.exists())
