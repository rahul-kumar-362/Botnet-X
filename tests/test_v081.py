"""Portable checks for launcher decisions, final delivery and database recovery."""

import errno
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import httpx
from sqlalchemy import func, select
from test_live_policy import observation

from core import windows_checks as checks
from core.detector import Detector
from core.launcher import VERSION
from core.pipeline import Pipeline
from core.review_desk import desk
from core.session08 import save_report, summary
from core.store import Store, flows
from manage import backup
from scripts import monitor
from scripts.preflight08 import backup_db


class LaunchChecks(unittest.TestCase):
    def test_launcher_and_dashboard_versions(self):
        app = monitor.APP
        cmd = (app / "launch-v08.cmd").read_text(encoding="ascii")
        self.assertIn("Botnet-X " + VERSION, cmd)
        self.assertIn("runpy.run_module('scripts.preflight08'", cmd)
        self.assertIn('pushd "%root%"', cmd)
        self.assertTrue((app / "scripts" / "preflight08.py").exists())
        web = app / "web"
        self.assertEqual(
            json.loads((web / "package.json").read_text())["version"], VERSION
        )
        self.assertIn(VERSION, (web / "src" / "main.tsx").read_text(encoding="utf-8"))
        self.assertTrue(
            any(
                VERSION in path.read_text(encoding="utf-8")
                for path in (web / "dist" / "assets").glob("index-*.js")
            )
        )

    def test_missing_lookup_skips_opt_in_and_app_flag(self):
        # Exercise the actual launcher's choices without running external processes.
        output = io.StringIO()
        with (
            patch.object(monitor, "sys", platform="win32", executable="python"),
            patch.object(monitor, "socket") as sock,
            patch.object(monitor, "httpx"),
            patch.object(monitor, "server_status", return_value="idle"),
            patch.object(monitor, "sensor_key", return_value="fixture"),
            patch.object(monitor, "run_checks", return_value=False),
            patch.object(monitor, "choose_adapter", return_value="test"),
            patch.object(monitor, "Path") as path,
            patch.object(monitor, "subprocess") as sub,
            patch.dict(sys.modules, {"scapy.all": Mock()}),
            patch("builtins.input", side_effect=["yes", "no"]) as prompts,
            redirect_stdout(output),
        ):
            sock.socket.return_value.__enter__.return_value.connect_ex.return_value = 0
            path.return_value.is_file.return_value = True
            sub.Popen.return_value.wait.return_value = 0
            self.assertEqual(monitor.launch(), 0)
            self.assertEqual(prompts.call_count, 2)
            self.assertIn("diagnostic", prompts.call_args.args[0])
            sub.Popen.assert_called_once()
            self.assertNotIn("--apps", sub.Popen.call_args.args[0])

    def test_non_windows_never_reports_pass(self):
        with patch.object(sys, "platform", "linux"), self.assertRaises(SystemExit):
            checks.run_checks()

    def test_expected_contention_and_release(self):
        busy = SystemExit()
        busy.__cause__ = OSError(errno.EACCES, "Already held")
        handles = MagicMock(), MagicMock()
        with patch.object(
            checks, "claim_capture", side_effect=[handles[0], busy, handles[1]]
        ) as acquire:
            checks.verify_lock()
        self.assertEqual(acquire.call_count, 3)
        for handle in handles:
            handle.__exit__.assert_called_once()

    def test_duplicate_or_io_error_cannot_pass(self):
        duplicate = MagicMock()
        broken = SystemExit()
        broken.__cause__ = OSError(errno.EIO, "Write failed")
        for second in (duplicate, broken):
            with (
                patch.object(
                    checks, "claim_capture", side_effect=[MagicMock(), second]
                ),
                self.assertRaises(SystemExit),
            ):
                checks.verify_lock()
        duplicate.close.assert_called_once()

    def test_local_connection_lookup(self):
        class Owners(dict):
            def get(self, key):
                self.key = key
                return os.getpid()

        owners = Owners()
        with patch.object(checks, "WindowsSockets") as sockets:
            backend = sockets.return_value
            backend.snapshot.side_effect = [{}, owners, owners]
            backend.name.side_effect = [os.path.basename(sys.executable), "other.exe"]
            self.assertTrue(checks.verify_owner())
            self.assertFalse(checks.verify_owner())
            self.assertEqual(owners.key[1], "127.0.0.1")
            self.assertGreater(owners.key[0], 0)
            self.assertNotEqual(owners.key[0], owners.key[2])

    def test_optional_lookup_failure_and_required_lock(self):
        output = io.StringIO()
        with (
            patch.object(sys, "platform", "win32"),
            patch.object(checks, "Path"),
            patch.object(checks, "verify_lock") as lock,
            patch.object(
                checks, "verify_owner", side_effect=OSError("private data")
            ) as lookup,
            redirect_stdout(output),
        ):
            self.assertFalse(checks.run_checks())
            lock.side_effect = SystemExit("private data")
            with self.assertRaisesRegex(SystemExit, "FAIL"):
                checks.run_checks()
            lookup.assert_called_once()
        self.assertIn("[WARN]", output.getvalue())
        self.assertNotIn("private data", output.getvalue())


class DeliveryChecks(unittest.TestCase):
    def worker(self):
        w = Pipeline(Mock(), Mock(), lambda: 3)
        w.diagnostic_file = "live-baseline-20261228-101010-000001.jsonl"
        return w

    def test_counts_exclude_identifiers(self):
        w = self.worker()
        w.begin()
        try:
            w.accept("test metadata")
            w.take()
            w.submit({"private": "sensitive.exe"})
        finally:
            w.finish()
        with tempfile.TemporaryDirectory() as folder:
            path = save_report(w, folder)
            raw = path.read_text()
            report = json.loads(raw)
            for token in (
                w.session,
                w.diagnostic_file,
                "sensitive.exe",
                "test metadata",
                "diagnostic_file",
                str(folder),
            ):
                self.assertNotIn(token, raw)
            self.assertEqual(report["version"], VERSION)
            self.assertEqual(report["delivery"], "ok")
            self.assertEqual(report["counters"]["delivered"], 1)
            self.assertEqual(report["issues"], [])

    def test_empty_and_imperfect_sessions(self):
        w = self.worker()
        self.assertEqual(summary(w)["delivery"], "review")
        w.phase = "stopped"
        w._publish(False)
        self.assertEqual(summary(w)["delivery"], "no_data")
        w.count = w.delivered = 1
        for metric in (
            "packet_drops",
            "flow_drops",
            "unconfirmed",
            "early_flushes",
            "diagnostic_error",
            "health_errors",
        ):
            with patch.object(w, metric, True if metric == "diagnostic_error" else 1):
                self.assertEqual(summary(w)["issues"], [metric])
                self.assertEqual(summary(w)["delivery"], "review")
        w.phase = "failed"
        self.assertIn("incomplete_session", summary(w)["issues"])

    def test_missing_health_and_failed_writes(self):
        w = self.worker()
        w.report.side_effect = httpx.ConnectError("private error")
        w.phase = "stopped"
        w.count = w.delivered = 1
        w._publish(False)
        report = summary(w)
        self.assertEqual(report["delivery"], "review")
        self.assertEqual(report["counters"]["health_errors"], 1)
        self.assertIn("missing_final_update", report["issues"])
        with tempfile.TemporaryDirectory() as folder:
            self.assertIsNone(save_report(w, Path(folder) / "missing"))

    def test_cannot_overwrite_report(self):
        w = self.worker()
        with (
            tempfile.TemporaryDirectory() as folder,
            patch("core.session08.datetime") as clock,
        ):
            clock.now.return_value.strftime.return_value = "same.json"
            first = save_report(w, folder)
            initial = first.read_bytes()
            w.count = 300
            self.assertIsNone(save_report(w, folder))
            self.assertEqual(first.read_bytes(), initial)


class RecoveryCheck(unittest.TestCase):
    def test_two_simulated_days_restart_and_restore(self):
        epoch = 1700000000
        now = epoch + 96 * 1800 - 1
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            db = base / "console.db"
            for day in range(2):
                store = Store("sqlite:///" + str(db))
                try:
                    detector = Detector(live=True)
                    for n in range(day * 48, (day + 1) * 48):
                        row = observation(n, state="unanswered")
                        row.ts = epoch + n * 1800
                        store.ingest("live", row, detector)
                    if day == 1:
                        before = desk(store.db, now)
                        copy = backup_db(db, base / "backups")
                finally:
                    store.db.dispose()
            restored = base / "restored.db"
            backup(copy, restored)
            reopened = Store("sqlite:///" + str(restored))
            try:
                after = desk(reopened.db, now)
                self.assertEqual(after["totals"]["rows"], 2)
                self.assertEqual(after["prior_scanned"], 48)
                self.assertEqual(after["groups"], before["groups"])
                with reopened.db.connect() as conn:
                    self.assertEqual(
                        conn.scalar(select(func.count()).select_from(flows)), 96
                    )
            finally:
                reopened.db.dispose()
