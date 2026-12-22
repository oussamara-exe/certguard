import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from certguard.core import CheckResult
from certguard.monitor import Store, load_monitor_config
from certguard.notifications import event_text


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)/"state.sqlite3"
        self.store = Store(self.path)

    def result(self, *fingerprints, status="ok"):
        return CheckResult("service", "endpoint", status, "fixture",
                           "2026-01-01T00:00:00+00:00",
                           certificates=[{"sha256": fingerprint} for fingerprint in fingerprints] or None)

    def record(self, result, enabled=True):
        self.store.record([result], ("ops",), 30, enabled)

    def test_first_observation_and_order_independence(self):
        self.record(self.result("a", "b"))
        self.record(self.result("b", "a", "a"))
        self.assertEqual(self.store.delivery_summary()["total"], 0)

    def test_changed_cert_set_generates_one_event_and_persists(self):
        self.record(self.result("a"))
        self.store = Store(self.path)
        self.record(self.result("b"))
        self.record(self.result("b"))
        events = self.store.alerts()
        self.assertEqual(len(events), 1)
        event = events[0]["payload"]
        self.assertEqual(event["event_type"], "certificate_set_changed")
        self.assertEqual(event["previous_fingerprints"], ["a"])
        self.assertEqual(event["fingerprints"], ["b"])
        self.assertIn("Current SHA-256 fingerprints: b", event_text(event))

    def test_fingerprints_retained_across_failed_checks(self):
        self.record(self.result("a"))
        self.record(self.result(status="error"))
        self.store = Store(self.path)
        self.record(self.result("b"))
        events = self.store.alerts()
        self.assertEqual(len(events), 3)
        self.assertEqual(sum(x["payload"]["event_type"] == "certificate_set_changed" for x in events), 1)

    def test_disabled_change_events_still_update_baseline(self):
        self.record(self.result("a"))
        self.record(self.result("b"), False)
        self.record(self.result("b"))
        self.assertEqual(self.store.delivery_summary()["total"], 0)

    def test_migration_uses_previous_v02_snapshot(self):
        result = self.result("a")
        from dataclasses import asdict
        with self.store.connect() as conn:
            conn.execute("INSERT INTO latest(target,payload) VALUES(?,?)",
                         ("service", json.dumps(asdict(result))))
        self.record(self.result("b"))
        self.assertEqual(self.store.alerts()[0]["payload"]["previous_fingerprints"], ["a"])

    def test_config_rotation_flag(self):
        p = Path(self.directory.name)/"config.toml"
        p.write_text('[monitor]\nnotify_certificate_changes = false\n[[endpoint]]\nhost="localhost"\n')
        self.assertFalse(load_monitor_config(p).notify_certificate_changes)
        p.write_text('[monitor]\nnotify_certificate_changes = 1\n[[endpoint]]\nhost="localhost"\n')
        with self.assertRaises(ValueError):
            load_monitor_config(p)
