"""Persistent snapshots, scheduled scans and transactional notification outbox."""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from .config import ScanConfig, load_config, _keys, _string
from .core import Endpoint, CheckResult, check_endpoint, check_file
from .inventory import InventoryFile, check_inventory
from .notifications import Webhook, Email

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class MonitorConfig:
    scan: ScanConfig
    database: Path
    interval_seconds: int = 300
    retention_days: int = 30
    channels: tuple[Webhook | Email, ...] = ()
    notify_certificate_changes: bool = True


def load_monitor_config(path: Path) -> MonitorConfig:
    scan = load_config(path)
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    monitor = data.get("monitor", {})
    _keys(monitor, {"database", "interval_seconds", "retention_days", "notify_certificate_changes"}, "monitor")
    interval = monitor.get("interval_seconds", 300)
    retention = monitor.get("retention_days", 30)
    if type(interval) is not int or not 10 <= interval <= 86400:
        raise ValueError("interval_seconds must be an integer between 10 and 86400")
    if type(retention) is not int or not 1 <= retention <= 3650:
        raise ValueError("retention_days must be an integer between 1 and 3650")
    notify_changes = monitor.get("notify_certificate_changes", True)
    if type(notify_changes) is not bool:
        raise ValueError("notify_certificate_changes must be a boolean")
    db = path.resolve().parent / _string(monitor.get("database", "certguard.sqlite3"), "database")
    notifications = data.get("notifications", {})
    _keys(notifications, {"webhook", "email"}, "notifications")
    channels = []
    for item in ("webhook", "email"):
        entries = notifications.get(item, [])
        if not isinstance(entries, list):
            raise ValueError(f"notifications.{item} must be an array of tables")
        for entry in entries:
            keys = ({"name", "url_env", "format"} if item == "webhook" else
                    {"name", "host", "port", "mode", "sender", "recipients", "username", "password_env"})
            _keys(entry, keys, item)
            name = _string(entry.get("name"), "notification name")
            if item == "webhook":
                channels.append(Webhook(name, _string(entry.get("url_env"), "url_env"), entry.get("format", "json")))
            else:
                recipients = entry.get("recipients")
                if not isinstance(recipients, list):
                    raise ValueError("recipients must be an array")
                channels.append(Email(name, _string(entry.get("host"), "SMTP host"),
                    _string(entry.get("sender"), "SMTP sender"),
                    tuple(_string(x, "recipient") for x in recipients),
                    entry.get("port", 587), entry.get("mode", "starttls"),
                    entry.get("username"), entry.get("password_env")))
    names = [c.name for c in channels]
    if len(names) != len(set(names)):
        raise ValueError("notification names must be unique")
    return MonitorConfig(scan, db, interval, retention, tuple(channels), notify_changes)


class Store:
    """One connection per operation, WAL mode, atomic result + outbox writes."""
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS checks (
                    id INTEGER PRIMARY KEY, target TEXT NOT NULL,
                    checked REAL NOT NULL, payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS checks_target ON checks(target, id DESC);
                CREATE TABLE IF NOT EXISTS latest (
                    target TEXT PRIMARY KEY, payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS certificate_sets (
                    target TEXT PRIMARY KEY, fingerprints TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS outbox (
                    id INTEGER PRIMARY KEY, channel TEXT NOT NULL, payload TEXT NOT NULL,
                    created REAL NOT NULL, next_attempt REAL NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0, sent REAL, last_error TEXT
                );
                CREATE INDEX IF NOT EXISTS outbox_due ON outbox(next_attempt) WHERE sent IS NULL;
            """)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def fingerprints(payload: dict) -> list[str]:
        return sorted({c["sha256"] for c in (payload.get("certificates") or [])
                       if isinstance(c.get("sha256"), str) and c["sha256"]})

    def record(self, results: list[CheckResult], channels: tuple[str, ...], retention_days: int,
               notify_certificate_changes: bool = True):
        now = time.time()
        with self.connect() as db:
            for result in results:
                payload = asdict(result)
                previous = db.execute("SELECT payload FROM latest WHERE target=?", (result.name,)).fetchone()
                previous_payload = json.loads(previous["payload"]) if previous else None
                old_status = previous_payload["status"] if previous_payload else None
                encoded = json.dumps(payload, ensure_ascii=True)
                db.execute("INSERT INTO checks(target,checked,payload) VALUES(?,?,?)", (result.name, now, encoded))
                db.execute("INSERT INTO latest(target,payload) VALUES(?,?) ON CONFLICT(target) DO UPDATE SET payload=excluded.payload",
                           (result.name, encoded))
                common = {"target": result.name, "status": result.status,
                          "previous_status": old_status, "checked_at": result.checked_at,
                          "not_after": result.not_after}
                events = []
                if result.status != old_status and (old_status is not None or result.status != "ok"):
                    events.append({**common, "event_type": "status_changed", "message": result.message})
                # Do not discard the last known set during a failed network/file check.
                # Comparisons are order independent and survive process restarts.
                fingerprints = self.fingerprints(payload)
                if fingerprints and result.status != "error":
                    row = db.execute("SELECT fingerprints FROM certificate_sets WHERE target=?", (result.name,)).fetchone()
                    old_fingerprints = (json.loads(row["fingerprints"]) if row else
                                        self.fingerprints(previous_payload or {}))
                    if old_fingerprints and old_fingerprints != fingerprints and notify_certificate_changes:
                        events.append({**common, "event_type": "certificate_set_changed",
                                       "message": "Observed certificate set changed; review whether rotation was expected",
                                       "previous_fingerprints": old_fingerprints,
                                       "fingerprints": fingerprints})
                    db.execute("INSERT INTO certificate_sets(target,fingerprints) VALUES(?,?) "
                               "ON CONFLICT(target) DO UPDATE SET fingerprints=excluded.fingerprints",
                               (result.name, json.dumps(fingerprints)))
                for event in events:
                    for channel in channels:
                        db.execute("INSERT INTO outbox(channel,payload,created,next_attempt) VALUES(?,?,?,?)",
                                   (channel, json.dumps(event), now, now))
            cutoff = now - retention_days * 86400
            db.execute("DELETE FROM checks WHERE checked < ?", (cutoff,))
            db.execute("DELETE FROM outbox WHERE sent IS NOT NULL AND sent < ?", (cutoff,))

    def latest(self) -> dict:
        with self.connect() as db:
            return {r["target"]: json.loads(r["payload"]) for r in db.execute("SELECT * FROM latest")}

    def history(self, target: str, limit: int = 60) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT payload FROM checks WHERE target=? ORDER BY id DESC LIMIT ?", (target, limit))
            return [json.loads(r["payload"]) for r in rows]

    def delivery_summary(self) -> dict:
        with self.connect() as db:
            row = db.execute("SELECT COUNT(*) AS total, COALESCE(SUM(sent IS NULL),0) AS pending, "
                             "COALESCE(SUM(sent IS NOT NULL),0) AS delivered FROM outbox").fetchone()
            return dict(row)

    def alerts(self, limit: int = 100) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM outbox ORDER BY id DESC LIMIT ?", (limit,))
            return [{**dict(r), "payload": json.loads(r["payload"])} for r in rows]

    def due(self, limit: int = 25) -> list[dict]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM outbox WHERE sent IS NULL AND next_attempt<=? "
                              "ORDER BY next_attempt,id LIMIT ?", (time.time(), limit))
            return [dict(r) for r in rows]

    def delivery_result(self, item: dict, error: str | None):
        now = time.time()
        with self.connect() as db:
            if error is None:
                db.execute("UPDATE outbox SET sent=?, attempts=attempts+1,last_error=NULL WHERE id=?",
                           (now, item["id"]))
            else:
                delay = min(3600, 30 * 2 ** min(item["attempts"], 7))
                # Keep only error categories, never URLs, credentials or remote response bodies.
                db.execute("UPDATE outbox SET attempts=attempts+1,next_attempt=?,last_error=? WHERE id=?",
                           (now + delay, error, item["id"]))


class Monitor:
    def __init__(self, config: MonitorConfig):
        self.config = config
        self.store = Store(config.database)
        self.channels = {c.name: c for c in config.channels}
        self.stop = threading.Event()
        self.scan_lock = threading.Lock()
        self.trigger = threading.Event()
        self.thread: threading.Thread | None = None
        self.last_scan_error: str | None = None
        self.next_scan: float | None = None

    def scan(self):
        with self.scan_lock:
            cfg = self.config.scan
            def run(target):
                if isinstance(target, Endpoint):
                    return check_endpoint(target, cfg.thresholds, cfg.timeout)
                if isinstance(target, InventoryFile):
                    return check_inventory(target, cfg.thresholds, cfg.timeout)
                return check_file(target, cfg.thresholds, cfg.timeout)
            with ThreadPoolExecutor(max_workers=cfg.workers) as pool:
                results = list(pool.map(run, cfg.targets))
            self.store.record(results, tuple(self.channels), self.config.retention_days,
                              self.config.notify_certificate_changes)
            self.last_scan_error = None
            return results

    def deliver(self):
        for item in self.store.due():
            if self.stop.is_set():
                break
            channel = self.channels.get(item["channel"])
            if channel is None:
                self.store.delivery_result(item, "Channel no longer configured")
                continue
            try:
                channel.send(json.loads(item["payload"]))
            except Exception as exc:
                self.store.delivery_result(item, type(exc).__name__)
            else:
                self.store.delivery_result(item, None)

    def _run(self):
        due = time.monotonic()
        while not self.stop.is_set():
            if self.trigger.is_set() or time.monotonic() >= due:
                self.trigger.clear()
                try:
                    self.scan()
                except Exception as exc:
                    self.last_scan_error = type(exc).__name__
                    log.error("Scheduled scan failed: %s", type(exc).__name__)
                due = time.monotonic() + self.config.interval_seconds
                self.next_scan = time.time() + self.config.interval_seconds
            try:
                self.deliver()
            except Exception as exc:
                log.error("Outbox worker failed: %s", type(exc).__name__)
            self.trigger.wait(min(5, max(0, due - time.monotonic())))

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop.clear()
        self.thread = threading.Thread(target=self._run, name="certguard-monitor", daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.trigger.set()
        if self.thread:
            self.thread.join(timeout=15)

    def overview(self):
        current = self.store.latest()
        results = []
        for target in self.config.scan.targets:
            result = current.get(target.label)
            if result is None:
                result = {"name": target.label, "kind": "endpoint" if isinstance(target, Endpoint) else "file",
                          "status": "pending", "message": "Awaiting first check", "checked_at": None,
                          "not_before": None, "not_after": None, "remaining_days": None,
                          "tls_version": None, "certificates": None}
            results.append(result)
        counts = {status: sum(r["status"] == status for r in results)
                  for status in ("ok", "warning", "critical", "error", "pending")}
        return {"results": results, "counts": counts, "total": len(results),
                "busy": self.scan_lock.locked(), "queued": self.trigger.is_set(),
                "next_scan": self.next_scan, "interval_seconds": self.config.interval_seconds,
                "thresholds": asdict(self.config.scan.thresholds), "scan_error": self.last_scan_error,
                "delivery": self.store.delivery_summary(), "channels": list(self.channels)}
