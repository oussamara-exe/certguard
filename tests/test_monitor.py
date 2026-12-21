import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from certguard.config import ScanConfig
from certguard.core import CheckResult, Thresholds, Endpoint
from certguard.monitor import Monitor, MonitorConfig, Store, load_monitor_config
from certguard.notifications import Webhook
from certguard.server import create_app, prometheus
from fastapi.testclient import TestClient


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.db = Store(self.root/"store.sqlite3")

    def result(self,status,name="service"):
        return CheckResult(name,"endpoint",status,"test","2026-01-01T00:00:00+00:00",remaining_days=5)

    def test_initial_healthy_has_no_alert(self):
        self.db.record([self.result("ok")],("mail",),30)
        self.assertEqual(self.db.delivery_summary()["total"],0)

    def test_transition_dedup_and_recovery(self):
        for status in ("warning","warning","critical","ok"):
            self.db.record([self.result(status)],("mail","webhook"),30)
        self.assertEqual(self.db.delivery_summary()["pending"],6)
        self.assertEqual(self.db.latest()["service"]["status"],"ok")
        self.assertEqual(len(self.db.history("service")),4)
        self.assertEqual(self.db.alerts()[0]["payload"]["previous_status"],"critical")

    def test_outbox_retry_survives_restart(self):
        self.db.record([self.result("error")],("mail",),30)
        item=self.db.due()[0]
        self.db.delivery_result(item,"TimeoutError")
        reopened=Store(self.root/"store.sqlite3")
        self.assertEqual(reopened.delivery_summary()["pending"],1)
        self.assertEqual(reopened.alerts()[0]["attempts"],1)
        self.assertEqual(reopened.due(),[])
        with patch("certguard.monitor.time.time",return_value=time.time()+60):
            reopened.delivery_result(reopened.due()[0],None)
        self.assertEqual(reopened.delivery_summary()["delivered"],1)

    def test_monitor_scan_and_metrics(self):
        config=MonitorConfig(ScanConfig(Thresholds(),5,2,(Endpoint("localhost",name='x"y'),)),self.root/"store.sqlite3")
        monitor=Monitor(config)
        self.assertEqual(monitor.overview()["counts"]["pending"],1)
        with patch("certguard.monitor.check_endpoint",return_value=self.result("warning",'x"y')):
            monitor.scan()
        overview=monitor.overview()
        self.assertEqual(overview["counts"]["warning"],1)
        self.assertIn('target="x\\"y"',prometheus(overview))
        self.assertIn('certguard_certificate_days_remaining',prometheus(overview))

    def test_config_monitor(self):
        path=self.root/"config.toml"
        path.write_text('[[endpoint]]\nhost="localhost"\n[monitor]\ninterval_seconds=30\n'
                        '[[notifications.webhook]]\nname="hook"\nurl_env="URL_ENV"\n',encoding="utf-8")
        cfg=load_monitor_config(path)
        self.assertEqual(cfg.interval_seconds,30)
        self.assertEqual(cfg.channels[0].name,"hook")

    def test_delivery_error_redacted(self):
        config=MonitorConfig(ScanConfig(Thresholds(),5,2,(Endpoint("localhost",name="service"),)),
                             self.root/"store.sqlite3",channels=(Webhook("hook","URL_ENV"),))
        monitor=Monitor(config)
        monitor.store.record([self.result("critical")],("hook",),30)
        with patch.object(Webhook,"send",side_effect=RuntimeError("SECRET URL")):
            monitor.deliver()
        alert=monitor.store.alerts()[0]
        self.assertEqual(alert["last_error"],"RuntimeError")
        self.assertNotIn("SECRET URL",str(alert))

    def test_api_auth_csrf_history_and_static(self):
        cfg=MonitorConfig(ScanConfig(Thresholds(),5,1,(Endpoint("localhost",name="service"),)),self.root/"store.sqlite3")
        monitor=Monitor(cfg)
        monitor.store.record([self.result("warning")],(),30)
        with TestClient(create_app(monitor,"test-password",start_monitor=False),base_url="http://localhost") as client:
            self.assertEqual(client.get("/api/overview").status_code,401)
            auth=("certguard","test-password")
            response=client.get("/api/overview",auth=auth)
            self.assertEqual(response.json()["counts"]["warning"],1)
            self.assertIn("no-store",response.headers["Cache-Control"])
            self.assertEqual(client.get("/",auth=auth).status_code,200)
            self.assertEqual(client.get("/assets/app.js",auth=auth).status_code,200)
            self.assertEqual(client.get("/api/history?target=missing",auth=auth).status_code,404)
            self.assertEqual(len(client.get("/api/history?target=service",auth=auth).json()),1)
            self.assertEqual(client.get("/metrics",auth=auth).status_code,200)
            self.assertEqual(client.post("/api/scan",auth=auth).status_code,403)
            self.assertEqual(client.post("/api/scan",auth=auth,headers={"X-CertGuard-Request":"1"}).status_code,202)
            self.assertTrue(monitor.trigger.is_set())

    def test_scheduler_initial_scan(self):
        cfg=MonitorConfig(ScanConfig(Thresholds(),5,1,(Endpoint("localhost",name="service"),)),self.root/"store.sqlite3",interval_seconds=10)
        monitor=Monitor(cfg)
        with patch("certguard.monitor.check_endpoint",return_value=self.result("warning")):
            monitor.start()
            try:
                for _ in range(100):
                    if monitor.store.latest():
                        break
                    time.sleep(.01)
                self.assertEqual(monitor.overview()["counts"]["warning"],1)
            finally:
                monitor.close()
