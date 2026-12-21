import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from certguard.core import CertificateFile, Endpoint, Thresholds, check_file, evaluate_dates


class ValidityTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.thresholds = Thresholds(30, 7)

    def result(self, days, start=-1):
        return evaluate_dates("test", "file", self.now + timedelta(days=start),
                              self.now + timedelta(days=days), self.thresholds, now=self.now)

    def test_threshold_edges(self):
        for days, expected in ((31, "ok"), (30, "warning"), (7.01, "warning"),
                               (7, "critical"), (0, "critical"), (-1, "critical")):
            with self.subTest(days=days):
                self.assertEqual(self.result(days).status, expected)

    def test_not_yet_valid(self):
        result = self.result(10, start=1)
        self.assertEqual(result.status, "critical")
        self.assertIn("not yet valid", result.message)

    def test_invalid_interval(self):
        self.assertEqual(self.result(1, start=2).status, "error")

    def test_invalid_thresholds(self):
        for values in ((1, 2), (-1, 0), (True, 0), (4000, 7)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                Thresholds(*values)

    def test_endpoint_rejects_bad_input(self):
        for host, port in (("", 443), ("https://example.com", 443), ("example.com", 0),
                           ("example.com", True), ("bad host", 443)):
            with self.subTest(host=host, port=port), self.assertRaises(ValueError):
                Endpoint(host, port)
        with self.assertRaises(ValueError):
            Endpoint("localhost", client_key=Path("client.key"))

    def test_missing_openssl(self):
        with patch("certguard.core.subprocess.run", side_effect=FileNotFoundError):
            self.assertEqual(check_file(CertificateFile(Path("missing.pem")), self.thresholds).status, "error")


if __name__ == "__main__":
    unittest.main()
