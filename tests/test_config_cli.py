import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from certguard.cli import main
from certguard.config import load_config
from certguard.core import CheckResult


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "config.toml"

    def config(self, content):
        self.path.write_text(content, encoding="utf-8")
        return load_config(self.path)

    def test_paths_and_defaults(self):
        config = self.config('[[endpoint]]\nhost="localhost"\nca_file="ca.pem"\n')
        self.assertEqual(config.targets[0].ca_file, self.path.parent / "ca.pem")
        self.assertEqual(config.thresholds.warning_days, 30)
        self.assertEqual(config.targets[0].port, 443)

    def test_bad_configs(self):
        cases = ("", "workers=0", 'timeout=nan\n[[endpoint]]\nhost="localhost"',
                 '[[endpoint]]\nhost="localhost"\nunknown=1',
                 '[[endpoint]]\nhost="localhost"\n[[endpoint]]\nhost="localhost"',
                 '[[certificate]]\nname="missing path"')
        for content in cases:
            with self.subTest(content=content), self.assertRaises(ValueError):
                self.config(content)

    def test_scan_json_order_and_exit_code(self):
        self.config('[[endpoint]]\nhost="a.example"\n[[certificate]]\npath="b.pem"\nname="b"')
        with patch("certguard.cli.check_endpoint", return_value=CheckResult("a.example:443", "endpoint", "warning", "test", "now")), \
             patch("certguard.cli.check_file", return_value=CheckResult("b", "file", "critical", "test", "now")), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            code = main(["scan", str(self.path), "--json"])
        data = json.loads(output.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(data["exit_code"], 2)
        self.assertEqual([r["name"] for r in data["results"]], ["a.example:443", "b"])

    def test_invalid_input_exit(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["check", "localhost", "--timeout", "-1"]), 3)


if __name__ == "__main__":
    unittest.main()
