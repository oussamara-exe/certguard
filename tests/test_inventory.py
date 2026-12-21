import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from certguard.core import Thresholds
from certguard.inventory import InventoryFile, check_inventory


class InventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        def cert(days):
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "inventory.test")])
            return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(days=30)).not_valid_after(now+timedelta(days=days))
                .sign(key, hashes.SHA256()))
        cls.good, cls.bad = cert(90), cert(-1)
        pem = serialization.Encoding.PEM
        (cls.root/"bundle.pem").write_bytes(cls.good.public_bytes(pem)+cls.bad.public_bytes(pem)+cls.good.public_bytes(pem))
        (cls.root/"cert.der").write_bytes(cls.good.public_bytes(serialization.Encoding.DER))
        (cls.root/"good.pem").write_bytes(cls.good.public_bytes(pem))
        (cls.root/"identity.pfx").write_bytes(pkcs12.serialize_key_and_certificates(
            b"identity", key, cls.good, [cls.bad], serialization.BestAvailableEncryption(b"temporary-test-secret")))

    def test_pem_bundle_deduplicates_and_reports_worst(self):
        result = check_inventory(InventoryFile(self.root/"bundle.pem"), Thresholds())
        self.assertEqual(result.status, "critical")
        self.assertEqual(len(result.certificates), 2)
        self.assertEqual(len(result.certificates[0]["sha256"]), 64)

    def test_der(self):
        self.assertEqual(check_inventory(InventoryFile(self.root/"cert.der"), Thresholds()).status, "ok")

    def test_pfx_and_password(self):
        source = InventoryFile(self.root/"identity.pfx", password_env="CERTGUARD_TEST_PFX")
        with patch.dict(os.environ, {"CERTGUARD_TEST_PFX":"temporary-test-secret"}):
            result = check_inventory(source, Thresholds())
        self.assertEqual(result.status, "critical", result)
        self.assertEqual(len(result.certificates), 2)
        self.assertNotIn("temporary-test-secret", str(result))
        with patch.dict(os.environ, {"CERTGUARD_TEST_PFX":"wrong"}):
            self.assertEqual(check_inventory(source, Thresholds()).status, "error")

    @unittest.skipUnless(shutil.which("keytool"), "Java keytool required")
    def test_jks(self):
        store = self.root/"truststore.jks"
        with patch.dict(os.environ, {"CERTGUARD_TEST_JKS":"temporary-test-secret"}):
            subprocess.run(["keytool","-importcert","-noprompt","-alias","fixture","-file",
                            str(self.root/"good.pem"),"-keystore",str(store),"-storetype","JKS",
                            "-storepass:env","CERTGUARD_TEST_JKS"],check=True,capture_output=True,timeout=15)
            result = check_inventory(InventoryFile(store,password_env="CERTGUARD_TEST_JKS"),Thresholds())
        self.assertEqual(result.status, "ok", result)
        self.assertEqual(len(result.certificates), 1)

    def test_invalid_file(self):
        p=self.root/"invalid.pem";p.write_text("not a certificate")
        self.assertEqual(check_inventory(InventoryFile(p),Thresholds()).status,"error")
