"""No public network needed: all certificates and endpoints are temporary."""
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path

from certguard.core import CertificateFile, Endpoint, Thresholds, check_endpoint, check_file


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is required for integration fixtures")
class TLSIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name)
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=cls.directory, check=True,
                           capture_output=True, timeout=20)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90",
                "-subj", "/CN=CertGuard Test CA", "-keyout", "ca.key", "-out", "ca.pem",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        for name, extension in (
            ("server", "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n"),
            ("client", "extendedKeyUsage=clientAuth\n"),
        ):
            openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
                    "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
            (cls.directory / f"{name}.ext").write_text(extension, encoding="utf-8")
            openssl("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-CAcreateserial", "-days", "20", "-extfile", f"{name}.ext", "-out", f"{name}.pem")
        cls.thresholds = Thresholds()

    @contextmanager
    def server(self, mtls=False):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # TLS 1.2 makes missing-client-cert handshake rejection deterministic for the test.
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.directory / "server.pem", self.directory / "server.key")
        if mtls:
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(self.directory / "ca.pem")
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        errors = []
        def serve():
            try:
                with listener.accept()[0] as client:
                    client.settimeout(5)
                    try:
                        with context.wrap_socket(client, server_side=True):
                            pass
                    except ssl.SSLError:
                        pass  # Expected during negative tests.
            except OSError as exc:
                errors.append(exc)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            thread.join(6)
            listener.close()
            self.assertFalse(thread.is_alive(), "TLS fixture did not terminate")
            self.assertFalse(errors, errors)

    def test_trusted_endpoint_warns(self):
        with self.server() as port:
            result = check_endpoint(Endpoint("localhost", port, ca_file=self.directory / "ca.pem"), self.thresholds)
        self.assertEqual(result.status, "warning", result)
        self.assertEqual(result.tls_version, "TLSv1.2")
        self.assertAlmostEqual(result.remaining_days, 20, delta=0.1)

    def test_untrusted_endpoint_fails_closed(self):
        with self.server() as port:
            result = check_endpoint(Endpoint("localhost", port), self.thresholds)
        self.assertEqual(result.status, "error", result)
        self.assertIsNone(result.remaining_days)

    def test_wrong_hostname_fails_closed(self):
        with self.server() as port:
            result = check_endpoint(Endpoint("127.0.0.1", port, ca_file=self.directory / "ca.pem"), self.thresholds)
        self.assertEqual(result.status, "error", result)

    def test_mtls_with_client_identity(self):
        with self.server(mtls=True) as port:
            result = check_endpoint(
                Endpoint("localhost", port, ca_file=self.directory / "ca.pem",
                         client_cert=self.directory / "client.pem", client_key=self.directory / "client.key"),
                self.thresholds)
        self.assertEqual(result.status, "warning", result)

    def test_mtls_without_client_identity(self):
        with self.server(mtls=True) as port:
            result = check_endpoint(Endpoint("localhost", port, ca_file=self.directory / "ca.pem"), self.thresholds)
        self.assertEqual(result.status, "error", result)

    def test_local_certificate(self):
        result = check_file(CertificateFile(self.directory / "server.pem"), self.thresholds)
        self.assertEqual(result.status, "warning", result)
        self.assertAlmostEqual(result.remaining_days, 20, delta=0.1)

    def test_missing_certificate(self):
        result = check_file(CertificateFile(self.directory / "nonexistent.pem"), self.thresholds)
        self.assertEqual(result.status, "error", result)


if __name__ == "__main__":
    unittest.main()
