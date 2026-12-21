"""Generate disposable certificate-only fixtures for a realistic offline demo."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import argparse
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path, nargs="?", default=Path("demo-local"))
args = parser.parse_args()
root = args.directory
root.mkdir(parents=True, exist_ok=True)
now = datetime.now(timezone.utc)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
samples = [
    ("API gateway", "gateway.demo.invalid", 118), ("Payments service", "payments.demo.invalid", 87),
    ("Identity service", "identity.demo.invalid", 23), ("Internal root CA", "root.demo.invalid", 620),
    ("Client identity — maintenance", "maintenance.demo.invalid", 4), ("Edge proxy", "edge.demo.invalid", 58),
    ("Data warehouse", "warehouse.demo.invalid", 140), ("Reporting service", "reporting.demo.invalid", 15),
    ("Legacy integration", "legacy.demo.invalid", -3), ("Operations portal", "ops.demo.invalid", 32),
]
config = ['warning_days = 30', 'critical_days = 7', 'workers = 4', '', '[monitor]',
          'database = "demo.sqlite3"', 'interval_seconds = 60', 'retention_days = 7']
for i, (label, cn, days) in enumerate(samples):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=90)).not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=label=="Internal root CA",path_length=None),critical=True)
        .sign(key, hashes.SHA256()))
    path = f"demo-{i}.pem"
    (root/path).write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    config.extend(["", "[[inventory]]", f'name = "{label}"', f'path = "{path}"'])
config.extend(["", "[[inventory]]", 'name = "Missing rotation file"', 'path = "not-present.pem"'])
(root/"config.toml").write_text("\n".join(config)+"\n", encoding="utf-8")
print(f"Generated {len(samples)} disposable certificates (no private keys saved).")
print(f"Start: certguard serve {root/'config.toml'}")
