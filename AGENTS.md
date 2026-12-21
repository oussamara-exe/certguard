# CertGuard maintainer guidance

- Run `python -m pip install '.[server,test]'` and
  `python -m unittest discover -s tests -v` before proposing changes.
- Use only synthetic certificates and loopback network fixtures in tests.
- Never add insecure fallback TLS verification, private-key export, automatic
  network discovery, credential logging, or UI-driven arbitrary filesystem reads.
- Keep the documented CLI exit codes and additive JSON schema compatible.
- Preserve transactionality and retry semantics of the notification outbox.
- Update documentation and changelog when behavior changes. Distinguish tested
  behavior from planned work; do not invent adoption, issues or test results.
- Follow SECURITY.md for potential vulnerabilities. Do not commit secrets.
