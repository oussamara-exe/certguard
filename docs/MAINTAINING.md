# Maintaining CertGuard

## Before release

- Review the complete source for credentials, proprietary material, and unsafe defaults.
- Run the Python test matrix and browser smoke test.
- Verify Docker build, Compose startup, metrics ingestion, and dashboard provisioning.
- Smoke-test notifications against test destinations that you control.
- Run compatibility checks for target Python, Java and OpenSSL versions.
- Publish an honest release note that lists limitations and migration changes.

## Ongoing maintenance

Use GitHub issues for genuine bug reports and requests. Ask for non-sensitive
reproductions, actual expected behavior and versions. Use pull requests with
tests and review before merging. Record externally reported issues, real fixes
and compatibility improvements in the changelog.

Invite operators to test the offline demo and optionally deploy on test infrastructure
they control. Ask for concrete feedback rather than fabricated stars or usage claims.
