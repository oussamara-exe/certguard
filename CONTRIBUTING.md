# Contributing

Thank you for helping make certificate monitoring more dependable.

1. Open an issue describing the use case, bug or proposed improvement.
2. Fork the repository and create a focused branch.
3. Reproduce the behavior with a local fixture; never commit credentials or real private keys.
4. Run `python -m pip install '.[server,test]'` and `python -m unittest discover -s tests -v`.
5. Submit a pull request with the reason for the change, test results and any operational limitations.

Prefer Python standard-library solutions when practical. Preserve fail-closed certificate
verification, deterministic exit codes and the documented JSON schema. Discuss breaking
changes before implementation. Contributions are licensed under the project's MIT license.

Pull requests should be reviewed for correctness and security before merging. Do not assume
a passing CI run alone is sufficient. For a potential vulnerability, follow SECURITY.md rather
than disclosing it publicly.
