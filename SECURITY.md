# Security Policy

## Supported versions

Security fixes are provided for the latest released tag and the `main` branch.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Use GitHub's private
vulnerability reporting:

- Open the repository's **Security** tab and select **Report a vulnerability**
  (Security Advisories), or use:
  https://github.com/Amirhosseing/preflight/security/advisories/new

Include:

- the affected version or commit;
- the adapter/rule and a minimal configuration that reproduces the issue;
- the expected and observed behavior;
- whether the report involves secret disclosure, a false negative, or a crash.

Please avoid attaching real credentials or production configuration files.
Redact secrets and use synthetic fixtures where possible.

## Scope

In scope:

- crashes or panics caused by untrusted configuration input;
- secret values leaking into text, JSON, SARIF, JUnit, or Markdown reports;
- rule bypasses that produce a false clean result for a runtime-checked constraint;
- CI or release workflow supply-chain issues.

Out of scope:

- findings that require network access or live-service validation, which
  preflight intentionally does not perform;
- upstream product vulnerabilities that preflight only reports.

## Preflight security practices

- Rules are verified against upstream source and tested with golden fixtures.
- Reports are covered by secret-redaction tests across every output format.
- The CLI has no network access and does not modify configuration files.
- Dependencies are tracked by Dependabot; CodeQL and OpenSSF Scorecard run in CI.
- Release binaries are built with `-trimpath` and published with `SHA256SUMS`.
