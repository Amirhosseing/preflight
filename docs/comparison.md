# Why Preflight instead of a schema validator?

Preflight is intentionally different from a dotenv parser or a JSON Schema
validator. Those tools can tell you that a value has the right type or shape;
they do not know the rules a self-hosted product enforces when it starts.

| Check | Dotenv parser | JSON Schema | Preflight |
| --- | --- | --- | --- |
| Key exists / value syntax | Yes | Yes | Yes |
| Product-specific runtime rules | No | Only if you reimplement them | Yes, verified against upstream source |
| Hex key byte lengths and bcrypt byte limits | No | Manual | Yes |
| TLS certificate/key pair loads | No | No | Yes |
| Cross-field consistency (min/max, URL parsing, ignored flags) | No | Manual | Yes |
| Upstream rule provenance | No | No | Per-rule references and verified commit/version |
| CI-ready reports | No | Usually custom | Text, JSON, SARIF, JUnit, Markdown |
| Expiring suppressions | No | No | JSON baseline with `expires` |
| Network access required | No | No | No (local and offline) |

## Examples of checks a schema misses

- Vaultwarden rejects `PASSWORD_ITERATIONS` below `100000`, and treats
  `SMTP_HOST` without `SMTP_FROM` as a configuration error.
- goiabada requires session keys as hex strings of exact byte lengths, and the
  first administrator password cannot exceed bcrypt's 72-byte limit.
- oauth2-proxy's cookie secret can be raw or base64url-encoded, but must resolve
  to 16, 24, or 32 bytes; a 429 retry/backoff check is not enough to catch it.
- Vault and OpenBao require a listener TLS certificate/key pair and reject a
  `max_lease_ttl` shorter than `default_lease_ttl`.
- Tetragon and Falco validate Helm/config combinations that YAML Schema tools
  generally cannot express offline.

## What Preflight does not replace

- Secret scanners (it checks configuration shape and strengths, not committed
  credential leakage across a repository).
- Runtime authorization or network penetration testing.
- Product-specific integration tests that need a live database or identity
  provider.

Preflight is the fast, offline first line that catches misconfigurations before
they reach a running security stack.
