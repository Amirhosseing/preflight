# Preflight Security Config

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Preflight%20Security%20Config-blue?logo=github)](https://github.com/marketplace/actions/preflight-security-config)

Runtime-aware configuration preflight for self-hosted security stacks.

`preflight` validates a product's configuration against the rules the product
itself applies at startup and on write. It catches values that look fine in a
config file but make the service refuse to start, reject its own settings, or
run with a guessable secret.

It ships **11 adapters** with **95 checks**, text/JSON/SARIF/JUnit/Markdown
output, expiring baselines, rule provenance, a Docker-based GitHub Action, and
golden fixtures for every adapter.

## Adapters

| Adapter | Interface | Checks |
| --- | --- | --- |
| `goiabada` | `GOIABADA_*` dotenv / process environment | 14 |
| `vaultwarden` | Vaultwarden dotenv / process environment | 20 |
| `oauth2-proxy` | `OAUTH2_PROXY_*` env, TOML config, or alpha YAML | 12 |
| `keycloak` | `KC_*` dotenv / process environment | 9 |
| `authelia` | YAML configuration | 7 |
| `vault` | HCL server configuration | 6 |
| `openbao` | HCL server configuration (Vault-compatible) | 6 |
| `tetragon` | Tetragon Helm values YAML | 4 |
| `falco` | Falco YAML configuration | 6 |
| `trivy` | Trivy YAML configuration | 6 |
| `crowdsec` | CrowdSec YAML configuration | 5 |

Each adapter records the upstream version its rules were verified against; run
`preflight rules` to see it.

## Quick start

Requires Go 1.24+ to build from source, or Docker for the action.

```sh
go install github.com/Amirhosseing/preflight/cmd/preflight@latest
```

or from a checkout:

```sh
go build -o preflight ./cmd/preflight
```

Check the goiabada `.env` in the current directory (the default adapter):

```sh
preflight check
```

Check other adapters:

```sh
preflight check -adapter vaultwarden -path /srv/vaultwarden
preflight check -adapter oauth2-proxy -env-file deploy/oauth2-proxy.env
preflight check -adapter oauth2-proxy -env-file deploy/oauth2-proxy.toml
preflight check -adapter oauth2-proxy -env-file deploy/alpha-config.yaml
preflight check -adapter authelia -path docker/authelia/configuration.yml
preflight check -adapter vault -path deploy/vault.hcl
preflight check -adapter tetragon -path charts/tetragon/values.yaml
preflight check -adapter falco -path deploy/falco.yaml
preflight check -adapter trivy -path .trivy.yaml
preflight check -adapter crowdsec -path crowdsec/config.yaml
preflight check -adapter keycloak -env-file deploy/keycloak.env
```

For file-based adapters, `-path` accepts a directory; the adapter looks for
common default names (for example `configuration.yml`, `vault.hcl`,
`falco.yaml`, `trivy.yaml`). A config file can also be passed with `-env-file`.

### Output and exit codes

- `-format text` (default) prints findings with location, a suggested fix, and
  a summary.
- `-format json` prints the adapter, source path, finding counts, and findings.
- `-format sarif` prints a SARIF 2.1.0 log with `helpUri` links and
  `partialFingerprints`.
- `-format junit` prints JUnit XML.
- `-format markdown` prints a GitHub-flavored summary.
- `-fail-on` selects the lowest severity that exits non-zero: `error`
  (default), `warning`, `note`, or `none`.
- `-sarif-output FILE` also writes SARIF to a file.

| Exit code | Meaning |
| --- | --- |
| `0` | No findings at or above `-fail-on` |
| `1` | At least one finding at or above `-fail-on` |
| `2` | Usage, input, or I/O error |

### Baselines with expiry

Accept known findings temporarily with `-baseline FILE`:

```json
{
  "entries": [
    {
      "rule_id": "goiabada/weak-client-secret",
      "file": ".env",
      "expires": "2027-03-31",
      "reason": "rotation tracked in SEC-123"
    }
  ]
}
```

`rule_id` is required; `file` and `message_contains` narrow the match, and
`expires` (`YYYY-MM-DD`) is required. An entry stops suppressing findings after
its expiry date; expired entries are reported on stderr and the remaining
findings fail the run.

### Rule catalog and explanations

```sh
preflight rules
preflight rules -adapter vaultwarden
preflight rules -adapter trivy -format json
preflight explain keycloak/tls
```

`rules` prints each rule's ID, severity, description, upstream reference, and
documentation link.

## GitHub Action

```yaml
name: Config preflight

on: [push, pull_request]

jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Amirhosseing/preflight@v0.3.1
        with:
          adapter: vaultwarden
          path: .
          fail-on: error
          sarif-output: preflight.sarif
          github-summary: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: preflight.sarif
```

Inputs: `adapter`, `path`, `env-file`, `from-env`, `baseline`, `fail-on`,
`sarif-output`, and `github-summary`. Do not commit real `.env` files or
secrets; point the action at a checked-in template or generate it in an
earlier step.

## Pre-commit

```yaml
repos:
  - repo: https://github.com/Amirhosseing/preflight
    rev: v0.3.1
    hooks:
      - id: preflight
        args: [check, -adapter, goiabada, -path, ., -fail-on, error]
```

## Checks

Every rule mirrors a check the product applies at startup or on write, with
upstream file references in `docs/checks.md`. The rule catalog covers:

- **goiabada** â€” client secret format/weakness, admin credentials, session and
  AES keys, TLS pairs for both binaries, base URLs/issuer, database config/TLS,
  booleans, trusted proxies, and admin console internal CA.
- **vaultwarden** â€” domain, admin token, database URL/pool, KDF iterations,
  URLs/allowlists, push, SSO, MFA providers, SMTP/email 2FA, icon service, rate
  limits, trusted proxies, `*_FILE` secrets, sendmail, and feature flags.
- **oauth2-proxy** â€” cookie secret/options, email validation, client
  credentials, providers, redirect URL, upstreams, trusted IPs, routes, TLS,
  session cookies, booleans, TOML config, alpha YAML providers/upstreams/headers,
  and token-claim/minimal-session conflicts.
- **keycloak** â€” database/JDBC URL, TLS, hostname v2, proxy, booleans, logging,
  bootstrap admin, DB TLS mode, and ports.
- **authelia** â€” access control, authentication backend, session, storage, TLS,
  notifier, and OIDC.
- **vault / openbao** â€” listeners/TLS, storage, seals, URLs, lease TTLs, and
  UI/mlock.
- **tetragon** â€” export log settings, process cache GC, gRPC TLS, and service
  ports.
- **falco** â€” engine/replay, rule sources, priority, webserver, reload control,
  and event drop actions/thresholds.
- **trivy** â€” format/report, severity, scanners, DB flags, server settings, and
  detection priority.
- **crowdsec** â€” unknown top-level fields, logging, database, local API server
  TLS, and metrics/pprof ports.

See [docs/checks.md](docs/checks.md) for the full catalog and
[docs/releasing.md](docs/releasing.md) for the release process.

## Design

- **Runtime-aware, not schema-only.** Rules mirror the product's own checks
  (for example, hex key byte lengths, bcrypt's 72-byte password ceiling, and
  the 60 UTF-16 code unit issuer limit).
- **Local and offline.** The tool reads configuration files and local
  certificate files; it makes no network requests and does not check network
  reachability or connect to services.
- **No source editing.** `preflight` reports findings and suggested fixes but
  does not modify configuration files.
- **Small dependency set.** Go stdlib plus `gopkg.in/yaml.v3`,
  `github.com/hashicorp/hcl/v2`, and `github.com/BurntSushi/toml`.
- **Golden fixtures.** Every adapter has valid and invalid fixtures with
  expected rule IDs under `testdata/fixtures/`.

## Development

```sh
gofmt -l .
go vet ./...
go test ./...
go build ./cmd/preflight
docker build -t preflight-action .
```

## License

MIT
