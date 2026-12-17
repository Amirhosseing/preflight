# Preflight Security Config

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Preflight%20Security%20Config-blue?logo=github)](https://github.com/marketplace/actions/preflight-security-config)
[![Docs site](https://img.shields.io/badge/docs-site-38bdf8)](https://amirhosseing.github.io/preflight/)
[![CI](https://github.com/Amirhosseing/preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/preflight/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Amirhosseing/preflight/actions/workflows/codeql.yml/badge.svg)](https://github.com/Amirhosseing/preflight/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Amirhosseing/preflight/badge)](https://github.com/Amirhosseing/preflight/actions/workflows/scorecard.yml)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/preflight)](https://github.com/Amirhosseing/preflight/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/Amirhosseing/preflight.svg)](https://pkg.go.dev/github.com/Amirhosseing/preflight)

Runtime-aware configuration preflight for self-hosted security stacks.

`preflight` validates a product's configuration against the rules the product
itself applies at startup and on write. It catches values that look fine in a
config file but make the service refuse to start, reject its own settings, or
run with a guessable secret.

![Preflight terminal demo](docs/assets/demo.gif)

Ships **14 adapters** with **121 checks**, text/JSON/SARIF/JUnit/Markdown/Code
Climate/CSV/HTML output, inline GitHub Actions annotations, expiring baselines, rule provenance,
a Docker-based GitHub Action, golden fixtures for every adapter, and release
binaries with checksums, SBOM, and build provenance.

## Quick start

Requires Go 1.27.5+ to build from source, or Docker for the action.

```sh
# Go install
go install github.com/Amirhosseing/preflight/cmd/preflight@v0.5.0

# Docker
docker run --rm -v "$PWD:/config:ro" ghcr.io/amirhosseing/preflight:v0.5.0 \
  check -adapter vaultwarden -path /config

# install script (Linux/macOS)
curl -fsSL https://raw.githubusercontent.com/Amirhosseing/preflight/main/scripts/install.sh | sh

# install script (Windows PowerShell)
irm https://raw.githubusercontent.com/Amirhosseing/preflight/main/scripts/install.ps1 | iex

# Homebrew (macOS / Linux; the repo is also a tap)
brew tap Amirhosseing/preflight https://github.com/Amirhosseing/preflight
brew install preflight

# Scoop (Windows; the repo is also a bucket)
scoop bucket add preflight https://github.com/Amirhosseing/preflight
scoop install preflight
```

Detect and check every adapter config under the current directory (the default):

```sh
preflight check
preflight check -path deploy/
preflight check -from-env
```

Run a specific adapter, or several adapters in one report:

```sh
preflight check -adapter vaultwarden -path /srv/vaultwarden
preflight check -adapter keycloak,authelia -path deploy/
```

Check other adapters directly:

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
preflight check -adapter authentik -env-file deploy/authentik.env
preflight check -adapter dex -path deploy/dex/config.yaml
preflight check -adapter zitadel -env-file deploy/zitadel.env
```

For file-based adapters, `-path` accepts a directory; the adapter looks for
common default names (for example `configuration.yml`, `vault.hcl`,
`falco.yaml`, `trivy.yaml`). A config file can also be passed with `-env-file`.

## Adapters

| Adapter | Interface | Checks | Example |
| --- | --- | --- | --- |
| `authentik` | `AUTHENTIK_*` dotenv / process environment | 12 | [examples/authentik](examples/authentik/) |
| `dex` | Dex YAML configuration | 8 | [examples/dex](examples/dex/) |
| `zitadel` | `ZITADEL_*` dotenv / process environment | 6 | [examples/zitadel](examples/zitadel/) |
| `goiabada` | `GOIABADA_*` dotenv / process environment | 14 | [examples/goiabada](examples/goiabada/) |
| `vaultwarden` | Vaultwarden dotenv / process environment | 20 | [examples/vaultwarden](examples/vaultwarden/) |
| `oauth2-proxy` | `OAUTH2_PROXY_*` env, TOML config, or alpha YAML | 12 | [examples/oauth2-proxy](examples/oauth2-proxy/) |
| `keycloak` | `KC_*` dotenv / process environment | 9 | [examples/keycloak](examples/keycloak/) |
| `authelia` | YAML configuration | 7 | [examples/authelia](examples/authelia/) |
| `vault` | HCL server configuration | 6 | [examples/vault](examples/vault/) |
| `openbao` | HCL server configuration (Vault-compatible) | 6 | [examples/openbao](examples/openbao/) |
| `tetragon` | Tetragon Helm values YAML | 4 | [examples/tetragon](examples/tetragon/) |
| `falco` | Falco YAML configuration | 6 | [examples/falco](examples/falco/) |
| `trivy` | Trivy YAML configuration | 6 | [examples/trivy](examples/trivy/) |
| `crowdsec` | CrowdSec YAML configuration | 5 | [examples/crowdsec](examples/crowdsec/) |

Each adapter records the upstream version its rules were verified against; run
`preflight rules` to see it.

## Helm and Kustomize rendering

Charts and Kustomize bases usually run with non-default values. `preflight render`
resolves them locally — no `helm`, `kustomize`, `kubectl`, cluster or network
access — and then checks the rendered configuration:

```sh
preflight render -path deploy/falco -format yaml
preflight render -path deploy/falco -values values-prod.yaml -set falco.priority=notice -check
preflight render -path deploy/dex -namespace identity -check -format json
preflight render -path deploy/keycloak -output-dir rendered/
```

Helm support covers `Chart.yaml` metadata, `values.yaml`, `-values` overlays,
`-set` overrides (including `list[0].field`), `.Release`/`.Chart`, and the
template helpers configuration charts use (`default`, `quote`, `toYaml`,
`indent`, `nindent`, `required`, …). Kustomize support covers local `resources`,
nested directories, `configMapGenerator`/`secretGenerator`, `namePrefix`,
`nameSuffix` and `namespace`. Embedded `*.yaml` payloads inside rendered
`ConfigMap`/`Secret` objects are handed to the adapters, so a rendered
`falco.yaml` or Dex `config.yaml` is validated like a standalone file.

See [docs/render.md](docs/render.md) and
[examples/render](examples/render/).

## Runtime compatibility harness

Every rule is derived from the product's own validation code, but products
change. An opt-in harness starts a pinned container image with a fixture and
checks that the product and Preflight agree:

```sh
go run ./cmd/preflight-harness -manifest harness/manifest.yaml -plan
go run ./cmd/preflight-harness -manifest harness/manifest.yaml -adapter dex
```

Images are pinned by tag and digest, fixtures live under
[harness/fixtures](harness/fixtures/), and a weekly workflow reports drift as a
single tracking issue. See [docs/harness.md](docs/harness.md). The harness is
never part of `preflight check`; it only runs when you ask for it.

## Why Preflight?

Schema validators check shape, not runtime behavior. Preflight knows that
Vaultwarden rejects `PASSWORD_ITERATIONS < 100000`, that goiabada hex keys have
exact byte lengths, that bcrypt rejects passwords over 72 bytes, that
oauth2-proxy's cookie secret resolves to 16/24/32 bytes, and that Vault requires
a matching listener TLS pair. See [docs/comparison.md](docs/comparison.md) for
the comparison and boundaries.

## Output and exit codes

- `-format text` (default) prints findings with location, a suggested fix, and
  a summary.
- `-format json` prints the adapter, source path, finding counts, and findings.
- `-format sarif` prints a SARIF 2.1.0 log with `helpUri` links, rule `tags` and
  `security-severity`, `help`, and `partialFingerprints`.
- `-format junit` prints JUnit XML.
- `-format markdown` prints a GitHub-flavored summary.
- `-format codeclimate` prints GitLab Code Quality / Code Climate JSON.
- `-format csv` prints a spreadsheet-friendly findings table.
- `-format html` prints a standalone HTML report for CI artifacts.
- `-fail-on` selects the lowest severity that exits non-zero: `error`
  (default), `warning`, `note`, or `none`.
- `-sarif-output FILE` also writes SARIF to a file.
- `-warn-days N` warns about active baseline entries expiring within `N` days.
- `-github-summary` appends Markdown to `GITHUB_STEP_SUMMARY`.
- `-github-output` writes `findings`, `errors`, `warnings`, `notes`, `adapter`,
  `adapters`, and `sarif-file` to `GITHUB_OUTPUT`.
- `-annotations` emits GitHub Actions `::error`/`::warning`/`::notice` workflow
  commands so findings appear inline in the workflow log.

| Exit code | Meaning |
| --- | --- |
| `0` | No findings at or above `-fail-on` |
| `1` | At least one finding at or above `-fail-on` |
| `2` | Usage, input, or I/O error |

## Workflow controls

Commit policy defaults in `.preflight.yaml` instead of repeating flags:

```yaml
adapter: [keycloak, authelia]
fail-on: warning
profile: hardened            # baseline=error, hardened=warning, strict=note
exclude:
  - vendor/**
  - testdata/**
baseline: .preflight-baseline.json
changed-only: true
since: origin/main
allow-empty: true
```

```sh
preflight check -path . -changed-only -since origin/main
preflight check -path . -exclude 'vendor/**,testdata/**'
preflight doctor -path deploy/            # show detected adapter/config pairs
preflight doctor -path deploy/ -format json
```

Inline waivers avoid regenerating a baseline for one accepted finding:

```yaml
# preflight:ignore dex/tls-options owner=@platform reason="internal" expires=2027-01-01
issuer: https://dex.example.com
```

`preflight:ignore-file RULE-ID` accepts a rule for the whole file. Use `*` as
the rule ID to accept every rule. Expired directives stop suppressing and are
reported on stderr.

## Baselines with expiry

Generate a baseline from current findings, with an owner and reason:

```sh
preflight baseline -adapter goiabada -path . -days 30 \
  -owner @platform -reason "SEC-123 rotation tracked" -output baseline.json
```

Or use `-expires YYYY-MM-DD`. Suppress accepted findings with:

```sh
preflight check -adapter goiabada -path . -baseline baseline.json
```

Hand-written baseline entries are supported too:

```json
{
  "entries": [
    {
      "rule_id": "goiabada/weak-client-secret",
      "file": ".env",
      "expires": "2027-03-31",
      "reason": "rotation tracked in SEC-123",
      "owner": "@platform"
    }
  ]
}
```

`rule_id` is required; `file` and `message_contains` narrow the match, and
`expires` (`YYYY-MM-DD`) is required. An entry stops suppressing findings after
its expiry date; expired entries are reported on stderr and the remaining
findings fail the run.

Remove expired entries from an existing baseline and warn before active entries
expire:

```sh
preflight baseline -prune baseline.json -output baseline.json
preflight check -path . -baseline baseline.json -warn-days 14
```

## Rule catalog and explanations

```sh
preflight rules
preflight rules -adapter vaultwarden
preflight rules -adapter trivy -format json
preflight explain keycloak/tls
```

`rules` prints each rule's ID, severity, description, upstream reference, and
documentation link.

## GitHub Action

Use `@v0` for the latest 0.x release, or pin an exact tag such as `@v0.5.0`.
Docker action (Linux runners):

```yaml
name: Config preflight

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: preflight
        uses: Amirhosseing/preflight@v0
        with:
          adapter: auto
          path: .
          fail-on: error
          sarif-output: preflight.sarif
          github-summary: "true"
          annotations: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.preflight.outputs.sarif-file }}
```

Composite action (Linux, macOS and Windows runners; no Docker), with an
optional sticky pull request comment:

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v4
  - uses: Amirhosseing/preflight/composite@v0
    with:
      adapter: auto
      path: .
      comment: "true"
      fail-on: error
```

Inputs: `adapter` (including `auto`, or comma-separated adapters), `path`,
`env-file`, `from-env`, `baseline`, `fail-on`, `sarif-output`,
`github-summary`, `github-output`, `annotations`; composite adds `comment`.
Outputs: `findings`, `errors`, `warnings`, `notes`, `adapter`, `adapters`,
`sarif-file`.

Do not commit real `.env` files or secrets; point the action at a checked-in
template or generate it in an earlier step.

## Release verification

Releases include `SHA256SUMS`, `SHA256SUMS.sigstore.json` and
`sbom.cdx.json`. Verify with cosign keyless verification:

```sh
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp 'https://github.com/Amirhosseing/preflight/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

## Pre-commit

```yaml
repos:
  - repo: https://github.com/Amirhosseing/preflight
    rev: v0.5.0
    hooks:
      - id: preflight
        args: [check, -adapter, goiabada, -path, ., -fail-on, error]
```

## Examples and docs

- Searchable rule catalog site: https://amirhosseing.github.io/preflight/
- Companion project for AI coding agents and MCP servers: [Agent Preflight](https://github.com/Amirhosseing/agent-preflight) — offline checks with zero server execution
- Per-adapter examples and workflow snippets: [`examples/`](examples/)
- CI and Kubernetes templates: [docs/ci-templates.md](docs/ci-templates.md)
- Homebrew/Scoop manifests: [packaging/README.md](packaging/README.md)
- Full check catalog with upstream references: [docs/checks.md](docs/checks.md)
- Comparison with schema validators: [docs/comparison.md](docs/comparison.md)
- Launch and community post drafts: [docs/announcements.md](docs/announcements.md)
- Release process: [docs/releasing.md](docs/releasing.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy: [SECURITY.md](SECURITY.md)

## Design

- **Runtime-aware, not schema-only.** Rules mirror the product's own checks.
- **Local and offline.** Reads configuration and local certificate files; makes
  no network requests and does not check network reachability.
- **No source editing.** Reports findings and suggested fixes only.
- **Small dependency set.** Go stdlib plus `gopkg.in/yaml.v3`,
  `github.com/hashicorp/hcl/v2`, and `github.com/BurntSushi/toml`.
- **Golden fixtures and redaction tests.** Every adapter has valid and invalid
  fixtures with expected rule IDs; secret values are tested across all output
  formats.
- **Supply-chain friendly.** Releases include binaries, `SHA256SUMS`, a
  CycloneDX SBOM, and GitHub build provenance attestations.

## Development

```sh
gofmt -l .
go vet ./...
go test ./...
go test ./internal/preflight -run='^$' -fuzz=FuzzFileAdapters -fuzztime=20s
go test ./internal/preflight -run='^$' -fuzz=FuzzEnvAdapters -fuzztime=20s
govulncheck ./...
staticcheck ./...
go build ./cmd/preflight
docker build -t preflight-action .
```

## License

MIT
