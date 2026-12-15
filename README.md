# preflight

Runtime-aware configuration preflight for self-hosted security stacks.

`preflight` validates a product's configuration against the rules the product
itself applies at startup and on write. It catches values that look fine in a
dotenv file but make the service refuse to start, reject its own settings, or
run with a guessable secret.

Ships three adapters — **goiabada** (10 checks), **vaultwarden** (17 checks),
and **oauth2-proxy** (12 checks) — with text/JSON output, a SARIF 2.1.0
report for code scanning, and a Docker-based GitHub Action.

## Quick start

Requires Go 1.24+ to build from source, or Docker to run the action locally.

```sh
go install github.com/Amirhosseing/preflight/cmd/preflight@latest
```

or from a checkout:

```sh
go build -o preflight ./cmd/preflight
```

Check the `.env` in the current directory (goiabada is the default adapter):

```sh
preflight check
```

Check a Vaultwarden deployment:

```sh
preflight check -adapter vaultwarden -path /srv/vaultwarden
```

Check an oauth2-proxy environment file:

```sh
preflight check -adapter oauth2-proxy -env-file deploy/oauth2-proxy.env
```

Check an explicit goiabada file and fail on warnings too:

```sh
preflight check -env-file deploy/.env -fail-on warning
```

Read the configuration from the process environment instead of a file:

```sh
preflight check -from-env
```

Write a SARIF report for GitHub code scanning:

```sh
preflight check -path . -sarif-output preflight.sarif
```

### Output and exit codes

- `-format text` (default) prints findings with file and line, a suggested fix,
  and a summary.
- `-format json` prints the adapter, source path, finding counts, and findings.
- `-format sarif` prints a SARIF 2.1.0 log.
- `-fail-on` selects the lowest severity that exits non-zero: `error`
  (default), `warning`, `note`, or `none`.

| Exit code | Meaning |
| --- | --- |
| `0` | No findings at or above `-fail-on` |
| `1` | At least one finding at or above `-fail-on` |
| `2` | Usage, input, or I/O error |

Run `preflight help` for all flags.

## GitHub Action

```yaml
name: Config preflight

on: [push, pull_request]

jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Amirhosseing/preflight@v0.2.0
        with:
          adapter: goiabada
          path: .
          fail-on: error
          sarif-output: preflight.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: preflight.sarif
```

Do not commit real `.env` files. Point the action at a checked-in template or
generate the file in an earlier step.

## Checks

- **goiabada** (10 rules): admin console client secret, first administrator
  credentials, session and encryption keys, TLS key pairs, base URLs and
  issuer length, and database TLS files.
- **vaultwarden** (17 rules): `DOMAIN`, `ADMIN_TOKEN`, database URL and pool
  bounds, KDF iterations, URL/allowlist options, push notifications, SSO
  authority, Duo/Yubico pairs, SMTP and email 2FA consistency, icon service,
  rate limits, and trusted proxy CIDRs.
- **oauth2-proxy** (12 rules): cookie secret length/AES key, cookie options,
  email allowlist requirement, client credentials, provider settings,
  redirect URL, upstreams, trusted IPs, route regexes, TLS pairs, minimal
  session cookie constraints, and boolean parsing.

See [docs/checks.md](docs/checks.md) for the rule catalog, severities, and
rationale.

## Scope and design

- **Runtime-aware, not schema-only.** Rules mirror the product's own checks
  (for example, hex key byte lengths, bcrypt's 72-byte password ceiling, and
  the 60 UTF-16 code unit issuer limit).
- **Local and offline.** The tool reads configuration files and local TLS
  files; it makes no network requests.
- **No source editing.** `preflight` reports findings and suggested fixes but
  does not modify evidence or configuration files.
- **Stdlib only.** No third-party Go dependencies.
- **Deliberately small MVP.** One adapter first; expand only after this shape
  is validated.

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
