# Runtime compatibility harness

Preflight's rules are derived from each product's own validation code, but the
products keep moving. The runtime harness keeps the two honest by checking the
same fixture twice:

1. **Runtime**: start the pinned upstream container image with the fixture.
2. **Static**: run `preflight check` against the same fixture.
3. **Compare**: `expected: start` requires both to accept the config;
   `expected: fail` requires both to reject it.

Everything runs locally. The harness pulls images and starts containers, so it is
opt-in and never part of `preflight check`. When it disagrees, either the fixture
or the rule is out of date.

## Run it

```sh
go build -o /tmp/preflight-harness ./cmd/preflight-harness

# Check the manifest and static verdicts without touching Docker
/tmp/preflight-harness -manifest harness/manifest.yaml -plan

# Compare every fixture against its pinned image
/tmp/preflight-harness -manifest harness/manifest.yaml

# One adapter, JSON output
/tmp/preflight-harness -manifest harness/manifest.yaml -adapter dex -format json

# Use already-pulled images
/tmp/preflight-harness -manifest harness/manifest.yaml -skip-pull
```

Exit codes: `0` every fixture agrees, `1` at least one mismatch, `2` usage,
manifest or fixture error.

## Manifest

`harness/manifest.yaml` pins each image by tag **and** digest:

```yaml
version: 1
defaults:
  startup_seconds: 25
  pull_timeout_seconds: 180
entries:
  - adapter: dex
    image: ghcr.io/dexidp/dex:v2.41.1@sha256:bc7cfce…
    fixture: fixtures/dex/valid.yaml
    mount: /etc/dex/config.yaml
    args: ["dex", "serve", "/etc/dex/config.yaml"]
    ready_log: "listening on"
    expected: start
```

Fields:

| Field | Meaning |
| --- | --- |
| `adapter` | Preflight adapter that judges the fixture |
| `image` | Container image, ideally `tag@sha256:digest` |
| `fixture` | Configuration fixture, relative to `harness/` |
| `mount` | Where the fixture is mounted read-only |
| `env_file` | dotenv file passed with `--env-file` |
| `args` | Container argument vector |
| `extra_args` | Appended after `args` (for flags such as `--http-port`) |
| `ready_log` | Log substring that proves startup |
| `read_only_root` | Run with `--read-only` and tmpfs paths |
| `expected` | `start` or `fail` |
| `notes` | Why the fixture behaves this way |

The observation rule:

- `ready_log` seen → **start**
- container still running at the deadline → **start**
- container exited before `ready_log`, or missing `ready_log` at exit → **fail**
- image could not be pulled → `pull-failed` and a mismatch

## How a mismatch is judged

The static side uses the same threshold CI uses: any `error`-severity finding
means the product should reject the configuration.

| Runtime | Static | Result |
| --- | --- | --- |
| start | start | agree |
| fail | fail | agree |
| start | fail | mismatch: the rule is stricter than the product |
| fail | start | mismatch: the rule misses a startup rejection |

A stricter rule is not always a bug (for example, `debug` priority is valid but
noisy), so fixtures should express intent rather than only current behavior.

## Adding a fixture

1. Add `harness/fixtures/<adapter>/<name>` with a meaningful config.
2. Pin the image by digest (`docker buildx imagetools inspect <image>`).
3. Add an entry with `expected` set to what the product really does.
4. Run `-plan` first; it validates the manifest and static verdicts without
   Docker.
5. Run the adapter entry and confirm agreement.

Prefer a couple of high-signal fixtures per adapter over broad coverage: one that
must be accepted and one that must be rejected at startup.

## Scheduled run

`.github/workflows/runtime-harness.yml` runs the harness weekly and on demand. On
a mismatch it updates (or opens) a single tracking issue with the comparison
table, so drift is visible without failing unrelated pull requests.

## Scope and limits

- Only startup behavior is compared. Runtime-only failures (a bad write, a
  rejected request) are out of scope.
- Containers run with `--rm`, no network publish and read-only fixtures.
- Some products need writable data directories; those entries use `read_only_root`
  with tmpfs mounts or leave it unset.
- Images are third-party. Nothing runs them in the Preflight CI job that gates
  pull requests.
