# Packaging manifests

The repository doubles as a Homebrew tap and a Scoop bucket for the latest
release binaries.

## Homebrew (macOS and Linux)

```sh
brew tap Amirhosseing/preflight https://github.com/Amirhosseing/preflight
brew install preflight
```

The formula lives at [`Formula/preflight.rb`](../Formula/preflight.rb) and uses
the checksummed release binaries.

## Docker

```sh
docker build -t preflight .
docker run --rm -v "$PWD:/github/workspace" preflight check -adapter auto -path .
docker run --rm -v "$PWD:/github/workspace" preflight render -path deploy/dex -check
```

The image is a scratch build with the static binary and serves both the Docker
GitHub Action (`action` subcommand, driven by `INPUT_*` variables) and direct CLI
use.

## Runtime harness

The compatibility harness is a separate binary so it never ships with the scanner:

```sh
go run ./cmd/preflight-harness -manifest harness/manifest.yaml -plan
go run ./cmd/preflight-harness -manifest harness/manifest.yaml -adapter dex
```

Images are pinned by digest in [`harness/manifest.yaml`](../harness/manifest.yaml).

## Scoop (Windows)

```powershell
scoop bucket add preflight https://github.com/Amirhosseing/preflight
scoop install preflight
```

The manifest lives at [`bucket/preflight.json`](../bucket/preflight.json) and
supports both `64bit` and `arm64` Windows releases.

## Updating for a new release

The release workflow runs `scripts/update_packaging.py --version <ver> --sums dist/SHA256SUMS`
after publishing the GitHub release and commits the refreshed formula and
bucket manifest back to `main`. To update manually:

```sh
python3 scripts/update_packaging.py --version 0.3.4 --sums dist/SHA256SUMS
python3 scripts/update_packaging.py --version 0.3.4 --sums dist/SHA256SUMS --check
```

The manual install scripts in `scripts/install.sh` and `scripts/install.ps1`
remain available as a fallback.
