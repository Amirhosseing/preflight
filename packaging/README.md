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
