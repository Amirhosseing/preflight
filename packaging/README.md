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

Update the version, URLs, and `sha256`/`hash` values using the release's
`SHA256SUMS` asset, then run the formula's `brew test` or `scoop checkver`
workflow. The manual install scripts in `scripts/install.sh` and
`scripts/install.ps1` remain available as a fallback.
