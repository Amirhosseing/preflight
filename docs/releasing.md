# Releasing

## Tag and binaries

Push a tag matching `v*`:

```sh
git tag -a v0.5.0 -m "v0.5.0"
git push origin v0.5.0
```

The `.github/workflows/release.yml` workflow runs the tests, cross-compiles
`linux`, `darwin`, and `windows` binaries for `amd64` and `arm64`, generates a
CycloneDX SBOM (`sbom.cdx.json`), writes `SHA256SUMS`, creates the GitHub
release if it does not exist, uploads all artifacts, and creates GitHub build
provenance attestations.

Verify a downloaded asset with:

```sh
sha256sum -c SHA256SUMS
gh attestation verify preflight_0.5.0_linux_amd64 --repo Amirhosseing/preflight
```

After assets are uploaded the release workflow runs
`scripts/update_packaging.py --version <ver> --sums dist/SHA256SUMS` and commits
the refreshed Homebrew formula and Scoop manifest to `main`.

`render` and the runtime harness are additive: they do not change the existing
adapter rule IDs, finding shape, exit codes or report formats, so a `0.4.x`
configuration keeps working unchanged. The harness ships as a separate binary
(`cmd/preflight-harness`) and never runs in the release workflow.

The `.github/workflows/publish-image.yml` workflow also builds and pushes a
multi-architecture container image with build provenance and SBOM attestations:

```sh
docker pull ghcr.io/amirhosseing/preflight:v0.5.0
```

The `.github/workflows/pages.yml` workflow builds `site/rules.json` from
`preflight rules -format json` and deploys the static rule-catalog site to
GitHub Pages.

## GitHub Marketplace

GitHub Marketplace publishing is a repository setting that requires the web UI:

1. Open the repository's **Releases** page and edit the release for the tag.
2. Check **Publish this Action to the GitHub Marketplace**.
3. Choose categories (**Security** primary, **Code quality** secondary), accept
   the GitHub Marketplace Developer Agreement if prompted, and publish.

`action.yml` provides the required `name`, `description`, `author`, `branding`,
`inputs`, `outputs`, and Docker `runs` metadata. New tags can update the same
listing.

## Upstream drift

`.github/workflows/upstream-drift.yml` runs weekly and opens or updates an
`upstream-drift` issue when an upstream product's default branch has moved past
the commit recorded in `internal/preflight/engine.go`. Run it manually with:

```sh
GH_TOKEN=... python3 scripts/upstream_drift.py --dry-run
```

## Manual fallback

If the workflow cannot publish, build and checksum locally:

```sh
GOOS=linux GOARCH=amd64 go build -trimpath -o preflight ./cmd/preflight
sha256sum preflight > SHA256SUMS
gh release upload v0.5.0 dist/* --clobber
```
