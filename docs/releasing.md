# Releasing

## Tag and binaries

Push a tag matching `v*`:

```sh
git tag -a v0.3.0 -m "v0.3.0"
git push origin v0.3.0
```

The `.github/workflows/release.yml` workflow runs the tests, cross-compiles
`linux`, `darwin`, and `windows` binaries for `amd64` and `arm64`, writes
`SHA256SUMS`, creates the GitHub release if it does not exist, and uploads all
artifacts to it.

## GitHub Marketplace

GitHub Marketplace publishing is a one-time repository setting:

1. Open the repository's **Releases** page and create or edit the release for
   the tag (the release workflow creates it with generated notes).
2. Check **Publish this Action to the GitHub Marketplace**.
3. Select a primary category and accept the GitHub Marketplace Developer
   Agreement, then publish.

`action.yml` already provides the required `name`, `description`, `author`,
`branding`, `inputs`, and Docker `runs` metadata. Future tags can reuse the
same listing by updating the release notes.

## Manual fallback

If the workflow cannot publish, build and checksum locally:

```sh
GOOS=linux GOARCH=amd64 go build -trimpath -o preflight ./cmd/preflight
sha256sum preflight > SHA256SUMS
gh release upload v0.3.0 dist/* --clobber
```
