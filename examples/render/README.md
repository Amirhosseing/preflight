# Helm/Kustomize rendering example

A small Dex chart whose values drive the configuration inside a ConfigMap. It
shows how `preflight render` resolves values locally and then checks the rendered
`config.yaml` with the Dex adapter.

```sh
# Render only, as YAML
preflight render -path examples/render/dex

# Render and check with the default values
preflight render -path examples/render/dex -check

# Production overlay plus an override, checked and reported as JSON
preflight render -path examples/render/dex \
  -values examples/render/dex/values-prod.yaml \
  -set tlsMinVersion=1.2 \
  -namespace identity \
  -check -format json

# Keep the rendered documents for review
preflight render -path examples/render/dex -namespace identity -output-dir rendered/
```

`-values` paths are resolved relative to the chart first, then the working
directory, so the command above works from the repository root.

Commit a broken value to see the check fail:

```sh
preflight render -path examples/render/dex -set tlsMinVersion=1.0 -set pkce=plain -check
preflight render -path examples/render/dex -set issuer= -check   # required() fails
```

See [docs/render.md](../../docs/render.md) for the supported Helm functions,
Kustomize generators and the exact report shape.
