# OAuth2 Proxy example

This is a placeholder configuration that passes preflight's checks. Replace the
secret values and paths with your deployment values before using it.

```sh
preflight check -adapter oauth2-proxy -env-file .env
```

Also included: `oauth2-proxy.toml` (legacy TOML config) and `alpha-config.yaml` (alpha YAML config).

See [workflow.yml](workflow.yml) for a GitHub Actions workflow using
`Amirhosseing/preflight@v0.3.3`.
