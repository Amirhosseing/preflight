# Cilium Tetragon Helm values example

This is a placeholder configuration that passes preflight's checks. Replace the
secret values and paths with your deployment values before using it.

```sh
preflight check -adapter tetragon -env-file values.yaml
```

See [workflow.yml](workflow.yml) for a GitHub Actions workflow using
`Amirhosseing/preflight@v0.4.1`.
