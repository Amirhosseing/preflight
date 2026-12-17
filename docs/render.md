# Helm and Kustomize rendering

Most self-hosted security products ship a Helm chart or a Kustomize base, and the
values you actually run with are rarely the defaults. `preflight render` resolves
those inputs **locally**, in-process, then runs the usual adapters against the
rendered configuration.

No `helm`, `kustomize`, `kubectl`, cluster credentials or network access are used.

## Helm

```sh
preflight render -path deploy/falco -format yaml
preflight render -path deploy/falco -check
preflight render -path deploy/falco -values values-prod.yaml -set falco.priority=notice -check
preflight render -path deploy/falco -check -format json -output render.json
preflight render -path deploy/falco -output-dir rendered/
```

What is resolved:

- `Chart.yaml` for `.Chart.Name`, `.Chart.Version`, `.Chart.AppVersion`.
- `values.yaml`, then each `-values` overlay in order (deep merge; lists replace).
- `-set key.path=value` overrides, including `name[0].field` list indexes.
- `.Release.Name` (`release`), `.Release.Namespace` (`-namespace`, default
  `default`) and `.Release.Service` (`Helm`).
- Template functions used by configuration charts: `default`, `quote`, `squote`,
  `toString`, `toYaml`, `toJson`, `indent`, `nindent`, `required`, `fail`, `trim`,
  `lower`, `upper`, `replace`, `contains`, `hasKey`.

Known limits, reported as notes rather than silently ignored:

- `_*.tpl` partials are skipped; `include` and `tpl` render as empty strings.
- `lookup` returns an empty map; no cluster is queried.
- Files are rendered independently, in filename order.

## Kustomize

```sh
preflight render -path deploy/keycloak -check
preflight render -path deploy/keycloak -namespace security -check
```

What is resolved:

- `resources` files and nested local directories (recursively).
- `configMapGenerator` / `secretGenerator` with `literals`, `files` and
  `envs`-style literals.
- `namePrefix`, `nameSuffix` and `namespace`, applied once.
- Multi-document YAML resources, split and checked individually.

Reported as notes rather than applied: remote bases (URLs, `github.com/...`),
`patches`, `patchesStrategicMerge` and `patchesJson6902`.

## What gets checked

The rendered documents are inspected for Kubernetes `ConfigMap` and `Secret`
objects. When `data` or `stringData` holds a `*.yaml`/`*.yml`/`*.toml`/`*.hcl`
entry, that embedded configuration file is handed to the adapters — that is how a
Helm-rendered `falco.yaml` or `dex` `config.yaml` is validated. Findings point at
`<template or resource>:<key>`, for example `cm.yaml:falco.yaml`.

Detection reuses the same auto-detection as `preflight check`, so an adapter is
only chosen because the rendered config actually looks like that product.

```sh
preflight render -path deploy/dex -check -format json | jq '.detections, .findings'
```

## Output

| Format | Output |
| --- | --- |
| `yaml` (default) | Every rendered document, with `# source:` comments and notes |
| `json` | `RenderResult` plus `detections`, `adapters` and `findings` |
| `markdown` | A summary table suitable for a pull request comment |

`-output-dir` additionally writes each rendered document to numbered files for
review or diffing between runs.

## Exit codes

`render` exits `0` when rendering succeeds. With `-check` it uses the same policy
as `check`: `1` when findings reach `-fail-on` (default `error`), `2` on a
rendering, parse or I/O error.

## CI example

```yaml
- name: Render and check Falco values
  run: |
    preflight render -path deploy/falco \
      -values values-prod.yaml \
      -set falco.priority=notice \
      -check -fail-on error -format sarif -output rendered.sarif
```

Because rendering is local and deterministic, the same command works in
air-gapped runners and on pull requests from forks.
