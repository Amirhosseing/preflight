# CI and deployment templates

Copy-paste starting points for running Preflight outside GitHub Actions. All
templates run the same offline container image or CLI.

## GitLab CI

```yaml
preflight:
  image:
    name: ghcr.io/amirhosseing/preflight:v0.4.1
    entrypoint: [""]
  script:
    - preflight check -adapter auto -path deploy/ -format codeclimate -output gl-code-quality-report.json -fail-on error
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
```

If your configuration files are not under `deploy/`, point `-path` at the
directory that contains them. Use `-format junit` for JUnit XML, or
`-sarif-output preflight.sarif` if your GitLab instance ingests SARIF. The same
image version is used in the other templates below.

## Azure Pipelines

```yaml
trigger:
  - main

pool:
  vmImage: ubuntu-latest

steps:
  - script: |
      docker run --rm -v "$(Build.SourcesDirectory):/config:ro" \
        ghcr.io/amirhosseing/preflight:v0.4.1 \
        check -adapter auto -path /config -format sarif -output /config/preflight.sarif -fail-on error
    displayName: Preflight config check
```

Publish `preflight.sarif` with your organization's SARIF upload task if
available, or keep the JUnit/Markdown output as a pipeline artifact.

## Kubernetes initContainer

Mount your configuration (for example a ConfigMap or Secret) read-only and run
Preflight before the application container starts. The check is local and
read-only.

```yaml
initContainers:
  - name: preflight
    image: ghcr.io/amirhosseing/preflight:v0.4.1
    args:
      - check
      - -adapter=auto
      - -path=/config
      - -fail-on=error
    volumeMounts:
      - name: app-config
        mountPath: /config
        readOnly: true
```

`volumeMounts` for the application container:

```yaml
volumes:
  - name: app-config
    secret:
      secretName: vaultwarden-config
```

For Helm releases, run the same container as a `pre-upgrade`/`pre-install`
hook Job that mounts the chart's rendered ConfigMap/Secret, or validate the
values file in CI before `helm upgrade`.

## Docker Compose / local

```sh
docker run --rm -v "$PWD:/config:ro" ghcr.io/amirhosseing/preflight:v0.4.1 \
  check -adapter auto -path /config -fail-on error
```

Use `-baseline /config/baseline.json` to suppress accepted findings with expiry
dates, and `-annotations` when running inside GitHub Actions.
