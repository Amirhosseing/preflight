# Launch and announcement drafts

These drafts are ready for the maintainer to post. Edit for voice, disclose
authorship, and follow each community's self-promotion rules. Do not spam the
same text everywhere.

Marketplace: https://github.com/marketplace/actions/preflight-security-config
Repository: https://github.com/Amirhosseing/preflight
Release: https://github.com/Amirhosseing/preflight/releases/tag/v0.5.0

## v0.5.0 highlights

- `preflight render` resolves Helm values and Kustomize generators locally, then
  checks the rendered configuration with the existing adapters. No helm,
  kustomize, kubectl, cluster credentials or network access.
- The opt-in runtime harness starts pinned product images against fixtures and
  compares the result with the static verdict, so rules stay honest as upstream
  projects change. Weekly workflow reports drift in one tracking issue.
- The Docker Action now takes a `command` input (`check` or `render`), so chart
  validation uses the same pinned image.

## Show HN

**Title:** Show HN: Preflight – offline config checks for self-hosted security stacks

I built Preflight Security Config after repeatedly seeing self-hosted security
products fail at startup because a config value passed schema validation but
violated the product's own runtime rules: hex keys of the wrong byte length,
bcrypt passwords over 72 bytes, TLS certs that do not pair, weak 60-character
client secrets, or Vaultwarden `SMTP_HOST` without `SMTP_FROM`.

Preflight is a small Go CLI and GitHub Action with 14 adapters (authentik, Dex, ZITADEL,
Vaultwarden, Keycloak, Authelia, OAuth2 Proxy, goiabada, Vault/OpenBao,
Tetragon, Falco, Trivy, CrowdSec) and 121 checks. Rules are verified against upstream source and
recorded with references/commit provenance. It runs offline, emits text, JSON,
SARIF 2.1.0, JUnit, and Markdown, supports expiring baselines, and has golden
fixtures and secret-redaction tests.

It is deliberately narrow: config preflight, not a runtime scanner or schema
language. Feedback on adapters and missed runtime rules is very welcome.

## Reddit (r/selfhosted / r/homelab)

**Title:** I made an offline preflight checker for self-hosted security configs (Vaultwarden, Authelia, Keycloak, Trivy, etc.)

I kept hitting startup failures from configs that looked valid but broke a
product-specific rule. I turned those lessons into a CLI/GitHub Action called
Preflight Security Config. It validates configs for 14 self-hosted security
products before deployment, runs offline, and can upload SARIF to GitHub code
scanning.

Example: `preflight check -adapter vaultwarden -path /srv/vaultwarden`

It catches things like weak 60-character Vaultwarden admin tokens, Keycloak
hostname/DB mismatches, Authelia cookie/session problems, and TLS/key pairing
errors. Rules are linked to upstream source and the project has an expiring
baseline mechanism for existing findings.

I am the author; happy to hear which adapters or checks would help your setup.

## Reddit (r/devops / r/kubernetes)

**Title:** Preflight: validate self-hosted security stack configs in CI with SARIF/JUnit

Sharing a small open-source tool for CI config validation of self-hosted
security stacks. It supports Helm values (Tetragon), HCL (Vault/OpenBao), YAML
(Falco, Trivy, CrowdSec, Authelia, OAuth2 Proxy alpha), and env/TOML configs
(Vaultwarden, Keycloak, OAuth2 Proxy, goiabada).

Highlights: one Docker-based GitHub Action, SARIF 2.1.0 + JUnit + Markdown
summaries, expiring baselines, `preflight rules` / `preflight explain`, golden
fixtures for every adapter, and per-rule upstream source references. No
network access.

Marketplace: https://github.com/marketplace/actions/preflight-security-config

## Product Hunt

**Tagline:** Catch self-hosted security config failures before deployment.

**Description:** Preflight Security Config validates configuration for 12
self-hosted security products against the rules those products enforce at
runtime. It supports authentik, Dex, ZITADEL, Vaultwarden, Keycloak, Authelia, OAuth2 Proxy,
goiabada, Vault/OpenBao, Tetragon, Falco, Trivy, and CrowdSec with 121 checks.
Run it as a CLI or GitHub Action; get text, JSON, SARIF, JUnit, or Markdown
reports plus expiring baselines for accepted findings.

## LinkedIn / X

Shipped Preflight Security Config v0.3.4: an offline preflight checker for
self-hosted security stacks. 14 adapters, 121 checks, inline GitHub annotations,
SARIF/JUnit/Markdown output, expiring baselines, rule provenance, and a GitHub Action. Available on
GitHub Marketplace: https://github.com/marketplace/actions/preflight-security-config

## Adapter-specific short posts

- **authentik:** “authentik `.env` preflight: checks `AUTHENTIK_SECRET_KEY`
  strength, PostgreSQL password/port/SSL mode, TLS cert pairs, bootstrap
  password-hash format, web base URL/path, email TLS settings, and silent
  boolean typos before `docker compose up`.”
- **Vaultwarden:** “Validate your Vaultwarden `.env` before deploying:
  `preflight check -adapter vaultwarden -path /srv/vaultwarden`. Catches
  `SMTP_HOST`/`SMTP_FROM` mismatches, weak `ADMIN_TOKEN`, KDF iteration limits,
  `*_FILE` conflicts, and database pool errors.”
- **Keycloak:** “Keycloak config preflight in CI: checks `KC_DB` vs JDBC URL,
  hostname v2, proxy headers, TLS pairs, bootstrap admin, DB TLS mode, and
  ports before `kubectl rollout`.”
- **Authelia:** “Authelia YAML preflight: access control, session cookies,
  storage encryption key, TLS files, notifier settings, and OIDC issuer/client
  checks.”
- **OAuth2 Proxy:** “OAuth2 Proxy preflight: cookie AES key length, TOML/alpha
  YAML configs, OIDC issuer/discovery, token-claim vs minimal session
  conflicts, upstreams, and trusted IPs.”
- **Tetragon / Falco / Trivy / CrowdSec:** “Validate security runtime/scanning
  configs before `helm upgrade` or CI: Tetragon Helm values, Falco engine and
  drops, Trivy scanners/formats, CrowdSec database/API TLS.”

## Companion launch: Agent Preflight

Agent Preflight is the companion project for AI coding agents and MCP servers:
offline configuration checks with no network, no MCP server launch and no hook
execution. It covers Claude Code/Desktop, Cursor, VS Code, Codex, Gemini CLI and
Cline/Windsurf.

- Repository: https://github.com/Amirhosseing/agent-preflight
- Docs: https://amirhosseing.github.io/agent-preflight/
- Demo: https://github.com/Amirhosseing/agent-preflight-demo
- Announcement: https://github.com/Amirhosseing/agent-preflight/discussions/2

## Maintainer outreach template

Hi <maintainer>,

I maintain Preflight Security Config, an offline CLI/GitHub Action that checks
configuration against runtime rules from upstream source. We added a
<product> adapter with rules verified against <commit/version>.

If you think it is useful, would you be open to mentioning it in the docs or
community resources as an optional config preflight tool? No changes to
<product> are required.

Example: <command>

Thanks for your time!
