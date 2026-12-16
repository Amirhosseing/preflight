# Check catalog

`preflight` validates self-hosted security stack configuration against the rules each product applies at startup or on write. Every rule records a reference to the upstream source it was verified against, and each adapter records the upstream commit/version used during verification.

Run `preflight rules` or `preflight rules -adapter <name>` to print this catalog from the binary, and `preflight explain <rule-id>` for one rule.

## Adapters

| Adapter | Interface | Rules | Verified against |
| --- | --- | --- | --- |
| `authentik` | env / dotenv | 12 | 1a602520 (2026-12-16) |
| `authelia` | config file | 7 | 4cdd4e8 (2026-12-13) |
| `crowdsec` | config file | 5 | 8a7a177 (2026-12-04) |
| `dex` | config file | 8 | 68029d97 (2026-12-11) |
| `falco` | config file | 6 | 7b0da58 (2026-08-21) |
| `goiabada` | env / dotenv | 14 | fe303118 (2026-12-16) |
| `keycloak` | env / dotenv | 9 | 3243e138 (2026-12-16) |
| `oauth2-proxy` | env, TOML, alpha YAML | 12 | b5f2ba9 (2026-12-01) |
| `openbao` | config file | 6 | ea93649 (2026-12-11) |
| `tetragon` | config file | 4 | 9e51bbab (2026-12-16) |
| `trivy` | config file | 6 | 70629ab (2026-12-15) |
| `vault` | config file | 6 | 1dbd3f2 (2026-12-04) |
| `vaultwarden` | env / dotenv | 20 | d181d2a (2026-12-13) |
| `zitadel` | env / dotenv | 6 | a46a6e07 (2026-12-16) |

Environment-based adapters read a dotenv file (`.env`, `<adapter>.env`, `goiabada.env`, `.env.local` in `-path`, or an explicit `-env-file`) or the process environment with `-from-env`. File-based adapters read the config file passed in `-path`/`-env-file` or a default filename in a directory. Relative certificate and secret paths are resolved from the directory containing the config file.

## Severity policy

- **error** — the product refuses to start or rejects the value at runtime.
- **warning** — the configuration works today but is likely to fail later, is weak, is ignored in favor of a default, or is inconsistent.
- **note** — reserved for informational findings; no rule currently emits one by default.

## authentik

authentik identity provider configuration (env / dotenv). Verified against `1a602520 (2026-12-16)` (https://github.com/goauthentik/authentik).

Reads `AUTHENTIK_*` environment variables from a dotenv file or the process environment. Rules mirror authentik's Django settings, config loader and documented bootstrap settings. Values using authentik's `env://` or `file://` URI syntax are treated as opaque when they cannot be resolved offline.

### `authentik/secret-key`

**Severity:** error  
**Title:** Secret key is set

AUTHENTIK_SECRET_KEY signs sessions and cookies; when it is missing or empty Django refuses to start with an empty SECRET_KEY.

**Reference:** authentik/root/settings.py SECRET_KEY = CONFIG.get("secret_key"); authentik/lib/default.yml (no default secret_key)

### `authentik/secret-key-strength`

**Severity:** warning  
**Title:** Secret key has enough length and variety

Django's security check warns when SECRET_KEY is shorter than 50 characters or has fewer than five unique characters; authentik's installer generates a 60-byte base64 key with openssl rand -base64 60.

**Reference:** django.core.checks.security.base.check_secret_key; website/docs/install-config/install/docker-compose.mdx

### `authentik/postgresql`

**Severity:** error  
**Title:** PostgreSQL connection settings are valid

AUTHENTIK_POSTGRESQL__PASSWORD (or the POSTGRES_PASSWORD fallback) must be set, the port must be a valid TCP port and the SSL mode must be one of disable, allow, prefer, require, verify-ca or verify-full.

**Reference:** authentik/lib/default.yml postgresql; authentik/lib/config.py django_db_config; website/docs/install-config/configuration/configuration.mdx

### `authentik/postgresql-tls`

**Severity:** error  
**Title:** PostgreSQL TLS options are consistent

verify-ca and verify-full require AUTHENTIK_POSTGRESQL__SSLROOTCERT; AUTHENTIK_POSTGRESQL__SSLCERT and SSLKEY must be set together; TLS files are ignored when sslmode is disable.

**Reference:** website/docs/install-config/configuration/configuration.mdx PostgreSQL TLS/SSL settings

### `authentik/web-path`

**Severity:** error  
**Title:** Web path has leading and trailing slashes

AUTHENTIK_WEB__PATH must contain both a leading and a trailing slash (default is /); it is used for session, CSRF and language cookie paths as well as generated URLs.

**Reference:** website/docs/install-config/configuration/configuration.mdx AUTHENTIK_WEB__PATH; authentik/root/settings.py CSRF_COOKIE_PATH

### `authentik/web-base-url`

**Severity:** error  
**Title:** Web base URL is a valid scheme and host

AUTHENTIK_WEB__BASE_URL must be an http(s) URL with only a host (and optional trailing slash), no path, query, fragment or user info; automated installs fail when it is not set; plain http is warned about.

**Reference:** website/docs/install-config/automated-install.mdx; website/docs/install-config/configuration/configuration.mdx AUTHENTIK_WEB__BASE_URL

### `authentik/bootstrap`

**Severity:** error  
**Title:** Bootstrap credentials are mutually exclusive and well formed

Setting both AUTHENTIK_BOOTSTRAP_PASSWORD and AUTHENTIK_BOOTSTRAP_PASSWORD_HASH is a configuration error; a password hash must use a supported Django hasher prefix and be a complete encoded hash.

**Reference:** website/docs/install-config/automated-install.mdx; authentik/root/settings.py PASSWORD_HASHERS_IMPORT_ALLOWED

### `authentik/bootstrap-hardening`

**Severity:** warning  
**Title:** Bootstrap secrets and email are safe

A plaintext AUTHENTIK_BOOTSTRAP_PASSWORD is warned about in favor of a password hash; a short or placeholder AUTHENTIK_BOOTSTRAP_TOKEN is warned about; AUTHENTIK_BOOTSTRAP_EMAIL should be a valid address.

**Reference:** website/docs/install-config/automated-install.mdx; website/docs/install-config/configuration/configuration.mdx AUTHENTIK_BOOTSTRAP_EMAIL

### `authentik/logging`

**Severity:** warning  
**Title:** Log level is supported and safe

AUTHENTIK_LOG_LEVEL should be debug, info, warning or error; trace logs can include sensitive details such as session cookies and is warned about.

**Reference:** website/docs/install-config/configuration/configuration.mdx AUTHENTIK_LOG_LEVEL

### `authentik/email`

**Severity:** error  
**Title:** Global email settings are usable

AUTHENTIK_EMAIL__USE_TLS and USE_SSL are mutually exclusive; the port must be a valid TCP port; AUTHENTIK_EMAIL__FROM should be a valid email address or Name <address>.

**Reference:** website/docs/install-config/configuration/configuration.mdx AUTHENTIK_EMAIL; authentik/root/settings.py EMAIL_*

### `authentik/cookie-domain`

**Severity:** warning  
**Title:** Cookie domain is a bare domain

AUTHENTIK_COOKIE_DOMAIN is passed to Django as SESSION_COOKIE_DOMAIN and must not include a scheme, path or port.

**Reference:** website/docs/install-config/configuration/configuration.mdx AUTHENTIK_COOKIE_DOMAIN; authentik/root/settings.py SESSION_COOKIE_DOMAIN

### `authentik/booleans`

**Severity:** warning  
**Title:** Boolean settings are true or false

authentik's ConfigLoader.get_bool treats only the string 'true' (case-insensitive) as true and every other value as false, so typos such as yes or on silently disable a setting.

**Reference:** authentik/lib/config.py ConfigLoader.get_bool; authentik/lib/default.yml

## authelia

Authelia authentication and authorization gateway (YAML). Verified against `4cdd4e8 (2026-12-13)` (https://github.com/authelia/authelia).

Reads an Authelia YAML configuration file. Relative TLS paths are resolved from the config file directory. Network checks such as LDAP connectivity and OIDC discovery are not performed.

### `authelia/access-control`

**Severity:** error  
**Title:** Access control policy and rules are valid

default_policy must be bypass, one_factor, two_factor or deny; with no rules the default policy must be one_factor or two_factor; each rule needs a domain or domain_regex and one of the valid policies.

**Reference:** internal/configuration/validator/access_control.go

### `authelia/authentication-backend`

**Severity:** error  
**Title:** Authentication backend is configured correctly

Exactly one of file or ldap must be configured; a file backend needs a path and a supported password algorithm (argon2, sha2crypt, pbkdf2, scrypt, bcrypt).

**Reference:** internal/configuration/validator/authentication.go

### `authelia/session`

**Severity:** error  
**Title:** Session storage, secret and cookies are valid

Session storage must be internal or cache; a secret is required unless an internal session falls back to storage.encryption_key (warning); cookie domains and Authelia URLs must be valid; cookies and legacy domain cannot be combined.

**Reference:** internal/configuration/validator/session.go

### `authelia/storage`

**Severity:** error  
**Title:** Storage database and encryption key are valid

storage.encryption_key is required and at least 20 characters; exactly one of local, mysql or postgres is configured; local needs path and SQL backends need address, username and database.

**Reference:** internal/configuration/validator/storage.go

### `authelia/tls`

**Severity:** error  
**Title:** Server TLS files exist and are paired

server.tls.certificate and key must be set together and refer to existing files; client_certificates require server TLS files and must exist.

**Reference:** internal/configuration/validator/server.go

### `authelia/notifier`

**Severity:** error  
**Title:** Notifier is configured correctly

Exactly one of smtp or filesystem is required; filesystem needs filename; SMTP needs sender and address (or host/port, not both) with port in range; disabling StartTLS is warned.

**Reference:** internal/configuration/validator/notifier.go

### `authelia/oidc`

**Severity:** error  
**Title:** OIDC provider keys, clients and PKCE are valid

An OIDC provider needs at least one client, a jwks or issuer_private_key (not both), valid enforce_pkce, and at least one client; discovery signed response settings are checked.

**Reference:** internal/configuration/validator/identity_providers.go

## crowdsec

CrowdSec security engine configuration (YAML). Verified against `8a7a177 (2026-12-04)` (https://github.com/crowdsecurity/crowdsec).

Reads a CrowdSec YAML configuration file. CrowdSec uses strict YAML decoding, so unknown top-level fields are errors.

### `crowdsec/unknown-fields`

**Severity:** error  
**Title:** No unknown top-level configuration fields

CrowdSec decodes its YAML with KnownFields(true); an unknown top-level key makes configuration loading fail.

**Reference:** pkg/csconfig/config.go NewConfig

### `crowdsec/logging`

**Severity:** error  
**Title:** Log media, format and levels are supported

common.log_media must be stdout, file or syslog; log_format must be text or json; log levels must be valid logrus levels.

**Reference:** pkg/logging/standard.go; pkg/logging/types.go

### `crowdsec/database`

**Severity:** error  
**Title:** Database configuration is valid

db_config is required; type must be sqlite, mysql, postgres, postgresql or pgx; sqlite needs db_path; network databases need db_name and host or socket path; MySQL TLS files must form a valid pair.

**Reference:** pkg/csconfig/database.go LoadDBConfig and ConnectionString

### `crowdsec/api-server`

**Severity:** error  
**Title:** Local API server listener and TLS are valid

Unless API is disabled, a server must define listen_uri or listen_socket; TLS cert/key must be paired and load; client_verification must be supported.

**Reference:** pkg/csconfig/api.go LocalApiServerCfg; pkg/csconfig/tls.go

### `crowdsec/metrics`

**Severity:** error  
**Title:** Prometheus and pprof endpoints are valid

Prometheus level must be none, aggregated or full; Prometheus and pprof listen ports must be between 1 and 65535 when set.

**Reference:** pkg/metrics/metrics.go; pkg/csconfig/config.go

## dex

Dex OIDC identity provider configuration (YAML). Verified against `68029d97 (2026-12-11)` (https://github.com/dexidp/dex).

Reads a Dex YAML configuration file (`config.yaml`). Relative TLS certificate paths are resolved from the config file directory. Network checks such as connector or storage reachability are not performed.

### `dex/issuer`

**Severity:** error  
**Title:** Issuer is a valid absolute URL

dex requires issuer in the config file and uses it as the canonical OIDC issuer URL; it must be an absolute http(s) URL with a host and no query or fragment. Plain http is warned about.

**Reference:** cmd/dex/config.go Config.Validate; server/oauth2 IssuerURL

### `dex/storage`

**Severity:** error  
**Title:** Storage type and configuration are valid

storage.type must be etcd, kubernetes, memory, sqlite3, postgres or mysql and storage.config must be present; sqlite3 needs a file, PostgreSQL/MySQL need host, port, database and user, and etcd needs at least one endpoint.

**Reference:** cmd/dex/config.go Config.Validate, storages map and Storage.UnmarshalJSON

### `dex/web`

**Severity:** error  
**Title:** Web listener and TLS certificate pair are valid

dex needs web.http or web.https to listen; when web.https is set web.tlsCert and web.tlsKey are required, must exist and form a loadable pair.

**Reference:** cmd/dex/config.go Config.Validate Web fields; server/config.go WebConfig

### `dex/tls-options`

**Severity:** error  
**Title:** TLS versions, ciphers and curves are supported

web and gRPC TLS version bounds must be 1.2 or 1.3 with min <= max; web.tlsCiphers and web.tlsCurvePreferences must use names supported by Go's crypto/tls.

**Reference:** cmd/dex/config.go Config.Validate, parseCipherSuites, parseCurvePreferences

### `dex/grpc`

**Severity:** error  
**Title:** gRPC listener and TLS settings are consistent

gRPC TLS cert and key must be set together, require grpc.addr, client CA needs a server cert, and grpc.addr must differ from the web listeners.

**Reference:** cmd/dex/config.go Config.Validate GRPC fields

### `dex/oauth2`

**Severity:** error  
**Title:** OAuth2 grants, response types and PKCE are valid

oauth2.grantTypes and responseTypes must be supported values, the password grant needs oauth2.passwordConnector, and PKCE challenge methods may only be S256 or plain.

**Reference:** cmd/dex/config.go OAuth2; server/config.go supportedTypes and PKCE validation

### `dex/clients`

**Severity:** error  
**Title:** Static clients have valid identifiers and redirect URIs

Each staticClients entry needs a unique id or idEnv, a secret or secretEnv unless public, and redirect URIs that are relative paths or absolute http(s) URLs.

**Reference:** storage/storage.go Client; cmd/dex/config.go staticClient validation

### `dex/connectors`

**Severity:** error  
**Title:** Connectors have unique IDs and types

Every connectors entry needs a non-empty type and a unique id; duplicate or missing connector IDs make the Dex configuration ambiguous or fail startup.

**Reference:** cmd/dex/config.go Connector; server connector initialization

## falco

Falco runtime security configuration (YAML). Verified against `7b0da58 (2026-08-21)` (https://github.com/falcosecurity/falco).

Reads a Falco YAML configuration file. Rules mirror `userspace/falco/configuration.cpp` validation.

### `falco/engine`

**Severity:** error  
**Title:** Engine kind and replay settings are valid

engine.kind must be kmod, modern_ebpf, replay or nodriver; replay requires engine.replay.capture_file; buf_size_preset flags are checked when present.

**Reference:** userspace/falco/configuration.cpp load_engine_config

### `falco/rules`

**Severity:** error  
**Title:** Rule sources and matching strategy are valid

rules_files and the deprecated rules_file cannot both be set; rule_matching must be first or all.

**Reference:** userspace/falco/configuration.cpp load_yaml

### `falco/priority`

**Severity:** error  
**Title:** Minimum priority is a Falco priority

priority must be one of emergency, alert, critical, error, warning, notice, informational or debug.

**Reference:** userspace/falco/configuration.cpp; falco_common::parse_priority

### `falco/webserver`

**Severity:** error  
**Title:** Webserver listen address, port and TLS certificate are valid

webserver.listen_address must be an IP address, listen_port must be 1-65535, and ssl_enabled requires a readable ssl_certificate file.

**Reference:** userspace/falco/configuration.cpp; webserver.cpp

### `falco/reload-control`

**Severity:** error  
**Title:** Reload control socket path is valid

When reload_control.enabled is true, reload_control.socket must be an absolute normalized file path shorter than the Unix socket path limit.

**Reference:** userspace/falco/configuration.cpp

### `falco/event-drops`

**Severity:** error  
**Title:** Syscall event drop actions and thresholds are valid

actions entries must be ignore, log, alert or exit; ignore cannot be combined with log or alert; threshold must be in [0,1]; syscall_event_timeouts.max_consecutives must be greater than zero.

**Reference:** userspace/falco/configuration.cpp

## goiabada

Goiabada auth server and admin console. Verified against `fe303118 (2026-12-16)` (https://github.com/leodip/goiabada).

Reads `GOIABADA_*` variables from a dotenv file or the process environment. Checks cover both `goiabada-authserver` and `goiabada-adminconsole`. The weak client secret rule is an additional security hardening check layered on the format rule.

### `goiabada/admin-console-secret`

**Severity:** error  
**Title:** Admin console client secret meets the client secret rule

The secret must be 60 to 255 characters, each an ASCII letter, digit, '-', '_' or '.', as the auth server's Admin API and recovery action require.

**Reference:** adminconsole/cmd/goiabada-adminconsole/client_secret_check.go; authserver client secret validation

### `goiabada/weak-client-secret`

**Severity:** warning  
**Title:** Admin console client secret is not a placeholder or low-variety value

A secret that passes the 60-character format rule can still be guessable when it repeats one character or contains a placeholder word. Use a randomly generated secret.

**Reference:** security hardening layered on admin-console-secret

### `goiabada/admin-password`

**Severity:** error  
**Title:** First administrator password is usable

The first start refuses a password shorter than 15 characters, longer than bcrypt's 72 bytes, or the published 'changeme'.

**Reference:** authserver cmd/goiabada-authserver seed admin validation

### `goiabada/session-keys`

**Severity:** error  
**Title:** Session keys are present and well formed

Each server's current pair is required: a 64-byte authentication key and a 32-byte encryption key, hex-encoded. A previous pair is both present or both absent.

**Reference:** authserver and adminconsole session key validation

### `goiabada/aes-key`

**Severity:** error  
**Title:** Data encryption key is a 32-byte hex key

The auth server encrypts stored secrets with GOIABADA_AES_ENCRYPTION_KEY, a 32-byte hex value; the previous key, when set, must be one too.

**Reference:** authserver cmd/goiabada-authserver AES key validation

### `goiabada/tls-pair`

**Severity:** error  
**Title:** TLS certificate and key are a pair that loads

GOIABADA_AUTHSERVER_CERTFILE and GOIABADA_AUTHSERVER_KEYFILE are both set or both empty, the files exist, and they form a loadable pair.

**Reference:** adminconsole and authserver internal/config TLS file loading

### `goiabada/base-url`

**Severity:** error  
**Title:** Configured base URLs are valid

A base URL is an absolute http or https URL with a host, no user info, query, fragment or trailing slash.

**Reference:** core/baseurl; adminconsole and authserver config.go checkBaseURL

### `goiabada/issuer-length`

**Severity:** warning  
**Title:** Issuer (auth server base URL) fits the settings column

The first start seeds the auth server base URL as the issuer, which allows at most 60 UTF-16 code units.

**Reference:** authserver issuer settings storage limit

### `goiabada/admin-email`

**Severity:** error  
**Title:** First administrator email is a single address

GOIABADA_ADMIN_EMAIL, when set, must be one bare email address; it is seeded with the first administrator.

**Reference:** authserver internal/config AdminEmail

### `goiabada/db-tls`

**Severity:** warning  
**Title:** Database TLS files are consistent

A client certificate without its key, a key without its certificate, or a missing CA file is a configuration error the database driver refuses.

**Reference:** authserver internal/config checkDatabaseTLS file checks

### `goiabada/database`

**Severity:** error  
**Title:** Database type, pool, TLS mode and driver options are valid

DB_TYPE is sqlite, mysql, postgres or mssql; DB_PORT is a valid TCP port; pool bounds and durations are non-negative and idle <= open; DB_TLS_MODE is one of the five known modes; PostgreSQL refuses libpq PGSSL* variables.

**Reference:** authserver internal/config DatabaseConfig, checkDatabaseFlags, checkDatabaseTLS

### `goiabada/booleans`

**Severity:** error  
**Title:** Boolean environment variables parse as booleans

Boolean settings are parsed with strconv.ParseBool by both binaries; a malformed boolean makes configuration loading fail.

**Reference:** adminconsole and authserver internal/config getEnvAsBool

### `goiabada/trusted-proxies`

**Severity:** error  
**Title:** Trusted proxy entries are IPs or CIDRs

Both binaries parse the trusted proxy list at startup regardless of TRUST_PROXY_HEADERS; every non-empty entry must be an IP address or CIDR range.

**Reference:** core/httpmw/middleware_realip.go ParseTrustedProxies

### `goiabada/internal-ca`

**Severity:** error  
**Title:** Admin console internal CA file is readable and holds certificates

GOIABADA_ADMINCONSOLE_INTERNAL_CA_FILE, when set, is read at startup and must be readable and contain at least one PEM certificate.

**Reference:** adminconsole internal/config config.go readInternalRoots

## keycloak

Keycloak identity and access management server (env). Verified against `3243e138 (2026-12-16)` (https://github.com/keycloak/keycloak).

Reads `KC_*` environment variables from a dotenv file or the process environment. Rules mirror Keycloak's Quarkus config options and hostname/proxy property mappers.

### `keycloak/db`

**Severity:** error  
**Title:** Database type and JDBC URL are consistent

KC_DB must be a supported database alias, production databases need KC_DB_URL or KC_DB_URL_HOST, and a JDBC URL should use the prefix for the selected database.

**Reference:** quarkus/config-api DatabaseOptions; DatabaseTlsMode

### `keycloak/tls`

**Severity:** error  
**Title:** HTTPS certificate, key and key store settings are usable

KC_HTTPS_CERTIFICATE_FILE and KC_HTTPS_CERTIFICATE_KEY_FILE must be set together, exist and form a valid key pair; a configured key store must exist; a default 'password' key store password is warned about; HTTPS client auth must be none, request or required.

**Reference:** quarkus/config-api HttpOptions

### `keycloak/hostname`

**Severity:** error  
**Title:** Hostname settings are valid

KC_HOSTNAME and KC_HOSTNAME_ADMIN must be valid hostnames or full http(s) URLs as appropriate, dynamic backchannel hostnames need a full URL, and removed hostname v1 options are reported.

**Reference:** quarkus/config-api HostnameV2Options; HostnameV2PropertyMappers

### `keycloak/proxy`

**Severity:** error  
**Title:** Proxy settings are valid and not mutually exclusive

KC_PROXY_HEADERS must be forwarded or xforwarded, proxy protocol cannot be combined with proxy headers, trusted proxy addresses must be IPs, CIDRs or hostnames with optional ports, and the removed KC_PROXY option is reported.

**Reference:** quarkus/config-api ProxyOptions; ProxyPropertyMappers

### `keycloak/booleans`

**Severity:** error  
**Title:** Boolean options parse as booleans

Known KC_* boolean options must be true or false; invalid values prevent Keycloak from resolving its configuration.

**Reference:** quarkus/config-api OptionBuilder boolean options

### `keycloak/logging`

**Severity:** error  
**Title:** Log levels and syslog options are supported

Log levels must be one of off, fatal, error, warn, info, debug, trace, all; syslog type must be rfc3164 or rfc5424 and protocol tcp, udp or ssl-tcp.

**Reference:** quarkus/config-api LoggingOptions

### `keycloak/bootstrap-admin`

**Severity:** error  
**Title:** Bootstrap administrator credentials are usable

KC_BOOTSTRAP_ADMIN_USERNAME and KC_BOOTSTRAP_ADMIN_PASSWORD must be set together; legacy KEYCLOAK_ADMIN options are reported; weak or default passwords are warned about.

**Reference:** quarkus/config-api BootstrapAdminOptions

### `keycloak/db-tls`

**Severity:** error  
**Title:** Database TLS options are valid

KC_DB_TLS_MODE must be disabled or verify-server, and a configured DB TLS trust store file must be readable.

**Reference:** quarkus/config-api DatabaseOptions.DatabaseTlsMode

### `keycloak/ports`

**Severity:** error  
**Title:** HTTP and HTTPS ports are valid

KC_HTTP_PORT and KC_HTTPS_PORT must be integer TCP ports between 1 and 65535; KC_HTTP_RELATIVE_PATH must start with '/'.

**Reference:** quarkus/config-api HttpOptions

## oauth2-proxy

OAuth2 Proxy authentication gateway (env, TOML and alpha YAML). Verified against `b5f2ba9 (2026-12-01)` (https://github.com/oauth2-proxy/oauth2-proxy).

Env mode reads `OAUTH2_PROXY_*` variables (empty variables are treated as unset, matching Viper's default), TOML mode reads flat legacy config keys, and YAML mode reads the alpha config (`providers`, `upstreamConfig`, `server`, `metricsServer`, `injectRequestHeaders`, `injectResponseHeaders`). Alpha YAML header claim checks also consult `OAUTH2_PROXY_SESSION_COOKIE_MINIMAL` from the process environment.

### `oauth2-proxy/cookie-secret`

**Severity:** error  
**Title:** Cookie secret can build an AES cipher

OAUTH2_PROXY_COOKIE_SECRET or OAUTH2_PROXY_COOKIE_SECRET_FILE is required. The value, optionally base64url-encoded, must decode or fall back to 16, 24 or 32 bytes; a configured file must be readable.

**Reference:** pkg/validation/cookie.go validateCookieSecret; pkg/encryption/utils.go SecretBytes

### `oauth2-proxy/cookie`

**Severity:** error  
**Title:** Cookie options are valid

OAUTH2_PROXY_COOKIE_REFRESH must be less than OAUTH2_PROXY_COOKIE_EXPIRE, OAUTH2_PROXY_COOKIE_SAMESITE must be '', lax, strict or none, and the cookie name must be valid and at most 256 characters.

**Reference:** pkg/validation/cookie.go validateCookie

### `oauth2-proxy/email-validation`

**Severity:** error  
**Title:** An email or password allowlist is configured

At least one of OAUTH2_PROXY_EMAIL_DOMAINS, OAUTH2_PROXY_AUTHENTICATED_EMAILS_FILE or OAUTH2_PROXY_HTPASSWD_FILE is required.

**Reference:** pkg/validation/options.go Validate

### `oauth2-proxy/client-credentials`

**Severity:** error  
**Title:** OAuth client credentials are present

OAUTH2_PROXY_CLIENT_ID is required, and so is a client secret or readable client secret file except for login.gov and Entra ID with federated token auth.

**Reference:** pkg/validation/providers.go validateProvider/validateClientSecret

### `oauth2-proxy/provider`

**Severity:** error  
**Title:** Provider type and provider-specific settings are valid

OAUTH2_PROXY_PROVIDER must be a supported provider, OIDC signing algorithms must be supported, and Entra ID federated auth needs a readable AZURE_FEDERATED_TOKEN_FILE.

**Reference:** pkg/validation/providers.go; providers/providers.go NewProvider

### `oauth2-proxy/redirect-url`

**Severity:** error  
**Title:** Redirect URL is usable

OAUTH2_PROXY_REDIRECT_URL must parse as a URL. With no redirect URL, cookie-secure disabled and reverse-proxy disabled, redirects fall back to insecure HTTP.

**Reference:** pkg/validation/options.go Validate

### `oauth2-proxy/upstreams`

**Severity:** error  
**Title:** Upstream URLs parse and use a supported scheme

Each comma-separated OAUTH2_PROXY_UPSTREAMS entry must parse as a URL and use http, https, file, unix or the legacy static:// form.

**Reference:** pkg/validation/upstreams.go; pkg/apis/options/legacy_options.go

### `oauth2-proxy/trusted-ips`

**Severity:** error  
**Title:** Trusted IP allowlists contain IPs or CIDRs

Each OAUTH2_PROXY_TRUSTED_IPS and OAUTH2_PROXY_TRUSTED_PROXY_IPS entry must be an IP address or CIDR range. Trusted IPs with reverse proxy mode bypass authentication and log a warning.

**Reference:** pkg/validation/allowlist.go

### `oauth2-proxy/routes`

**Severity:** error  
**Title:** Route regular expressions compile

OAUTH2_PROXY_SKIP_AUTH_ROUTES, OAUTH2_PROXY_SKIP_AUTH_REGEX and OAUTH2_PROXY_API_ROUTES entries must be valid Go regular expressions.

**Reference:** pkg/validation/allowlist.go

### `oauth2-proxy/tls`

**Severity:** error  
**Title:** TLS certificate and key settings are usable

Configured app and metrics TLS files must be set as a pair and load as an X.509 key pair; TLS minimum version must be TLS1.2 or TLS1.3; cipher suite names must be known; a metrics HTTPS address needs TLS files.

**Reference:** pkg/apis/options/legacy_options.go; pkg/proxyhttp/server.go

### `oauth2-proxy/session-cookie`

**Severity:** error  
**Title:** Minimal session cookies do not request refresh

OAUTH2_PROXY_SESSION_COOKIE_MINIMAL cannot be combined with a non-zero OAUTH2_PROXY_COOKIE_REFRESH because refresh requires tokens in the session.

**Reference:** pkg/validation/sessions.go validateSessionCookieMinimal

### `oauth2-proxy/booleans`

**Severity:** error  
**Title:** Boolean options are valid

Boolean environment values must parse with Go boolean syntax; otherwise oauth2-proxy fails to load its configuration.

**Reference:** pkg/apis/options/load.go

## openbao

OpenBao server configuration (HCL, Vault-compatible). Verified against `ea93649 (2026-12-11)` (https://github.com/openbao/openbao).

Reads an OpenBao HCL server configuration file using the same rules as Vault (OpenBao keeps the Vault-compatible server config format).

### `openbao/listener`

**Severity:** error  
**Title:** Listener blocks have addresses and valid TLS settings

At least one listener block is required; listener type must be tcp or unix, address is required, TLS cert/key files must be set together and load, and tls_min_version must be tls10, tls11, tls12 or tls13.

**Reference:** internalshared/configutil/listener.go; helper/serverconfig/listener.go

### `openbao/storage`

**Severity:** error  
**Title:** Exactly one storage block is configured

Only one storage or backend block is permitted; the type label is required; file and raft storage require path.

**Reference:** helper/serverconfig/config.go ParseStorage

### `openbao/seal`

**Severity:** error  
**Title:** Seal blocks have unique non-empty names

Every seal block needs a label and seal names must be unique.

**Reference:** helper/serverconfig/config.go checkSealConfig

### `openbao/urls`

**Severity:** error  
**Title:** API and cluster addresses are valid URLs

api_addr and cluster_addr, when set, must be absolute http(s) URLs with a host.

**Reference:** helper/serverconfig/config.go; Vault server configuration

### `openbao/lease`

**Severity:** error  
**Title:** Lease TTL values are valid

default_lease_ttl and max_lease_ttl must be valid durations, and max_lease_ttl cannot be shorter than default_lease_ttl.

**Reference:** helper/serverconfig/config.go; Vault lease validation

### `openbao/ui`

**Severity:** error  
**Title:** UI, mlock and clustering booleans are valid

Boolean settings must be booleans; disable_mlock=true is reported as a security warning.

**Reference:** helper/serverconfig/config.go; internalshared/configutil/listener.go

## tetragon

Cilium Tetragon Helm values (YAML). Verified against `9e51bbab (2026-12-16)` (https://github.com/cilium/tetragon).

Reads Tetragon Helm chart values YAML (the `tetragon` section). Rules mirror chart template fail conditions and daemon option validation.

### `tetragon/export-log`

**Severity:** error  
**Title:** JSON export file settings are valid

When exportFilename is set, exportFilePerm must be a valid octal mode (otherwise Tetragon falls back with a warning) and exportRateLimit must be an integer.

**Reference:** cmd/tetragon/main.go export setup; pkg/fileutils RegularFilePerms; pkg/option/flags.go

### `tetragon/process-cache`

**Severity:** error  
**Title:** Process cache GC interval is valid

processCacheGCInterval must parse as a positive duration; Tetragon fails startup when process-cache-gc-interval is <= 0.

**Reference:** pkg/option/flags.go ReadAndSetFlags

### `tetragon/grpc-tls`

**Severity:** error  
**Title:** gRPC address and TLS settings are valid

A gRPC address must be empty, unix://path or host:port. TLS enabled requires a TCP address and either auto provisioning or an existing Secret; TLS files must be a pair.

**Reference:** install/kubernetes/tetragon/templates/tetragon_configmap.yaml; pkg/option/flags.go validateServerTLSConfig

### `tetragon/ports`

**Severity:** error  
**Title:** Configured service ports are valid

prometheus.port, healthGrpc.port, gops.port and pprof.port must be integers between 1 and 65535.

**Reference:** install/kubernetes/tetragon/templates/tetragon_configmap.yaml; pkg/option/flags.go

## trivy

Trivy scanner configuration (YAML). Verified against `70629ab (2026-12-15)` (https://github.com/aquasecurity/trivy).

Reads a Trivy YAML configuration file (`trivy.yaml`). Rules mirror flag parsing and option validation in `pkg/flag`.

### `trivy/format`

**Severity:** error  
**Title:** Report format and report mode are supported

format must be one of table, json, template, sarif, cyclonedx, spdx, spdx-json, github or cosign-vuln; report must be all or summary.

**Reference:** pkg/flag/report_flags.go; pkg/types/report.go SupportedFormats

### `trivy/severity`

**Severity:** error  
**Title:** Severity filter uses known severity names

severity entries must be UNKNOWN, LOW, MEDIUM, HIGH or CRITICAL (comma-separated or a YAML list).

**Reference:** pkg/flag/report_flags.go SeverityFlag

### `trivy/scanners`

**Severity:** error  
**Title:** Scanner names are supported

scan.scanners entries must be vuln, misconfig, secret or license (with the aliases vulnerability, misconf, misconfiguration and deprecated config accepted).

**Reference:** pkg/flag/scan_flags.go ScannersFlag

### `trivy/db`

**Severity:** error  
**Title:** Database flags are consistent

download-only and java-download-only cannot be combined; download-only cannot be combined with skip-update; same for the Java database flags; repository entries must be non-empty.

**Reference:** pkg/flag/db_flags.go ToOptions

### `trivy/server`

**Severity:** error  
**Title:** Client/server settings are valid

server.addr, when set, must be an HTTP or HTTPS URL; server.listen must be a host:port; token-header without token logs a warning.

**Reference:** pkg/flag/remote_flags.go validateServerSchema

### `trivy/scan-options`

**Severity:** error  
**Title:** Scan options are valid

scan.detection-priority must be precise or comprehensive.

**Reference:** pkg/flag/scan_flags.go DetectionPriority

## vault

HashiCorp Vault server configuration (HCL). Verified against `1dbd3f2 (2026-12-04)` (https://github.com/hashicorp/vault).

Reads a HashiCorp Vault HCL server configuration file. Rules mirror listener/storage/config parsing and validation in the upstream server config helpers.

### `vault/listener`

**Severity:** error  
**Title:** Listener blocks have addresses and valid TLS settings

At least one listener block is required; listener type must be tcp or unix, address is required, TLS cert/key files must be set together and load, and tls_min_version must be tls10, tls11, tls12 or tls13.

**Reference:** internalshared/configutil/listener.go; helper/serverconfig/listener.go

### `vault/storage`

**Severity:** error  
**Title:** Exactly one storage block is configured

Only one storage or backend block is permitted; the type label is required; file and raft storage require path.

**Reference:** helper/serverconfig/config.go ParseStorage

### `vault/seal`

**Severity:** error  
**Title:** Seal blocks have unique non-empty names

Every seal block needs a label and seal names must be unique.

**Reference:** helper/serverconfig/config.go checkSealConfig

### `vault/urls`

**Severity:** error  
**Title:** API and cluster addresses are valid URLs

api_addr and cluster_addr, when set, must be absolute http(s) URLs with a host.

**Reference:** helper/serverconfig/config.go; Vault server configuration

### `vault/lease`

**Severity:** error  
**Title:** Lease TTL values are valid

default_lease_ttl and max_lease_ttl must be valid durations, and max_lease_ttl cannot be shorter than default_lease_ttl.

**Reference:** helper/serverconfig/config.go; Vault lease validation

### `vault/ui`

**Severity:** error  
**Title:** UI, mlock and clustering booleans are valid

Boolean settings must be booleans; disable_mlock=true is reported as a security warning.

**Reference:** helper/serverconfig/config.go; internalshared/configutil/listener.go

## vaultwarden

Vaultwarden Bitwarden-compatible server. Verified against `d181d2a (2026-12-13)` (https://github.com/dani-garcia/vaultwarden).

Reads Vaultwarden environment variables from a dotenv file or the process environment. `KEY_FILE` secret variants are expanded and conflicts/unreadable files are reported; `KEY` and `KEY_FILE` together panic the product. Unparseable typed values are warnings because Vaultwarden ignores them and falls back to defaults.

### `vaultwarden/domain`

**Severity:** error  
**Title:** DOMAIN is an http(s) URL

Vaultwarden rejects a DOMAIN that does not start with http:// or https://; it trims trailing slashes automatically. An unset DOMAIN falls back to http://localhost, which is rarely intended for a deployment.

**Reference:** src/config.rs validate_config DOMAIN

### `vaultwarden/admin-token`

**Severity:** error  
**Title:** ADMIN_TOKEN has a valid shape

An ADMIN_TOKEN starting with $argon2 must parse as an Argon2 PHC password hash. Plaintext tokens are accepted but the product warns they are insecure, and an empty token disables the admin page.

**Reference:** src/config.rs validate_config ADMIN_TOKEN

### `vaultwarden/database-url`

**Severity:** error  
**Title:** DATABASE_URL uses a recognized scheme

The product accepts mysql:, mariadb:, postgresql:, postgres: and sqlite: URLs, or a legacy bare path to an existing SQLite file. An unknown URL scheme makes startup fail.

**Reference:** src/config.rs validate_config; src/db/mod.rs DbConnType::from_url

### `vaultwarden/database-pool`

**Severity:** error  
**Title:** Database pool settings are in range

DATABASE_MIN_CONNS and DATABASE_MAX_CONNS must be between 1 and 256 with min <= max; DATABASE_TIMEOUT and DATABASE_IDLE_TIMEOUT must be at least 1 second.

**Reference:** src/config.rs validate_config pool and timeout bounds

### `vaultwarden/password-iterations`

**Severity:** error  
**Title:** PASSWORD_ITERATIONS is at least 100000

Vaultwarden refuses to start when PASSWORD_ITERATIONS is below 100000.

**Reference:** src/config.rs check_iterations

### `vaultwarden/fill-assist-rules-url`

**Severity:** error  
**Title:** FILL_ASSIST_RULES_URL is a clean HTTPS URL

The product requires an HTTPS URL with a host, no credentials, query, fragment or surrounding whitespace.

**Reference:** src/config.rs validate_config FILL_ASSIST_RULES_URL

### `vaultwarden/allowed-connect-src`

**Severity:** error  
**Title:** ALLOWED_CONNECT_SRC entries are HTTPS URLs

Every whitespace-separated entry must start with https:// and parse as a URL.

**Reference:** src/config.rs validate_config ALLOWED_CONNECT_SRC

### `vaultwarden/signups-domains-whitelist`

**Severity:** error  
**Title:** SIGNUPS_DOMAINS_WHITELIST has no empty tokens

A non-empty comma-separated domain whitelist cannot contain empty entries such as a trailing comma.

**Reference:** src/config.rs validate_config SIGNUPS_DOMAINS_WHITELIST

### `vaultwarden/passkey-login-extra-origins`

**Severity:** error  
**Title:** PASSKEY_LOGIN_EXTRA_ORIGINS entries are origins

Each comma-separated extra origin must parse as a URL with no query or fragment and no path beyond '/'.

**Reference:** src/config.rs validate_config PASSKEY_LOGIN_EXTRA_ORIGINS

### `vaultwarden/org-creation-users`

**Severity:** error  
**Title:** ORG_CREATION_USERS contains e-mail addresses

The value must be empty, all, none, or a comma-separated list where every entry contains '@'.

**Reference:** src/config.rs validate_config ORG_CREATION_USERS

### `vaultwarden/push-notifications`

**Severity:** error  
**Title:** Push notifications are completely configured

When PUSH_ENABLED is true, installation id and key must be set, and both PUSH_RELAY_URI and PUSH_IDENTITY_URI must be valid https:// URLs.

**Reference:** src/config.rs validate_config push notification checks

### `vaultwarden/sso`

**Severity:** error  
**Title:** SSO has credentials and a usable authority

When SSO_ENABLED is true, SSO_CLIENT_ID, SSO_CLIENT_SECRET and SSO_AUTHORITY must be set, and the authority must be an absolute http(s) URL with a host and no query or fragment.

**Reference:** src/config.rs validate_config SSO checks

### `vaultwarden/mfa-providers`

**Severity:** error  
**Title:** Duo and Yubico settings are complete

All three Duo values are needed when any is set; Yubico needs both client id and secret key, and YUBICO_SERVER must start with https://.

**Reference:** src/config.rs validate_config Duo and Yubico checks

### `vaultwarden/smtp`

**Severity:** error  
**Title:** SMTP and email 2FA settings are consistent

SMTP_SECURITY must be off, starttls or force_tls. Without USE_SENDMAIL, SMTP_HOST and SMTP_FROM are set together and SMTP_USERNAME/SMTP_PASSWORD as a pair. SMTP_FROM must be a valid address when mail is configured, EMAIL_TOKEN_SIZE must be at least 6, and email 2FA flags need a mail transport.

**Reference:** src/config.rs validate_config SMTP and email 2FA checks

### `vaultwarden/icon-service`

**Severity:** error  
**Title:** Icon service and redirect code are supported

ICON_SERVICE must be internal, bitwarden, duckduckgo, google, or a custom http URL containing exactly one {}; ICON_REDIRECT_CODE must be 301, 302, 307 or 308.

**Reference:** src/config.rs validate_config icon service and redirect code

### `vaultwarden/rate-limits`

**Severity:** error  
**Title:** Rate limits and timeouts are in range

Rate-limit seconds/bursts and INVITATION_EXPIRATION_HOURS must be at least 1; TWO_FACTOR_REMEMBER_DAYS must be between 1 and 90.

**Reference:** src/config.rs validate_config rate limits and timeouts

### `vaultwarden/trusted-proxies`

**Severity:** error  
**Title:** Trusted proxy entries are IPs or CIDRs

Unless IP_HEADER_TRUSTED_PROXIES is all or local, each entry must be an IP address or CIDR range. 'all' is accepted by the product but lets any client set the trusted IP header.

**Reference:** src/config.rs validate_config

### `vaultwarden/env-file`

**Severity:** error  
**Title:** Secret file variables are usable and unambiguous

Vaultwarden reads KEY_FILE when KEY is unset and trims the file content; setting both KEY and KEY_FILE panics, and an unreadable KEY_FILE panics at startup.

**Reference:** src/util.rs get_env_str_value

### `vaultwarden/sendmail`

**Severity:** error  
**Title:** Sendmail command is executable

When USE_SENDMAIL is true, SENDMAIL_COMMAND (or sendmail in PATH) must be found, be a file rather than a directory, and be executable on Unix.

**Reference:** src/config.rs validate_config sendmail check

### `vaultwarden/feature-flags`

**Severity:** warning  
**Title:** Experimental client feature flags are known

EXPERIMENTAL_CLIENT_FEATURE_FLAGS entries must be in the product's SUPPORTED_FEATURE_FLAGS list; unknown flags are reported as a warning at startup.

**Reference:** src/config.rs SUPPORTED_FEATURE_FLAGS

## zitadel

ZITADEL identity platform configuration (env / dotenv). Verified against `a46a6e07 (2026-12-16)` (https://github.com/zitadel/zitadel).

Reads `ZITADEL_*` environment variables from a dotenv file or the process environment. Rules mirror ZITADEL's defaults and startup validation for external access, TLS, PostgreSQL, telemetry exporters and Redis cache.

### `zitadel/external-access`

**Severity:** error  
**Title:** External domain, ports and scheme are valid

ZITADEL_PORT and ZITADEL_EXTERNALPORT must be valid TCP ports; ZITADEL_EXTERNALDOMAIN must be a bare hostname or IP (no scheme or path); invalid booleans fail config loading and plain HTTP is warned about.

**Reference:** cmd/defaults.yaml Port, ExternalPort, ExternalDomain, ExternalSecure; cmd/start/start.go listen and BuildHTTP

### `zitadel/tls`

**Severity:** error  
**Title:** TLS certificate and key settings are usable

When ZITADEL_TLS_ENABLED is true, a certificate and private key must be supplied via path or content; a path must exist and a path pair must load; supplying only one half of the pair is an error.

**Reference:** cmd/defaults.yaml TLS; cmd/tls; cmd/start/start.go config.TLS.Config()

### `zitadel/database`

**Severity:** error  
**Title:** PostgreSQL connection settings are valid

ZITADEL_DATABASE_POSTGRES_DSN must be a postgres(ql) URL with a host; otherwise host, port, database, user and password are needed, pool sizes must be positive and MaxIdleConns cannot exceed MaxOpenConns.

**Reference:** cmd/defaults.yaml Database.postgres; internal/database Connect

### `zitadel/database-tls`

**Severity:** error  
**Title:** PostgreSQL TLS options are consistent

The PostgreSQL SSL mode must be one of disable, allow, prefer, require, verify-ca or verify-full; verify modes require a root certificate; client cert and key must be set together.

**Reference:** cmd/defaults.yaml Database.postgres.User.SSL; pgx/libpq sslmode

### `zitadel/instrumentation`

**Severity:** error  
**Title:** Telemetry exporters and log settings are supported

Trace, metric and log exporter types must be documented values; grpc/http exporters need an endpoint; google exporters need a project id; log format and level must be supported.

**Reference:** cmd/defaults.yaml Instrumentation; internal/telemetry initialization

### `zitadel/caches`

**Severity:** error  
**Title:** Redis cache connection settings are usable

When the Redis cache connector is enabled, either a redis:// or rediss:// URL with a host or an Addr must be configured.

**Reference:** cmd/defaults.yaml Caches.Connectors.Redis; internal/cache redis connector
