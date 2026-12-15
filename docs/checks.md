# Check catalog

`preflight` ships three adapters. Each rule mirrors a check the product
applies at startup or on write, so a configuration that passes a plain schema
validator can still be rejected by the product's own rules.

| Adapter | Configuration interface | Rules |
| --- | --- | --- |
| `goiabada` | `GOIABADA_*` env variables in a dotenv file or process environment | 10 |
| `vaultwarden` | Vaultwarden env variables in a dotenv file or process environment | 17 |
| `oauth2-proxy` | `OAUTH2_PROXY_*` env variables in a dotenv file or process environment | 12 |

Source configuration can be a dotenv file (`.env`, `goiabada.env`, or
`.env.local` in `-path`, or an explicit `-env-file`) or the process environment
with `-from-env`. Relative certificate and secret-file paths are resolved from
the directory containing the env file.

## goiabada

### Summary

| Rule ID | Default severity | Checks |
| --- | --- | --- |
| `goiabada/admin-console-secret` | error | `GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET` |
| `goiabada/weak-client-secret` | warning | placeholders / low variety in the client secret |
| `goiabada/admin-password` | error | `GOIABADA_ADMIN_PASSWORD` |
| `goiabada/session-keys` | error | auth server and admin console session key pairs |
| `goiabada/aes-key` | error | `GOIABADA_AES_ENCRYPTION_KEY` (and previous key) |
| `goiabada/tls-pair` | error | `GOIABADA_AUTHSERVER_CERTFILE` / `KEYFILE` |
| `goiabada/base-url` | error | configured base URLs |
| `goiabada/issuer-length` | warning | auth server base URL as the seeded issuer |
| `goiabada/admin-email` | error | `GOIABADA_ADMIN_EMAIL` |
| `goiabada/db-tls` | warning | database TLS files |

### Rules

#### `goiabada/admin-console-secret`

The admin console OAuth client secret must be 60 to 255 characters, all ASCII
letters, digits, `-`, `_`, or `.`, and must not be empty. The auth server's
Admin API and recovery action enforce this rule, so a value outside it fails
at runtime.

**Fix:** reissue a 60-character secret and rotate it with
`goiabada-authserver rotate-admin-console-secret`.

#### `goiabada/weak-client-secret`

A value can pass the 60-character format rule and still be guessable: one
repeated character, fewer than eight distinct characters, or a placeholder
word such as `changeme`, `password`, `secret`, `placeholder`, or `example`.
The format rule still runs first; a short value reports only
`goiabada/admin-console-secret`.

**Fix:** generate a random secret, for example `openssl rand -base64 48`, and
truncate or map it to the allowed character set.

#### `goiabada/admin-password`

The first-start administrator password is rejected when it is `changeme`,
shorter than 15 characters, or longer than bcrypt's 72-byte limit. A missing
or empty value is a warning: it is not needed after the first administrator
exists.

**Fix:** choose a unique password of at least 15 characters and at most 72
bytes, then remove the variable once the administrator is seeded.

#### `goiabada/session-keys`

Both services need current keys:

- auth server session authentication key: 64 bytes, hex-encoded (128 hex
  characters)
- auth server session encryption key: 32 bytes, hex-encoded (64 hex
  characters)
- admin console session authentication key: 64 bytes, hex-encoded
- admin console session encryption key: 32 bytes, hex-encoded

For each service, the two `*_PREVIOUS` keys are optional, but they must be set
together or both omitted, and each must have the same format as its current
counterpart. Missing, wrong-length, or non-hex keys are errors.

**Fix:** generate each key with `openssl rand -hex 64` or
`openssl rand -hex 32` as appropriate.

#### `goiabada/aes-key`

`GOIABADA_AES_ENCRYPTION_KEY` is required and must be a 32-byte hex value (64
hex characters). If `GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS` is set, it must have
the same format.

**Fix:** `openssl rand -hex 32`.

#### `goiabada/tls-pair`

When TLS is configured on the auth server, `GOIABADA_AUTHSERVER_CERTFILE` and
`GOIABADA_AUTHSERVER_KEYFILE` must both be set, both files must exist, and they
must load together as a valid X.509 certificate/key pair. Setting only one of
them is an error; leaving both unset is valid.

**Fix:** point both variables at a matching certificate and key, or remove both
if TLS terminates elsewhere.

#### `goiabada/base-url`

Checks `GOIABADA_AUTHSERVER_BASEURL`, `GOIABADA_ADMINCONSOLE_BASEURL`, and
`GOIABADA_AUTHSERVER_INTERNALBASEURL` when set. Each must be an absolute `http`
or `https` URL with a host and no user info, query string, or fragment. A
trailing slash is reported as a warning.

**Fix:** use the canonical base URL without trailing slash or credentials.

#### `goiabada/issuer-length`

The first start seeds the auth server base URL as the OIDC issuer, which allows
at most 60 UTF-16 code units. Longer values are reported as a warning before
the first start.

**Fix:** shorten the auth server base URL before seeding.

#### `goiabada/admin-email`

`GOIABADA_ADMIN_EMAIL`, when set, must be one bare email address. Display-name
forms such as `Admin <admin@example.com>` and malformed values are errors.
Missing or empty is not reported.

**Fix:** set a single bare address such as `admin@example.com`.

#### `goiabada/db-tls`

Checks the optional database TLS variables:

- `GOIABADA_DB_TLS_CA_FILE`
- `GOIABADA_DB_TLS_CLIENT_CERT_FILE`
- `GOIABADA_DB_TLS_CLIENT_KEY_FILE`

Setting a client certificate without its key (or the reverse) is a warning, and
any configured file that does not exist is a warning.

**Fix:** set both client variables or neither, and point every configured
variable at an existing file.

## vaultwarden

Vaultwarden reads configuration from environment variables and an `ENV_FILE`
dotenv file (`.env` by default). Rules mirror `validate_config` in
`src/config.rs` of the upstream Vaultwarden source.

### Summary

| Rule ID | Default severity | Checks |
| --- | --- | --- |
| `vaultwarden/domain` | error | `DOMAIN` is an http(s) URL (missing is a warning) |
| `vaultwarden/admin-token` | error | `ADMIN_TOKEN` shape (plaintext/empty are warnings) |
| `vaultwarden/database-url` | error | `DATABASE_URL` scheme |
| `vaultwarden/database-pool` | error | database pool bounds and timeouts |
| `vaultwarden/password-iterations` | error | `PASSWORD_ITERATIONS` >= 100000 |
| `vaultwarden/fill-assist-rules-url` | error | `FILL_ASSIST_RULES_URL` HTTPS URL |
| `vaultwarden/allowed-connect-src` | error | `ALLOWED_CONNECT_SRC` HTTPS entries |
| `vaultwarden/signups-domains-whitelist` | error | no empty whitelist tokens |
| `vaultwarden/passkey-login-extra-origins` | error | `PASSKEY_LOGIN_EXTRA_ORIGINS` entries |
| `vaultwarden/org-creation-users` | error | `ORG_CREATION_USERS` entries |
| `vaultwarden/push-notifications` | error | `PUSH_*` credentials and URLs |
| `vaultwarden/sso` | error | `SSO_ENABLED` credentials and authority |
| `vaultwarden/mfa-providers` | error | Duo and Yubico pairs |
| `vaultwarden/smtp` | error | SMTP and email 2FA consistency |
| `vaultwarden/icon-service` | error | icon service and redirect code |
| `vaultwarden/rate-limits` | error | rate limits and timeout bounds |
| `vaultwarden/trusted-proxies` | error | proxy IP/CIDR entries (`all` is a warning) |

### Rules

- **`vaultwarden/domain`** — `DOMAIN` must start with `http://` or `https://`
  (case-insensitive); trailing slashes are trimmed by the product. Missing
  `DOMAIN` falls back to `http://localhost`, reported as a warning.
- **`vaultwarden/admin-token`** — when admin auth is not disabled, a token
  starting with `$argon2` must be a valid Argon2 PHC string (algorithm, `m`,
  `t`, `p` parameters, salt and hash). A plaintext token is a warning; an
  empty token disables the admin page and is a warning.
- **`vaultwarden/database-url`** — explicit URLs must use `mysql:`, `mariadb:`,
  `postgresql:`, `postgres:` or `sqlite:`; empty values and unknown `://`
  schemes are errors. A bare legacy path is accepted only by the product when
  the SQLite file exists at runtime, so its existence is not checked here.
- **`vaultwarden/database-pool`** — `DATABASE_MIN_CONNS` and
  `DATABASE_MAX_CONNS` must be 1–256 with min <= max; `DATABASE_TIMEOUT` and
  `DATABASE_IDLE_TIMEOUT` must be at least 1 second.
- **`vaultwarden/password-iterations`** — `PASSWORD_ITERATIONS` must be at
  least 100000.
- **`vaultwarden/fill-assist-rules-url`** — must be an HTTPS URL with a host,
  no credentials, no query, no fragment, and no surrounding whitespace.
- **`vaultwarden/allowed-connect-src`** — every whitespace-separated entry must
  start with `https://` and parse as a URL.
- **`vaultwarden/signups-domains-whitelist`** — a non-empty comma-separated
  whitelist cannot contain empty tokens.
- **`vaultwarden/passkey-login-extra-origins`** — each comma-separated entry
  must parse as an origin without query/fragment or a path beyond `/`.
- **`vaultwarden/org-creation-users`** — empty, `all`, `none`, or a
  comma-separated list where every entry contains `@`.
- **`vaultwarden/push-notifications`** — with `PUSH_ENABLED=true`,
  `PUSH_INSTALLATION_ID` and `PUSH_INSTALLATION_KEY` must be non-empty, and
  `PUSH_RELAY_URI` / `PUSH_IDENTITY_URI` must be valid `https://` URLs.
- **`vaultwarden/sso`** — with `SSO_ENABLED=true`, `SSO_CLIENT_ID`,
  `SSO_CLIENT_SECRET` and `SSO_AUTHORITY` are required, and the authority must
  be an absolute http(s) URL with a host and no query or fragment.
- **`vaultwarden/mfa-providers`** — Duo values (`DUO_HOST`, `DUO_IKEY`,
  `DUO_SKEY`) must be all set or all absent; Yubico needs both
  `YUBICO_CLIENT_ID` and `YUBICO_SECRET_KEY`; `YUBICO_SERVER` must start with
  `https://`.
- **`vaultwarden/smtp`** — `SMTP_SECURITY` must be `off`, `starttls` or
  `force_tls`; without `USE_SENDMAIL`, `SMTP_HOST`/`SMTP_FROM` and
  `SMTP_USERNAME`/`SMTP_PASSWORD` are configured in pairs. `SMTP_FROM` must be
  a valid address when mail is configured; `EMAIL_TOKEN_SIZE` must be at least
  6 when email 2FA is enabled; email 2FA enforce/fallback flags need a mail
  transport.
- **`vaultwarden/icon-service`** — `ICON_SERVICE` is `internal`, `bitwarden`,
  `duckduckgo`, `google`, or a custom `http*` URL with exactly one `{}`;
  `ICON_REDIRECT_CODE` is one of 301, 302, 307, 308.
- **`vaultwarden/rate-limits`** — rate-limit seconds/bursts and
  `INVITATION_EXPIRATION_HOURS` must be at least 1;
  `TWO_FACTOR_REMEMBER_DAYS` must be 1–90.
- **`vaultwarden/trusted-proxies`** — unless `IP_HEADER_TRUSTED_PROXIES` is
  `all` or `local`, each entry must be an IP or CIDR. `all` is accepted by the
  product but reported as a warning because any client can set the trusted IP
  header.

Vaultwarden ignores an unparseable boolean or integer environment variable and
falls back to its default; those cases are warnings. Invalid values that reach
the product's range checks are errors.

Not checked by this adapter: `CLIENT_KDF_ITER` (ignored by release builds
without `unsafe_test_mode`), sendmail binary existence, legacy bare SQLite path
existence, and the product's `*_FILE` secret-file variants.

## oauth2-proxy

oauth2-proxy maps configuration keys to `OAUTH2_PROXY_*` environment variables
(legacy single-provider keys, plural names for list options). Rules mirror
`pkg/validation` and the legacy option conversion in upstream oauth2-proxy.
As with Viper's default settings, an empty environment variable is treated as
unset.

### Summary

| Rule ID | Default severity | Checks |
| --- | --- | --- |
| `oauth2-proxy/cookie-secret` | error | cookie secret present and AES key length |
| `oauth2-proxy/cookie` | error | cookie refresh/expire, SameSite, cookie name |
| `oauth2-proxy/email-validation` | error | email domain or allowlist file configured |
| `oauth2-proxy/client-credentials` | error | client id and client secret/file |
| `oauth2-proxy/provider` | error | provider type, signing algorithms, provider settings |
| `oauth2-proxy/redirect-url` | error | redirect URL parsing (insecure fallback is a warning) |
| `oauth2-proxy/upstreams` | error | upstream URL parsing and scheme |
| `oauth2-proxy/trusted-ips` | error | trusted IP/CIDR syntax (bypass warning) |
| `oauth2-proxy/routes` | error | route regular expressions compile |
| `oauth2-proxy/tls` | error | TLS pairs, min version, cipher names, metrics TLS |
| `oauth2-proxy/session-cookie` | error | minimal cookie vs cookie refresh |
| `oauth2-proxy/booleans` | error | boolean environment values parse |

### Rules

- **`oauth2-proxy/cookie-secret`** — requires `OAUTH2_PROXY_COOKIE_SECRET` or
  `OAUTH2_PROXY_COOKIE_SECRET_FILE`. The value, optionally base64url-encoded,
  must resolve to 16, 24 or 32 bytes; a configured file must be readable and
  have the same byte length.
- **`oauth2-proxy/cookie`** — `OAUTH2_PROXY_COOKIE_REFRESH` must be less than
  `OAUTH2_PROXY_COOKIE_EXPIRE` (when expire is non-zero), durations must parse,
  `OAUTH2_PROXY_COOKIE_SAMESITE` must be empty, `none`, `lax` or `strict`, and
  `OAUTH2_PROXY_COOKIE_NAME` must be a valid HTTP cookie name no longer than
  256 characters.
- **`oauth2-proxy/email-validation`** — at least one of
  `OAUTH2_PROXY_EMAIL_DOMAINS`, `OAUTH2_PROXY_AUTHENTICATED_EMAILS_FILE` or
  `OAUTH2_PROXY_HTPASSWD_FILE` is required.
- **`oauth2-proxy/client-credentials`** — `OAUTH2_PROXY_CLIENT_ID` is required;
  a client secret or readable `OAUTH2_PROXY_CLIENT_SECRET_FILE` is required
  except for `login.gov` and `entra-id` with
  `OAUTH2_PROXY_ENTRA_ID_FEDERATED_TOKEN_AUTH=true`.
- **`oauth2-proxy/provider`** — `OAUTH2_PROXY_PROVIDER` must be one of the
  supported provider types (default `google`), OIDC signing algorithm entries
  must be supported, Entra ID federated auth needs a readable
  `AZURE_FEDERATED_TOKEN_FILE`, and Google service-account settings are checked
  when configured.
- **`oauth2-proxy/redirect-url`** — `OAUTH2_PROXY_REDIRECT_URL` must parse; when
  it is unset with cookie-secure and reverse-proxy disabled, redirects fall
  back to insecure HTTP (warning).
- **`oauth2-proxy/upstreams`** — each comma-separated
  `OAUTH2_PROXY_UPSTREAMS` entry must parse and use `http`, `https`, `file`,
  `unix`, or the legacy `static://` form.
- **`oauth2-proxy/trusted-ips`** — entries in `OAUTH2_PROXY_TRUSTED_IPS` and
  `OAUTH2_PROXY_TRUSTED_PROXY_IPS` must be IP addresses or CIDR ranges.
  Trusted IPs combined with `OAUTH2_PROXY_REVERSE_PROXY=true` produce a warning
  about authentication bypass.
- **`oauth2-proxy/routes`** — entries in `OAUTH2_PROXY_SKIP_AUTH_ROUTES`,
  `OAUTH2_PROXY_SKIP_AUTH_REGEX` and `OAUTH2_PROXY_API_ROUTES` must compile as
  Go regular expressions.
- **`oauth2-proxy/tls`** — `OAUTH2_PROXY_TLS_CERT_FILE` /
  `OAUTH2_PROXY_TLS_KEY_FILE` and the metrics pair must be set together and
  load as an X.509 pair; `OAUTH2_PROXY_TLS_MIN_VERSION` must be `TLS1.2` or
  `TLS1.3`; cipher suite names must be known to Go's `crypto/tls`; a non-empty
  metrics secure address requires metrics TLS files.
- **`oauth2-proxy/session-cookie`** — `OAUTH2_PROXY_SESSION_COOKIE_MINIMAL=true`
  cannot be combined with a non-zero `OAUTH2_PROXY_COOKIE_REFRESH`.
- **`oauth2-proxy/booleans`** — boolean options (`COOKIE_SECURE`,
  `REVERSE_PROXY`, `SESSION_COOKIE_MINIMAL`, `RELATIVE_REDIRECT_URL`,
  `ENTRA_ID_FEDERATED_TOKEN_AUTH`) must parse as Go booleans.

Not checked by this adapter: TOML config files and alpha YAML configuration
(including injected-header claim checks), network OIDC discovery, and Redis
connectivity checks.

## Severity policy

- **error** — the product refuses to start or rejects the value at runtime.
- **warning** — the configuration works today but is likely to fail later, is
  weak, is ignored by the product in favor of a default, or is inconsistent.
- **note** — reserved for informational findings; no rule currently emits one
  by default.
