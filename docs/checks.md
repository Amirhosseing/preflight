# Check catalog

The MVP adapter is `goiabada`. Each rule mirrors a check the product applies at
startup or on write, so a configuration that passes can still be rejected by a
plain schema validator but should be accepted by the product's own rules.

Source configuration can be a dotenv file (`.env`, `goiabada.env`, or
`.env.local` in `-path`, or an explicit `-env-file`) or the process environment
with `-from-env`. Relative certificate paths are resolved from the directory
containing the env file.

## Summary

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

## Rules

### `goiabada/admin-console-secret`

The admin console OAuth client secret must be 60 to 255 characters, all ASCII
letters, digits, `-`, `_`, or `.`, and must not be empty. The auth server's
Admin API and recovery action enforce this rule, so a value outside it fails
at runtime.

**Fix:** reissue a 60-character secret and rotate it with
`goiabada-authserver rotate-admin-console-secret`.

### `goiabada/weak-client-secret`

A value can pass the 60-character format rule and still be guessable: one
repeated character, fewer than eight distinct characters, or a placeholder
word such as `changeme`, `password`, `secret`, `placeholder`, or `example`.
The format rule still runs first; a short value reports only
`goiabada/admin-console-secret`.

**Fix:** generate a random secret, for example `openssl rand -base64 48`, and
truncate or map it to the allowed character set.

### `goiabada/admin-password`

The first-start administrator password is rejected when it is `changeme`,
shorter than 15 characters, or longer than bcrypt's 72-byte limit. A missing
or empty value is a warning: it is not needed after the first administrator
exists.

**Fix:** choose a unique password of at least 15 characters and at most 72
bytes, then remove the variable once the administrator is seeded.

### `goiabada/session-keys`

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

### `goiabada/aes-key`

`GOIABADA_AES_ENCRYPTION_KEY` is required and must be a 32-byte hex value (64
hex characters). If `GOIABADA_AES_ENCRYPTION_KEY_PREVIOUS` is set, it must have
the same format.

**Fix:** `openssl rand -hex 32`.

### `goiabada/tls-pair`

When TLS is configured on the auth server, `GOIABADA_AUTHSERVER_CERTFILE` and
`GOIABADA_AUTHSERVER_KEYFILE` must both be set, both files must exist, and they
must load together as a valid X.509 certificate/key pair. Setting only one of
them is an error; leaving both unset is valid.

**Fix:** point both variables at a matching certificate and key, or remove both
if TLS terminates elsewhere.

### `goiabada/base-url`

Checks `GOIABADA_AUTHSERVER_BASEURL`, `GOIABADA_ADMINCONSOLE_BASEURL`, and
`GOIABADA_AUTHSERVER_INTERNALBASEURL` when set. Each must be an absolute `http`
or `https` URL with a host and no user info, query string, or fragment. A
trailing slash is reported as a warning.

**Fix:** use the canonical base URL without trailing slash or credentials.

### `goiabada/issuer-length`

The first start seeds the auth server base URL as the OIDC issuer, which allows
at most 60 UTF-16 code units. Longer values are reported as a warning before
the first start.

**Fix:** shorten the auth server base URL before seeding.

### `goiabada/admin-email`

`GOIABADA_ADMIN_EMAIL`, when set, must be one bare email address. Display-name
forms such as `Admin <admin@example.com>` and malformed values are errors.
Missing or empty is not reported.

**Fix:** set a single bare address such as `admin@example.com`.

### `goiabada/db-tls`

Checks the optional database TLS variables:

- `GOIABADA_DB_TLS_CA_FILE`
- `GOIABADA_DB_TLS_CLIENT_CERT_FILE`
- `GOIABADA_DB_TLS_CLIENT_KEY_FILE`

Setting a client certificate without its key (or the reverse) is a warning, and
any configured file that does not exist is a warning.

**Fix:** set both client variables or neither, and point every configured
variable at an existing file.

## Severity policy

- **error** — the product refuses to start or rejects the value at runtime.
- **warning** — the configuration works today but is likely to fail later, is
  weak, or is inconsistent.
- **note** — reserved for informational findings; no rule currently emits one
  by default.
