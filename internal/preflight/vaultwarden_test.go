package preflight

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func baseVaultwardenEnv() Env {
	return Env{
		File:   "test.env",
		Dir:    ".",
		Values: map[string]string{vwDomain: "https://vault.example.com"},
		Lines:  map[string]int{},
	}
}

func vwFindings(t *testing.T, env Env, ruleID string) []Finding {
	t.Helper()
	var out []Finding
	for _, f := range CheckVaultwarden(env) {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestVaultwardenValidEnvHasNoFindings(t *testing.T) {
	t.Parallel()
	if got := CheckVaultwarden(baseVaultwardenEnv()); len(got) != 0 {
		t.Fatalf("valid env produced findings: %+v", got)
	}
}

func TestVaultwardenDomain(t *testing.T) {
	t.Parallel()
	t.Run("missing warns", func(t *testing.T) {
		env := baseVaultwardenEnv()
		delete(env.Values, vwDomain)
		got := vwFindings(t, env, "vaultwarden/domain")
		if len(got) != 1 || got[0].Severity != SeverityWarning {
			t.Fatalf("findings=%+v, want one warning", got)
		}
	})
	t.Run("missing protocol errors", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwDomain] = "vault.example.com"
		got := vwFindings(t, env, "vaultwarden/domain")
		if len(got) != 1 || got[0].Severity != SeverityError {
			t.Fatalf("findings=%+v, want one error", got)
		}
	})
	t.Run("uppercase scheme and trailing slash accepted", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwDomain] = "HTTPS://vault.example.com/"
		if got := vwFindings(t, env, "vaultwarden/domain"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
}

func TestVaultwardenAdminToken(t *testing.T) {
	t.Parallel()
	const validHash = "$argon2id$v=19$m=65540,t=3,p=4$MmeKRnGK5RW5mJS7h3TOL89GrpLPXJPAtTK8FTqj9HM$DqsstvoSAETl9YhnsXbf43WeaUwJC6JhViIvuPoig78"
	t.Run("valid argon2 phc", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwAdminToken] = validHash
		if got := vwFindings(t, env, "vaultwarden/admin-token"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("argon2 without version accepted", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwAdminToken] = "$argon2id$m=65540,t=3,p=4$c2FsdA$aGFzaA"
		if got := vwFindings(t, env, "vaultwarden/admin-token"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("malformed argon2 phc", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwAdminToken] = "$argon2id$v=19$bad"
		got := vwFindings(t, env, "vaultwarden/admin-token")
		if len(got) != 1 || got[0].Severity != SeverityError {
			t.Fatalf("findings=%+v, want one error", got)
		}
	})
	t.Run("missing m t p params", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwAdminToken] = "$argon2id$v=19$t=3,p=4$c2FsdA$aGFzaA"
		if got := vwFindings(t, env, "vaultwarden/admin-token"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("plaintext warns", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwAdminToken] = "plain-text-admin-token"
		got := vwFindings(t, env, "vaultwarden/admin-token")
		if len(got) != 1 || got[0].Severity != SeverityWarning {
			t.Fatalf("findings=%+v, want one warning", got)
		}
	})
	t.Run("empty warns", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwAdminToken] = ""
		got := vwFindings(t, env, "vaultwarden/admin-token")
		if len(got) != 1 || got[0].Severity != SeverityWarning {
			t.Fatalf("findings=%+v, want one warning", got)
		}
	})
	t.Run("disabled token skips format checks", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwDisableAdminToken] = "yes"
		env.Values[vwAdminToken] = "$argon2broken"
		if got := vwFindings(t, env, "vaultwarden/admin-token"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("invalid disable boolean warns", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwDisableAdminToken] = "maybe"
		got := vwFindings(t, env, "vaultwarden/admin-token")
		if len(got) != 1 || got[0].Severity != SeverityWarning {
			t.Fatalf("findings=%+v, want one warning", got)
		}
	})
}

func TestVaultwardenDatabaseURL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "legacy.sqlite3"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"sqlite", "sqlite://data/db.sqlite3", false},
		{"postgres", "postgresql://user:pass@db/vaultwarden", false},
		{"postgres legacy prefix", "postgres:db", false},
		{"mysql", "mysql://user:pass@db/vaultwarden", false},
		{"mariadb", "mariadb://db/vaultwarden", false},
		{"bare legacy path that exists", "legacy.sqlite3", false},
		{"bare legacy path missing", "missing.sqlite3", true},
		{"sqlite missing directory", "sqlite://missing/db.sqlite3", true},
		{"unknown scheme", "postgress://db/vaultwarden", true},
		{"empty", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env := baseVaultwardenEnv()
			env.Dir = dir
			env.Values[vwDatabaseURL] = tc.value
			got := vwFindings(t, env, "vaultwarden/database-url")
			if (len(got) > 0) != tc.want {
				t.Fatalf("findings=%+v, want=%v", got, tc.want)
			}
		})
	}
}

func TestVaultwardenDatabasePool(t *testing.T) {
	t.Parallel()
	t.Run("valid values", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwDatabaseMinConns] = "1"
		env.Values[vwDatabaseMaxConns] = "256"
		env.Values[vwDatabaseTimeout] = "1"
		env.Values[vwDatabaseIdleTimeout] = "1"
		if got := vwFindings(t, env, "vaultwarden/database-pool"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("min greater than max", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwDatabaseMinConns] = "20"
		if got := vwFindings(t, env, "vaultwarden/database-pool"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("out of range", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwDatabaseMaxConns] = "257"
		env.Values[vwDatabaseMinConns] = "0"
		env.Values[vwDatabaseTimeout] = "0"
		env.Values[vwDatabaseIdleTimeout] = "0"
		if got := vwFindings(t, env, "vaultwarden/database-pool"); len(got) != 4 {
			t.Fatalf("findings=%+v, want four", got)
		}
	})
	t.Run("unparseable warns and uses default", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwDatabaseMaxConns] = "ten"
		got := vwFindings(t, env, "vaultwarden/database-pool")
		if len(got) != 1 || got[0].Severity != SeverityWarning {
			t.Fatalf("findings=%+v, want one warning", got)
		}
	})
}

func TestVaultwardenPasswordIterations(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		value string
		sev   Severity
	}{
		{"at minimum", "100000", ""},
		{"below minimum", "99999", SeverityError},
		{"negative", "-1", SeverityError},
		{"invalid integer", "lots", SeverityWarning},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env := baseVaultwardenEnv()
			env.Values[vwPasswordIterations] = tc.value
			got := vwFindings(t, env, "vaultwarden/password-iterations")
			if tc.sev == "" {
				if len(got) != 0 {
					t.Fatalf("unexpected findings: %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Severity != tc.sev {
				t.Fatalf("findings=%+v, want one %s", got, tc.sev)
			}
		})
	}
}

func TestVaultwardenFillAssistURL(t *testing.T) {
	t.Parallel()
	valid := []string{"https://fillassist.bitwarden.com", "https://fill.example.com/rules"}
	invalid := []string{
		"http://fillassist.bitwarden.com",
		"https://user:pass@fill.example.com",
		"https://fill.example.com?x=1",
		"https://fill.example.com#frag",
		" https://fill.example.com",
		"not a url",
	}
	for _, value := range valid {
		env := baseVaultwardenEnv()
		env.Values[vwFillAssistRulesURL] = value
		if got := vwFindings(t, env, "vaultwarden/fill-assist-rules-url"); len(got) != 0 {
			t.Fatalf("value %q produced findings: %+v", value, got)
		}
	}
	for _, value := range invalid {
		env := baseVaultwardenEnv()
		env.Values[vwFillAssistRulesURL] = value
		if got := vwFindings(t, env, "vaultwarden/fill-assist-rules-url"); len(got) != 1 {
			t.Fatalf("value %q findings=%+v, want one", value, got)
		}
	}
}

func TestVaultwardenAllowedConnectSrc(t *testing.T) {
	t.Parallel()
	env := baseVaultwardenEnv()
	env.Values[vwAllowedConnectSrc] = "https://a.example https://b.example/path"
	if got := vwFindings(t, env, "vaultwarden/allowed-connect-src"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	env.Values[vwAllowedConnectSrc] = "https://a.example http://b.example"
	if got := vwFindings(t, env, "vaultwarden/allowed-connect-src"); len(got) != 1 {
		t.Fatalf("findings=%+v, want one", got)
	}
}

func TestVaultwardenSignupsWhitelist(t *testing.T) {
	t.Parallel()
	env := baseVaultwardenEnv()
	env.Values[vwSignupsDomainsWhitelist] = "Example.com, example.org"
	if got := vwFindings(t, env, "vaultwarden/signups-domains-whitelist"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	env.Values[vwSignupsDomainsWhitelist] = "example.com,"
	if got := vwFindings(t, env, "vaultwarden/signups-domains-whitelist"); len(got) != 1 {
		t.Fatalf("findings=%+v, want one", got)
	}
}

func TestVaultwardenPasskeyOrigins(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{
		"https://vault.example.com",
		"https://vault.example.com/, https://login.example.com",
		"myapp://callback",
	} {
		env := baseVaultwardenEnv()
		env.Values[vwPasskeyExtraOrigins] = valid
		if got := vwFindings(t, env, "vaultwarden/passkey-login-extra-origins"); len(got) != 0 {
			t.Fatalf("value %q produced findings: %+v", valid, got)
		}
	}
	for _, invalid := range []string{
		"https://vault.example.com/path",
		"https://vault.example.com?x=1",
		"not an origin",
	} {
		env := baseVaultwardenEnv()
		env.Values[vwPasskeyExtraOrigins] = invalid
		if got := vwFindings(t, env, "vaultwarden/passkey-login-extra-origins"); len(got) != 1 {
			t.Fatalf("value %q findings=%+v, want one", invalid, got)
		}
	}
}

func TestVaultwardenOrgCreationUsers(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"", "all", "NONE", "a@example.com, b@example.com"} {
		env := baseVaultwardenEnv()
		env.Values[vwOrgCreationUsers] = valid
		if got := vwFindings(t, env, "vaultwarden/org-creation-users"); len(got) != 0 {
			t.Fatalf("value %q produced findings: %+v", valid, got)
		}
	}
	env := baseVaultwardenEnv()
	env.Values[vwOrgCreationUsers] = "a@example.com, not-an-email"
	if got := vwFindings(t, env, "vaultwarden/org-creation-users"); len(got) != 1 {
		t.Fatalf("findings=%+v, want one", got)
	}
}

func TestVaultwardenPushNotifications(t *testing.T) {
	t.Parallel()
	t.Run("disabled ignores values", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwPushRelayURI] = "http://bad"
		if got := vwFindings(t, env, "vaultwarden/push-notifications"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("missing credentials", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwPushEnabled] = "true"
		if got := vwFindings(t, env, "vaultwarden/push-notifications"); len(got) != 1 {
			t.Fatalf("findings=%+v, want one", got)
		}
	})
	t.Run("valid defaults", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwPushEnabled] = "true"
		env.Values[vwPushInstallationID] = "id"
		env.Values[vwPushInstallationKey] = "key"
		if got := vwFindings(t, env, "vaultwarden/push-notifications"); len(got) != 0 {
			t.Fatalf("unexpected findings: %+v", got)
		}
	})
	t.Run("insecure relay URI", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwPushEnabled] = "true"
		env.Values[vwPushInstallationID] = "id"
		env.Values[vwPushInstallationKey] = "key"
		env.Values[vwPushRelayURI] = "http://push.example.com"
		env.Values[vwPushIdentityURI] = "not a url"
		if got := vwFindings(t, env, "vaultwarden/push-notifications"); len(got) != 2 {
			t.Fatalf("findings=%+v, want two", got)
		}
	})
	t.Run("invalid boolean warns", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwPushEnabled] = "sometimes"
		got := vwFindings(t, env, "vaultwarden/push-notifications")
		if len(got) != 1 || got[0].Severity != SeverityWarning {
			t.Fatalf("findings=%+v, want one warning", got)
		}
	})
}

func TestVaultwardenSSO(t *testing.T) {
	t.Parallel()
	env := baseVaultwardenEnv()
	env.Values[vwSsoEnabled] = "true"
	env.Values[vwSsoClientID] = "client"
	env.Values[vwSsoClientSecret] = "secret"
	env.Values[vwSsoAuthority] = "https://auth.example.com"
	if got := vwFindings(t, env, "vaultwarden/sso"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwSsoEnabled] = "true"
	env.Values[vwSsoClientID] = "client"
	env.Values[vwSsoAuthority] = "auth.example.com?x=1"
	if got := vwFindings(t, env, "vaultwarden/sso"); len(got) != 2 {
		t.Fatalf("findings=%+v, want two", got)
	}
}

func TestVaultwardenMFAProviders(t *testing.T) {
	t.Parallel()
	env := baseVaultwardenEnv()
	env.Values[vwDuoHost] = "duo.example.com"
	if got := vwFindings(t, env, "vaultwarden/mfa-providers"); len(got) != 1 {
		t.Fatalf("half Duo findings=%+v, want one", got)
	}
	env.Values[vwDuoIkey] = "ikey"
	env.Values[vwDuoSkey] = "skey"
	if got := vwFindings(t, env, "vaultwarden/mfa-providers"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwYubicoClientID] = "123"
	env.Values[vwYubicoServer] = "http://yubico.example.com"
	if got := vwFindings(t, env, "vaultwarden/mfa-providers"); len(got) != 2 {
		t.Fatalf("Yubico findings=%+v, want two", got)
	}
	env.Values[vwYubicoSecretKey] = "secret"
	env.Values[vwYubicoServer] = "https://yubico.example.com"
	if got := vwFindings(t, env, "vaultwarden/mfa-providers"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
}

func TestVaultwardenSMTP(t *testing.T) {
	t.Parallel()
	validMail := func() Env {
		env := baseVaultwardenEnv()
		env.Values[vwSmtpHost] = "smtp.example.com"
		env.Values[vwSmtpFrom] = "vaultwarden@example.com"
		return env
	}
	if got := vwFindings(t, validMail(), "vaultwarden/smtp"); len(got) != 0 {
		t.Fatalf("valid mail findings=%+v", got)
	}
	env := validMail()
	env.Values[vwSmtpSecurity] = "ssl"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 1 {
		t.Fatalf("bad security findings=%+v, want one", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwSmtpHost] = "smtp.example.com"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 1 {
		t.Fatalf("half host/from findings=%+v, want one", got)
	}
	env = validMail()
	env.Values[vwSmtpUsername] = "user"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 1 {
		t.Fatalf("half auth findings=%+v, want one", got)
	}
	env = validMail()
	env.Values[vwSmtpFrom] = "not-an-email"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 1 {
		t.Fatalf("bad from findings=%+v, want one", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwUseSendmail] = "true"
	env.Values[vwSmtpFrom] = "vaultwarden@example.com"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 0 {
		t.Fatalf("sendmail findings=%+v", got)
	}
	env = validMail()
	env.Values[vwEmailTokenSize] = "5"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 1 {
		t.Fatalf("token size findings=%+v, want one", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwEmail2FAEnforceInvite] = "true"
	env.Values[vwEmail2FAAutoFallback] = "true"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 2 {
		t.Fatalf("email 2fa flags findings=%+v, want two", got)
	}
	env = validMail()
	env.Values[vwEmail2FAEnforceInvite] = "true"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 0 {
		t.Fatalf("email 2fa with mail findings=%+v", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwEnableSMTP] = "false"
	env.Values[vwSmtpSecurity] = "bogus"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 0 {
		t.Fatalf("disabled smtp findings=%+v", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwSmtpSSL] = "false"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 0 {
		t.Fatalf("deprecated ssl off findings=%+v", got)
	}
	env = validMail()
	env.Values[vwSmtpSSL] = "false"
	if got := vwFindings(t, env, "vaultwarden/smtp"); len(got) != 0 {
		t.Fatalf("deprecated ssl off with valid mail findings=%+v", got)
	}
}

func TestVaultwardenIconService(t *testing.T) {
	t.Parallel()
	for _, valid := range []struct {
		service string
		code    string
	}{
		{"internal", "307"},
		{"bitwarden", "301"},
		{"https://icons.example.com/{}", "308"},
	} {
		env := baseVaultwardenEnv()
		env.Values[vwIconService] = valid.service
		env.Values[vwIconRedirectCode] = valid.code
		if got := vwFindings(t, env, "vaultwarden/icon-service"); len(got) != 0 {
			t.Fatalf("service %q code %q findings=%+v", valid.service, valid.code, got)
		}
	}
	for _, invalid := range []string{"unknown", "https://icons.example.com/no-placeholder", "https://icons.example.com/{}/{}"} {
		env := baseVaultwardenEnv()
		env.Values[vwIconService] = invalid
		if got := vwFindings(t, env, "vaultwarden/icon-service"); len(got) != 1 {
			t.Fatalf("service %q findings=%+v, want one", invalid, got)
		}
	}
	env := baseVaultwardenEnv()
	env.Values[vwIconRedirectCode] = "200"
	if got := vwFindings(t, env, "vaultwarden/icon-service"); len(got) != 1 {
		t.Fatalf("bad redirect code findings=%+v, want one", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwIconRedirectCode] = "abc"
	got := vwFindings(t, env, "vaultwarden/icon-service")
	if len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("invalid redirect code findings=%+v, want one warning", got)
	}
}

func TestVaultwardenRateLimits(t *testing.T) {
	t.Parallel()
	env := baseVaultwardenEnv()
	env.Values[vwLoginRateSeconds] = "0"
	env.Values[vwLoginRateBurst] = "0"
	env.Values[vwUnauthRateSeconds] = "0"
	env.Values[vwUnauthRateBurst] = "0"
	env.Values[vwAdminRateSeconds] = "0"
	env.Values[vwAdminRateBurst] = "0"
	env.Values[vwInvitationExpire] = "0"
	env.Values[vwTwoFactorRemember] = "91"
	if got := vwFindings(t, env, "vaultwarden/rate-limits"); len(got) != 8 {
		t.Fatalf("findings=%+v, want eight", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwTwoFactorRemember] = "90"
	env.Values[vwLoginRateBurst] = "10"
	if got := vwFindings(t, env, "vaultwarden/rate-limits"); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwTwoFactorRemember] = "many"
	got := vwFindings(t, env, "vaultwarden/rate-limits")
	if len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("findings=%+v, want one warning", got)
	}
}

func TestVaultwardenTrustedProxies(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"local", "10.0.0.0/8, 192.168.1.10", ", 127.0.0.1,"} {
		env := baseVaultwardenEnv()
		env.Values[vwTrustedProxies] = valid
		if got := vwFindings(t, env, "vaultwarden/trusted-proxies"); len(got) != 0 {
			t.Fatalf("value %q findings=%+v", valid, got)
		}
	}
	env := baseVaultwardenEnv()
	env.Values[vwTrustedProxies] = "all"
	got := vwFindings(t, env, "vaultwarden/trusted-proxies")
	if len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("all findings=%+v, want one warning", got)
	}
	env = baseVaultwardenEnv()
	env.Values[vwTrustedProxies] = "proxy.internal"
	if got := vwFindings(t, env, "vaultwarden/trusted-proxies"); len(got) != 1 {
		t.Fatalf("invalid findings=%+v, want one", got)
	}
}

func TestVaultwardenFileSecretsSendmailFlags(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const validHash = "$argon2id$v=19$m=65540,t=3,p=4$MmeKRnGK5RW5mJS7h3TOL89GrpLPXJPAtTK8FTqj9HM$DqsstvoSAETl9YhnsXbf43WeaUwJC6JhViIvuPoig78"
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("  "+validHash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Run("admin token from file", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Dir = dir
		env.Values["ADMIN_TOKEN_FILE"] = "token"
		if got := vwFindings(t, env, "vaultwarden/admin-token"); len(got) != 0 {
			t.Fatalf("token file findings=%+v", got)
		}
		if got := vwFindings(t, env, "vaultwarden/env-file"); len(got) != 0 {
			t.Fatalf("env-file findings=%+v", got)
		}
	})
	t.Run("both key and key file", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Dir = dir
		env.Values["ADMIN_TOKEN"] = validHash
		env.Values["ADMIN_TOKEN_FILE"] = "token"
		if got := vwFindings(t, env, "vaultwarden/env-file"); len(got) != 1 {
			t.Fatalf("both set findings=%+v, want one", got)
		}
	})
	t.Run("missing token file", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Dir = dir
		env.Values["ADMIN_TOKEN_FILE"] = "missing-token"
		if got := vwFindings(t, env, "vaultwarden/env-file"); len(got) != 1 {
			t.Fatalf("missing file findings=%+v, want one", got)
		}
	})
	t.Run("sendmail command", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values[vwUseSendmail] = "true"
		env.Values[vwSmtpFrom] = "vaultwarden@example.com"
		env.Values["SENDMAIL_COMMAND"] = filepath.Join(dir, "missing-sendmail")
		if got := vwFindings(t, env, "vaultwarden/sendmail"); len(got) != 1 {
			t.Fatalf("missing sendmail findings=%+v, want one", got)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		env.Values["SENDMAIL_COMMAND"] = exe
		if got := vwFindings(t, env, "vaultwarden/sendmail"); len(got) != 0 {
			t.Fatalf("valid sendmail findings=%+v", got)
		}
	})
	t.Run("feature flags", func(t *testing.T) {
		env := baseVaultwardenEnv()
		env.Values["EXPERIMENTAL_CLIENT_FEATURE_FLAGS"] = "ssh-agent-v2,pm-34171-card-scanner"
		if got := vwFindings(t, env, "vaultwarden/feature-flags"); len(got) != 0 {
			t.Fatalf("valid flags findings=%+v", got)
		}
		env.Values["EXPERIMENTAL_CLIENT_FEATURE_FLAGS"] = "ssh-agent-v2,future-flag"
		got := vwFindings(t, env, "vaultwarden/feature-flags")
		if len(got) != 1 || got[0].Severity != SeverityWarning {
			t.Fatalf("unknown flag findings=%+v, want one warning", got)
		}
	})
}

func TestVaultwardenFindingsCarrySourceLine(t *testing.T) {
	t.Parallel()
	env := baseVaultwardenEnv()
	env.Lines[vwPasswordIterations] = 7
	env.Values[vwPasswordIterations] = "1"
	got := vwFindings(t, env, "vaultwarden/password-iterations")
	if len(got) != 1 || got[0].Line != 7 || got[0].File != "test.env" {
		t.Fatalf("findings=%+v, want line 7", got)
	}
	if !strings.HasPrefix(got[0].RuleID, "vaultwarden/") {
		t.Fatalf("unexpected rule id %q", got[0].RuleID)
	}
}
