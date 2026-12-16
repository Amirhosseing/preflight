package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/preflight/internal/preflight"
)

func validEnvContent() string {
	lines := []string{
		"GOIABADA_AUTHSERVER_BASEURL=https://auth.example.com",
		"GOIABADA_ADMINCONSOLE_BASEURL=https://console.example.com",
		"GOIABADA_ADMIN_EMAIL=admin@example.com",
		"GOIABADA_ADMIN_PASSWORD=SeedTest_p4ssword!",
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=" + strings.Repeat("aB3xY7pQ", 7) + "aB3x",
		"GOIABADA_AES_ENCRYPTION_KEY=" + strings.Repeat("ab", 32),
		"GOIABADA_AUTHSERVER_SESSION_AUTHENTICATION_KEY=" + strings.Repeat("ab", 64),
		"GOIABADA_AUTHSERVER_SESSION_ENCRYPTION_KEY=" + strings.Repeat("cd", 32),
		"GOIABADA_ADMINCONSOLE_SESSION_AUTHENTICATION_KEY=" + strings.Repeat("ef", 64),
		"GOIABADA_ADMINCONSOLE_SESSION_ENCRYPTION_KEY=" + strings.Repeat("01", 32),
	}
	return strings.Join(lines, "\n") + "\n"
}

func writeEnv(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunCheckValid(t *testing.T) {
	t.Parallel()
	file := writeEnv(t, validEnvContent())
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", file}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), "No findings.") {
		t.Fatalf("stdout=%q", out.String())
	}
}

func TestRunCheckFailsOnErrorAndSARIF(t *testing.T) {
	t.Parallel()
	file := writeEnv(t, strings.Replace(validEnvContent(),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET="+strings.Repeat("aB3xY7pQ", 7)+"aB3x",
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=short", 1))
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", file}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit=%d, want 1; stdout=%s", code, out.String())
	}
	if !strings.Contains(out.String(), "goiabada/admin-console-secret") {
		t.Fatalf("stdout=%q", out.String())
	}

	out.Reset()
	code = run([]string{"check", "-env-file", file, "-fail-on", "none"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("fail-on none exit=%d", code)
	}

	out.Reset()
	code = run([]string{"check", "-env-file", file, "-format", "sarif"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("sarif exit=%d", code)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("sarif is not JSON: %v\n%s", err, out.String())
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("sarif version=%v", doc["version"])
	}
}

func TestRunCheckMissingFileIsUsageError(t *testing.T) {
	t.Parallel()
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", filepath.Join(t.TempDir(), "nope.env")}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("exit=%d, want 2", code)
	}
}

func TestRunCheckVaultwardenAdapter(t *testing.T) {
	t.Parallel()
	valid := "DOMAIN=https://vault.example.com\nPASSWORD_ITERATIONS=600000\n"
	file := writeEnv(t, valid)
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-adapter", "vaultwarden", "-env-file", file}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "No findings.") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	bad := writeEnv(t, "DOMAIN=vault.example.com\n")
	out.Reset()
	code = run([]string{"check", "-adapter", "vaultwarden", "-env-file", bad}, &out, &errBuf)
	if code != 1 || !strings.Contains(out.String(), "vaultwarden/domain") {
		t.Fatalf("exit=%d stdout=%s", code, out.String())
	}
}

func TestRunCheckOAuth2ProxyAdapter(t *testing.T) {
	t.Parallel()
	valid := strings.Join([]string{
		"OAUTH2_PROXY_COOKIE_SECRET=0123456789abcdef0123456789abcdef",
		"OAUTH2_PROXY_CLIENT_ID=client",
		"OAUTH2_PROXY_CLIENT_SECRET=secret",
		"OAUTH2_PROXY_EMAIL_DOMAINS=*",
		"OAUTH2_PROXY_UPSTREAMS=http://127.0.0.1:8080",
		"OAUTH2_PROXY_REDIRECT_URL=https://proxy.example.com/oauth2/callback",
	}, "\n") + "\n"
	file := writeEnv(t, valid)
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-adapter", "oauth2-proxy", "-env-file", file}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "No findings.") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	bad := writeEnv(t, "OAUTH2_PROXY_COOKIE_SECRET=short\nOAUTH2_PROXY_CLIENT_ID=client\nOAUTH2_PROXY_CLIENT_SECRET=secret\nOAUTH2_PROXY_EMAIL_DOMAINS=*\n")
	out.Reset()
	code = run([]string{"check", "-adapter", "oauth2-proxy", "-env-file", bad}, &out, &errBuf)
	if code != 1 || !strings.Contains(out.String(), "oauth2-proxy/cookie-secret") {
		t.Fatalf("exit=%d stdout=%s", code, out.String())
	}
}

func TestRunRulesAndExplain(t *testing.T) {
	t.Parallel()
	var out, errBuf bytes.Buffer
	if code := run([]string{"rules"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "keycloak") || !strings.Contains(out.String(), "crowdsec") {
		t.Fatalf("rules exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := run([]string{"rules", "-adapter", "vault", "-format", "json"}, &out, &errBuf); code != 0 {
		t.Fatalf("rules json exit=%d stderr=%s", code, errBuf.String())
	}
	var payload struct {
		Adapter struct {
			Name            string `json:"name"`
			VerifiedVersion string `json:"verified_version"`
		} `json:"adapter"`
		Rules []struct {
			ID        string `json:"id"`
			Reference string `json:"reference"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("rules json invalid: %v", err)
	}
	if payload.Adapter.Name != "vault" || payload.Adapter.VerifiedVersion == "" || len(payload.Rules) == 0 || payload.Rules[0].Reference == "" {
		t.Fatalf("rules payload=%+v", payload)
	}
	out.Reset()
	if code := run([]string{"rules", "-adapter", "nope"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown adapter rules exit=%d", code)
	}
	out.Reset()
	if code := run([]string{"explain", "keycloak/engine"}, &out, &errBuf); code != 2 {
		t.Fatalf("explain unknown rule exit=%d, want 2", code)
	}
	out.Reset()
	if code := run([]string{"explain", "keycloak/db"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Rule: keycloak/db") || !strings.Contains(out.String(), "Reference:") {
		t.Fatalf("explain exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
}

func TestRunCheckBaselineAndFormats(t *testing.T) {
	t.Parallel()
	bad := writeEnv(t, strings.Replace(validEnvContent(),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET="+strings.Repeat("aB3xY7pQ", 7)+"aB3x",
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=short", 1))
	dir := t.TempDir()
	goodBaseline := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(goodBaseline, []byte(`{"entries":[{"rule_id":"goiabada/admin-console-secret","file":".env","expires":"2999-01-01","reason":"test"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", bad, "-baseline", goodBaseline, "-format", "markdown"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "## Preflight") || !strings.Contains(errBuf.String(), "suppressed 1") {
		t.Fatalf("suppressed exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	expiredBaseline := filepath.Join(dir, "expired.json")
	if err := os.WriteFile(expiredBaseline, []byte(`{"entries":[{"rule_id":"goiabada/admin-console-secret","file":".env","expires":"2000-01-01"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "-env-file", bad, "-baseline", expiredBaseline, "-format", "junit"}, &out, &errBuf)
	if code != 1 || !strings.Contains(errBuf.String(), "baseline entry expired") || !strings.Contains(out.String(), "<testsuites") {
		t.Fatalf("expired exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
}

func TestRunGithubSummary(t *testing.T) {
	bad := writeEnv(t, strings.Replace(validEnvContent(),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET="+strings.Repeat("aB3xY7pQ", 7)+"aB3x",
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=short", 1))
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", bad, "-adapter", "goiabada", "-github-summary"}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit=%d, want 1", code)
	}
	raw, err := os.ReadFile(summary)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "## Preflight: `goiabada`") || !strings.Contains(string(raw), "goiabada/admin-console-secret") {
		t.Fatalf("summary=%s", raw)
	}
}

func TestRunBaselineGeneratorAndAuto(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bad := filepath.Join(dir, "goiabada.env")
	if err := os.WriteFile(bad, []byte(strings.Replace(validEnvContent(),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET="+strings.Repeat("aB3xY7pQ", 7)+"aB3x",
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=short", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	vw := filepath.Join(dir, "vaultwarden.env")
	if err := os.WriteFile(vw, []byte("DOMAIN=vault.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	baselinePath := filepath.Join(dir, "baseline.json")
	var out, errBuf bytes.Buffer
	code := run([]string{"baseline", "-path", dir, "-adapter", "auto", "-expires", "2999-01-01", "-reason", "test", "-output", baselinePath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("baseline exit=%d stderr=%s", code, errBuf.String())
	}
	b, err := preflight.LoadBaseline(baselinePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) < 2 {
		t.Fatalf("baseline entries=%+v, want at least two", b.Entries)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "-path", dir, "-adapter", "auto", "-baseline", baselinePath, "-format", "sarif"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("auto check with baseline exit=%d stderr=%s stdout=%s", code, errBuf.String(), out.String())
	}
	if !strings.Contains(out.String(), `"version": "2.1.0"`) || !strings.Contains(out.String(), "goiabada/admin-console-secret") {
		t.Fatalf("sarif output missing expected rules/results: %s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "-path", dir, "-adapter", "auto", "-fail-on", "none"}, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "preflight auto:") || !strings.Contains(out.String(), "vaultwarden/domain") || !strings.Contains(out.String(), "goiabada/admin-console-secret") {
		t.Fatalf("auto check exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	code = run([]string{"baseline", "-env-file", bad, "-expires", "3000-01-01", "-days", "5"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("conflicting expiry flags exit=%d, want 2", code)
	}
}

func TestRunGithubOutputs(t *testing.T) {
	bad := writeEnv(t, strings.Replace(validEnvContent(),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET="+strings.Repeat("aB3xY7pQ", 7)+"aB3x",
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=short", 1))
	outputPath := filepath.Join(t.TempDir(), "outputs")
	sarifPath := filepath.Join(t.TempDir(), "out.sarif")
	t.Setenv("GITHUB_OUTPUT", outputPath)
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", bad, "-adapter", "goiabada", "-github-output", "-sarif-output", sarifPath}, &out, &errBuf)
	if code != 1 {
		t.Fatalf("exit=%d, want 1", code)
	}
	raw, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{"findings=1", "errors=1", "warnings=0", "notes=0", "adapter=goiabada", "adapters=goiabada", "sarif-file=" + sarifPath} {
		if !strings.Contains(text, want) {
			t.Fatalf("GITHUB_OUTPUT missing %q:\n%s", want, text)
		}
	}
}

func TestRunCodeClimateFormat(t *testing.T) {
	bad := writeEnv(t, strings.Replace(validEnvContent(),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET="+strings.Repeat("aB3xY7pQ", 7)+"aB3x",
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=short", 1))
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", bad, "-format", "codeclimate", "-fail-on", "none"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errBuf.String())
	}
	var issues []map[string]any
	if err := json.Unmarshal(out.Bytes(), &issues); err != nil {
		t.Fatalf("invalid codeclimate JSON: %v\n%s", err, out.String())
	}
	if len(issues) != 1 || issues[0]["check_name"] != "goiabada/admin-console-secret" {
		t.Fatalf("issues=%v", issues)
	}
}

func TestRunGitHubAnnotations(t *testing.T) {
	bad := writeEnv(t, strings.Replace(validEnvContent(),
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET="+strings.Repeat("aB3xY7pQ", 7)+"aB3x",
		"GOIABADA_ADMINCONSOLE_OAUTH_CLIENT_SECRET=short", 1))
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", bad, "-annotations", "-fail-on", "none"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit=%d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "::error file=") || !strings.Contains(errBuf.String(), "title=preflight goiabada/") {
		t.Fatalf("missing annotation in stderr: %s", errBuf.String())
	}
}

func TestRunBaselinePrune(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "baseline.json")
	outPath := filepath.Join(dir, "pruned.json")
	content := `{"entries":[
		{"rule_id":"a/expired","expires":"2000-01-01","reason":"old"},
		{"rule_id":"a/active","file":".env","expires":"2999-01-01","reason":"keep"}
	]}`
	if err := os.WriteFile(basePath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"baseline", "-prune", basePath, "-output", outPath}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errBuf.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var b preflight.Baseline
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) != 1 || b.Entries[0].RuleID != "a/active" || b.Entries[0].Reason != "keep" {
		t.Fatalf("pruned entries=%+v", b.Entries)
	}
	if !strings.Contains(errBuf.String(), "pruned 1 expired entries, 1 remaining") {
		t.Fatalf("stderr=%s", errBuf.String())
	}
}

func TestRunCheckWarnDays(t *testing.T) {
	envFile := writeEnv(t, validEnvContent())
	basePath := filepath.Join(t.TempDir(), "baseline.json")
	expires := time.Now().AddDate(0, 0, 3).Format("2006-01-02")
	content := `{"entries":[{"rule_id":"goiabada/admin-email","expires":"` + expires + `"}]}`
	if err := os.WriteFile(basePath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-env-file", envFile, "-baseline", basePath, "-warn-days", "7"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "baseline entry expiring soon: goiabada/admin-email (expires "+expires+")") {
		t.Fatalf("missing expiry warning: %s", errBuf.String())
	}
	var out2, err2 bytes.Buffer
	code = run([]string{"check", "-env-file", envFile, "-warn-days", "-1"}, &out2, &err2)
	if code != 2 {
		t.Fatalf("negative warn-days exit=%d, want 2", code)
	}
}

func TestCheckDefaultsToAuto(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(validEnvContent()), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "-path", dir, "-fail-on", "none"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("default check exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "preflight auto:") {
		t.Fatalf("default check did not use auto detection: %s", out.String())
	}
}

func TestDoctorJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(validEnvContent()), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"doctor", "-path", dir, "-format", "json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("doctor exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"adapter": "goiabada"`) || !strings.Contains(out.String(), `"rules":`) {
		t.Fatalf("doctor output missing adapter details: %s", out.String())
	}
}
