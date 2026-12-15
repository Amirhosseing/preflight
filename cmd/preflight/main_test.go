package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
