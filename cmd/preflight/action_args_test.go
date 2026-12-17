package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActionDashedInputsFromArgs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DOMAIN=https://vault.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sarif := filepath.Join(dir, "out.sarif")
	var out, errOut bytes.Buffer
	code := run([]string{"action",
		"-command=check",
		"-adapter=vaultwarden",
		"-path=" + dir,
		"-fail-on=none",
		"-sarif-output=" + sarif,
		"-github-summary=false",
		"-github-output=false",
		"-annotations=false",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("action exit=%d stderr=%s", code, errOut.String())
	}
	raw, err := os.ReadFile(sarif)
	if err != nil {
		t.Fatalf("dashed -sarif-output was not honoured: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("sarif is not JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("sarif version=%v", doc["version"])
	}
}

func TestActionDashedEnvironmentFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DOMAIN=https://vault.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sarif := filepath.Join(dir, "env.sarif")
	// GitHub preserves dashes in INPUT_* names for Docker actions.
	t.Setenv("INPUT_SARIF-OUTPUT", sarif)
	t.Setenv("INPUT_FAIL-ON", "none")
	t.Setenv("INPUT_GITHUB-SUMMARY", "false")
	t.Setenv("INPUT_GITHUB-OUTPUT", "false")
	t.Setenv("INPUT_ANNOTATIONS", "false")
	var out, errOut bytes.Buffer
	code := run([]string{"action", "-command=check", "-adapter=vaultwarden", "-path=" + dir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("action exit=%d stderr=%s", code, errOut.String())
	}
	if _, err := os.Stat(sarif); err != nil {
		t.Fatalf("INPUT_SARIF-OUTPUT not honoured: %v", err)
	}
}

func TestActionOverridesWinOverEnvironment(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DOMAIN=https://vault.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fromEnv := filepath.Join(dir, "from-env.sarif")
	fromArgs := filepath.Join(dir, "from-args.sarif")
	t.Setenv("INPUT_SARIF-OUTPUT", fromEnv)
	var out, errOut bytes.Buffer
	code := run([]string{"action", "-command=check", "-adapter=vaultwarden", "-path=" + dir,
		"-fail-on=none", "-sarif-output=" + fromArgs,
		"-github-summary=false", "-github-output=false", "-annotations=false"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("action exit=%d stderr=%s", code, errOut.String())
	}
	if _, err := os.Stat(fromArgs); err != nil {
		t.Fatalf("argument override not used: %v", err)
	}
	if _, err := os.Stat(fromEnv); err == nil {
		t.Fatal("environment value should not win over an explicit argument")
	}
}

func TestActionRejectsNonFlagArgument(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	if code := run([]string{"action", "check"}, &out, &errOut); code != 2 {
		t.Fatalf("action exit=%d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "unexpected action argument") {
		t.Fatalf("unexpected stderr: %s", errOut.String())
	}
}
