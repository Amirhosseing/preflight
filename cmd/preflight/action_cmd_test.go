package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setActionEnv(t *testing.T, values map[string]string) {
	t.Helper()
	for _, key := range []string{
		"INPUT_COMMAND", "INPUT_ADAPTER", "INPUT_PATH", "INPUT_ENV_FILE", "INPUT_FROM_ENV",
		"INPUT_BASELINE", "INPUT_FAIL_ON", "INPUT_SARIF_OUTPUT", "INPUT_GITHUB_SUMMARY",
		"INPUT_GITHUB_OUTPUT", "INPUT_ANNOTATIONS", "INPUT_ALLOW_EMPTY", "INPUT_EXCLUDE",
		"INPUT_CHANGED_ONLY", "INPUT_SINCE", "INPUT_VALUES", "INPUT_SET", "INPUT_NAMESPACE",
		"INPUT_FORMAT", "INPUT_CHECK", "INPUT_OUTPUT", "INPUT_OUTPUT_DIR",
	} {
		t.Setenv(key, "")
	}
	for key, value := range values {
		t.Setenv(key, value)
	}
}

func TestActionDefaultsToCheck(t *testing.T) {
	setActionEnv(t, map[string]string{
		"INPUT_PATH":           filepath.Join("..", "..", "examples", "falco"),
		"INPUT_ADAPTER":        "falco",
		"INPUT_GITHUB_SUMMARY": "false",
		"INPUT_GITHUB_OUTPUT":  "false",
		"INPUT_ANNOTATIONS":    "false",
	})
	var out, errOut bytes.Buffer
	if code := run([]string{"action"}, &out, &errOut); code != 0 {
		t.Fatalf("action check exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), "falco") && !strings.Contains(out.String(), "No findings") {
		t.Fatalf("unexpected action output: %s", out.String())
	}
}

func TestActionRender(t *testing.T) {
	setActionEnv(t, map[string]string{
		"INPUT_COMMAND":   "render",
		"INPUT_PATH":      filepath.Join("..", "..", "examples", "render", "dex"),
		"INPUT_CHECK":     "true",
		"INPUT_FORMAT":    "json",
		"INPUT_NAMESPACE": "identity",
	})
	var out, errOut bytes.Buffer
	code := run([]string{"action"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("action render exit=%d stderr=%s\n%s", code, errOut.String(), out.String())
	}
	for _, want := range []string{`"kind": "helm"`, `"adapter": "dex"`, `"detections"`, `namespace: identity`} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("render output missing %q:\n%s", want, out.String())
		}
	}
}

func TestActionRenderFailsOnUnsafeValue(t *testing.T) {
	setActionEnv(t, map[string]string{
		"INPUT_COMMAND": "render",
		"INPUT_PATH":    filepath.Join("..", "..", "examples", "render", "dex"),
		"INPUT_SET":     "tlsMinVersion=1.0",
		"INPUT_CHECK":   "true",
	})
	var out, errOut bytes.Buffer
	if code := run([]string{"action"}, &out, &errOut); code != 1 {
		t.Fatalf("action render exit=%d, want 1; stderr=%s", code, errOut.String())
	}
}

func TestActionRejectsUnknownCommand(t *testing.T) {
	setActionEnv(t, map[string]string{"INPUT_COMMAND": "deploy"})
	var out, errOut bytes.Buffer
	if code := run([]string{"action"}, &out, &errOut); code != 2 {
		t.Fatalf("action exit=%d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "unsupported command") {
		t.Fatalf("unexpected stderr: %s", errOut.String())
	}
}

func TestActionCheckPropagatesFindings(t *testing.T) {
	dir := t.TempDir()
	// Vaultwarden with an invalid domain is an error-severity finding.
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DOMAIN=vault.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setActionEnv(t, map[string]string{
		"INPUT_PATH":           dir,
		"INPUT_ADAPTER":        "vaultwarden",
		"INPUT_FAIL_ON":        "error",
		"INPUT_GITHUB_SUMMARY": "false",
		"INPUT_GITHUB_OUTPUT":  "false",
		"INPUT_ANNOTATIONS":    "false",
	})
	var out, errOut bytes.Buffer
	if code := run([]string{"action"}, &out, &errOut); code != 1 {
		t.Fatalf("action exit=%d, want 1; stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
}
