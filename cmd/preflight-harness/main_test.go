package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanValidatesManifestAndStaticVerdicts(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run([]string{"-manifest", filepath.Join("..", "..", "harness", "manifest.yaml"), "-plan", "-format", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("plan exit=%d stderr=%s\n%s", code, errOut.String(), out.String())
	}
	text := out.String()
	for _, want := range []string{`"agree": true`, `"plan": true`, `"mismatches": 0`, `"adapter": "dex"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("plan output missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, `"static": "fail"`) || !strings.Contains(text, `"static": "start"`) {
		t.Fatalf("plan output should include both verdicts:\n%s", text)
	}
}

func TestPlanFiltersAdapters(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := run([]string{"-manifest", filepath.Join("..", "..", "harness", "manifest.yaml"), "-plan", "-adapter", "dex", "-format", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("plan exit=%d stderr=%s", code, errOut.String())
	}
	if strings.Contains(out.String(), "vault") || !strings.Contains(out.String(), "dex") {
		t.Fatalf("adapter filter not applied:\n%s", out.String())
	}
}

func TestManifestValidationRejectsBadEntries(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nentries:\n  - adapter: x\n    image: y\n    fixture: z\n    expected: maybe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-manifest", path, "-plan"}, &out, &errOut); code != 2 {
		t.Fatalf("expected exit 2 for invalid expected value, got %d", code)
	}
	if !strings.Contains(errOut.String(), "expected must be start or fail") {
		t.Fatalf("unexpected stderr: %s", errOut.String())
	}
}

func TestDockerObserveRequiresDocker(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping docker integration in short mode")
	}
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		if _, lookErr := execLookPath("docker"); lookErr != nil {
			t.Skip("docker is not available")
		}
	}
	t.Log("docker is available; runtime harness is exercised by the dedicated workflow")
}

func execLookPath(name string) (string, error) {
	for _, dir := range strings.Split(os.Getenv("PATH"), string(os.PathListSeparator)) {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", os.ErrNotExist
}
