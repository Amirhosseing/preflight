package preflight

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const testDexConfig = `issuer: http://127.0.0.1:5556/dex
storage:
  type: sqlite3
  config:
    file: dex.db
web:
  http: 127.0.0.1:5556
`

func TestDetectExclude(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "config.yaml"), testDexConfig)
	writeTestFile(t, filepath.Join(dir, "authelia", "configuration.yml"), "authentication_backend:\n  file:\n    path: users.yml\naccess_control:\n  default_policy: deny\n")
	dets, err := DetectOptions(dir, false, Options{Exclude: []string{"**/configuration.yml"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 1 || dets[0].Adapter != "dex" {
		t.Fatalf("detections = %+v, want only dex", dets)
	}
}

func TestDetectChangedOnly(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "config.yaml"), testDexConfig)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init")
	git("config", "user.email", "test@example.com")
	git("config", "user.name", "test")
	git("add", ".")
	git("commit", "-m", "init")
	writeTestFile(t, filepath.Join(dir, "config.yaml"), testDexConfig+"\n# changed\n")
	dets, err := DetectOptions(dir, false, Options{ChangedOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 1 || dets[0].Adapter != "dex" {
		t.Fatalf("detections = %+v, want dex", dets)
	}
}

func TestInlineWaivers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `# preflight:ignore dex/tls-options expires=2030-01-01
issuer: http://127.0.0.1:5556/dex
# preflight:ignore dex/oauth2 expires=2000-01-01
web:
  http: 127.0.0.1:5556
`
	writeTestFile(t, path, content)
	kept, suppressed, expired := ApplyInlineWaivers([]Finding{
		{RuleID: "dex/tls-options", File: path, Line: 2},
		{RuleID: "dex/oauth2", File: path, Line: 4},
		{RuleID: "dex/issuer", File: path, Line: 2},
	}, time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	if suppressed != 1 || expired != 1 || len(kept) != 2 {
		t.Fatalf("suppressed=%d expired=%d kept=%d, want 1/1/2", suppressed, expired, len(kept))
	}
}

func TestConfigFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, ".preflight.yaml")
	writeTestFile(t, path, `adapter: [dex, authelia]
fail-on: warning
format: json
exclude:
  - vendor/**
baseline: .preflight-baseline.json
changed-only: true
since: origin/main
profile: hardened
warn-days: 7
`)
	nested := filepath.Join(dir, "deploy")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := FindConfig(nested); got != path {
		t.Fatalf("FindConfig=%q, want %q", got, path)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AdapterValue() != "dex,authelia" || cfg.FailOn != "warning" || cfg.Format != "json" || !cfg.ChangedOnly || cfg.Since != "origin/main" || cfg.WarnDays != 7 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.Dir != dir {
		t.Fatalf("config dir=%q, want %q", cfg.Dir, dir)
	}
	opts := cfg.Options()
	if len(opts.Exclude) != 1 || !opts.ChangedOnly || opts.Since != "origin/main" {
		t.Fatalf("unexpected options: %+v", opts)
	}
	if got, err := ProfileFailOn("strict"); err != nil || got != "note" {
		t.Fatalf("ProfileFailOn(strict)=%q,%v", got, err)
	}
}

func TestBaselineOwner(t *testing.T) {
	t.Parallel()
	b := GenerateBaselineWithOwner([]Finding{{RuleID: "dex/tls-options", File: "config.yaml"}}, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), "legacy", "@platform")
	if len(b.Entries) != 1 || b.Entries[0].Owner != "@platform" || b.Entries[0].Reason != "legacy" {
		t.Fatalf("unexpected baseline: %+v", b)
	}
}
