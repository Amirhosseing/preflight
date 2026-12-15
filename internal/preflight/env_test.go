package preflight

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseEnvFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, ".env")
	content := "# comment\n" +
		"GOIABADA_ADMIN_EMAIL=admin@example.com\n" +
		"export GOIABADA_ADMIN_PASSWORD='SeedTest_p4ssword!'\n" +
		"GOIABADA_ONE=\"a=b=c\"\n" +
		"GOIABADA_MULTI=\"line1\\nline2\"\n" +
		"\n" +
		"NO_EQUALS\n"
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	env, err := LoadEnv(file)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		want string
		line int
	}{
		"GOIABADA_ADMIN_EMAIL":    {"admin@example.com", 2},
		"GOIABADA_ADMIN_PASSWORD": {"SeedTest_p4ssword!", 3},
		"GOIABADA_ONE":            {"a=b=c", 4},
		"GOIABADA_MULTI":          {"line1\nline2", 5},
	}
	for key, tc := range cases {
		if got := env.Value(key); got != tc.want {
			t.Errorf("%s = %q, want %q", key, got, tc.want)
		}
		if got := env.Line(key); got != tc.line {
			t.Errorf("%s line = %d, want %d", key, got, tc.line)
		}
	}
	if _, ok := env.Lookup("NO_EQUALS"); ok {
		t.Error("a line without = was loaded")
	}
}

func TestLoadEnvFindsDotEnvInDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env, err := LoadEnv(dir)
	if err != nil {
		t.Fatal(err)
	}
	if env.Value("A") != "1" {
		t.Fatalf("A = %q", env.Value("A"))
	}
}

func TestLoadEnvMissingIsAnError(t *testing.T) {
	t.Parallel()
	if _, err := LoadEnv(t.TempDir()); err == nil {
		t.Fatal("empty directory accepted; a typo in the path must not look clean")
	}
}
