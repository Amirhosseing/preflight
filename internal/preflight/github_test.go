package preflight

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteGitHubAnnotations(t *testing.T) {
	t.Parallel()
	report := Report{Findings: []Finding{
		{
			RuleID:     "vaultwarden/password-iterations",
			Severity:   SeverityError,
			Message:    "PASSWORD_ITERATIONS is 50000; requires at least 100000",
			Suggestion: "raise PASSWORD_ITERATIONS",
			File:       "config/.env",
			Line:       4,
		},
		{
			RuleID:   "goiabada/admin-email",
			Severity: SeverityWarning,
			Message:  "email, with: special 100%",
		},
		{
			RuleID:   "trivy/severity",
			Severity: SeverityNote,
			Message:  "line one\nline two",
		},
	}}
	var buf bytes.Buffer
	if err := WriteGitHubAnnotations(&buf, report); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d:\n%s", len(lines), buf.String())
	}
	if !strings.HasPrefix(lines[0], "::error file=config/.env,line=4,title=preflight vaultwarden/password-iterations::") {
		t.Fatalf("error annotation = %q", lines[0])
	}
	if !strings.Contains(lines[0], "Fix: raise PASSWORD_ITERATIONS") {
		t.Fatalf("missing suggestion: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "::warning title=preflight goiabada/admin-email::email, with: special 100%") {
		t.Fatalf("warning annotation = %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "::notice title=preflight trivy/severity::line one%0Aline two") {
		t.Fatalf("notice annotation = %q", lines[2])
	}
}

func TestWorkflowEscaping(t *testing.T) {
	t.Parallel()
	if got := workflowEscapeProperty("a:b,c%d\ne\rf"); got != "a%3Ab%2Cc%25d%0Ae%0Df" {
		t.Fatalf("property escape = %q", got)
	}
	if got := workflowEscapeData("100%\nnext"); got != "100%25%0Anext" {
		t.Fatalf("data escape = %q", got)
	}
}
