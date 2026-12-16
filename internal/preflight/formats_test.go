package preflight

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
)

func formatTestReport() Report {
	return Report{
		Adapter: "vaultwarden",
		Path:    ".env",
		Findings: []Finding{
			{
				RuleID: "vaultwarden/password-iterations", Title: "Password iterations",
				Severity: SeverityError, File: ".env", Line: 4,
				Message: "PASSWORD_ITERATIONS is 50000", Suggestion: "raise it",
			},
			{
				RuleID: "goiabada/admin-email", Title: "Admin email",
				Severity: SeverityWarning, File: "",
				Message: "email <admin@example.com> is invalid & \"quoted\"",
			},
		},
	}
}

func TestWriteCodeClimate(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := WriteCodeClimate(&buf, formatTestReport()); err != nil {
		t.Fatal(err)
	}
	var issues []struct {
		Description string `json:"description"`
		CheckName   string `json:"check_name"`
		Fingerprint string `json:"fingerprint"`
		Severity    string `json:"severity"`
		Location    struct {
			Path  string `json:"path"`
			Lines struct {
				Begin int `json:"begin"`
			} `json:"lines"`
		} `json:"location"`
	}
	if err := json.Unmarshal(buf.Bytes(), &issues); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if len(issues) != 2 {
		t.Fatalf("issues=%d, want 2", len(issues))
	}
	if issues[0].CheckName != "vaultwarden/password-iterations" || issues[0].Severity != "critical" || issues[0].Location.Path != ".env" || issues[0].Location.Lines.Begin != 4 || issues[0].Fingerprint == "" {
		t.Fatalf("issue[0]=%+v", issues[0])
	}
	if issues[1].Severity != "major" || issues[1].Location.Path != "(environment)" || issues[1].Location.Lines.Begin != 1 {
		t.Fatalf("issue[1]=%+v", issues[1])
	}
	if !strings.Contains(issues[0].Description, "Fix: raise it") {
		t.Fatalf("description missing suggestion: %q", issues[0].Description)
	}
	var empty bytes.Buffer
	if err := WriteCodeClimate(&empty, Report{}); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(empty.String()) != "[]" {
		t.Fatalf("empty report = %q, want []", empty.String())
	}
}

func TestWriteCSV(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := WriteCSV(&buf, formatTestReport()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0][0] != "severity" {
		t.Fatalf("rows=%v", rows)
	}
	if rows[1][1] != "vaultwarden/password-iterations" || rows[1][4] != "4" || rows[2][3] != "" {
		t.Fatalf("rows=%v", rows)
	}
}

func TestWriteHTMLEscapesContent(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if err := WriteHTML(&buf, formatTestReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<admin@example.com>") || strings.Contains(out, "<script") {
		t.Fatalf("HTML was not escaped:\n%s", out)
	}
	for _, want := range []string{"&lt;admin@example.com&gt;", "&amp;", "vaultwarden/password-iterations", "Preflight: <code>vaultwarden</code>"} {
		if !strings.Contains(out, want) {
			t.Fatalf("HTML missing %q:\n%s", want, out)
		}
	}
}
