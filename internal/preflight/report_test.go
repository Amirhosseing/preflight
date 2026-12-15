package preflight

import (
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
)

func TestWriteMarkdownAndJUnit(t *testing.T) {
	t.Parallel()
	report := Report{
		Adapter: "goiabada",
		Path:    ".env",
		Findings: []Finding{
			{RuleID: "goiabada/admin-password", Severity: SeverityError, Message: "bad | password", Suggestion: "fix it", File: ".env", Line: 3},
			{RuleID: "goiabada/db-tls", Severity: SeverityWarning, Message: "missing file"},
		},
	}
	var md bytes.Buffer
	if err := WriteMarkdown(&md, report); err != nil {
		t.Fatal(err)
	}
	out := md.String()
	if !strings.Contains(out, "## Preflight: `goiabada`") || !strings.Contains(out, `bad \| password`) || !strings.Contains(out, "`.env:3`") {
		t.Fatalf("markdown output unexpected:\n%s", out)
	}

	var junit bytes.Buffer
	if err := WriteJUnit(&junit, report, GoiabadaRules()); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tests    int `xml:"tests,attr"`
		Failures int `xml:"failures,attr"`
		Suites   []struct {
			Name     string `xml:"name,attr"`
			Tests    int    `xml:"tests,attr"`
			Failures int    `xml:"failures,attr"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal(junit.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, junit.String())
	}
	if doc.Failures != 2 {
		t.Fatalf("failures=%d, want 2", doc.Failures)
	}
	// One testcase per rule, except rules with two findings produce two cases.
	wantTests := len(GoiabadaRules()) + 0
	// admin-password has one finding; db-tls has one finding, so total = rules + 0.
	if doc.Tests != wantTests {
		t.Fatalf("tests=%d, want %d", doc.Tests, wantTests)
	}
	if !strings.Contains(junit.String(), "goiabada/admin-password") || !strings.Contains(junit.String(), "fix it") {
		t.Fatalf("junit missing findings")
	}
}
