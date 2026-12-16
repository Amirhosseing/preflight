package preflight

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadBaselineValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct{ name, content string }{
		{"bad json", "{"},
		{"missing rule", `{"entries":[{"rule_id":"","expires":"2999-01-01"}]}`},
		{"bad date", `{"entries":[{"rule_id":"a/b","expires":"tomorrow"}]}`},
	} {
		if _, err := LoadBaseline(write(tc.name+".json", tc.content)); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
	b, err := LoadBaseline(write("good.json", `{"entries":[{"rule_id":"a/b","file":".env","expires":"2999-01-01"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) != 1 {
		t.Fatalf("entries=%d", len(b.Entries))
	}
}

func TestBaselineApplyExpiryAndMatching(t *testing.T) {
	t.Parallel()
	findings := []Finding{
		{RuleID: "a/one", File: "dir/.env", Message: "first problem"},
		{RuleID: "a/one", File: "other/.env", Message: "second problem"},
		{RuleID: "a/two", File: ".env", Message: "third"},
	}
	b := &Baseline{Entries: []BaselineEntry{
		{RuleID: "a/one", File: "dir/.env", Expires: "2999-01-01"},
		{RuleID: "a/one", File: ".env", MessageContains: "second", Expires: "2999-01-01"},
		{RuleID: "a/two", Expires: "2000-01-01"},
	}}
	remaining, suppressed, expired := b.Apply(findings, time.Date(2026, 12, 15, 12, 0, 0, 0, time.Local))
	if suppressed != 2 {
		t.Fatalf("suppressed=%d, want 2", suppressed)
	}
	if len(remaining) != 1 || remaining[0].RuleID != "a/two" {
		t.Fatalf("remaining=%+v, want a/two", remaining)
	}
	if len(expired) != 1 || expired[0].RuleID != "a/two" {
		t.Fatalf("expired=%+v, want one entry", expired)
	}
	var nilBaseline *Baseline
	remaining, suppressed, expired = nilBaseline.Apply(findings, time.Now())
	if len(remaining) != len(findings) || suppressed != 0 || expired != nil {
		t.Fatalf("nil baseline changed findings")
	}
}

func TestBaselinePruneAndExpiring(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.Local)
	b := &Baseline{Entries: []BaselineEntry{
		{RuleID: "a/expired", Expires: "2026-12-14"},
		{RuleID: "a/today", Expires: "2026-12-15"},
		{RuleID: "a/soon", Expires: "2026-12-20"},
		{RuleID: "a/later", Expires: "2027-01-10"},
	}}
	pruned, removed := b.Prune(now)
	if len(removed) != 1 || removed[0].RuleID != "a/expired" {
		t.Fatalf("removed=%+v", removed)
	}
	if len(pruned.Entries) != 3 || pruned.Entries[0].RuleID != "a/today" {
		t.Fatalf("pruned=%+v", pruned)
	}
	expiring := b.Expiring(now, 7)
	if len(expiring) != 2 || expiring[0].RuleID != "a/today" || expiring[1].RuleID != "a/soon" {
		t.Fatalf("expiring=%+v", expiring)
	}
	if got := b.Expiring(now, 0); got != nil {
		t.Fatalf("warn-days=0 returned %+v", got)
	}
	var nilBaseline *Baseline
	empty, nilRemoved := nilBaseline.Prune(now)
	if len(empty.Entries) != 0 || len(nilRemoved) != 0 {
		t.Fatalf("nil prune = %+v, %+v", empty, nilRemoved)
	}
}

func TestGenerateBaselineDeduplicatesRuleAndFile(t *testing.T) {
	t.Parallel()
	findings := []Finding{
		{RuleID: "a/two", File: filepath.Join("dir", ".env"), Message: "one"},
		{RuleID: "a/one", File: ".env", Message: "one"},
		{RuleID: "a/one", File: ".env", Message: "two"},
	}
	b := GenerateBaseline(findings, time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC), "rotation tracked")
	if len(b.Entries) != 2 {
		t.Fatalf("entries=%+v, want two", b.Entries)
	}
	if b.Entries[0].RuleID != "a/one" || b.Entries[0].File != ".env" || b.Entries[0].Expires != "2027-03-31" || b.Entries[0].Reason != "rotation tracked" {
		t.Fatalf("entry[0]=%+v", b.Entries[0])
	}
	if b.Entries[1].File != "dir/.env" {
		t.Fatalf("entry[1]=%+v", b.Entries[1])
	}
}
