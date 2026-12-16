package preflight

import "testing"

func TestAdaptersRegistered(t *testing.T) {
	t.Parallel()
	names := AdapterNames()
	if len(names) != 14 {
		t.Fatalf("adapter names = %v, want fourteen", names)
	}
	want := map[string]int{
		"authentik":    12,
		"dex":          8,
		"zitadel":      6,
		"goiabada":     14,
		"vaultwarden":  20,
		"oauth2-proxy": 12,
		"keycloak":     9,
		"authelia":     7,
		"vault":        6,
		"openbao":      6,
		"tetragon":     4,
		"falco":        6,
		"trivy":        6,
		"crowdsec":     5,
	}
	for name, count := range want {
		rules, err := Rules(name)
		if err != nil {
			t.Fatalf("Rules(%q): %v", name, err)
		}
		if len(rules) != count {
			t.Fatalf("Rules(%q) has %d rules, want %d", name, len(rules), count)
		}
		for _, rule := range rules {
			if rule.ID == "" || rule.Title == "" || rule.Description == "" || rule.Reference == "" {
				t.Fatalf("rule %+v is missing metadata", rule)
			}
			if RuleHelpURI(rule.ID) == "" {
				t.Fatalf("rule %s has no docs URL", rule.ID)
			}
		}
	}
	if _, err := Rules("nope"); err == nil {
		t.Fatal("unknown adapter did not return an error")
	}
}

func TestRunUnknownAdapter(t *testing.T) {
	t.Parallel()
	if _, err := Run("nope", ".", true); err == nil {
		t.Fatal("Run with unknown adapter did not return an error")
	}
}
