package preflight

import "testing"

func TestAdaptersRegistered(t *testing.T) {
	t.Parallel()
	names := AdapterNames()
	if len(names) != 3 {
		t.Fatalf("adapter names = %v, want three", names)
	}
	want := map[string]int{
		"goiabada":     10,
		"vaultwarden":  17,
		"oauth2-proxy": 12,
	}
	for name, count := range want {
		rules, err := Rules(name)
		if err != nil {
			t.Fatalf("Rules(%q): %v", name, err)
		}
		if len(rules) != count {
			t.Fatalf("Rules(%q) has %d rules, want %d", name, len(rules), count)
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
