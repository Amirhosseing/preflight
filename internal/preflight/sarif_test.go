package preflight

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSARIFOutput(t *testing.T) {
	t.Parallel()
	env := baseGoiabadaEnv()
	env.Values[envClientSecret] = "short"
	report := Report{
		Adapter:  "goiabada",
		Path:     env.File,
		Findings: CheckGoiabada(env),
	}
	doc := SARIF(GoiabadaRules(), report)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Version != "2.1.0" {
		t.Fatalf("version = %q", parsed.Version)
	}
	if len(parsed.Runs) != 1 {
		t.Fatalf("runs = %d", len(parsed.Runs))
	}
	run := parsed.Runs[0]
	if run.Tool.Driver.Name != "preflight" {
		t.Fatalf("driver = %q", run.Tool.Driver.Name)
	}
	if len(run.Tool.Driver.Rules) != len(GoiabadaRules()) {
		t.Fatalf("rules = %d, want %d", len(run.Tool.Driver.Rules), len(GoiabadaRules()))
	}
	found := false
	for _, r := range run.Results {
		if r.RuleID != "goiabada/admin-console-secret" {
			continue
		}
		found = true
		if r.Level != "error" {
			t.Errorf("level = %q", r.Level)
		}
		if !strings.Contains(r.Message.Text, "client secret") {
			t.Errorf("message = %q", r.Message.Text)
		}
		if len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "test.env" {
			t.Errorf("locations = %+v", r.Locations)
		}
	}
	if !found {
		t.Fatal("secret finding missing from SARIF results")
	}
}

func TestSARIFEmptyResultsIsArray(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(SARIF(GoiabadaRules(), Report{Adapter: "goiabada"}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"results":[]`) {
		t.Fatalf("empty results not an array: %s", raw)
	}
}
