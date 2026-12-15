package preflight

import (
	"strings"
)

// SARIF 2.1.0 output, enough for GitHub code scanning and other SARIF readers.
type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string              `json:"id"`
	Name                 string              `json:"name,omitempty"`
	ShortDescription     sarifMessage        `json:"shortDescription"`
	FullDescription      *sarifMessage       `json:"fullDescription,omitempty"`
	DefaultConfiguration *sarifConfiguration `json:"defaultConfiguration,omitempty"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func sarifLevel(s Severity) string {
	switch s {
	case SeverityError:
		return "error"
	case SeverityWarning:
		return "warning"
	case SeverityNote:
		return "note"
	default:
		return "warning"
	}
}

// SARIF builds a SARIF 2.1.0 log for the report. rules is the adapter's full
// rule catalog, so consumers can render rule help even for rules that did not
// fire on this run.
func SARIF(rules []Rule, report Report) sarifLog {
	driverRules := make([]sarifRule, 0, len(rules))
	for _, r := range rules {
		desc := sarifMessage{Text: r.Description}
		driverRules = append(driverRules, sarifRule{
			ID:                   r.ID,
			Name:                 r.Title,
			ShortDescription:     sarifMessage{Text: r.Title},
			FullDescription:      &desc,
			DefaultConfiguration: &sarifConfiguration{Level: sarifLevel(r.DefaultSeverity)},
		})
	}
	results := make([]sarifResult, 0, len(report.Findings))
	for _, f := range report.Findings {
		text := f.Message
		if f.Suggestion != "" {
			text += "\nFix: " + f.Suggestion
		}
		res := sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: text},
		}
		if f.File != "" {
			loc := sarifLocation{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: strings.ReplaceAll(f.File, `\`, "/")},
				},
			}
			if f.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
			}
			res.Locations = []sarifLocation{loc}
		}
		results = append(results, res)
	}
	return sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "preflight",
				InformationURI: "https://github.com/Amirhosseing/preflight",
				Rules:          driverRules,
			}},
			Results: results,
		}},
	}
}
