package preflight

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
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
	ID                   string               `json:"id"`
	Name                 string               `json:"name,omitempty"`
	ShortDescription     sarifMessage         `json:"shortDescription"`
	FullDescription      *sarifMessage        `json:"fullDescription,omitempty"`
	Help                 *sarifMessage        `json:"help,omitempty"`
	HelpURI              string               `json:"helpUri,omitempty"`
	DefaultConfiguration *sarifConfiguration  `json:"defaultConfiguration,omitempty"`
	Properties           *sarifRuleProperties `json:"properties,omitempty"`
}

type sarifRuleProperties struct {
	Tags             []string `json:"tags,omitempty"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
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

// sarifSecuritySeverity maps a finding severity to GitHub's numeric
// security-severity property. GitHub uses this to display a severity badge
// for code scanning alerts.
func sarifSecuritySeverity(s Severity) string {
	switch s {
	case SeverityError:
		return "8.0"
	case SeverityWarning:
		return "5.0"
	case SeverityNote:
		return "2.0"
	default:
		return "5.0"
	}
}

// RuleHelpURI is the documentation link for a rule ID.
func RuleHelpURI(ruleID string) string {
	return "https://github.com/Amirhosseing/preflight/blob/main/docs/checks.md#" + strings.ToLower(strings.ReplaceAll(ruleID, "/", ""))
}

// SARIF builds a SARIF 2.1.0 log for the report. rules is the adapter's full
// rule catalog, so consumers can render rule help even for rules that did not
// fire on this run.
func SARIF(rules []Rule, report Report) sarifLog {
	driverRules := make([]sarifRule, 0, len(rules))
	for _, r := range rules {
		desc := sarifMessage{Text: r.Description}
		helpText := r.Description
		helpMarkdown := r.Description
		if r.Reference != "" {
			helpText += "\nReference: " + r.Reference
			helpMarkdown += "\n\nReference: " + r.Reference
		}
		tags := []string{"security", "configuration"}
		if adapter, _, ok := strings.Cut(r.ID, "/"); ok && adapter != "" {
			tags = append(tags, adapter)
		}
		driverRules = append(driverRules, sarifRule{
			ID:                   r.ID,
			Name:                 r.Title,
			ShortDescription:     sarifMessage{Text: r.Title},
			FullDescription:      &desc,
			Help:                 &sarifMessage{Text: helpText, Markdown: helpMarkdown},
			HelpURI:              RuleHelpURI(r.ID),
			DefaultConfiguration: &sarifConfiguration{Level: sarifLevel(r.DefaultSeverity)},
			Properties: &sarifRuleProperties{
				Tags:             tags,
				SecuritySeverity: sarifSecuritySeverity(r.DefaultSeverity),
			},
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
			PartialFingerprints: map[string]string{
				"preflight/v1": sarifFingerprint(f),
			},
		}
		if f.File != "" {
			loc := sarifLocation{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: sarifURI(f.File)},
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

func sarifFingerprint(f Finding) string {
	h := sha256.New()
	_, _ = h.Write([]byte(f.RuleID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(filepath.ToSlash(f.File)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(f.Message))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func sarifURI(file string) string {
	file = filepath.Clean(file)
	if filepath.IsAbs(file) {
		if wd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(wd, file); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				file = rel
			}
		}
	}
	return strings.ReplaceAll(filepath.ToSlash(file), " ", "%20")
}
