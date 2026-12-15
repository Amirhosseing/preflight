// Package preflight implements a runtime-aware configuration preflight:
// checks that a self-hosted security product's configuration is not only
// syntactically valid, but accepted by the product's own rules.
package preflight

import "fmt"

// Severity is the level of a finding. SARIF maps it to error, warning or note.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
)

// Finding is one failed check.
type Finding struct {
	RuleID     string   `json:"rule_id"`
	Title      string   `json:"title"`
	Severity   Severity `json:"severity"`
	Message    string   `json:"message"`
	Suggestion string   `json:"suggestion,omitempty"`
	// File and Line point at the configuration source when it has one.
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// Rule describes a check for the report and SARIF output.
type Rule struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// DefaultSeverity is used for SARIF rule metadata; a finding may still
	// report a lower severity (for example a missing optional value).
	DefaultSeverity Severity `json:"default_severity"`
	// Reference identifies where in the upstream product the rule comes from.
	Reference string `json:"reference,omitempty"`
}

// AdapterInfo describes an adapter and the upstream version its rules were
// verified against.
type AdapterInfo struct {
	Name            string   `json:"name"`
	Description     string   `json:"description,omitempty"`
	VerifiedVersion string   `json:"verified_version,omitempty"`
	SourceURL       string   `json:"source_url,omitempty"`
	DefaultFiles    []string `json:"default_files,omitempty"`
	EnvBased        bool     `json:"env_based"`
}

// FileSource is a parsed configuration file handed to a file-based adapter.
type FileSource struct {
	File string
	Dir  string
	Raw  []byte
}

// Report is the result of one preflight run.
type Report struct {
	Adapter  string    `json:"adapter"`
	Path     string    `json:"path"`
	Findings []Finding `json:"findings"`
}

// Summary counts findings by severity.
type Summary struct {
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Notes    int `json:"notes"`
}

// Summarize counts the report's findings.
func (r Report) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityError:
			s.Errors++
		case SeverityWarning:
			s.Warnings++
		case SeverityNote:
			s.Notes++
		}
	}
	return s
}

// AtLeast reports whether any finding is at or above threshold, where the
// order is note < warning < error. An empty threshold (fail-on none) never
// fails.
func (r Report) AtLeast(threshold Severity) bool {
	if threshold == "" {
		return false
	}
	for _, f := range r.Findings {
		if severityRank(f.Severity) >= severityRank(threshold) {
			return true
		}
	}
	return false
}

func severityRank(s Severity) int {
	switch s {
	case SeverityError:
		return 3
	case SeverityWarning:
		return 2
	case SeverityNote:
		return 1
	default:
		return 0
	}
}

// ParseSeverity reads a CLI threshold.
func ParseSeverity(raw string) (Severity, error) {
	switch raw {
	case "error":
		return SeverityError, nil
	case "warning":
		return SeverityWarning, nil
	case "note":
		return SeverityNote, nil
	case "none":
		return "", nil
	default:
		return "", fmt.Errorf("invalid severity %q: use error, warning, note or none", raw)
	}
}
