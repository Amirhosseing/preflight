package preflight

import (
	"fmt"
	"io"
	"strings"
)

// WriteGitHubAnnotations writes findings as GitHub Actions workflow commands
// so they appear inline on pull requests and commit diffs without requiring
// a separate SARIF upload step.
func WriteGitHubAnnotations(w io.Writer, report Report) error {
	for _, f := range report.Findings {
		command := "notice"
		switch f.Severity {
		case SeverityError:
			command = "error"
		case SeverityWarning:
			command = "warning"
		}
		props := make([]string, 0, 3)
		if f.File != "" {
			props = append(props, "file="+workflowEscapeProperty(f.File))
		}
		if f.Line > 0 {
			props = append(props, fmt.Sprintf("line=%d", f.Line))
		}
		if f.RuleID != "" {
			props = append(props, "title="+workflowEscapeProperty("preflight "+f.RuleID))
		}
		message := f.Message
		if f.Suggestion != "" {
			message += "\nFix: " + f.Suggestion
		}
		line := "::" + command
		if len(props) > 0 {
			line += " " + strings.Join(props, ",")
		}
		line += "::" + workflowEscapeData(message) + "\n"
		if _, err := io.WriteString(w, line); err != nil {
			return err
		}
	}
	return nil
}

func workflowEscapeData(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}

func workflowEscapeProperty(s string) string {
	s = workflowEscapeData(s)
	s = strings.ReplaceAll(s, ":", "%3A")
	s = strings.ReplaceAll(s, ",", "%2C")
	return s
}
