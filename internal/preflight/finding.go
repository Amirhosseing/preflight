package preflight

// lookupRule finds a rule in an adapter's catalog and panics on an internal
// mistake, so a typo in a rule ID fails tests loudly.
func lookupRule(rules []Rule, id string) Rule {
	for _, r := range rules {
		if r.ID == id {
			return r
		}
	}
	panic("unknown rule " + id)
}

func findingForRule(rules []Rule, id string, env Env, key string, severity Severity, message, suggestion string) Finding {
	r := lookupRule(rules, id)
	if severity == "" {
		severity = r.DefaultSeverity
	}
	return Finding{
		RuleID:     r.ID,
		Title:      r.Title,
		Severity:   severity,
		Message:    message,
		Suggestion: suggestion,
		File:       env.File,
		Line:       env.Line(key),
	}
}

func fileFinding(rules []Rule, src FileSource, id string, severity Severity, message, suggestion string) Finding {
	r := lookupRule(rules, id)
	if severity == "" {
		severity = r.DefaultSeverity
	}
	return Finding{
		RuleID:     r.ID,
		Title:      r.Title,
		Severity:   severity,
		Message:    message,
		Suggestion: suggestion,
		File:       src.File,
		Line:       sourceLine(src.Raw, r.ID),
	}
}

// sourceLine finds a rough 1-based line for file findings. It is best-effort
// and returns 0 when it cannot point at a useful line.
func sourceLine(raw []byte, _ string) int {
	if len(raw) == 0 {
		return 0
	}
	return 0
}
