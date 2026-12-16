package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Amirhosseing/preflight/internal/preflight"
)

var version = "0.3.4"

const usage = `preflight - runtime-aware configuration preflight

Usage:
  preflight check [flags]
  preflight baseline [flags]
  preflight rules [-adapter NAME] [-format text|json]
  preflight explain [-adapter NAME] RULE-ID
  preflight version

Flags for check:
  -adapter goiabada     config adapter, or "auto" to detect from the path/env
  -path .               directory holding config, or a config file
  -env-file FILE        explicit dotenv/config file (overrides -path)
  -from-env             read the process environment instead of a file
  -format text          output format: text, json, sarif, junit, markdown, codeclimate, csv or html
  -output FILE          write the report to FILE instead of stdout
  -sarif-output FILE    also write a SARIF report to FILE
  -baseline FILE        suppress accepted findings from a JSON baseline
  -warn-days N          warn about baseline entries expiring within N days
  -github-summary       append a Markdown summary to GITHUB_STEP_SUMMARY
  -github-output        write findings/errors/warnings/notes to GITHUB_OUTPUT
  -annotations          emit GitHub Actions annotations for findings
  -fail-on error        exit 1 on findings at or above: error, warning, note, none

Flags for baseline:
  -adapter goiabada     config adapter, or "auto"
  -path .               directory holding config, or a config file
  -env-file FILE        explicit dotenv/config file (overrides -path)
  -from-env             read the process environment instead of a file
  -expires YYYY-MM-DD   baseline expiry date (default: 30 days from today)
  -days N               days until expiry (default 30)
  -reason TEXT          reason recorded on every baseline entry
  -output FILE          write the baseline JSON to FILE instead of stdout
  -prune FILE           remove expired entries from an existing baseline file

Exit codes:
  0  no findings at or above -fail-on
  1  findings at or above -fail-on
  2  usage or I/O error

The checks mirror the rules each product applies at start and on write; see
docs/checks.md and "preflight rules".
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "preflight %s\n", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "explain":
		return runExplain(args[1:], stdout, stderr)
	case "baseline":
		return runBaseline(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adapter := fs.String("adapter", "", "adapter name; omit to list adapters")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *adapter == "" {
		infos := preflight.AdapterInfos()
		switch *format {
		case "text":
			for _, info := range infos {
				rules, _ := preflight.Rules(info.Name)
				fmt.Fprintf(stdout, "%-14s %2d rules  %s\n", info.Name, len(rules), info.Description)
				if info.VerifiedVersion != "" {
					fmt.Fprintf(stdout, "               verified: %s (%s)\n", info.VerifiedVersion, info.SourceURL)
				}
			}
			return 0
		case "json":
			type row struct {
				preflight.AdapterInfo
				Rules int `json:"rules"`
			}
			rows := make([]row, 0, len(infos))
			for _, info := range infos {
				rules, _ := preflight.Rules(info.Name)
				rows = append(rows, row{AdapterInfo: info, Rules: len(rules)})
			}
			return writeJSON(stdout, stderr, rows)
		default:
			fmt.Fprintf(stderr, "invalid -format %q: use text or json\n", *format)
			return 2
		}
	}
	rules, err := preflight.Rules(*adapter)
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	info, _ := preflight.AdapterInfoFor(*adapter)
	switch *format {
	case "text":
		fmt.Fprintf(stdout, "Adapter: %s\n", info.Name)
		if info.Description != "" {
			fmt.Fprintf(stdout, "Description: %s\n", info.Description)
		}
		if info.VerifiedVersion != "" {
			fmt.Fprintf(stdout, "Verified: %s (%s)\n", info.VerifiedVersion, info.SourceURL)
		}
		for _, r := range rules {
			fmt.Fprintf(stdout, "\n%s  [%s]\n  %s\n", r.ID, r.DefaultSeverity, r.Title)
			if r.Description != "" {
				fmt.Fprintf(stdout, "  %s\n", r.Description)
			}
			if r.Reference != "" {
				fmt.Fprintf(stdout, "  reference: %s\n", r.Reference)
			}
			fmt.Fprintf(stdout, "  docs: %s\n", preflight.RuleHelpURI(r.ID))
		}
		return 0
	case "json":
		type ruleJSON struct {
			preflight.Rule
			HelpURI string `json:"help_uri"`
		}
		rows := make([]ruleJSON, 0, len(rules))
		for _, r := range rules {
			rows = append(rows, ruleJSON{Rule: r, HelpURI: preflight.RuleHelpURI(r.ID)})
		}
		payload := struct {
			Adapter preflight.AdapterInfo `json:"adapter"`
			Rules   []ruleJSON            `json:"rules"`
		}{info, rows}
		return writeJSON(stdout, stderr, payload)
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text or json\n", *format)
		return 2
	}
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	_, _ = stdout.Write(append(raw, '\n'))
	return 0
}

func runExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adapter := fs.String("adapter", "", "only look in this adapter")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: preflight explain [-adapter NAME] RULE-ID")
		return 2
	}
	ruleID := fs.Arg(0)
	name, rule, info, ok := preflight.LookupRule(ruleID)
	if !ok || (*adapter != "" && *adapter != name) {
		fmt.Fprintf(stderr, "unknown rule %q\n", ruleID)
		return 2
	}
	fmt.Fprintf(stdout, "Rule: %s\nAdapter: %s\nSeverity: %s\nTitle: %s\nDescription: %s\n",
		rule.ID, name, rule.DefaultSeverity, rule.Title, rule.Description)
	if rule.Reference != "" {
		fmt.Fprintf(stdout, "Reference: %s\n", rule.Reference)
	}
	if info.VerifiedVersion != "" {
		fmt.Fprintf(stdout, "Verified: %s (%s)\n", info.VerifiedVersion, info.SourceURL)
	}
	fmt.Fprintf(stdout, "Docs: %s\n", preflight.RuleHelpURI(rule.ID))
	return 0
}

func runReport(adapter, target string, fromEnv bool) (preflight.Report, []string, error) {
	if adapter == "auto" {
		return preflight.RunAuto(target, fromEnv)
	}
	report, err := preflight.Run(adapter, target, fromEnv)
	if err != nil {
		return preflight.Report{}, nil, err
	}
	return report, []string{adapter}, nil
}

func runBaseline(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adapter := fs.String("adapter", "goiabada", "configuration adapter or auto")
	path := fs.String("path", ".", "directory holding config, or a config file")
	envFile := fs.String("env-file", "", "explicit dotenv/config file")
	fromEnv := fs.Bool("from-env", false, "read the process environment instead of a file")
	expires := fs.String("expires", "", "baseline expiry date YYYY-MM-DD")
	days := fs.Int("days", 0, "days until expiry")
	reason := fs.String("reason", "", "reason recorded on baseline entries")
	output := fs.String("output", "", "write baseline JSON to this file")
	prune := fs.String("prune", "", "remove expired entries from an existing baseline file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *prune != "" {
		b, err := preflight.LoadBaseline(*prune)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
		pruned, removed := b.Prune(time.Now())
		raw, err := json.MarshalIndent(pruned, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
		raw = append(raw, '\n')
		if *output == "" {
			if _, err := stdout.Write(raw); err != nil {
				fmt.Fprintln(stderr, "preflight:", err)
				return 2
			}
		} else if err := os.WriteFile(*output, raw, 0o644); err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
		fmt.Fprintf(stderr, "baseline: pruned %d expired entries, %d remaining\n", len(removed), len(pruned.Entries))
		return 0
	}
	if *expires != "" && *days != 0 {
		fmt.Fprintln(stderr, "use either -expires or -days, not both")
		return 2
	}
	var end time.Time
	if *expires != "" {
		parsed, err := time.Parse("2006-01-02", *expires)
		if err != nil {
			fmt.Fprintf(stderr, "invalid -expires %q: use YYYY-MM-DD\n", *expires)
			return 2
		}
		end = parsed
	} else {
		d := *days
		if d == 0 {
			d = 30
		}
		if d < 1 {
			fmt.Fprintln(stderr, "-days must be at least 1")
			return 2
		}
		end = time.Now().AddDate(0, 0, d)
	}
	target := *path
	if *envFile != "" {
		target = *envFile
	}
	report, _, err := runReport(*adapter, target, *fromEnv)
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	baseline := preflight.GenerateBaseline(report.Findings, end, *reason)
	raw, err := json.MarshalIndent(baseline, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	raw = append(raw, '\n')
	if *output == "" {
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	} else if err := os.WriteFile(*output, raw, 0o644); err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	fmt.Fprintf(stderr, "baseline: %d entries accepted until %s\n", len(baseline.Entries), end.Format("2006-01-02"))
	return 0
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adapter := fs.String("adapter", "goiabada", "configuration adapter")
	path := fs.String("path", ".", "directory holding config, or a config file")
	envFile := fs.String("env-file", "", "explicit dotenv/config file")
	fromEnv := fs.Bool("from-env", false, "read the process environment")
	format := fs.String("format", "text", "text, json, sarif, junit, markdown, codeclimate, csv or html")
	output := fs.String("output", "", "write the report to this file")
	sarifOutput := fs.String("sarif-output", "", "also write SARIF to this file")
	baselineFile := fs.String("baseline", "", "JSON baseline of accepted findings with expiry")
	warnDays := fs.Int("warn-days", 0, "warn about baseline entries expiring within N days")
	githubSummary := fs.Bool("github-summary", false, "append a Markdown summary to GITHUB_STEP_SUMMARY")
	githubOutput := fs.Bool("github-output", false, "write outputs to GITHUB_OUTPUT")
	annotations := fs.Bool("annotations", false, "emit GitHub Actions annotations for findings")
	failOn := fs.String("fail-on", "error", "error, warning, note or none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	threshold, err := preflight.ParseSeverity(*failOn)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *warnDays < 0 {
		fmt.Fprintln(stderr, "-warn-days must be zero or greater")
		return 2
	}
	var baseline *preflight.Baseline
	if *baselineFile != "" {
		baseline, err = preflight.LoadBaseline(*baselineFile)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}
	target := *path
	if *envFile != "" {
		target = *envFile
	}
	report, adapterNames, err := runReport(*adapter, target, *fromEnv)
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	if baseline != nil {
		now := time.Now()
		remaining, suppressed, expired := baseline.Apply(report.Findings, now)
		report.Findings = remaining
		for _, e := range expired {
			fmt.Fprintf(stderr, "baseline entry expired: %s (expired %s)\n", e.RuleID, e.Expires)
		}
		if suppressed > 0 {
			fmt.Fprintf(stderr, "baseline suppressed %d finding(s)\n", suppressed)
		}
		for _, e := range baseline.Expiring(now, *warnDays) {
			fmt.Fprintf(stderr, "baseline entry expiring soon: %s (expires %s)\n", e.RuleID, e.Expires)
		}
	}

	if *annotations {
		if err := preflight.WriteGitHubAnnotations(stderr, report); err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}

	rules, rulesErr := preflight.RulesFor(adapterNames)
	var rendered []byte
	switch *format {
	case "text":
		rendered = renderWith(func(w io.Writer) error { return preflight.WriteText(w, report) })
	case "json":
		rendered = renderWith(func(w io.Writer) error { return preflight.WriteJSON(w, report) })
	case "sarif":
		if rulesErr != nil {
			fmt.Fprintln(stderr, "preflight:", rulesErr)
			return 2
		}
		rendered = renderJSON(preflight.SARIF(rules, report))
	case "junit":
		if rulesErr != nil {
			fmt.Fprintln(stderr, "preflight:", rulesErr)
			return 2
		}
		rendered = renderWith(func(w io.Writer) error { return preflight.WriteJUnit(w, report, rules) })
	case "markdown":
		rendered = renderWith(func(w io.Writer) error { return preflight.WriteMarkdown(w, report) })
	case "codeclimate":
		rendered = renderWith(func(w io.Writer) error { return preflight.WriteCodeClimate(w, report) })
	case "csv":
		rendered = renderWith(func(w io.Writer) error { return preflight.WriteCSV(w, report) })
	case "html":
		rendered = renderWith(func(w io.Writer) error { return preflight.WriteHTML(w, report) })
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text, json, sarif, junit, markdown, codeclimate, csv or html\n", *format)
		return 2
	}
	if rendered == nil {
		return 2
	}
	if *output == "" {
		if _, err := stdout.Write(rendered); err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	} else if err := os.WriteFile(*output, rendered, 0o644); err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}

	if *sarifOutput != "" {
		if rulesErr != nil {
			fmt.Fprintln(stderr, "preflight:", rulesErr)
			return 2
		}
		doc, jerr := json.MarshalIndent(preflight.SARIF(rules, report), "", "  ")
		if jerr != nil {
			fmt.Fprintln(stderr, "preflight:", jerr)
			return 2
		}
		if err := os.WriteFile(*sarifOutput, append(doc, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}

	if *githubSummary {
		if summaryPath := os.Getenv("GITHUB_STEP_SUMMARY"); summaryPath != "" {
			md := renderWith(func(w io.Writer) error { return preflight.WriteMarkdown(w, report) })
			if md == nil {
				return 2
			}
			f, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				fmt.Fprintln(stderr, "preflight:", err)
				return 2
			}
			_, werr := f.Write(append(md, '\n'))
			cerr := f.Close()
			if werr != nil {
				fmt.Fprintln(stderr, "preflight:", werr)
				return 2
			}
			if cerr != nil {
				fmt.Fprintln(stderr, "preflight:", cerr)
				return 2
			}
		}
	}

	if *githubOutput {
		if outputPath := os.Getenv("GITHUB_OUTPUT"); outputPath != "" {
			s := report.Summarize()
			lines := fmt.Sprintf("findings=%d\nerrors=%d\nwarnings=%d\nnotes=%d\nadapter=%s\nadapters=%s\n",
				len(report.Findings), s.Errors, s.Warnings, s.Notes, *adapter, strings.Join(adapterNames, ","))
			if *sarifOutput != "" {
				lines += "sarif-file=" + *sarifOutput + "\n"
			}
			f, err := os.OpenFile(outputPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				fmt.Fprintln(stderr, "preflight:", err)
				return 2
			}
			_, werr := f.WriteString(lines)
			cerr := f.Close()
			if werr != nil {
				fmt.Fprintln(stderr, "preflight:", werr)
				return 2
			}
			if cerr != nil {
				fmt.Fprintln(stderr, "preflight:", cerr)
				return 2
			}
		}
	}

	if report.AtLeast(threshold) {
		return 1
	}
	return 0
}

func renderWith(fn func(io.Writer) error) []byte {
	var b strings.Builder
	if err := fn(&b); err != nil {
		return nil
	}
	return []byte(b.String())
}

func renderJSON(v any) []byte {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil
	}
	return append(raw, '\n')
}
