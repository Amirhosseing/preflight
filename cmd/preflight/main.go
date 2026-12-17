package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/preflight/internal/preflight"
)

var version = "0.5.0"

const usage = `preflight - runtime-aware configuration preflight

Usage:
  preflight check [flags]
  preflight render [flags]        Helm/Kustomize value resolution (local)
  preflight baseline [flags]
  preflight doctor [-path DIR] [-format text|json]
  preflight rules [-adapter NAME] [-format text|json]
  preflight explain [-adapter NAME] RULE-ID
  preflight version

Flags for check:
  -adapter auto         adapter, comma-separated adapters, or "auto"
  -path .               directory holding config, or a config file
  -env-file FILE        explicit dotenv/config file (overrides -path)
  -from-env             read the process environment instead of a file
  -config FILE          repository config (default: search for .preflight.yaml)
  -profile NAME         baseline (error), hardened (warning) or strict (note)
  -exclude GLOBS        comma-separated path globs to skip
  -changed-only         only scan files changed in git
  -since REF            git ref for -changed-only (default: working tree)
  -allow-empty          return success when no configuration is found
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
  -adapter auto         adapter, comma-separated adapters, or "auto"
  -path .               directory holding config, or a config file
  -env-file FILE        explicit dotenv/config file (overrides -path)
  -from-env             read the process environment instead of a file
  -config FILE          repository config
  -exclude GLOBS        comma-separated path globs to skip
  -changed-only         only accept findings from files changed in git
  -since REF            git ref for -changed-only
  -expires YYYY-MM-DD   baseline expiry date (default: 30 days from today)
  -days N               days until expiry (default 30)
  -reason TEXT          reason recorded on every baseline entry
  -owner TEXT           owner recorded on every baseline entry
  -output FILE          write the baseline JSON to FILE instead of stdout
  -prune FILE           remove expired entries from an existing baseline file

Flags for render (Helm/Kustomize, resolved locally without helm or kustomize):
  -path .               chart directory (Chart.yaml) or kustomize root
  -values FILES         comma-separated Helm values overlays, applied in order
  -set PAIRS            comma-separated Helm overrides, e.g. image.tag=26.0
  -namespace NAME       namespace written into rendered objects
  -check                run the detected adapters against rendered output
  -fail-on error        exit 1 on rendered findings at or above this severity
  -format yaml          yaml, json or markdown
  -output FILE          write the rendered report to FILE
  -output-dir DIR       write each rendered document to DIR for review

Inline waivers:
  Add a comment near a finding to accept it without a baseline entry:
    # preflight:ignore RULE-ID owner=@team reason="why" expires=2027-01-01
    # preflight:ignore-file RULE-ID
  Use * as the rule ID to accept every rule in that file.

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
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "render":
		return runRender(args[1:], stdout, stderr)
	case "action":
		return runAction(args[1:], stdout, stderr)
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

func runReport(adapter, target string, fromEnv bool, opts preflight.Options) (preflight.Report, []string, error) {
	if adapter == "" || adapter == "auto" {
		return preflight.RunAutoOptions(target, fromEnv, opts)
	}
	names := splitList(adapter)
	root := target
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		root = filepath.Dir(root)
	}
	report := preflight.Report{Adapter: strings.Join(names, ","), Path: target}
	if fromEnv {
		report.Path = "(process environment)"
	}
	for _, name := range names {
		r, err := preflight.Run(name, target, fromEnv)
		if err != nil {
			return preflight.Report{}, nil, err
		}
		findings, err := preflight.FilterFindings(r.Findings, root, opts)
		if err != nil {
			return preflight.Report{}, nil, err
		}
		report.Findings = append(report.Findings, findings...)
		if len(names) == 1 {
			report.Adapter = name
			report.Path = r.Path
		}
	}
	preflight.SortFindings(report.Findings)
	return report, names, nil
}

func runBaseline(args []string, stdout, stderr io.Writer) int {
	cfgPath := prescanValue(args, "config")
	pathArg := prescanValue(args, "path")
	if cfgPath == "" {
		cfgPath = preflight.FindConfig(pathArg)
	}
	var cfg preflight.FileConfig
	if cfgPath != "" {
		var err error
		cfg, err = preflight.LoadConfig(cfgPath)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}
	adapterDefault := "auto"
	if cfg.AdapterValue() != "" {
		adapterDefault = cfg.AdapterValue()
	}
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adapter := fs.String("adapter", adapterDefault, "configuration adapter, comma-separated list or auto")
	path := fs.String("path", ".", "directory holding config, or a config file")
	envFile := fs.String("env-file", "", "explicit dotenv/config file")
	fromEnv := fs.Bool("from-env", false, "read the process environment instead of a file")
	fs.String("config", cfgPath, "repository config file")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", cfg.ChangedOnly, "only accept findings from files changed in git")
	since := fs.String("since", cfg.Since, "git ref for -changed-only")
	profile := fs.String("profile", cfg.Profile, "baseline, hardened or strict")
	expires := fs.String("expires", "", "baseline expiry date YYYY-MM-DD")
	days := fs.Int("days", 0, "days until expiry")
	reason := fs.String("reason", "", "reason recorded on baseline entries")
	owner := fs.String("owner", "", "owner recorded on baseline entries")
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
	if _, err := preflight.ProfileFailOn(*profile); err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	opts := cfg.Options()
	opts.Exclude = append(opts.Exclude, splitList(*exclude)...)
	opts.ChangedOnly = *changedOnly
	opts.Since = *since
	target := *path
	if *envFile != "" {
		target = *envFile
	}
	report, _, err := runReport(*adapter, target, *fromEnv, opts)
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	baseline := preflight.GenerateBaselineWithOwner(report.Findings, end, *reason, *owner)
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
	cfgPath := prescanValue(args, "config")
	pathArg := prescanValue(args, "path")
	if cfgPath == "" {
		cfgPath = preflight.FindConfig(pathArg)
	}
	var cfg preflight.FileConfig
	if cfgPath != "" {
		var err error
		cfg, err = preflight.LoadConfig(cfgPath)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}
	adapterDefault := "auto"
	if cfg.AdapterValue() != "" {
		adapterDefault = cfg.AdapterValue()
	}
	failOnDefault := "error"
	if cfg.FailOn != "" {
		failOnDefault = cfg.FailOn
	}
	if cfg.Profile != "" {
		sev, err := preflight.ProfileFailOn(cfg.Profile)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
		if sev != "" {
			failOnDefault = sev
		}
	}
	formatDefault := "text"
	if cfg.Format != "" {
		formatDefault = cfg.Format
	}
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adapter := fs.String("adapter", adapterDefault, "configuration adapter, comma-separated list or auto")
	path := fs.String("path", ".", "directory holding config, or a config file")
	envFile := fs.String("env-file", "", "explicit dotenv/config file")
	fromEnv := fs.Bool("from-env", false, "read the process environment")
	fs.String("config", cfgPath, "repository config file")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", cfg.ChangedOnly, "only scan files changed in git")
	since := fs.String("since", cfg.Since, "git ref for -changed-only")
	profile := fs.String("profile", cfg.Profile, "baseline, hardened or strict")
	format := fs.String("format", formatDefault, "text, json, sarif, junit, markdown, codeclimate, csv or html")
	output := fs.String("output", "", "write the report to this file")
	sarifOutput := fs.String("sarif-output", "", "also write SARIF to this file")
	baselineFile := fs.String("baseline", cfg.Baseline, "JSON baseline of accepted findings with expiry")
	warnDays := fs.Int("warn-days", cfg.WarnDays, "warn about baseline entries expiring within N days")
	allowEmpty := fs.Bool("allow-empty", cfg.AllowEmpty, "return success when no configuration is found")
	githubSummary := fs.Bool("github-summary", false, "append a Markdown summary to GITHUB_STEP_SUMMARY")
	githubOutput := fs.Bool("github-output", false, "write outputs to GITHUB_OUTPUT")
	annotations := fs.Bool("annotations", false, "emit GitHub Actions annotations for findings")
	failOn := fs.String("fail-on", failOnDefault, "error, warning, note or none")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	profileName := cfg.Profile
	if setFlags["profile"] {
		profileName = *profile
	}
	if profileName != "" && !setFlags["fail-on"] {
		sev, err := preflight.ProfileFailOn(profileName)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
		if sev != "" {
			*failOn = sev
		}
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
	baselinePath := cfg.Baseline
	if setFlags["baseline"] {
		baselinePath = *baselineFile
	} else if baselinePath != "" && !filepath.IsAbs(baselinePath) {
		baselinePath = filepath.Join(cfg.Dir, baselinePath)
	}
	var baseline *preflight.Baseline
	if baselinePath != "" {
		baseline, err = preflight.LoadBaseline(baselinePath)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}
	target := *path
	if *envFile != "" {
		target = *envFile
	}
	opts := preflight.Options{
		Exclude:     append(append([]string(nil), cfg.Exclude...), splitList(*exclude)...),
		ChangedOnly: *changedOnly,
		Since:       *since,
	}
	report, adapterNames, err := runReport(*adapter, target, *fromEnv, opts)
	if err != nil {
		fmt.Fprintln(stderr, "preflight:", err)
		return 2
	}
	if len(adapterNames) == 0 {
		if *allowEmpty || opts.ChangedOnly || len(opts.Exclude) > 0 {
			fmt.Fprintln(stdout, "No configuration found.")
			return 0
		}
		fmt.Fprintf(stderr, "preflight: no adapter detected in %s\n", target)
		return 2
	}
	var inlineSuppressed, inlineExpired int
	report.Findings, inlineSuppressed, inlineExpired = preflight.ApplyInlineWaivers(report.Findings, time.Now())
	if inlineSuppressed > 0 {
		fmt.Fprintf(stderr, "inline waivers suppressed %d finding(s)\n", inlineSuppressed)
	}
	if inlineExpired > 0 {
		fmt.Fprintf(stderr, "inline waiver expired for %d finding(s); fix or remove the directive\n", inlineExpired)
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

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "directory holding config, or a config file")
	configPath := fs.String("config", "", "repository config file")
	exclude := fs.String("exclude", "", "comma-separated path globs to skip")
	changedOnly := fs.Bool("changed-only", false, "only inspect files changed in git")
	since := fs.String("since", "", "git ref for -changed-only")
	format := fs.String("format", "text", "text or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	cfgPath := *configPath
	if cfgPath == "" {
		cfgPath = preflight.FindConfig(*path)
	}
	var cfg preflight.FileConfig
	if cfgPath != "" {
		var err error
		cfg, err = preflight.LoadConfig(cfgPath)
		if err != nil {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}
	opts := cfg.Options()
	opts.Exclude = append(opts.Exclude, splitList(*exclude)...)
	opts.ChangedOnly = *changedOnly
	opts.Since = *since
	dets, err := preflight.DetectOptions(*path, false, opts)
	if err != nil {
		if strings.Contains(err.Error(), "no recognized") || strings.Contains(err.Error(), "no adapter config matched") {
			dets = nil
		} else {
			fmt.Fprintln(stderr, "preflight:", err)
			return 2
		}
	}
	type doctorRow struct {
		Adapter         string `json:"adapter"`
		Path            string `json:"path"`
		Rules           int    `json:"rules"`
		VerifiedVersion string `json:"verified_version,omitempty"`
		SourceURL       string `json:"source_url,omitempty"`
		Description     string `json:"description,omitempty"`
	}
	rows := make([]doctorRow, 0, len(dets))
	for _, det := range dets {
		rules, _ := preflight.Rules(det.Adapter)
		info, _ := preflight.AdapterInfoFor(det.Adapter)
		rows = append(rows, doctorRow{
			Adapter: det.Adapter, Path: det.Path, Rules: len(rules),
			VerifiedVersion: info.VerifiedVersion, SourceURL: info.SourceURL, Description: info.Description,
		})
	}
	if *format == "json" {
		payload := struct {
			Target     string      `json:"target"`
			Detections []doctorRow `json:"detections"`
		}{Target: *path, Detections: rows}
		return writeJSON(stdout, stderr, payload)
	}
	if *format != "text" {
		fmt.Fprintf(stderr, "invalid -format %q: use text or json\n", *format)
		return 2
	}
	fmt.Fprintf(stdout, "target: %s\ndetected: %d adapter config(s)\n", *path, len(rows))
	for _, row := range rows {
		fmt.Fprintf(stdout, "  %s  [%s]  %d rules\n", row.Path, row.Adapter, row.Rules)
		if row.VerifiedVersion != "" {
			fmt.Fprintf(stdout, "    verified: %s (%s)\n", row.VerifiedVersion, row.SourceURL)
		}
	}
	return 0
}

func prescanValue(args []string, name string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if (arg == "-"+name || arg == "--"+name) && i+1 < len(args) {
			return args[i+1]
		}
		for _, prefix := range []string{"-" + name + "=", "--" + name + "="} {
			if strings.HasPrefix(arg, prefix) {
				return strings.TrimPrefix(arg, prefix)
			}
		}
	}
	return ""
}

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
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
