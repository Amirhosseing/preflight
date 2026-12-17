// Command preflight-harness runs pinned upstream product images against the
// repository's configuration fixtures and compares the observed runtime
// behavior with Preflight's static verdict.
//
// The harness is opt-in and never part of `preflight check`: it pulls Docker
// images and starts containers locally, then asserts agreement between the
// product and the static rules. It exists to keep the rule catalog honest as
// upstream products evolve.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/preflight/internal/preflight"
	"gopkg.in/yaml.v3"
)

// Manifest is the harness configuration file.
type Manifest struct {
	Version  int              `yaml:"version"`
	Defaults HarnessDefaults  `yaml:"defaults"`
	Entries  []HarnessFixture `yaml:"entries"`
}

// HarnessDefaults are the shared timeouts.
type HarnessDefaults struct {
	StartupSeconds     int `yaml:"startup_seconds"`
	PullTimeoutSeconds int `yaml:"pull_timeout_seconds"`
}

// HarnessFixture is one pinned image plus the fixture it should be judged on.
type HarnessFixture struct {
	Adapter      string   `yaml:"adapter" json:"adapter"`
	Image        string   `yaml:"image" json:"image"`
	Fixture      string   `yaml:"fixture" json:"fixture"`
	Mount        string   `yaml:"mount,omitempty" json:"mount,omitempty"`
	EnvFile      string   `yaml:"env_file,omitempty" json:"env_file,omitempty"`
	Args         []string `yaml:"args" json:"args,omitempty"`
	ExtraArgs    []string `yaml:"extra_args,omitempty" json:"extra_args,omitempty"`
	ReadyLog     string   `yaml:"ready_log,omitempty" json:"ready_log,omitempty"`
	ReadOnlyRoot bool     `yaml:"read_only_root,omitempty" json:"read_only_root,omitempty"`
	Expected     string   `yaml:"expected" json:"expected"`
	Notes        string   `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// Outcome is the comparison for one fixture.
type Outcome struct {
	Fixture  HarnessFixture      `json:"fixture"`
	Runtime  string              `json:"runtime"`
	Static   string              `json:"static"`
	Agree    bool                `json:"agree"`
	Detail   string              `json:"detail,omitempty"`
	Findings []preflight.Finding `json:"findings,omitempty"`
	LogTail  string              `json:"log_tail,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preflight-harness", flag.ContinueOnError)
	fs.SetOutput(stderr)
	manifestPath := fs.String("manifest", filepath.Join("harness", "manifest.yaml"), "harness manifest")
	version := fs.String("version", "0.5.0", "preflight version reported by the tool")
	format := fs.String("format", "text", "text or json")
	output := fs.String("output", "", "write the report to this file")
	filter := fs.String("adapter", "", "comma-separated adapters to run")
	planOnly := fs.Bool("plan", false, "print the plan without pulling images or starting containers")
	skipPull := fs.Bool("skip-pull", false, "use local images without pulling")
	dockerBin := fs.String("docker", "docker", "docker binary")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		fmt.Fprintln(stderr, "preflight-harness:", err)
		return 2
	}
	var manifest Manifest
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		fmt.Fprintln(stderr, "preflight-harness: parse manifest:", err)
		return 2
	}
	if err := validateManifest(manifest); err != nil {
		fmt.Fprintln(stderr, "preflight-harness:", err)
		return 2
	}
	wanted := map[string]bool{}
	for _, name := range strings.Split(*filter, ",") {
		if name = strings.TrimSpace(name); name != "" {
			wanted[name] = true
		}
	}
	root := filepath.Dir(*manifestPath)
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	startup := time.Duration(manifest.Defaults.StartupSeconds) * time.Second
	if startup <= 0 {
		startup = 25 * time.Second
	}
	pullTimeout := time.Duration(manifest.Defaults.PullTimeoutSeconds) * time.Second
	if pullTimeout <= 0 {
		pullTimeout = 180 * time.Second
	}
	var outcomes []Outcome
	mismatches := 0
	for _, entry := range manifest.Entries {
		if len(wanted) > 0 && !wanted[entry.Adapter] {
			continue
		}
		fixturePath := entry.Fixture
		if !filepath.IsAbs(fixturePath) {
			fixturePath = filepath.Join(root, entry.Fixture)
		}
		staticReport, err := preflight.Run(entry.Adapter, fixturePath, false)
		if err != nil {
			fmt.Fprintf(stderr, "preflight-harness: %s: %v\n", entry.Fixture, err)
			return 2
		}
		staticVerdict := verdictFromReport(staticReport)
		outcome := Outcome{Fixture: entry, Static: staticVerdict, Findings: staticReport.Findings}
		if *planOnly {
			outcome.Runtime = "not-run"
			outcome.Agree = entry.Expected == staticVerdict
			if !outcome.Agree {
				mismatches++
				outcome.Detail = fmt.Sprintf("plan mismatch: fixture expects %q but Preflight says %q", entry.Expected, staticVerdict)
			}
			outcomes = append(outcomes, outcome)
			continue
		}
		if !*skipPull {
			if err := dockerPull(*dockerBin, entry.Image, pullTimeout, stderr); err != nil {
				outcome.Runtime = "pull-failed"
				outcome.Detail = err.Error()
				mismatches++
				outcomes = append(outcomes, outcome)
				continue
			}
		}
		observed, logTail, err := dockerObserve(*dockerBin, entry, fixturePath, startup)
		outcome.Runtime = observed
		outcome.LogTail = logTail
		if err != nil {
			outcome.Detail = err.Error()
		}
		outcome.Agree = observed == entry.Expected && staticVerdict == entry.Expected
		if !outcome.Agree {
			mismatches++
			if outcome.Detail == "" {
				outcome.Detail = fmt.Sprintf("runtime=%q static=%q expected=%q", observed, staticVerdict, entry.Expected)
			}
		}
		outcomes = append(outcomes, outcome)
	}
	sort.SliceStable(outcomes, func(i, j int) bool {
		if outcomes[i].Fixture.Adapter != outcomes[j].Fixture.Adapter {
			return outcomes[i].Fixture.Adapter < outcomes[j].Fixture.Adapter
		}
		return outcomes[i].Fixture.Fixture < outcomes[j].Fixture.Fixture
	})
	var data []byte
	switch *format {
	case "json":
		payload := struct {
			Version    string    `json:"version"`
			Plan       bool      `json:"plan"`
			Outcomes   []Outcome `json:"outcomes"`
			Mismatches int       `json:"mismatches"`
			Agree      bool      `json:"agree"`
		}{Version: *version, Plan: *planOnly, Outcomes: outcomes, Mismatches: mismatches, Agree: mismatches == 0}
		data, _ = json.MarshalIndent(payload, "", "  ")
		data = append(data, '\n')
	case "text":
		data = []byte(renderText(*version, outcomes, *planOnly))
	default:
		fmt.Fprintf(stderr, "invalid -format %q: use text or json\n", *format)
		return 2
	}
	if *output != "" {
		if err := os.WriteFile(*output, data, 0o644); err != nil {
			fmt.Fprintln(stderr, "preflight-harness:", err)
			return 2
		}
	} else if _, err := stdout.Write(data); err != nil {
		return 2
	}
	if mismatches > 0 {
		return 1
	}
	return 0
}

func validateManifest(manifest Manifest) error {
	if len(manifest.Entries) == 0 {
		return fmt.Errorf("manifest has no entries")
	}
	seen := map[string]bool{}
	for i, entry := range manifest.Entries {
		if entry.Adapter == "" || entry.Image == "" || entry.Fixture == "" {
			return fmt.Errorf("entry %d: adapter, image and fixture are required", i)
		}
		if entry.Expected != "start" && entry.Expected != "fail" {
			return fmt.Errorf("entry %d (%s): expected must be start or fail", i, entry.Fixture)
		}
		key := entry.Adapter + "|" + entry.Fixture + "|" + entry.Expected
		if seen[key] {
			return fmt.Errorf("entry %d: duplicate %s", i, key)
		}
		seen[key] = true
	}
	return nil
}

// verdictFromReport maps a static report to "start" or "fail" using the same
// rule that decides CI failures: any error-severity finding means the product
// should refuse to start or reject the value.
func verdictFromReport(report preflight.Report) string {
	for _, f := range report.Findings {
		if f.Severity == preflight.SeverityError {
			return "fail"
		}
	}
	return "start"
}

func dockerPull(dockerBin, image string, timeout time.Duration, stderr io.Writer) error {
	cmd := exec.Command(dockerBin, "pull", "--quiet", image)
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("docker pull %s: %w", image, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("docker pull %s: %w", image, err)
		}
		return nil
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		return fmt.Errorf("docker pull %s exceeded %s", image, timeout)
	}
}

// dockerObserve starts the pinned image with the fixture and reports whether it
// started or failed. A container counts as started when it is still running
// after the startup window or when the ready log appears; it counts as failed
// when it exits before producing the ready log.
func dockerObserve(dockerBin string, entry HarnessFixture, fixturePath string, startup time.Duration) (string, string, error) {
	fixturePath, err := filepath.Abs(fixturePath)
	if err != nil {
		return "error", "", err
	}
	envPath := ""
	if entry.EnvFile != "" {
		envPath = entry.EnvFile
		if !filepath.IsAbs(envPath) {
			envPath = filepath.Join(filepath.Dir(fixturePath), filepath.Base(envPath))
		}
		if _, err := os.Stat(envPath); err != nil {
			envPath = ""
		}
	}
	name := fmt.Sprintf("preflight-harness-%d", time.Now().UnixNano())
	args := []string{"run", "--rm", "--name", name}
	if entry.ReadOnlyRoot {
		args = append(args, "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/vault/file", "--tmpfs", "/openbao/file")
	}
	if entry.Mount != "" {
		args = append(args, "-v", filepath.ToSlash(fixturePath)+":"+entry.Mount+":ro")
	}
	if envPath != "" {
		args = append(args, "--env-file", filepath.ToSlash(envPath))
	}
	args = append(args, entry.Image)
	args = append(args, entry.Args...)
	args = append(args, entry.ExtraArgs...)
	cmd := exec.Command(dockerBin, args...)
	var log bytes.Buffer
	cmd.Stdout = &log
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		return "error", "", fmt.Errorf("docker run %s: %w", entry.Image, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.After(startup)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	stop := func() {
		_ = exec.Command(dockerBin, "stop", "--time", "2", name).Run()
	}
	for {
		select {
		case err := <-done:
			tail := tailLines(log.String(), 8)
			if entry.ReadyLog != "" && !strings.Contains(log.String(), entry.ReadyLog) {
				return "fail", tail, nil
			}
			if err != nil {
				return "fail", tail, nil
			}
			return "start", tail, nil
		case <-ticker.C:
			if entry.ReadyLog != "" && strings.Contains(log.String(), entry.ReadyLog) {
				stop()
				<-done
				return "start", tailLines(log.String(), 8), nil
			}
		case <-deadline:
			running := containerRunning(dockerBin, name)
			stop()
			<-done
			if running {
				return "start", tailLines(log.String(), 8), nil
			}
			return "fail", tailLines(log.String(), 8), nil
		}
	}
}

func containerRunning(dockerBin, name string) bool {
	out, err := exec.Command(dockerBin, "inspect", "-f", "{{.State.Running}}", name).Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "true"
}

func tailLines(text string, n int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func renderText(version string, outcomes []Outcome, plan bool) string {
	var b strings.Builder
	mode := "runtime comparison"
	if plan {
		mode = "plan only"
	}
	fmt.Fprintf(&b, "preflight harness %s: %d fixture(s), %s\n\n", version, len(outcomes), mode)
	fmt.Fprintf(&b, "%-14s %-28s %-8s %-8s %-8s %s\n", "ADAPTER", "FIXTURE", "EXPECT", "STATIC", "RUNTIME", "RESULT")
	for _, o := range outcomes {
		result := "agree"
		if !o.Agree {
			result = "MISMATCH"
		}
		fmt.Fprintf(&b, "%-14s %-28s %-8s %-8s %-8s %s\n",
			o.Fixture.Adapter, filepath.Base(o.Fixture.Fixture), o.Fixture.Expected, o.Static, o.Runtime, result)
		if o.Detail != "" {
			fmt.Fprintf(&b, "  detail: %s\n", o.Detail)
		}
	}
	agree := 0
	for _, o := range outcomes {
		if o.Agree {
			agree++
		}
	}
	fmt.Fprintf(&b, "\n%d/%d agree\n", agree, len(outcomes))
	return b.String()
}
