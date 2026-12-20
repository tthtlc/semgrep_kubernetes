// k8s-vuln-scanner: parse one or more rulebook markdown files, extract semgrep
// YAML configs, run semgrep against a source tree, and summarise the JSON report.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type SemgrepResult struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
		Col  int `json:"col"`
	} `json:"start"`
	Extra struct {
		Message  string `json:"message"`
		Severity string `json:"severity"`
		Metadata struct {
			CVE []string `json:"cve,omitempty"`
		} `json:"metadata"`
	} `json:"extra"`
}

type SemgrepReport struct {
	Results []SemgrepResult `json:"results"`
	Errors  []any           `json:"errors"`
}

var yamlFence = regexp.MustCompile("(?s)```yaml\\s*\\n(.*?)```")

// stringList is a repeatable string flag: --patterns a.md --patterns b.md.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	var patternsFiles stringList
	flag.Var(&patternsFiles, "patterns", "path to a rulebook markdown file (repeatable; default vuln_pattern.md)")
	vulnDir := flag.String("dir", "vuln_directory", "source directory to scan")
	outFile := flag.String("out", "semgrep_report.json", "JSON report output")
	flag.Parse()

	if len(patternsFiles) == 0 {
		patternsFiles = append(patternsFiles, "vuln_pattern.md")
	}

	tmpDir, err := os.MkdirTemp("", "k8s-semgrep-rules-")
	if err != nil {
		fatalf("mkdtemp: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	var configFiles []string
	blockIndex := 0
	for _, patternsFile := range patternsFiles {
		fmt.Printf("[*] Parsing rule book: %s\n", patternsFile)
		raw, err := os.ReadFile(patternsFile)
		if err != nil {
			fatalf("read %s: %v", patternsFile, err)
		}

		blocks := yamlFence.FindAllStringSubmatch(string(raw), -1)
		if len(blocks) == 0 {
			fatalf("no ```yaml fenced blocks found in %s", patternsFile)
		}
		fmt.Printf("[*] Extracted %d semgrep config blocks from %s\n", len(blocks), patternsFile)

		for _, m := range blocks {
			cfg := m[1]
			if !strings.Contains(cfg, "rules:") {
				cfg = "rules:\n" + indent(cfg, "  ")
			}
			p := filepath.Join(tmpDir, fmt.Sprintf("rule_%03d.yaml", blockIndex))
			blockIndex++
			if err := os.WriteFile(p, []byte(cfg), 0o644); err != nil {
				fatalf("write rule file: %v", err)
			}
			configFiles = append(configFiles, p)
		}
	}

	if _, err := exec.LookPath("semgrep"); err != nil {
		fatalf("semgrep not found on PATH: %v", err)
	}
	absVulnDir, err := filepath.Abs(*vulnDir)
	if err != nil {
		fatalf("resolve %s: %v", *vulnDir, err)
	}
	if _, err := os.Stat(absVulnDir); err != nil {
		fatalf("vuln_directory does not exist: %v", err)
	}
	absOutFile, err := filepath.Abs(*outFile)
	if err != nil {
		fatalf("resolve %s: %v", *outFile, err)
	}

	// Build the semgrep command line: one --config per rule file.
	//
	// semgrep namespaces rule IDs by the config path it was given
	// ("<dir>.<rule-id>"). Running semgrep from inside tmpDir with bare
	// filenames keeps the report's check_id equal to the rule id.
	// --no-git-ignore keeps semgrep from limiting the scan to `git ls-files`
	// output. Source drops are often tarballs or uninitialized submodules,
	// where the default behavior scans zero files.
	args := []string{"--json", "--output", absOutFile, "--metrics=off", "--quiet", "--no-git-ignore"}
	for _, cf := range configFiles {
		args = append(args, "--config", filepath.Base(cf))
	}
	args = append(args, absVulnDir)

	fmt.Printf("[*] Running: semgrep %s\n", strings.Join(args, " "))
	cmd := exec.Command("semgrep", args...)
	cmd.Dir = tmpDir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	runErr := cmd.Run()
	// semgrep exits 1 when findings are present — that's not an error for us.
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			// findings — fine
		} else {
			fmt.Fprintf(os.Stderr, "[!] semgrep exited with %v (continuing to parse report)\n", runErr)
		}
	}

	fmt.Printf("[*] Parsing report: %s\n", absOutFile)
	reportBytes, err := os.ReadFile(absOutFile)
	if err != nil {
		fatalf("read report: %v", err)
	}
	var report SemgrepReport
	if err := json.Unmarshal(reportBytes, &report); err != nil {
		fatalf("parse report: %v", err)
	}

	// Sort by severity then path.
	sevRank := map[string]int{"ERROR": 0, "WARNING": 1, "INFO": 2}
	sort.SliceStable(report.Results, func(i, j int) bool {
		a, b := report.Results[i], report.Results[j]
		if sevRank[a.Extra.Severity] != sevRank[b.Extra.Severity] {
			return sevRank[a.Extra.Severity] < sevRank[b.Extra.Severity]
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Start.Line < b.Start.Line
	})

	// Print findings grouped by rule.
	fmt.Printf("\n========== SCAN SUMMARY ==========\n")
	fmt.Printf("Findings: %d\n\n", len(report.Results))
	if len(report.Errors) > 0 {
		fmt.Printf("Semgrep warnings: %d (partial parses; details in the JSON report)\n\n", len(report.Errors))
	}
	byRule := map[string][]SemgrepResult{}
	for _, r := range report.Results {
		byRule[r.CheckID] = append(byRule[r.CheckID], r)
	}
	ids := make([]string, 0, len(byRule))
	for id := range byRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		findings := byRule[id]
		fmt.Printf("◆ %s  (%d hit(s), severity=%s)\n", id, len(findings), findings[0].Extra.Severity)
		head := findings[0].Extra.Message
		if len(head) > 240 {
			head = head[:240] + "..."
		}
		fmt.Printf("  %s\n", strings.ReplaceAll(strings.TrimSpace(head), "\n", " "))
		for _, f := range findings {
			rel, _ := filepath.Rel(absVulnDir, f.Path)
			fmt.Printf("    - %s:%d\n", rel, f.Start.Line)
		}
		fmt.Println()
	}

	if len(report.Results) > 0 {
		os.Exit(1) // signal findings to CI
	}
}

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n") + "\n"
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "[x] "+format+"\n", a...)
	os.Exit(2)
}
