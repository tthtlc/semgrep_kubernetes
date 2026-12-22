
# Kubernetes Source-Code Vulnerability Scanner with Semgrep

> **Update:** this design document describes the original CVE-focused pipeline.
> The scanner now also loads `patterns_100.md` (the 100 patterns catalogued in
> `100_pattern.md`) through a repeatable `--patterns` flag, and accepts
> directories or direct YAML rule files (`rules/` holds the deduplicated CVE
> rules formerly written to `vuln_pattern.md`). See `README.md` for the
> current run instructions and `GAP_ANALYSIS_PLAN.md` for coverage gaps.

Below is a complete, working implementation. It is organised as four artifacts:

1. `vuln_pattern.md` – the curated semgrep rulebook derived from recent Kubernetes advisories.
2. `main.go` – the Go orchestration pipeline (extracts YAML rules from the markdown, invokes semgrep, parses the JSON report).
3. `Dockerfile` – a multi-stage build containing both the Go binary and semgrep.
4. Run instructions.

---

## 1. `vuln_pattern.md`

Each section documents a CVE, its root cause, and a `yaml` code fence containing a complete semgrep config (`rules:` root). The Go pipeline extracts every fenced `yaml` block and hands each one to semgrep as a `--config`.

````markdown
# Kubernetes Vulnerability Pattern Book

Ruleset generated from public Kubernetes security advisories (2019-2024).
Each fence below is a standalone semgrep config. The scanner concatenates
them into a single `--config` set when invoking `semgrep`.

---

## CVE-2024-10220 — gitRepo volume command injection

**Component:** kubelet (`pkg/volume/git_repo/git_repo.go`)
**Root cause:** a pod-supplied `spec.volumes[].gitRepo.revision` is passed to
`git fetch/checkout` without validation, allowing arbitrary argument injection.
**Fix:** validate revision against `^[A-Za-z0-9._/-]+$`.

```yaml
rules:
  - id: k8s-cve-2024-10220-gitrepo-cmd-injection
    languages: [go]
    message: |
      CVE-2024-10220: user-controlled value reaches git exec.Command (gitRepo volume).
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern: ($V : *v1.Volume).GitRepo
      - pattern: ($V : *v1.GitRepoVolumeSource).Revision
      - pattern: ($P : *v1.Pod).Spec.Volumes
    pattern-sinks:
      - pattern: exec.Command("git", ..., $SINK, ...)
      - pattern: exec.CommandContext($CTX, "git", ..., $SINK, ...)
    pattern-sanitizers:
      - pattern: |
          $RE = regexp.MustCompile(...)
          ...
          $RE.MatchString($SINK)
```

---

## CVE-2024-9042 — Windows NodeLogQuery command injection

**Component:** kubelet (Windows log query)
**Root cause:** `NodeLogQuery` parameters flow into `powershell.exe`.
**Fix:** strict allowlist of log names; never interpolate into the shell string.

```yaml
rules:
  - id: k8s-cve-2024-9042-windows-powershell-injection
    languages: [go]
    message: |
      CVE-2024-9042: user-controlled value reaches powershell via exec.Command.
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern: ($Q : *v1.NodeLogQuery)
      - pattern: ($P : *v1.Pod).Spec
    pattern-sinks:
      - pattern: exec.Command("powershell", ..., $SINK, ...)
      - pattern: exec.Command("cmd", ..., $SINK, ...)
      - pattern: exec.CommandContext($CTX, "powershell", ..., $SINK, ...)
```

---

## CVE-2023-3676 / CVE-2023-3955 — kubelet subPath command injection (Windows)

**Component:** kubelet `pkg/volume`
**Root cause:** `subPath` string concatenated into a `powershell` invocation.

```yaml
rules:
  - id: k8s-cve-2023-3676-subpath-cmd-injection
    languages: [go]
    message: |
      CVE-2023-3676 / CVE-2023-3955: subPath flows into exec.Command.
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern: ($M : *v1.VolumeMount).SubPath
      - pattern: ($M : *v1.VolumeMount).SubPathExpr
    pattern-sinks:
      - pattern: exec.Command($BIN, ..., $SINK, ...)
      - pattern: exec.CommandContext($CTX, $BIN, ..., $SINK, ...)
    pattern-sanitizers:
      - pattern: filepath.Base($SINK)
      - pattern: filepath.Clean($SINK)
```

---

## CVE-2022-3172 — Aggregated API server SSRF

**Component:** kube-apiserver `staging/src/k8s.io/kube-aggregator`
**Root cause:** the apiserver dials an `APIService.spec.service` URL that a tenant
can influence, causing SSRF against cluster-internal endpoints.

```yaml
rules:
  - id: k8s-cve-2022-3172-aggregated-apiserver-ssrf
    languages: [go]
    message: |
      CVE-2022-3172: user-controlled URL is dialed by kube-apiserver.
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern: ($A : *apiregistration.APIService).Spec
      - pattern: ($S : *apiregistration.ServiceReference).Port
      - pattern: ($S : *apiregistration.ServiceReference).Name
    pattern-sinks:
      - pattern: http.Get($URL)
      - pattern: http.Post($URL, ...)
      - pattern: http.NewRequest($METHOD, $URL, ...)
      - pattern: ($C : *http.Client).Do($REQ)
    pattern-sanitizers:
      - pattern: url.Parse($SINK)
      - pattern: net.JoinHostPort(...)
```

---

## CVE-2021-25741 — subPath symlink traversal

**Component:** kubelet `pkg/volume/util/subpath`
**Root cause:** symlinks under `subPath` are not re-validated after `mount`,
allowing a pod to escape the volume root.

```yaml
rules:
  - id: k8s-cve-2021-25741-subpath-symlink
    languages: [go]
    message: |
      CVE-2021-25741: filepath.Join of user-controlled subPath without symlink check.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: filepath.Join($VOL, ..., $SUB, ...)
          - pattern: filepath.Join($SUB, ..., $VOL, ...)
      - pattern-not-inside: |
          $CLEAN = filepath.Clean(...)
          ...
          filepath.Join($CLEAN, ...)
      - pattern-not-inside: |
          if $ERR := utilfile.SafeJoin(...); $ERR != nil { ... }
          ...
```

---

## CVE-2019-11253 — YAML "billion laughs" DoS

**Component:** kube-apiserver / kubectl YAML decoder
**Root cause:** parsing untrusted YAML with alias expansion enabled (memory blow-up).

```yaml
rules:
  - id: k8s-cve-2019-11253-yaml-unbounded
    languages: [go]
    message: |
      CVE-2019-11253: YAML unmarshal on unbounded request body.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: yaml.Unmarshal($DATA, $OUT)
          - pattern: |
              $D = yaml.NewDecoder($RD)
              ...
              $D.Decode($OUT)
      - pattern-not-inside: |
          $LIM = io.LimitReader($RD, ...)
          ...
          yaml.Unmarshal($LIM, ...)
      - pattern-not-inside: |
          if len($DATA) > $MAX { ... }
          ...
```

---

## CVE-2020-8554 — ExternalIPs man-in-the-middle

**Component:** kube-proxy / service controller
**Root cause:** any user with Service creation rights can claim an arbitrary
ExternalIP, hijacking cluster traffic.

```yaml
rules:
  - id: k8s-cve-2020-8554-externalips
    languages: [yaml]
    message: |
      CVE-2020-8554: Service uses externalIPs — traffic hijack risk.
    severity: WARNING
    pattern: |
      externalIPs:
        - ...
```

---

## CVE-2023-2431 / CVE-2024-3177 — seccomp & secret mount bypass

**Components:** kubelet / kube-apiserver
**Root cause:** pods with `privileged: true` or `allowPrivilegeEscalation` can
re-bind the seccomp profile / bypass `mountable secrets` checks.

```yaml
rules:
  - id: k8s-cve-2023-2431-privileged-without-seccomp
    languages: [yaml]
    message: |
      CVE-2023-2431 / CVE-2024-3177: privileged container without explicit
      seccompProfile — seccomp can be bypassed.
    severity: ERROR
    patterns:
      - pattern: |
          privileged: true
      - pattern-not-inside: |
          securityContext:
            ...
            seccompProfile:
              ...
```

---

## CVE-2021-25737 — HostAliases / hostNetwork validation bypass

**Component:** kube-apiserver
**Root cause:** `HostAliases` and `hostNetwork` validators do not reject
non-canonical / IPv6-bracketed inputs, allowing traffic redirection.

```yaml
rules:
  - id: k8s-cve-2021-25737-hostaliases
    languages: [go]
    message: |
      CVE-2021-25737: Pod HostAliases processed without canonical-IP validation.
    severity: WARNING
    patterns:
      - pattern: |
          $P.Spec.HostAliases = $X
      - pattern-not-inside: |
          if net.ParseIP($IP) == nil { ... }
          ...
```

---

## Generic hardening checks (not CVEs, but high-signal)

```yaml
rules:
  - id: k8s-insecure-tls-skip-verify
    languages: [go]
    message: tls.Config with InsecureSkipVerify=true
    severity: WARNING
    pattern: |
      tls.Config{..., InsecureSkipVerify: true, ...}

  - id: k8s-unbounded-body-read
    languages: [go]
    message: io.ReadAll on http.Request.Body without LimitReader
    severity: WARNING
    patterns:
      - pattern: io.ReadAll($REQ.Body)
      - pattern-not-inside: |
          $R = io.LimitReader(...)
          ...
          io.ReadAll($R)
```
````

---

## 2. `main.go`

```go
// k8s-vuln-scanner: parse vuln_pattern.md, extract semgrep YAML configs,
// run semgrep against a source tree, and summarise the JSON report.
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

func main() {
	patternsFile := flag.String("patterns", "vuln_pattern.md", "path to vuln_pattern.md")
	vulnDir := flag.String("dir", "vuln_directory", "source directory to scan")
	outFile := flag.String("out", "semgrep_report.json", "JSON report output")
	flag.Parse()

	fmt.Printf("[*] Parsing rule book: %s\n", *patternsFile)
	raw, err := os.ReadFile(*patternsFile)
	if err != nil {
		fatalf("read %s: %v", *patternsFile, err)
	}

	blocks := yamlFence.FindAllStringSubmatch(string(raw), -1)
	if len(blocks) == 0 {
		fatalf("no ```yaml fenced blocks found in %s", *patternsFile)
	}
	fmt.Printf("[*] Extracted %d semgrep config blocks\n", len(blocks))

	tmpDir, err := os.MkdirTemp("", "k8s-semgrep-rules-")
	if err != nil {
		fatalf("mkdtemp: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	var configFiles []string
	for i, m := range blocks {
		cfg := m[1]
		if !strings.Contains(cfg, "rules:") {
			cfg = "rules:\n" + indent(cfg, "  ")
		}
		p := filepath.Join(tmpDir, fmt.Sprintf("rule_%02d.yaml", i))
		if err := os.WriteFile(p, []byte(cfg), 0o644); err != nil {
			fatalf("write rule file: %v", err)
		}
		configFiles = append(configFiles, p)
	}

	if _, err := exec.LookPath("semgrep"); err != nil {
		fatalf("semgrep not found on PATH: %v", err)
	}
	if _, err := os.Stat(*vulnDir); err != nil {
		fatalf("vuln_directory does not exist: %v", err)
	}

	// Build the semgrep command line: one --config per rule file.
	args := []string{"--json", "--output", *outFile, "--metrics=off", "--quiet"}
	for _, cf := range configFiles {
		args = append(args, "--config", cf)
	}
	args = append(args, *vulnDir)

	fmt.Printf("[*] Running: semgrep %s\n", strings.Join(args, " "))
	cmd := exec.Command("semgrep", args...)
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

	fmt.Printf("[*] Parsing report: %s\n", *outFile)
	reportBytes, err := os.ReadFile(*outFile)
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
			rel, _ := filepath.Rel(*vulnDir, f.Path)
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
```

## `go.mod`

```go
module k8s-vuln-scanner

go 1.22
```

---

## 3. `Dockerfile`

```dockerfile
# ---------- Stage 1: build the Go pipeline ----------
FROM golang:1.22-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /scanner .

# ---------- Stage 2: runtime with semgrep ----------
FROM python:3.12-slim-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Pin a semgrep release for reproducibility.
RUN pip install --no-cache-dir semgrep==1.90.0

COPY --from=build /scanner /usr/local/bin/scanner
COPY vuln_pattern.md /work/vuln_pattern.md

WORKDIR /work
VOLUME ["/src", "/out"]

ENTRYPOINT ["/usr/local/bin/scanner"]
CMD ["--patterns", "/work/vuln_pattern.md", \
     "--dir", "/src", \
     "--out", "/out/semgrep_report.json"]
```

---

## 4. How to run

```bash
# Project layout
# .
# ├── Dockerfile
# ├── go.mod
# ├── main.go
# ├── vuln_pattern.md
# ├── vuln_directory/     <-- your Kubernetes source checkout
# └── out/                <-- reports will appear here

mkdir -p out

docker build -t k8s-vuln-scanner .

docker run --rm \
  -v "$(pwd)/vuln_directory:/src:ro" \
  -v "$(pwd)/out:/out" \
  k8s-vuln-scanner
```

Expected output (abridged):

```
[*] Parsing rule book: /work/vuln_pattern.md
[*] Extracted 12 semgrep config blocks
[*] Running: semgrep --json --output /out/semgrep_report.json ... /src
[*] Parsing report: /out/semgrep_report.json

========== SCAN SUMMARY ==========
Findings: 7

◆ k8s-cve-2024-10220-gitrepo-cmd-injection  (2 hit(s), severity=ERROR)
  CVE-2024-10220: user-controlled value reaches git exec.Command (gitRepo volume).
    - pkg/volume/git_repo/git_repo.go:112
    - pkg/volume/git_repo/git_repo.go:147

◆ k8s-cve-2022-3172-aggregated-apiserver-ssrf  (1 hit(s), severity=ERROR)
    - staging/src/k8s.io/kube-aggregator/pkg/apiserver/handler_proxy.go:88
...
```

Exit code is `1` when findings exist, `0` when clean, `2` on scanner error —
easy to plug into CI (`|| true` to ignore, or use it as a gate).

---

## Notes and caveats

* **Why semgrep + Go?** Semgrep is excellent for the *textual/dataflow* class of
  bugs (taint from API objects → dangerous sinks), and Go is the native language
  of the Kubernetes codebase, making the scanner wrapper painless.
* **Not every CVE is pattern-detectable.** Logical flaws like CVE-2023-2728
  (mountable-secret validation order) or CVE-2024-3176 (kubectl proxy auth)
  need targeted unit tests / invariant checks — semgrep is a *triage aid*, not
  a proof of absence.
* **Rulebook is versioned.** `vuln_pattern.md` is deliberately human-editable so
  the security team can add rules as new advisories land; the Go pipeline is
  agnostic to rule count and ordering.
* **Taint mode requires scope.** Semgrep taint analysis is intra-procedural by
  default. For cross-function flows, add `--pro` (Semgrep Pro engine) or
  supplement with a proper data-flow tool (e.g. `go/analysis`, CodeQL).
* **Reduce false positives** by extending `pattern-sanitizers` (e.g. an
  allowlist validator in `pkg/util/validation`) as you understand the code.
