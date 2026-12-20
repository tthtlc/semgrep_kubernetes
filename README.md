# k8s-vuln-scanner

A semgrep-based source scanner for the Kubernetes codebase. The pipeline reads
one or more rulebook markdown files, extracts every fenced `yaml` semgrep
config from them, runs semgrep over a source tree, and prints a
severity-sorted summary of the JSON report.

## Layout

```
.
├── Dockerfile
├── go.mod
├── main.go
├── vuln_pattern.md      # CVE rulebook: 12 standalone semgrep configs
├── patterns_100.md      # 100-pattern Go/K8s rulebook: 9 configs, 100 rules
├── 100_pattern.md       # catalogue the 100 rules implement
├── myrun.sh             # build + scan wrapper (uses both rulebooks)
├── semgrep_security_scanner.md
└── out/                 # report output (created by run instructions)
```

## Run locally

```bash
# semgrep must be on PATH (pip install 'setuptools<81' semgrep==1.90.0)
go build -o scanner .

mkdir -p out
./scanner \
  --patterns vuln_pattern.md \
  --patterns patterns_100.md \
  --dir ../kubernetes \
  --out out/semgrep_report.json
```

Or simply run the wrapper, which builds the binary and uses both rulebooks:

```bash
./myrun.sh ../kubernetes
```

The Kubernetes checkout used here lives at `../kubernetes` relative to this
directory. Scanning the whole tree is slow because it includes `vendor/`; a
targeted first pass is much faster:

```bash
./scanner --patterns vuln_pattern.md --patterns patterns_100.md \
  --dir ../kubernetes/pkg/volume --out out/report-volume.json
./scanner --patterns vuln_pattern.md --patterns patterns_100.md \
  --dir ../kubernetes/staging/src/k8s.io/kube-aggregator \
  --out out/report-aggregator.json
```

## Run in Docker

```bash
mkdir -p out
docker build -t k8s-vuln-scanner .

docker run --rm \
  -v "$(pwd)/../kubernetes:/src:ro" \
  -v "$(pwd)/out:/out" \
  k8s-vuln-scanner
```

To scan a subdirectory, override the command:

```bash
docker run --rm \
  -v "$(pwd)/../kubernetes/pkg/volume:/src:ro" \
  -v "$(pwd)/out:/out" \
  k8s-vuln-scanner \
  --patterns /work/vuln_pattern.md \
  --patterns /work/patterns_100.md \
  --dir /src --out /out/report-volume.json
```

## Output

* Full findings: `semgrep_report.json` (standard semgrep JSON schema).
* Console summary: findings grouped by rule ID with `file:line` locations.
* Non-fatal semgrep warnings (partial parses, malformed test fixtures) are
  counted in the summary and recorded in the JSON `errors` array.

The harness passes `--no-git-ignore` so the scan covers every file in the
target tree. Without it semgrep only scans git-tracked files, and source drops
that are tarballs or uninitialized submodules (like this checkout of
`../kubernetes`) yield zero findings.

Exit codes:

| code | meaning |
| ---- | ------- |
| 0    | no findings |
| 1    | findings present |
| 2    | scanner error (bad rulebook, missing semgrep, unreadable report) |

## Rulebook notes

* `vuln_pattern.md` holds 12 fenced `yaml` blocks. Each block is a complete
  semgrep config; add or remove blocks without touching the Go pipeline.
* `patterns_100.md` implements the 100-pattern catalogue in `100_pattern.md`
  as 100 executable Semgrep rules across 9 config blocks (injection, path
  traversal, cryptography, secrets, auth, concurrency, deserialization,
  Kubernetes-specific, and miscellaneous checks). Rule IDs are prefixed
  `go100-NN-` and map 1:1 to the catalogue.
* `--patterns` is repeatable, so any number of rulebooks can be scanned in one
  pass. `myrun.sh` passes both `vuln_pattern.md` and `patterns_100.md`.
* The CVE rules cover CVE-2024-10220, CVE-2024-9042, CVE-2023-3676/3955,
  CVE-2022-3172, CVE-2021-25741, CVE-2019-11253, CVE-2020-8554,
  CVE-2023-2431/2024-3177, CVE-2021-25737, two generic Go hardening checks,
  and two manifest hardening checks (hostPath, `CAP_SYS_ADMIN`).
* Semgrep OSS taint analysis is intra-procedural by default. Cross-function
  flows need Semgrep Pro or a dedicated data-flow engine.
* Findings are triage aids, not proof that a CVE is present: version-specific
  fixes may already be in the tree, and pattern rules miss logic flaws. The
  100-pattern rules intentionally over-approximate and will produce audit
  noise on a tree as large as `../kubernetes`.
