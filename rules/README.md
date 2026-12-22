# Curated Kubernetes CVE rules

These YAML files are the clean, deduplicated rule set recovered from
`/tmp/rules`. Each file is a standalone Semgrep config with one rule.

## Cleanup applied to `/tmp/rules`

The source directory contained 170 files, not 170 distinct rules:

* 149 valid rule YAML files collapsed to **12 unique configs / 13 unique
  rules** (many byte-identical copies, plus quote-only serialization variants).
* 4 files were unparseable YAML variants with unquoted `($X : *Type)` patterns.
* 16 files were Semgrep's internal YAML rule-validator JSON
  (`yaml.semgrep.duplicate-id`, `missing-message-field`, etc.), not security
  rules.
* `semgrep-test/` and `semgrep-test-report.json` were a throwaway test fixture
  and its JSON report.

Only the 13 unique vulnerability rules are kept here. The two rules that
shared one config block in the markdown rulebook were split into separate
files for easier maintenance.

## Rules

| File | Covers |
| ---- | ------ |
| `k8s-cve-2024-10220-gitrepo-cmd-injection.yaml` | gitRepo revision command injection |
| `k8s-cve-2024-9042-windows-powershell-injection.yaml` | Windows NodeLogQuery PowerShell injection |
| `k8s-cve-2023-3676-subpath-cmd-injection.yaml` | kubelet subPath command injection (CVE-2023-3676/3955) |
| `k8s-cve-2022-3172-aggregated-apiserver-ssrf.yaml` | aggregated API server SSRF |
| `k8s-cve-2021-25741-subpath-symlink.yaml` | subPath symlink traversal |
| `k8s-cve-2019-11253-yaml-unbounded.yaml` | YAML decompression/alias DoS |
| `k8s-cve-2020-8554-externalips.yaml` | Service `externalIPs` hijack |
| `k8s-cve-2023-2431-privileged-without-seccomp.yaml` | privileged container without seccomp |
| `k8s-cve-2021-25737-hostaliases.yaml` | HostAliases validation bypass |
| `k8s-insecure-tls-skip-verify.yaml` | `InsecureSkipVerify: true` |
| `k8s-unbounded-body-read.yaml` | unlimited `io.ReadAll` on request body |
| `k8s-hostpath-volume-mounted.yaml` | hostPath volume exposure |
| `k8s-sys-admin-capability.yaml` | `CAP_SYS_ADMIN` capability |

## Usage

```bash
./scanner --patterns rules --patterns patterns_100.md --dir ../kubernetes --out out/report.json
```

`main.go` also accepts individual `.yaml`/`.yml`/`.rules` files or a directory
of them through `--patterns`, in addition to the original markdown rulebook
format.

The legacy `../vuln_pattern.md` file contains the same rules plus CVE
writeups and is kept as reference documentation. Do not pass both `rules/`
and `vuln_pattern.md` in one scan: their rule IDs overlap.
