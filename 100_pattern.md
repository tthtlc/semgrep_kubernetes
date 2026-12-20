
Below is a comprehensive list of **100 vulnerability patterns** detectable with Semgrep for Go codebases and Kubernetes controllers/operators, followed by ready-to-use scanning scripts. The patterns are grouped by vulnerability class, and each entry includes the Semgrep rule ID (where available) or a custom pattern description. Many rules are drawn directly from the Semgrep Registry (`p/golang`, `p/security-audit`) and from community rule packs like Trail of Bits' and the unified Kubernetes‑operator ruleset.

## 100 Go & Kubernetes Vulnerability Patterns

### Injection (SQL, Command, Template, etc.)
1. `go.lang.security.audit.sqli.sql-injection-db` – string concatenation in `db.Query`, `db.Exec`, `db.QueryRow`.  
2. `go.lang.security.audit.sqli.tainted-sql-string` – tainted data flowing into SQL strings.  
3. `go.lang.security.audit.command-injection-exec` – `exec.Command` or `exec.CommandContext` with concatenated input.  
4. `go.lang.security.audit.dangerous-exec-command.dangerous-exec-command` – command path/args from user input.  
5. `go.lang.security.audit.command-injection-shell` – `sh -c` or `bash -c` with user‑controlled strings.  
6. `go.lang.security.audit.template-injection` – `template.HTML`, `template.JS`, `template.URL` with untrusted data.  
7. `go.lang.security.audit.raw-html-format` – `fmt.Sprintf` used to build raw HTML.  
8. `go.lang.security.audit.xss-response-writer` – writing unescaped data via `http.ResponseWriter.Write`.  
9. `go.lang.security.audit.xss.no-direct-write-to-responsewriter` – direct writes to `ResponseWriter` without escaping.  
10. `go.lang.security.audit.xss.import-text-template` – importing `text/template` instead of `html/template`.  
11. `go.lang.security.audit.open-redirect` – `http.Redirect` or `Location` header built from user input.  
12. `go.lang.security.audit.tainted-url-host` – tainted host in URL construction.  
13. `go.lang.security.audit.ssrf-http` – `http.Get`, `http.Post`, `http.NewRequest` with user‑controlled URLs.  
14. `go.lang.security.audit.xxe` – XML parsing without disabling external entities.  
15. `go.lang.security.audit.gin-bind-struct-tag` – Gin `Bind`, `ShouldBind`, `BindJSON` without validation tags.

### Path Traversal & File Operations
16. `go.lang.security.audit.path-traversal` – `os.Open`, `os.Create`, `ioutil.ReadFile` with concatenated paths.  
17. `go.lang.security.filepath-clean-misuse.filepath-clean-misuse` – `filepath.Clean` used as a sanitizer (it is not one).  
18. `go.lang.security.audit.bad-tmp-file` – `ioutil.TempFile` or `os.CreateTemp` in a world‑writable directory.  
19. `go.lang.security.audit.decompression-bomb` – unbounded `gzip.Reader` / `zip.Reader` decompression.  
20. `go.lang.security.audit.race-condition-file` – TOCTOU between `os.Stat` and `os.Open`/`os.Rename`.  
21. `go.lang.security.audit.insecure-file-permissions` – `os.Chmod` with `0777` or `0666`.  
22. `go.lang.security.audit.symlink-follow` – `os.Open` following symlinks without `O_NOFOLLOW`.  
23. `go.lang.security.audit.tar-extract` – `archive/tar` extraction without path validation.  
24. `go.lang.security.audit.zip-slip` – `archive/zip` extraction without checking `..` in names.

### Cryptographic Weaknesses
25. `go.lang.security.crypto.weak-hash-md5` – `crypto/md5` or `md5.New`.  
26. `go.lang.security.crypto.weak-hash-sha1` – `crypto/sha1` or `sha1.New`.  
27. `go.lang.security.crypto.insecure-random` – `math/rand` for security‑sensitive values.  
28. `go.lang.security.crypto.weak-cipher-des` – `des.NewCipher` or `des.NewTripleDESCipher`.  
29. `go.lang.security.crypto.weak-rsa-key` – RSA keys < 2048 bits.  
30. `go.lang.security.crypto.bad-imports.insecure-module-used` – deprecated/unsafe crypto modules.  
31. `go.lang.security.ssl.insecure-skip-verify` – `InsecureSkipVerify: true`.  
32. `go.lang.security.ssl.weak-tls-version` – `MinVersion` set to TLS 1.0/1.1/SSLv3.  
33. `go.lang.security.audit.crypto.math_random.math-random-used` – `math/rand` in cryptographic context.  
34. `go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key` – short RSA keys.  
35. `go.lang.security.audit.crypto.tls-insecure-cipher` – weak cipher suites.  
36. `go.lang.security.audit.hardcoded-iv` – hardcoded initialization vector.  
37. `go.lang.security.audit.static-iv` – static IV reused across encryptions.

### Hardcoded Secrets & Credentials
38. `go.lang.security.audit.hardcoded-password` – password literal in code.  
39. `go.lang.security.audit.hardcoded-api-key` – API key literal.  
40. `go.jwt-go.security.jwt.hardcoded-jwt-key` – hardcoded JWT signing key.  
41. `generic-hardcoded-secret` – regex for password, secret, token, api_key, private_key.  
42. `generic-aws-access-key` – `AKIA[0-9A-Z]{16}`.  
43. `generic-aws-secret-access-key` – AWS secret key pattern.  
44. `generic-private-key` – PEM private key block.  
45. `go.lang.security.audit.hardcoded-credentials` – `username`/`password` in connection strings.  
46. `go.lang.security.audit.db-connection-string` – database URI with embedded credentials.

### Authentication, Authorization & Session Management
47. `go.jwt.security.jwt-none-algorithm` – JWT `SigningMethodNone`.  
48. `go.jwt.security.jwt-hardcoded-secret` – hardcoded JWT secret.  
49. `go.lang.security.audit.jwt-unsafe-parse` – `jwt.Parse` without verifying signature.  
50. `go.lang.security.audit.cors-wildcard` – `Access-Control-Allow-Origin: *`.  
51. `go.lang.security.audit.cors-allow-credentials` – CORS with credentials and wildcard.  
52. `go.lang.security.audit.open-redirect` – user‑controlled redirect (also under Injection).  
53. `go.lang.security.audit.insecure-cookie` – `SetCookie` without `Secure`/`HttpOnly`.  
54. `go.lang.security.audit.session-fixation` – accepting session ID from URL.  
55. `go.lang.security.audit.basic-auth-over-http` – `Authorization: Basic` sent over plain HTTP.  
56. `go.lang.security.audit.oauth-misconfiguration` – weak OAuth state or redirect URI validation.  
57. `go.lang.security.audit.rbac-wildcard` – Kubernetes RBAC `verbs: ['*']` or `resources: ['*']`.  
58. `go.lang.security.audit.clusterrole-bind` – ClusterRole with `bind` or `impersonate` permissions.  
59. `go.lang.security.audit.serviceaccount-token-mount` – automounting service account tokens unnecessarily.

### Concurrency & Race Conditions
60. `go.lang.security.audit.race-condition-goroutine` – unsynchronised `++`/`--` in goroutines.  
61. `go.lang.security.audit.hanging-goroutine` – goroutine leaks (Trail of Bits rule).  
62. `go.lang.security.audit.missing-runlock` – missing `RUnlock` on `RWMutex`.  
63. `go.lang.security.audit.mutex-copy` – copying a `sync.Mutex`.  
64. `go.lang.security.audit.waitgroup-add-in-goroutine` – `wg.Add` inside goroutine.  
65. `go.lang.security.audit.channel-close-race` – concurrent close/send on channels.  
66. `go.lang.security.audit.atomically-unsafe` – non‑atomic access to shared integers.  
67. `go.lang.security.audit.toctou` – time‑of‑check‑to‑time‑of‑use in file operations.

### Deserialization & Data Integrity
68. `go.lang.security.deserialization.gob-decode` – `gob.NewDecoder` on untrusted data.  
69. `go.lang.security.audit.unsafe-deserialization-interface` – `gob` or `json` into `interface{}` without type checks.  
70. `go.lang.security.audit.yaml-unmarshal` – `yaml.Unmarshal` into `interface{}` from untrusted source.  
71. `go.lang.security.audit.xml-unmarshal` – `xml.Unmarshal` without entity protection.  
72. `go.lang.security.audit.json-unmarshal-interface` – `json.Unmarshal` into `interface{}` without validation.  
73. `go.lang.security.audit.insecure-deserialization` – generic deserialization of untrusted data.

### Kubernetes‑Specific Patterns (Go controllers/operators)
74. `k8s-privileged-container` – Pod spec with `securityContext.privileged: true`.  
75. `k8s-host-network` – `hostNetwork: true`.  
76. `k8s-host-pid` – `hostPID: true`.  
77. `k8s-host-ipc` – `hostIPC: true`.  
78. `k8s-run-as-root` – container running as UID 0.  
79. `k8s-allow-privilege-escalation` – `allowPrivilegeEscalation: true`.  
80. `k8s-capabilities-add` – adding `SYS_ADMIN` or other dangerous capabilities.  
81. `k8s-secrets-in-env` – secrets mounted as environment variables (visible in `kubectl describe`).  
82. `k8s-service-account-token` – automounting default service account token.  
83. `k8s-rbac-wildcard` – Role/ClusterRole with `*` verbs/resources.  
84. `k8s-cluster-admin-binding` – binding to `cluster-admin`.  
85. `k8s-insecure-tls` – Kubernetes client with `InsecureSkipVerify`.  
86. `k8s-http-client-no-timeout` – `http.Client` without `Timeout` in controller.  
87. `k8s-unvalidated-webhook` – admission webhook without TLS or authentication.  
88. `k8s-secret-logging` – logging Kubernetes Secret contents.

### Miscellaneous Security Misconfigurations
89. `go.lang.security.audit.logging-sensitive-data` – logging password/secret/token.  
90. `go.lang.security.audit.insecure-random` – `math/rand` for tokens/IDs.  
91. `go.lang.security.audit.http-client-no-timeout` – `http.Client` without a timeout.  
92. `go.lang.security.audit.unhandled-error` – ignored errors from security‑critical functions.  
93. `go.lang.security.audit.insecure-temp-file` – `ioutil.TempFile` in shared directory.  
94. `go.lang.security.audit.reversible-hash` – using `base64`/`hex` as “encryption”.  
95. `go.lang.security.audit.insecure-ssh` – `ssh.InsecureIgnoreHostKey`.  
96. `go.lang.security.audit.insecure-ftp` – plain‑text FTP credentials.  
97. `go.lang.security.audit.ldap-injection` – unescaped LDAP filters.  
98. `go.lang.security.audit.xpath-injection` – user input in XPath queries.  
99. `go.lang.security.audit.header-injection` – CRLF injection in HTTP headers.  
100. `go.lang.security.audit.unmarshal-tag-is-omitempty` – `omitempty` on sensitive struct fields (CWE‑172).

---

## Scanning Scripts

Below are scripts that use Semgrep to scan Go/Kubernetes codebases with the rules above. They assume `semgrep` is installed (`pip install semgrep` or `brew install semgrep`).

### 1. Bash script: scan a Go/Kubernetes project with multiple rulesets

```bash
#!/usr/bin/env bash
# semgrep-go-k8s-scan.sh
# Usage: ./semgrep-go-k8s-scan.sh /path/to/project

set -euo pipefail

TARGET="${1:-.}"
OUTPUT_DIR="semgrep-results"
mkdir -p "$OUTPUT_DIR"

echo "[*] Scanning $TARGET for Go/Kubernetes vulnerabilities…"

# 1. Official Go ruleset (80+ rules)
semgrep --config "p/golang" \
        --config "p/security-audit" \
        --config "p/secrets" \
        --json --output "$OUTPUT_DIR/go-official.json" \
        "$TARGET"

# 2. Trail of Bits Go rules (concurrency, crypto, etc.)
#    Requires cloning the repo once:
#    git clone https://github.com/trailofbits/semgrep-rules /opt/semgrep-rules
if [[ -d "/opt/semgrep-rules/go" ]]; then
  semgrep --config "/opt/semgrep-rules/go" \
          --json --output "$OUTPUT_DIR/trailofbits-go.json" \
          "$TARGET"
fi

# 3. Custom Go security rules (the 100-pattern collection)
#    Save the rules below as go-k8s-security.yaml in the same directory.
if [[ -f "go-k8s-security.yaml" ]]; then
  semgrep --config "go-k8s-security.yaml" \
          --json --output "$OUTPUT_DIR/custom-go-k8s.json" \
          "$TARGET"
fi

# 4. Kubernetes‑specific rules (if scanning manifests or Helm charts)
semgrep --config "p/kubernetes" \
        --json --output "$OUTPUT_DIR/kubernetes.json" \
        "$TARGET" 2>/dev/null || true

# 5. SARIF output for CI integration
semgrep --config "p/golang" \
        --config "p/security-audit" \
        --sarif --output "$OUTPUT_DIR/semgrep.sarif" \
        "$TARGET"

echo "[✓] Results written to $OUTPUT_DIR/"
```

### 2. Custom rules file (`go-k8s-security.yaml`) – starter pack

Save this alongside the script. It includes a representative subset of the 100 patterns; expand it by copying rule IDs from the list above.

```yaml
rules:
  # --- Injection ---
  - id: go-sqli-concat
    languages: [go]
    severity: ERROR
    message: "SQL injection via string concatenation"
    patterns:
      - pattern-either:
          - pattern: db.Query($X + $Y, ...)
          - pattern: db.Exec($X + $Y, ...)
          - pattern: db.QueryRow($X + $Y, ...)
    metadata:
      cwe: "CWE-89"

  - id: go-command-injection-exec
    languages: [go]
    severity: ERROR
    message: "Command injection via exec.Command with concatenated input"
    patterns:
      - pattern: exec.Command($CMD + $ARG, ...)
      - pattern: exec.CommandContext($CTX, $CMD + $ARG, ...)
    metadata:
      cwe: "CWE-78"

  # --- Path Traversal ---
  - id: go-path-traversal
    languages: [go]
    severity: WARNING
    message: "Potential path traversal – use filepath.Clean and validate"
    patterns:
      - pattern-either:
          - pattern: os.Open($BASE + $USER)
          - pattern: os.Create($BASE + $USER)
          - pattern: ioutil.ReadFile($BASE + $USER)
    metadata:
      cwe: "CWE-22"

  # --- Crypto ---
  - id: go-weak-hash-md5
    languages: [go]
    severity: WARNING
    message: "MD5 is cryptographically weak – use SHA-256"
    patterns:
      - pattern: md5.New()
      - pattern: md5.Sum(...)
    metadata:
      cwe: "CWE-328"

  - id: go-insecure-skip-verify
    languages: [go]
    severity: ERROR
    message: "TLS certificate verification disabled (InsecureSkipVerify: true)"
    pattern: |
      tls.Config{ ..., InsecureSkipVerify: true, ... }
    metadata:
      cwe: "CWE-295"

  # --- Hardcoded Secrets ---
  - id: go-hardcoded-password
    languages: [go]
    severity: ERROR
    message: "Hardcoded password – use environment variables"
    patterns:
      - pattern-regex: '(?i)(password|passwd)\s*[:=]\s*"[^"]{4,}"'
    metadata:
      cwe: "CWE-798"

  # --- Kubernetes: RBAC wildcard ---
  - id: k8s-rbac-wildcard
    languages: [yaml]
    severity: WARNING
    message: "RBAC rule uses wildcard verbs/resources – least privilege violation"
    patterns:
      - pattern-inside: |
          kind: (Role|ClusterRole)
          rules:
            - ...
      - pattern-either:
          - pattern: verbs: ["*"]
          - pattern: resources: ["*"]
    metadata:
      cwe: "CWE-269"

  # --- Race condition ---
  - id: go-race-inc
    languages: [go]
    severity: WARNING
    message: "Possible race condition – unsynchronised increment in goroutine"
    pattern: |
      go func(...) {
        ...
        $X++
        ...
      }(...)
    metadata:
      cwe: "CWE-362"
```

### 3. CI integration (GitHub Actions example)

```yaml
name: Semgrep Go/K8s Security
on: [push, pull_request]
jobs:
  semgrep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install Semgrep
        run: pip install semgrep
      - name: Run Semgrep
        run: |
          semgrep --config p/golang \
                  --config p/security-audit \
                  --config p/secrets \
                  --config .semgrep/go-k8s-security.yaml \
                  --sarif --output semgrep.sarif \
                  .
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: semgrep.sarif
```

---

## How to use the rules

1. **Start with the official rulesets** – `p/golang` and `p/security-audit` already cover 80+ high‑signal Go patterns, including SQLi, command injection, weak crypto, and hardcoded secrets.  
2. **Add the custom rules file** – copy the YAML above and extend it with rule IDs from the 100‑pattern list.  
3. **Include Kubernetes‑specific scans** – use `p/kubernetes` for manifests and the `k8s-*` patterns for Go code that generates Kubernetes objects.  
4. **Run in CI** – the GitHub Actions example blocks merges when new findings appear (use `--baseline-commit` for PR‑only scanning).  
5. **Triage with SARIF** – upload results to GitHub Code Scanning or any SARIF viewer to track remediation.

The combination of Semgrep’s official Go rules, community rule packs, and the custom patterns above provides deep coverage for the most common vulnerability classes in Go‑based Kubernetes controllers and operators.
