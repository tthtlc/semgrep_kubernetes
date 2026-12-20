# 100 Go and Kubernetes Vulnerability Patterns (executable Semgrep rulebook)

This rulebook turns the 100 patterns catalogued in `100_pattern.md` into
executable Semgrep rules. Each fenced `yaml` block below is a complete Semgrep
config; `main.go` extracts every block and passes it to Semgrep as a
`--config`. The rule IDs are prefixed `go100-NN-` so each rule maps back to its
number in the catalogue.

Triage notes:
- Pattern matches are leads, not proof of exploitability. Cross-function data
  flow needs Semgrep Pro or a dedicated data-flow engine.
- The rules intentionally over-approximate (especially the audit-only ones) to
  surface code worth reviewing in a large tree such as `../kubernetes`.
- Rules 2 and 12 use Semgrep taint mode; the rest are structural patterns.

---

## 1. Injection (patterns 1-15)

```yaml
rules:
  - id: go100-01-sqli-string-concat
    languages: [go]
    message: Pattern 1 SQL injection via string concatenation in Query, Exec, or QueryRow. Use parameterized queries.
    severity: ERROR
    pattern-either:
      - pattern: $DB.Query($Q + $X, ...)
      - pattern: $DB.Exec($Q + $X, ...)
      - pattern: $DB.QueryRow($Q + $X, ...)
    metadata:
      cwe: "CWE-89"

  - id: go100-02-tainted-sql-string
    languages: [go]
    message: Pattern 2 tainted HTTP or argv input reaches a SQL query sink. Use parameterized queries.
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern: "($R : *http.Request).FormValue(...)"
      - pattern: "($R : *http.Request).URL.Query().Get(...)"
      - pattern: "($R : *http.Request).Header.Get(...)"
      - pattern: "os.Args[...]"
    pattern-sinks:
      - pattern: $DB.Query($Q, ...)
      - pattern: $DB.Exec($Q, ...)
      - pattern: $DB.QueryRow($Q, ...)
    pattern-sanitizers:
      - pattern: |
          $RE = regexp.MustCompile(...)
          ...
          $RE.MatchString($SINK)
    metadata:
      cwe: "CWE-89"

  - id: go100-03-command-injection-concat
    languages: [go]
    message: Pattern 3 command injection via exec.Command or exec.CommandContext argument built with concatenation.
    severity: ERROR
    pattern-either:
      - pattern: exec.Command(..., $A + $B, ...)
      - pattern: exec.CommandContext($CTX, ..., $A + $B, ...)
    metadata:
      cwe: "CWE-78"

  - id: go100-04-dynamic-exec-command
    languages: [go]
    message: Pattern 4 exec.Command called with a non-literal binary path or argument expression. Validate against an allowlist.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: exec.Command($BIN, ...)
          - pattern: exec.CommandContext($CTX, $BIN, ...)
      - pattern-not: exec.Command("...", ...)
      - pattern-not: exec.CommandContext(..., "...", ...)
    metadata:
      cwe: "CWE-78"

  - id: go100-05-shell-c-execution
    languages: [go]
    message: Pattern 5 shell invoked with -c and a non-literal command string. Avoid sh -c or bash -c with untrusted data.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: exec.Command("sh", "-c", $CMD, ...)
          - pattern: exec.Command("bash", "-c", $CMD, ...)
          - pattern: exec.Command("/bin/sh", "-c", $CMD, ...)
          - pattern: exec.Command("/bin/bash", "-c", $CMD, ...)
          - pattern: exec.CommandContext($CTX, "sh", "-c", $CMD, ...)
          - pattern: exec.CommandContext($CTX, "bash", "-c", $CMD, ...)
      - pattern-not: exec.Command(..., "-c", "...", ...)
      - pattern-not: exec.CommandContext(..., "-c", "...", ...)
    metadata:
      cwe: "CWE-78"

  - id: go100-06-template-html-injection
    languages: [go]
    message: Pattern 6 untrusted data converted with template.HTML, template.JS, template.URL, or template.HTMLAttr. Escape it instead.
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: template.HTML($X)
          - pattern: template.JS($X)
          - pattern: template.URL($X)
          - pattern: template.HTMLAttr($X)
      - pattern-not: template.HTML("...")
      - pattern-not: template.JS("...")
      - pattern-not: template.URL("...")
      - pattern-not: template.HTMLAttr("...")
    metadata:
      cwe: "CWE-79"

  - id: go100-07-raw-html-sprintf
    languages: [go]
    message: Pattern 7 fmt.Sprintf builds raw HTML markup. Use html/template so output is contextual-escaped.
    severity: WARNING
    patterns:
      - pattern: fmt.Sprintf($FMT, ...)
      - metavariable-regex:
          metavariable: $FMT
          regex: (?i).*<(html|body|div|span|script|iframe|img|table|form|input|a ).*
    metadata:
      cwe: "CWE-79"

  - id: go100-08-xss-responsewriter-write
    languages: [go]
    message: Pattern 8 unescaped data written directly to an http.ResponseWriter. Escape HTML or use html/template.
    severity: WARNING
    patterns:
      - pattern: "($W : http.ResponseWriter).Write($DATA)"
      - pattern-not: '($W : http.ResponseWriter).Write("...")'
    metadata:
      cwe: "CWE-79"

  - id: go100-09-direct-responsewriter-write
    languages: [go]
    message: Pattern 9 formatted output written directly to an http.ResponseWriter. Ensure the interpolated values are escaped.
    severity: WARNING
    pattern-either:
      - pattern: 'fmt.Fprintf(($W : http.ResponseWriter), ...)'
      - pattern: 'fmt.Fprint(($W : http.ResponseWriter), ...)'
      - pattern: 'io.WriteString(($W : http.ResponseWriter), ...)'
    metadata:
      cwe: "CWE-79"

  - id: go100-10-text-template-import
    languages: [go]
    message: Pattern 10 text/template imported for output rendering. Prefer html/template for HTML contexts.
    severity: WARNING
    pattern: import "text/template"
    metadata:
      cwe: "CWE-79"

  - id: go100-11-open-redirect
    languages: [go]
    message: Pattern 11 HTTP redirect target is a non-literal expression. Validate redirect destinations against an allowlist.
    severity: WARNING
    patterns:
      - pattern: http.Redirect($W, $R, $URL, ...)
      - pattern-not: http.Redirect($W, $R, "...", ...)
    metadata:
      cwe: "CWE-601"

  - id: go100-12-tainted-url-host
    languages: [go]
    message: Pattern 12 tainted request input reaches URL construction for an outbound HTTP call. Validate scheme and host.
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern: "($R : *http.Request).FormValue(...)"
      - pattern: "($R : *http.Request).URL.Query().Get(...)"
      - pattern: "($R : *http.Request).Header.Get(...)"
    pattern-sinks:
      - pattern: http.Get($U)
      - pattern: http.Post($U, ...)
      - pattern: http.NewRequest($M, $U, ...)
      - pattern: http.NewRequestWithContext($CTX, $M, $U, ...)
    metadata:
      cwe: "CWE-918"

  - id: go100-13-ssrf-http
    languages: [go]
    message: Pattern 13 outbound HTTP request to a non-literal URL. Enforce a destination allowlist to prevent SSRF.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: http.Get($URL)
          - pattern: http.Post($URL, ...)
          - pattern: http.NewRequest($M, $URL, ...)
          - pattern: http.NewRequestWithContext($CTX, $M, $URL, ...)
      - pattern-not: http.Get("...")
      - pattern-not: http.Post("...", ...)
      - pattern-not: http.NewRequest(..., "...", ...)
      - pattern-not: http.NewRequestWithContext(..., "...", ...)
    metadata:
      cwe: "CWE-918"

  - id: go100-14-xxe-xml-parsing
    languages: [go]
    message: Pattern 14 XML parsing of external data. Ensure the parser does not resolve external entities or DTDs.
    severity: WARNING
    pattern-either:
      - pattern: xml.NewDecoder($R)
      - pattern: xml.Unmarshal($DATA, $OUT)
    metadata:
      cwe: "CWE-611"

  - id: go100-15-gin-binding-methods
    languages: [go]
    message: Pattern 15 Gin binding method called. Add binding or validate tags so missing and malformed fields are rejected.
    severity: WARNING
    pattern-either:
      - pattern: $C.Bind($OBJ)
      - pattern: $C.ShouldBind($OBJ)
      - pattern: $C.BindJSON($OBJ)
      - pattern: $C.ShouldBindJSON($OBJ)
      - pattern: $C.BindQuery($OBJ)
      - pattern: $C.ShouldBindQuery($OBJ)
      - pattern: $C.ShouldBindBodyWith($OBJ, ...)
    metadata:
      cwe: "CWE-20"
```

## 2. Path traversal and file operations (patterns 16-24)

```yaml
rules:
  - id: go100-16-path-traversal-concat
    languages: [go]
    message: Pattern 16 filesystem path built with concatenation in a file operation. Use a validated relative path under a fixed base.
    severity: ERROR
    pattern-either:
      - pattern: os.Open($BASE + $USER)
      - pattern: os.Create($BASE + $USER)
      - pattern: os.OpenFile($BASE + $USER, ...)
      - pattern: ioutil.ReadFile($BASE + $USER)
      - pattern: os.ReadFile($BASE + $USER)
      - pattern: ioutil.WriteFile($BASE + $USER, ...)
      - pattern: os.WriteFile($BASE + $USER, ...)
      - pattern: http.ServeFile($W, $R, $BASE + $USER)
    metadata:
      cwe: "CWE-22"

  - id: go100-17-filepath-clean-misuse
    languages: [go]
    message: Pattern 17 filepath.Clean used as a traversal sanitizer. Clean normalizes but does not confine a path to a base directory.
    severity: WARNING
    pattern-either:
      - pattern: |
          $P := filepath.Clean($U)
          ...
          os.Open($P)
      - pattern: |
          $P := filepath.Clean($U)
          ...
          os.Create($P)
      - pattern: |
          $P := filepath.Clean($U)
          ...
          os.ReadFile($P)
      - pattern: |
          $P := filepath.Clean($U)
          ...
          ioutil.ReadFile($P)
      - pattern: os.Open(filepath.Clean($U))
      - pattern: os.ReadFile(filepath.Clean($U))
      - pattern: ioutil.ReadFile(filepath.Clean($U))
    metadata:
      cwe: "CWE-22"

  - id: go100-18-insecure-temp-file-creation
    languages: [go]
    message: Pattern 18 temporary file created in a world-writable directory. Use os.CreateTemp with an empty dir and O_EXCL semantics.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: ioutil.TempFile($DIR, ...)
          - pattern: os.CreateTemp($DIR, ...)
      - metavariable-regex:
          metavariable: $DIR
          regex: '^["`](/tmp|/var/tmp)'
    metadata:
      cwe: "CWE-377"

  - id: go100-19-decompression-bomb
    languages: [go]
    message: Pattern 19 compressed stream opened without an obvious decompressed-size limit. Bound the reader to avoid decompression bombs.
    severity: WARNING
    pattern-either:
      - pattern: gzip.NewReader($R)
      - pattern: zlib.NewReader($R)
      - pattern: zip.NewReader($R, $SIZE)
      - pattern: bzip2.NewReader($R)
      - pattern: flate.NewReader($R)
    metadata:
      cwe: "CWE-409"

  - id: go100-20-toctou-stat-open
    languages: [go]
    message: Pattern 20 time-of-check time-of-use between os.Stat and a later file operation on the same path.
    severity: WARNING
    pattern-either:
      - pattern: |
          $FI, $ERR := os.Stat($P)
          ...
          os.Open($P)
      - pattern: |
          $FI, $ERR := os.Stat($P)
          ...
          os.Remove($P)
      - pattern: |
          $FI, $ERR := os.Stat($P)
          ...
          os.Rename($P, ...)
      - pattern: |
          $FI, $ERR := os.Lstat($P)
          ...
          os.Open($P)
      - pattern: |
          $FI, $ERR := os.Lstat($P)
          ...
          os.Remove($P)
    metadata:
      cwe: "CWE-367"

  - id: go100-21-insecure-file-permissions
    languages: [go]
    message: Pattern 21 file or directory permissions grant group or world write access. Use 0600 or a tighter mode.
    severity: WARNING
    pattern-either:
      - pattern: os.Chmod($P, 0777)
      - pattern: os.Chmod($P, 0770)
      - pattern: os.Chmod($P, 0666)
      - pattern: os.WriteFile($P, $D, 0777)
      - pattern: os.WriteFile($P, $D, 0770)
      - pattern: os.WriteFile($P, $D, 0666)
      - pattern: ioutil.WriteFile($P, $D, 0777)
      - pattern: ioutil.WriteFile($P, $D, 0770)
      - pattern: ioutil.WriteFile($P, $D, 0666)
      - pattern: os.OpenFile($P, $F, 0777)
      - pattern: os.OpenFile($P, $F, 0770)
      - pattern: os.OpenFile($P, $F, 0666)
    metadata:
      cwe: "CWE-732"

  - id: go100-22-symlink-follow-open
    languages: [go]
    message: Pattern 22 file opened without O_NOFOLLOW. For attacker-controlled paths, open with O_NOFOLLOW or re-validate after resolution.
    severity: INFO
    pattern-either:
      - pattern: os.Open($P)
      - pattern: os.OpenFile($P, os.O_RDONLY, ...)
      - pattern: os.OpenFile($P, syscall.O_RDONLY, ...)
      - pattern: os.OpenFile($P, 0, ...)
    metadata:
      cwe: "CWE-59"

  - id: go100-23-tar-extraction-unvalidated
    languages: [go]
    message: Pattern 23 tar archive reader or tar entry path join. Validate each header name rejects absolute paths and parent traversal.
    severity: WARNING
    pattern-either:
      - pattern: tar.NewReader($R)
      - pattern: |
          $TR := tar.NewReader($R)
          ...
          filepath.Join($DEST, $H.Name)
    metadata:
      cwe: "CWE-22"

  - id: go100-24-zip-slip
    languages: [go]
    message: Pattern 24 zip archive extraction. Validate entry names or use filepath.IsLocal before writing under the destination.
    severity: WARNING
    pattern-either:
      - pattern: zip.NewReader($R, $SIZE)
      - pattern: zip.OpenReader($P)
      - pattern: |
          $ZR, $ERR := zip.NewReader($R, $SIZE)
          ...
          filepath.Join($DEST, $NAME)
    metadata:
      cwe: "CWE-22"
```

## 3. Cryptographic weaknesses (patterns 25-37)

```yaml
rules:
  - id: go100-25-weak-hash-md5
    languages: [go]
    message: Pattern 25 MD5 is cryptographically broken. Use SHA-256 or a password-hashing KDF.
    severity: WARNING
    pattern-either:
      - pattern: md5.New()
      - pattern: md5.Sum(...)
    metadata:
      cwe: "CWE-328"

  - id: go100-26-weak-hash-sha1
    languages: [go]
    message: Pattern 26 SHA-1 is considered broken for signatures and collision resistance. Use SHA-256.
    severity: WARNING
    pattern-either:
      - pattern: sha1.New()
      - pattern: sha1.Sum(...)
    metadata:
      cwe: "CWE-328"

  - id: go100-27-insecure-random
    languages: [go]
    message: Pattern 27 math/rand used for security-sensitive randomness. Use crypto/rand for keys, tokens, and nonces.
    severity: ERROR
    pattern-either:
      - pattern: rand.Intn(...)
      - pattern: rand.Float64()
      - pattern: rand.Float32()
      - pattern: rand.Perm(...)
    metadata:
      cwe: "CWE-338"

  - id: go100-28-weak-cipher-des
    languages: [go]
    message: Pattern 28 DES or 3DES cipher used. Use AES-GCM or ChaCha20-Poly1305.
    severity: ERROR
    pattern-either:
      - pattern: des.NewCipher(...)
      - pattern: des.NewTripleDESCipher(...)
    metadata:
      cwe: "CWE-327"

  - id: go100-29-weak-rsa-key
    languages: [go]
    message: Pattern 29 RSA key generated with fewer than 2048 bits. Use at least 2048 bits.
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: rsa.GenerateKey($R, $BITS)
          - pattern: rsa.GenerateMultiPrimeKey($R, $N, $BITS)
      - metavariable-regex:
          metavariable: $BITS
          regex: ^(512|1024|1536|1792)$
    metadata:
      cwe: "CWE-326"

  - id: go100-30-insecure-crypto-imports
    languages: [go]
    message: Pattern 30 deprecated or unsafe crypto package imported. Replace MD5, SHA-1, DES, and RC4.
    severity: WARNING
    pattern-either:
      - pattern: import "crypto/des"
      - pattern: import "crypto/md5"
      - pattern: import "crypto/sha1"
      - pattern: import "crypto/rc4"
    metadata:
      cwe: "CWE-327"

  - id: go100-31-insecure-skip-verify
    languages: [go]
    message: Pattern 31 TLS certificate verification disabled with InsecureSkipVerify true.
    severity: ERROR
    pattern: |
      tls.Config{..., InsecureSkipVerify: true, ...}
    metadata:
      cwe: "CWE-295"

  - id: go100-32-weak-tls-version
    languages: [go]
    message: Pattern 32 minimum TLS version set to TLS 1.0, TLS 1.1, or SSLv3. Require TLS 1.2 or newer.
    severity: ERROR
    pattern-either:
      - pattern: |
          tls.Config{..., MinVersion: tls.VersionTLS10, ...}
      - pattern: |
          tls.Config{..., MinVersion: tls.VersionTLS11, ...}
      - pattern: |
          tls.Config{..., MinVersion: tls.VersionSSL30, ...}
    metadata:
      cwe: "CWE-327"

  - id: go100-33-math-random-used
    languages: [go]
    message: Pattern 33 math/rand seeded or shuffled in a security context. Use crypto/rand.
    severity: WARNING
    pattern-either:
      - pattern: rand.Seed(...)
      - pattern: rand.Shuffle(...)
    metadata:
      cwe: "CWE-338"

  - id: go100-34-short-rsa-key
    languages: [go]
    message: Pattern 34 RSA key generation uses a short literal key size. Use 2048 bits or more.
    severity: ERROR
    pattern-either:
      - pattern: rsa.GenerateKey($R, 512)
      - pattern: rsa.GenerateKey($R, 1024)
      - pattern: rsa.GenerateKey($R, 1536)
    metadata:
      cwe: "CWE-326"

  - id: go100-35-insecure-tls-cipher
    languages: [go]
    message: Pattern 35 legacy TLS cipher suite referenced. Remove RC4, 3DES, and CBC suites from the configuration.
    severity: WARNING
    pattern-either:
      - pattern: tls.TLS_RSA_WITH_RC4_128_SHA
      - pattern: tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA
      - pattern: tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA
      - pattern: tls.TLS_RSA_WITH_AES_128_CBC_SHA
      - pattern: tls.TLS_RSA_WITH_AES_256_CBC_SHA
    metadata:
      cwe: "CWE-327"

  - id: go100-36-hardcoded-iv
    languages: [go]
    message: Pattern 36 hardcoded initialization vector passed to a CBC cipher. Generate a random IV per message.
    severity: ERROR
    pattern-either:
      - pattern: |
          cipher.NewCBCEncrypter($B, []byte("..."))
      - pattern: |
          cipher.NewCBCDecrypter($B, []byte("..."))
      - pattern: |
          cipher.NewCBCEncrypter($B, []byte{...})
      - pattern: |
          cipher.NewCBCDecrypter($B, []byte{...})
    metadata:
      cwe: "CWE-329"

  - id: go100-37-static-iv
    languages: [go]
    message: Pattern 37 static initialization vector variable reused across encryptions. Generate a fresh random IV per message.
    severity: ERROR
    pattern-either:
      - pattern: |
          $IV := []byte("...")
          ...
          cipher.NewCBCEncrypter($B, $IV)
      - pattern: |
          $IV := []byte("...")
          ...
          cipher.NewCBCDecrypter($B, $IV)
    metadata:
      cwe: "CWE-329"
```

## 4. Hardcoded secrets and credentials (patterns 38-46)

```yaml
rules:
  - id: go100-38-hardcoded-password
    languages: [go]
    message: Pattern 38 hardcoded password literal. Load credentials from a secret store or environment variable.
    severity: ERROR
    pattern-regex: '(?i)\b(password|passwd|pwd)\s*[:=]=?\s*"[^"]{3,}"'
    metadata:
      cwe: "CWE-798"

  - id: go100-39-hardcoded-api-key
    languages: [go]
    message: Pattern 39 hardcoded API key literal. Load keys from a secret store or environment variable.
    severity: ERROR
    pattern-regex: '(?i)\b(api[_-]?key|apikey|access[_-]?key|secret[_-]?key)\s*[:=]=?\s*"[^"]{8,}"'
    metadata:
      cwe: "CWE-798"

  - id: go100-40-hardcoded-jwt-key
    languages: [go]
    message: Pattern 40 hardcoded JWT signing key. Load the key from a secret store and rotate it.
    severity: ERROR
    pattern-regex: '(?i)\b(jwt[_-]?(secret|key|signing[_-]?key)|signing[_-]?key)\s*[:=]=?\s*(\[\]byte\()?"[^"]{4,}"'
    metadata:
      cwe: "CWE-798"

  - id: go100-41-generic-hardcoded-secret
    languages: [go]
    message: Pattern 41 generic hardcoded secret, token, or credential literal. Move it to a secret manager.
    severity: WARNING
    pattern-regex: '(?i)\b(secret|token|credential|client[_-]?secret)\s*[:=]=?\s*"[^"]{6,}"'
    metadata:
      cwe: "CWE-798"

  - id: go100-42-aws-access-key
    languages: [go]
    message: Pattern 42 AWS access key ID literal detected. Remove it from source and rotate the credential.
    severity: ERROR
    pattern-regex: '\bAKIA[0-9A-Z]{16}\b'
    metadata:
      cwe: "CWE-798"

  - id: go100-43-aws-secret-key
    languages: [go]
    message: Pattern 43 AWS secret access key assignment detected. Remove it from source and rotate the credential.
    severity: ERROR
    pattern-regex: '(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]=?\s*"[A-Za-z0-9/+=]{40}"'
    metadata:
      cwe: "CWE-798"

  - id: go100-44-private-key-block
    languages: [go]
    message: Pattern 44 PEM private key block embedded in source. Remove it and rotate the key.
    severity: ERROR
    pattern-regex: '-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'
    metadata:
      cwe: "CWE-798"

  - id: go100-45-hardcoded-credentials
    languages: [go]
    message: Pattern 45 database or broker URI with embedded username and password. Load credentials from a secret store.
    severity: ERROR
    pattern-regex: '(?i)(mongodb|postgres|postgresql|mysql|redis|amqp|mssql)://[^/\s:@]+:[^@\s]+@'
    metadata:
      cwe: "CWE-798"

  - id: go100-46-db-connection-string
    languages: [go]
    message: Pattern 46 connection string embeds a password. Use integrated authentication or a secret reference.
    severity: ERROR
    pattern-regex: '(?i)(server|data source|host)=[^;]*;.*(user id|uid|username)=[^;]*;.*(password|pwd)=[^;]*'
    metadata:
      cwe: "CWE-798"
```

## 5. Authentication, authorization, and sessions (patterns 47-59)

```yaml
rules:
  - id: go100-47-jwt-none-algorithm
    languages: [go]
    message: Pattern 47 JWT none signing algorithm or unsafe none acceptance referenced. Always verify a real signature.
    severity: ERROR
    pattern-either:
      - pattern: jwt.SigningMethodNone
      - pattern: jwt.UnsafeAllowNoneSignatureType
    metadata:
      cwe: "CWE-347"

  - id: go100-48-jwt-hardcoded-secret
    languages: [go]
    message: Pattern 48 hardcoded JWT or JWS secret. Load it from a secret store and rotate it.
    severity: ERROR
    pattern-regex: '(?i)\b(jwt|jws)[_-]?(secret|key|signing[_-]?key)\b\s*[:=]=?\s*(\[\]byte\()?"[^"]{4,}"'
    metadata:
      cwe: "CWE-798"

  - id: go100-49-jwt-unsafe-parse
    languages: [go]
    message: Pattern 49 JWT parsed without signature verification, with a nil keyfunc, or with a nil-returning keyfunc.
    severity: ERROR
    pattern-either:
      - pattern: jwt.Parse($T, nil)
      - pattern: jwt.ParseWithClaims($T, $C, nil)
      - pattern: jwt.ParseUnverified($T, ...)
      - pattern: |
          jwt.Parse($T, func($TOK *jwt.Token) (interface{}, error) {
            ...
            return nil, nil
            ...
          })
    metadata:
      cwe: "CWE-347"

  - id: go100-50-cors-wildcard
    languages: [go]
    message: Pattern 50 CORS response allows any origin with a wildcard. Restrict Access-Control-Allow-Origin to trusted origins.
    severity: WARNING
    pattern: $W.Header().Set("Access-Control-Allow-Origin", "*")
    metadata:
      cwe: "CWE-942"

  - id: go100-51-cors-allow-credentials
    languages: [go]
    message: Pattern 51 CORS allows credentials together with a wildcard origin. Reflect only allowlisted origins.
    severity: ERROR
    pattern-either:
      - pattern: |
          $W.Header().Set("Access-Control-Allow-Origin", "*")
          ...
          $W.Header().Set("Access-Control-Allow-Credentials", "true")
      - pattern: |
          $W.Header().Set("Access-Control-Allow-Credentials", "true")
          ...
          $W.Header().Set("Access-Control-Allow-Origin", "*")
    metadata:
      cwe: "CWE-942"

  - id: go100-52-open-redirect-header
    languages: [go]
    message: Pattern 52 Location header set from a non-literal value. Validate redirect targets against an allowlist.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: $W.Header().Set("Location", $URL)
          - pattern: $W.Header().Add("Location", $URL)
      - pattern-not: $W.Header().Set("Location", "...")
      - pattern-not: $W.Header().Add("Location", "...")
    metadata:
      cwe: "CWE-601"

  - id: go100-53-insecure-cookie
    languages: [go]
    message: Pattern 53 cookie set without the Secure flag. Set Secure and HttpOnly on session cookies.
    severity: WARNING
    patterns:
      - pattern: 'http.SetCookie($W, &http.Cookie{...})'
      - pattern-not: 'http.SetCookie($W, &http.Cookie{..., Secure: true, ...})'
    metadata:
      cwe: "CWE-614"

  - id: go100-54-session-fixation
    languages: [go]
    message: Pattern 54 session identifier accepted from a URL or form parameter. Issue server-side session IDs instead.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: $R.URL.Query().Get($K)
          - pattern: $R.FormValue($K)
      - metavariable-regex:
          metavariable: $K
          regex: '(?i)^["`]?(session|sessionid|sess|sid|jsessionid)["`]?$'
    metadata:
      cwe: "CWE-384"

  - id: go100-55-basic-auth-over-http
    languages: [go]
    message: Pattern 55 HTTP Basic credentials sent to a plaintext http URL. Use HTTPS for any authenticated request.
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: |
              $REQ, $ERR := http.NewRequest($M, $URL, ...)
              ...
              $REQ.SetBasicAuth($U, $P)
          - pattern: |
              $REQ, $ERR := http.NewRequestWithContext($CTX, $M, $URL, ...)
              ...
              $REQ.SetBasicAuth($U, $P)
      - metavariable-regex:
          metavariable: $URL
          regex: ^"http://
    metadata:
      cwe: "CWE-319"

  - id: go100-56-oauth-misconfiguration
    languages: [go]
    message: Pattern 56 OAuth authorization request uses an empty state parameter. Generate unpredictable state to prevent CSRF.
    severity: WARNING
    pattern-either:
      - pattern: $C.AuthCodeURL("", ...)
      - pattern: oauth2.SetAuthURLParam("state", "")
    metadata:
      cwe: "CWE-352"

  - id: go100-57-rbac-wildcard-go
    languages: [go]
    message: Pattern 57 Go RBAC policy rule grants wildcard verbs, resources, or API groups. Apply least privilege.
    severity: ERROR
    pattern-either:
      - pattern: 'rbacv1.PolicyRule{..., Verbs: []string{..., "*", ...}, ...}'
      - pattern: 'rbacv1.PolicyRule{..., Resources: []string{..., "*", ...}, ...}'
      - pattern: 'rbacv1.PolicyRule{..., APIGroups: []string{..., "*", ...}, ...}'
      - pattern: 'v1.PolicyRule{..., Verbs: []string{..., "*", ...}, ...}'
      - pattern: 'v1.PolicyRule{..., Resources: []string{..., "*", ...}, ...}'
      - pattern: 'v1.PolicyRule{..., APIGroups: []string{..., "*", ...}, ...}'
      - pattern: 'PolicyRule{..., Verbs: []string{..., "*", ...}, ...}'
      - pattern: 'PolicyRule{..., Resources: []string{..., "*", ...}, ...}'
      - pattern: 'PolicyRule{..., APIGroups: []string{..., "*", ...}, ...}'
    metadata:
      cwe: "CWE-269"

  - id: go100-58-clusterrole-bind-impersonate
    languages: [go]
    message: Pattern 58 Go RBAC policy rule grants bind, escalate, or impersonate. These verbs can be used for privilege escalation.
    severity: ERROR
    pattern-either:
      - pattern: 'rbacv1.PolicyRule{..., Verbs: []string{..., "bind", ...}, ...}'
      - pattern: 'rbacv1.PolicyRule{..., Verbs: []string{..., "escalate", ...}, ...}'
      - pattern: 'rbacv1.PolicyRule{..., Verbs: []string{..., "impersonate", ...}, ...}'
      - pattern: 'v1.PolicyRule{..., Verbs: []string{..., "bind", ...}, ...}'
      - pattern: 'v1.PolicyRule{..., Verbs: []string{..., "escalate", ...}, ...}'
      - pattern: 'v1.PolicyRule{..., Verbs: []string{..., "impersonate", ...}, ...}'
      - pattern: 'PolicyRule{..., Verbs: []string{..., "bind", ...}, ...}'
      - pattern: 'PolicyRule{..., Verbs: []string{..., "escalate", ...}, ...}'
      - pattern: 'PolicyRule{..., Verbs: []string{..., "impersonate", ...}, ...}'
    metadata:
      cwe: "CWE-269"

  - id: go100-59-serviceaccount-token-mount-go
    languages: [go]
    message: Pattern 59 pod spec sets AutomountServiceAccountToken. Disable token mounting unless the workload needs API access.
    severity: WARNING
    pattern-either:
      - pattern: 'corev1.PodSpec{..., AutomountServiceAccountToken: $B, ...}'
      - pattern: 'v1.PodSpec{..., AutomountServiceAccountToken: $B, ...}'
      - pattern: $SPEC.AutomountServiceAccountToken = $B
    metadata:
      cwe: "CWE-250"
```

## 6. Concurrency and race conditions (patterns 60-67)

```yaml
rules:
  - id: go100-60-race-increment-goroutine
    languages: [go]
    message: Pattern 60 unsynchronized increment or decrement inside a goroutine. Use sync/atomic or a mutex.
    severity: WARNING
    pattern-either:
      - pattern: |
          go func(...) {
            ...
            $X++
            ...
          }(...)
      - pattern: |
          go func(...) {
            ...
            $X--
            ...
          }(...)
    metadata:
      cwe: "CWE-362"

  - id: go100-61-hanging-goroutine
    languages: [go]
    message: Pattern 61 goroutine sends on a channel. If the receiver can exit first, the goroutine leaks. Use select with a done channel.
    severity: WARNING
    pattern: |
      go func(...) {
        ...
        $CH <- $V
        ...
      }(...)
    metadata:
      cwe: "CWE-400"

  - id: go100-62-missing-rwmutex-unlock
    languages: [go]
    message: Pattern 62 RWMutex RLock without a matching RUnlock in the same function. A missing unlock can deadlock readers.
    severity: WARNING
    patterns:
      - pattern: $M.RLock()
      - pattern-not-inside: |
          $M.RLock()
          ...
          defer $M.RUnlock()
      - pattern-not-inside: |
          $M.RLock()
          ...
          $M.RUnlock()
    metadata:
      cwe: "CWE-833"

  - id: go100-63-mutex-copy
    languages: [go]
    message: Pattern 63 sync.Mutex or sync.RWMutex passed or returned by value. Pass a pointer to avoid copying the lock.
    severity: WARNING
    pattern-either:
      - pattern: |
          func $F(..., $M sync.Mutex, ...) {
            ...
          }
      - pattern: |
          func $F(..., $M sync.RWMutex, ...) {
            ...
          }
      - pattern: |
          func $F(...) sync.Mutex {
            ...
          }
      - pattern: |
          func $F(...) sync.RWMutex {
            ...
          }
    metadata:
      cwe: "CWE-667"

  - id: go100-64-waitgroup-add-in-goroutine
    languages: [go]
    message: Pattern 64 WaitGroup Add called inside a goroutine. Call Add before starting the goroutine or Wait may return early.
    severity: WARNING
    pattern: |
      go func(...) {
        ...
        $WG.Add($N)
        ...
      }(...)
    metadata:
      cwe: "CWE-362"

  - id: go100-65-channel-close-race
    languages: [go]
    message: Pattern 65 channel closed inside a goroutine. Ensure no other goroutine can send and cause a panic.
    severity: WARNING
    pattern: |
      go func(...) {
        ...
        close($CH)
        ...
      }(...)
    metadata:
      cwe: "CWE-362"

  - id: go100-66-atomically-unsafe
    languages: [go]
    message: Pattern 66 non-atomic read-modify-write of a shared variable inside a goroutine. Use sync/atomic or a mutex.
    severity: WARNING
    pattern-either:
      - pattern: |
          go func(...) {
            ...
            $X = $X + 1
            ...
          }(...)
      - pattern: |
          go func(...) {
            ...
            $X = $X - 1
            ...
          }(...)
    metadata:
      cwe: "CWE-362"

  - id: go100-67-toctou
    languages: [go]
    message: Pattern 67 time-of-check time-of-use between os.Stat and os.Chmod or os.Chown on the same path.
    severity: WARNING
    pattern-either:
      - pattern: |
          $FI, $ERR := os.Stat($P)
          ...
          os.Chmod($P, ...)
      - pattern: |
          $FI, $ERR := os.Stat($P)
          ...
          os.Chown($P, ...)
      - pattern: |
          $FI, $ERR := os.Lstat($P)
          ...
          os.Chmod($P, ...)
      - pattern: |
          $FI, $ERR := os.Lstat($P)
          ...
          os.Chown($P, ...)
    metadata:
      cwe: "CWE-367"
```

## 7. Deserialization and data integrity (patterns 68-73)

```yaml
rules:
  - id: go100-68-gob-decode
    languages: [go]
    message: Pattern 68 gob decoder created or used. Never decode gob data from untrusted sources.
    severity: WARNING
    pattern-either:
      - pattern: gob.NewDecoder($R)
      - pattern: |
          $DEC := gob.NewDecoder($R)
          ...
          $DEC.Decode($V)
    metadata:
      cwe: "CWE-502"

  - id: go100-69-gob-into-interface
    languages: [go]
    message: Pattern 69 gob data decoded into interface{}. Decode into a concrete type and validate it.
    severity: WARNING
    pattern-either:
      - pattern: |
          var $V interface{}
          ...
          $D := gob.NewDecoder($R)
          ...
          $D.Decode(&$V)
      - pattern: |
          $D := gob.NewDecoder($R)
          ...
          var $V interface{}
          ...
          $D.Decode(&$V)
    metadata:
      cwe: "CWE-502"

  - id: go100-70-yaml-into-interface
    languages: [go]
    message: Pattern 70 YAML decoded into interface{}. Decode into a typed struct when the input is untrusted.
    severity: WARNING
    pattern-either:
      - pattern: |
          var $V interface{}
          ...
          yaml.Unmarshal($D, &$V)
      - pattern: |
          var $V interface{}
          ...
          $DEC.Decode(&$V)
      - pattern: |
          $DEC := yaml.NewDecoder($R)
          ...
          var $V interface{}
          ...
          $DEC.Decode(&$V)
    metadata:
      cwe: "CWE-502"

  - id: go100-71-xml-unmarshal
    languages: [go]
    message: Pattern 71 XML unmarshalled into a value. Use a parser that disables external entities for untrusted input.
    severity: WARNING
    pattern-either:
      - pattern: xml.Unmarshal($D, $V)
      - pattern: |
          $DEC := xml.NewDecoder($R)
          ...
          $DEC.Decode($V)
    metadata:
      cwe: "CWE-611"

  - id: go100-72-json-into-interface
    languages: [go]
    message: Pattern 72 JSON decoded into interface{}. Decode into a typed struct and validate fields.
    severity: WARNING
    pattern: |
      var $V interface{}
      ...
      json.Unmarshal($D, &$V)
    metadata:
      cwe: "CWE-502"

  - id: go100-73-insecure-deserialization
    languages: [go]
    message: Pattern 73 deserializer reads directly from an HTTP request body. Authenticate and bound the input before decoding.
    severity: WARNING
    pattern-either:
      - pattern: json.NewDecoder($REQ.Body)
      - pattern: gob.NewDecoder($REQ.Body)
      - pattern: yaml.NewDecoder($REQ.Body)
      - pattern: xml.NewDecoder($REQ.Body)
    metadata:
      cwe: "CWE-502"
```

## 8. Kubernetes-specific patterns (patterns 74-88)

```yaml
rules:
  - id: go100-74-k8s-privileged-container
    languages: [yaml]
    message: Pattern 74 pod securityContext sets privileged true. Privileged containers can escape to the node.
    severity: ERROR
    pattern: |
      securityContext:
        ...
        privileged: true
        ...
    metadata:
      cwe: "CWE-250"

  - id: go100-75-k8s-host-network
    languages: [yaml]
    message: Pattern 75 hostNetwork true. The pod shares the node network namespace.
    severity: WARNING
    pattern: |
      hostNetwork: true
    metadata:
      cwe: "CWE-653"

  - id: go100-76-k8s-host-pid
    languages: [yaml]
    message: Pattern 76 hostPID true. The pod can inspect and signal host processes.
    severity: ERROR
    pattern: |
      hostPID: true
    metadata:
      cwe: "CWE-653"

  - id: go100-77-k8s-host-ipc
    languages: [yaml]
    message: Pattern 77 hostIPC true. The pod shares the node IPC namespace.
    severity: ERROR
    pattern: |
      hostIPC: true
    metadata:
      cwe: "CWE-653"

  - id: go100-78-k8s-run-as-root
    languages: [yaml]
    message: Pattern 78 workload runs as UID 0 or explicitly disables runAsNonRoot. Set runAsNonRoot true and a nonzero runAsUser.
    severity: ERROR
    pattern-either:
      - pattern: |
          runAsUser: 0
      - pattern: |
          runAsNonRoot: false
    metadata:
      cwe: "CWE-250"

  - id: go100-79-k8s-allow-privilege-escalation
    languages: [yaml]
    message: Pattern 79 allowPrivilegeEscalation true. Set it to false unless the workload provably needs setuid behavior.
    severity: WARNING
    pattern: |
      allowPrivilegeEscalation: true
    metadata:
      cwe: "CWE-250"

  - id: go100-80-k8s-capabilities-add
    languages: [yaml]
    message: Pattern 80 container adds a dangerous Linux capability. Drop all and add only what the workload needs.
    severity: ERROR
    pattern-either:
      - pattern: |
          capabilities:
            ...
            add:
              - ...
              - SYS_ADMIN
              - ...
      - pattern: |
          capabilities:
            ...
            add:
              - ...
              - NET_ADMIN
              - ...
      - pattern: |
          capabilities:
            ...
            add:
              - ...
              - NET_RAW
              - ...
      - pattern: |
          capabilities:
            ...
            add:
              - ...
              - SYS_PTRACE
              - ...
      - pattern: |
          capabilities:
            ...
            add:
              - ...
              - SYS_MODULE
              - ...
      - pattern: |
          capabilities:
            ...
            add:
              - ...
              - DAC_READ_SEARCH
              - ...
    metadata:
      cwe: "CWE-250"

  - id: go100-81-k8s-secrets-in-env
    languages: [yaml]
    message: Pattern 81 secret referenced as an environment variable. Prefer mounted secret files to limit exposure in process listings.
    severity: WARNING
    pattern: |
      secretRef:
        ...
    metadata:
      cwe: "CWE-526"

  - id: go100-82-k8s-service-account-token
    languages: [yaml]
    message: Pattern 82 automountServiceAccountToken true. Disable token mounting when the pod does not call the API server.
    severity: WARNING
    pattern: |
      automountServiceAccountToken: true
    metadata:
      cwe: "CWE-250"

  - id: go100-83-k8s-rbac-wildcard
    languages: [yaml]
    message: Pattern 83 RBAC rule uses a wildcard verb, resource, or API group. Apply least privilege.
    severity: ERROR
    pattern-either:
      - pattern: |
          verbs:
            - "*"
      - pattern: |
          verbs: ["*"]
      - pattern: |
          resources:
            - "*"
      - pattern: |
          resources: ["*"]
      - pattern: |
          apiGroups:
            - "*"
      - pattern: |
          apiGroups: ["*"]
    metadata:
      cwe: "CWE-269"

  - id: go100-84-k8s-cluster-admin-binding
    languages: [yaml]
    message: Pattern 84 RoleBinding or ClusterRoleBinding references cluster-admin. Grant a narrower ClusterRole instead.
    severity: ERROR
    pattern: |
      roleRef:
        ...
        kind: ClusterRole
        ...
        name: cluster-admin
        ...
    metadata:
      cwe: "CWE-269"

  - id: go100-85-k8s-insecure-tls
    languages: [go]
    message: Pattern 85 client-go TLS configuration disables certificate verification with Insecure true.
    severity: ERROR
    pattern-either:
      - pattern: |
          rest.TLSClientConfig{..., Insecure: true, ...}
      - pattern: $CFG.TLSClientConfig.Insecure = true
      - pattern: $CFG.Insecure = true
    metadata:
      cwe: "CWE-295"

  - id: go100-86-k8s-http-client-no-timeout
    languages: [go]
    message: Pattern 86 http.Client created without a Timeout in controller code. Unbounded calls can stall reconciliation.
    severity: WARNING
    patterns:
      - pattern: |
          &http.Client{...}
      - pattern-not: |
          &http.Client{..., Timeout: $D, ...}
    metadata:
      cwe: "CWE-400"

  - id: go100-87-k8s-unvalidated-webhook
    languages: [yaml]
    message: Pattern 87 admission webhook clientConfig uses a URL instead of a service reference with caBundle. Ensure TLS and authentication are configured.
    severity: WARNING
    pattern: |
      clientConfig:
        ...
        url: ...
    metadata:
      cwe: "CWE-306"

  - id: go100-88-k8s-secret-logging
    languages: [go]
    message: Pattern 88 Kubernetes object data field passed to a logger. Secret contents can leak into logs.
    severity: ERROR
    pattern: $LOG.$M(..., $S.Data, ...)
    metadata:
      cwe: "CWE-532"
```

## 9. Miscellaneous security misconfigurations (patterns 89-100)

```yaml
rules:
  - id: go100-89-logging-sensitive-data
    languages: [go]
    message: Pattern 89 password, secret, token, or credential variable passed to a logging call. Redact sensitive values.
    severity: WARNING
    patterns:
      - pattern-either:
          - pattern: fmt.Print(..., $VAR, ...)
          - pattern: fmt.Printf(..., $VAR, ...)
          - pattern: fmt.Println(..., $VAR, ...)
          - pattern: log.$M(..., $VAR, ...)
          - pattern: klog.$M(..., $VAR, ...)
      - metavariable-regex:
          metavariable: $VAR
          regex: (?i).*(password|passwd|secret|token|api_?key|credential).*
    metadata:
      cwe: "CWE-532"

  - id: go100-90-insecure-random-token
    languages: [go]
    message: Pattern 90 math/rand source or generator created for tokens or identifiers. Use crypto/rand.
    severity: WARNING
    pattern-either:
      - pattern: rand.NewSource(...)
      - pattern: rand.New(...)
    metadata:
      cwe: "CWE-338"

  - id: go100-91-http-client-no-timeout
    languages: [go]
    message: Pattern 91 request sent with http.DefaultClient, which has no timeout. Configure an explicit client Timeout.
    severity: WARNING
    pattern-either:
      - pattern: http.DefaultClient.Do(...)
      - pattern: http.DefaultClient.Get(...)
      - pattern: http.DefaultClient.Post(...)
      - pattern: http.DefaultClient.Head(...)
    metadata:
      cwe: "CWE-400"

  - id: go100-92-unhandled-security-error
    languages: [go]
    message: Pattern 92 error from a security-critical call discarded. Handle the error and fail closed.
    severity: WARNING
    pattern-either:
      - pattern: $X, _ := os.Open(...)
      - pattern: $X, _ := os.Create(...)
      - pattern: $X, _ := os.Remove(...)
      - pattern: $X, _ := os.Chmod(...)
      - pattern: $X, _ := os.WriteFile(...)
      - pattern: $X, _ := rand.Read(...)
    metadata:
      cwe: "CWE-703"

  - id: go100-93-insecure-temp-file
    languages: [go]
    message: Pattern 93 predictable file created under /tmp. Use os.CreateTemp to avoid symlink and prediction attacks.
    severity: WARNING
    pattern-regex: '(os\.(Create|OpenFile|WriteFile)|ioutil\.WriteFile)\("/tmp/'
    metadata:
      cwe: "CWE-377"

  - id: go100-94-reversible-hash
    languages: [go]
    message: Pattern 94 base64 or hex encoding used where encryption or hashing is expected. Encoding provides no confidentiality.
    severity: WARNING
    pattern-either:
      - pattern: base64.StdEncoding.EncodeToString($D)
      - pattern: base64.URLEncoding.EncodeToString($D)
      - pattern: base64.RawStdEncoding.EncodeToString($D)
      - pattern: hex.EncodeToString($D)
    metadata:
      cwe: "CWE-311"

  - id: go100-95-insecure-ssh
    languages: [go]
    message: Pattern 95 SSH host key verification disabled with ssh.InsecureIgnoreHostKey. Verify host keys.
    severity: ERROR
    pattern: ssh.InsecureIgnoreHostKey()
    metadata:
      cwe: "CWE-295"

  - id: go100-96-insecure-ftp
    languages: [go]
    message: Pattern 96 plaintext FTP connection. Credentials and data are exposed. Use SFTP or FTPS.
    severity: WARNING
    pattern-either:
      - pattern: ftp.Dial($ADDR, ...)
      - pattern: ftp.DialWithTimeout($ADDR, ...)
      - pattern: ftp.DialWithContext($CTX, $ADDR, ...)
    metadata:
      cwe: "CWE-319"

  - id: go100-97-ldap-injection
    languages: [go]
    message: Pattern 97 LDAP filter built with fmt.Sprintf and a format verb. Escape untrusted values with ldap.EscapeFilter.
    severity: ERROR
    patterns:
      - pattern: fmt.Sprintf($FMT, ...)
      - metavariable-regex:
          metavariable: $FMT
          regex: '.*\([^)]*%[sv].*'
    metadata:
      cwe: "CWE-90"

  - id: go100-98-xpath-injection
    languages: [go]
    message: Pattern 98 XPath expression built from a non-literal value. Use parameterized XPath or escape untrusted input.
    severity: ERROR
    patterns:
      - pattern-either:
          - pattern: xpath.Compile($Q)
          - pattern-regex: 'fmt\.Sprintf\("//[^"]*%[sv]'
      - pattern-not: xpath.Compile("...")
    metadata:
      cwe: "CWE-643"

  - id: go100-99-header-injection
    languages: [go]
    message: Pattern 99 HTTP header value built with formatting or concatenation. Strip CR and LF to prevent response splitting.
    severity: WARNING
    pattern-either:
      - pattern: $W.Header().Set($K, fmt.Sprintf(...))
      - pattern: $W.Header().Add($K, fmt.Sprintf(...))
      - pattern: $W.Header().Set($K, $V + $X)
      - pattern: $W.Header().Add($K, $V + $X)
    metadata:
      cwe: "CWE-113"

  - id: go100-100-sensitive-field-omitempty
    languages: [go]
    message: Pattern 100 sensitive struct field tagged omitempty. Zero-valued secrets or credentials can silently disappear from serialized output.
    severity: INFO
    pattern-regex: 'json:"[^"]*(?i:password|passwd|secret|token|api_?key)[^"]*omitempty[^"]*"'
    metadata:
      cwe: "CWE-172"
```

---

## Mapping to the catalogue

| # | Rule ID | # | Rule ID |
|---|---------|---|---------|
| 1 | `go100-01-sqli-string-concat` | 51 | `go100-51-cors-allow-credentials` |
| 2 | `go100-02-tainted-sql-string` | 52 | `go100-52-open-redirect-header` |
| 3 | `go100-03-command-injection-concat` | 53 | `go100-53-insecure-cookie` |
| 4 | `go100-04-dynamic-exec-command` | 54 | `go100-54-session-fixation` |
| 5 | `go100-05-shell-c-execution` | 55 | `go100-55-basic-auth-over-http` |
| 6 | `go100-06-template-html-injection` | 56 | `go100-56-oauth-misconfiguration` |
| 7 | `go100-07-raw-html-sprintf` | 57 | `go100-57-rbac-wildcard-go` |
| 8 | `go100-08-xss-responsewriter-write` | 58 | `go100-58-clusterrole-bind-impersonate` |
| 9 | `go100-09-direct-responsewriter-write` | 59 | `go100-59-serviceaccount-token-mount-go` |
| 10 | `go100-10-text-template-import` | 60 | `go100-60-race-increment-goroutine` |
| 11 | `go100-11-open-redirect` | 61 | `go100-61-hanging-goroutine` |
| 12 | `go100-12-tainted-url-host` | 62 | `go100-62-missing-rwmutex-unlock` |
| 13 | `go100-13-ssrf-http` | 63 | `go100-63-mutex-copy` |
| 14 | `go100-14-xxe-xml-parsing` | 64 | `go100-64-waitgroup-add-in-goroutine` |
| 15 | `go100-15-gin-binding-methods` | 65 | `go100-65-channel-close-race` |
| 16 | `go100-16-path-traversal-concat` | 66 | `go100-66-atomically-unsafe` |
| 17 | `go100-17-filepath-clean-misuse` | 67 | `go100-67-toctou` |
| 18 | `go100-18-insecure-temp-file-creation` | 68 | `go100-68-gob-decode` |
| 19 | `go100-19-decompression-bomb` | 69 | `go100-69-gob-into-interface` |
| 20 | `go100-20-toctou-stat-open` | 70 | `go100-70-yaml-into-interface` |
| 21 | `go100-21-insecure-file-permissions` | 71 | `go100-71-xml-unmarshal` |
| 22 | `go100-22-symlink-follow-open` | 72 | `go100-72-json-into-interface` |
| 23 | `go100-23-tar-extraction-unvalidated` | 73 | `go100-73-insecure-deserialization` |
| 24 | `go100-24-zip-slip` | 74 | `go100-74-k8s-privileged-container` |
| 25 | `go100-25-weak-hash-md5` | 75 | `go100-75-k8s-host-network` |
| 26 | `go100-26-weak-hash-sha1` | 76 | `go100-76-k8s-host-pid` |
| 27 | `go100-27-insecure-random` | 77 | `go100-77-k8s-host-ipc` |
| 28 | `go100-28-weak-cipher-des` | 78 | `go100-78-k8s-run-as-root` |
| 29 | `go100-29-weak-rsa-key` | 79 | `go100-79-k8s-allow-privilege-escalation` |
| 30 | `go100-30-insecure-crypto-imports` | 80 | `go100-80-k8s-capabilities-add` |
| 31 | `go100-31-insecure-skip-verify` | 81 | `go100-81-k8s-secrets-in-env` |
| 32 | `go100-32-weak-tls-version` | 82 | `go100-82-k8s-service-account-token` |
| 33 | `go100-33-math-random-used` | 83 | `go100-83-k8s-rbac-wildcard` |
| 34 | `go100-34-short-rsa-key` | 84 | `go100-84-k8s-cluster-admin-binding` |
| 35 | `go100-35-insecure-tls-cipher` | 85 | `go100-85-k8s-insecure-tls` |
| 36 | `go100-36-hardcoded-iv` | 86 | `go100-86-k8s-http-client-no-timeout` |
| 37 | `go100-37-static-iv` | 87 | `go100-87-k8s-unvalidated-webhook` |
| 38 | `go100-38-hardcoded-password` | 88 | `go100-88-k8s-secret-logging` |
| 39 | `go100-39-hardcoded-api-key` | 89 | `go100-89-logging-sensitive-data` |
| 40 | `go100-40-hardcoded-jwt-key` | 90 | `go100-90-insecure-random-token` |
| 41 | `go100-41-generic-hardcoded-secret` | 91 | `go100-91-http-client-no-timeout` |
| 42 | `go100-42-aws-access-key` | 92 | `go100-92-unhandled-security-error` |
| 43 | `go100-43-aws-secret-key` | 93 | `go100-93-insecure-temp-file` |
| 44 | `go100-44-private-key-block` | 94 | `go100-94-reversible-hash` |
| 45 | `go100-45-hardcoded-credentials` | 95 | `go100-95-insecure-ssh` |
| 46 | `go100-46-db-connection-string` | 96 | `go100-96-insecure-ftp` |
| 47 | `go100-47-jwt-none-algorithm` | 97 | `go100-97-ldap-injection` |
| 48 | `go100-48-jwt-hardcoded-secret` | 98 | `go100-98-xpath-injection` |
| 49 | `go100-49-jwt-unsafe-parse` | 99 | `go100-99-header-injection` |
| 50 | `go100-50-cors-wildcard` | 100 | `go100-100-sensitive-field-omitempty` |
