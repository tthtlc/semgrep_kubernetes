# Kubernetes Vulnerability Pattern Book

> **Note:** the executable, deduplicated copies of these rules now live in
> `rules/` (one YAML file per rule) and are what `myrun.sh` / the Docker image
> scan by default. This file is kept as the CVE writeup and reference copy;
> do not pass it alongside `rules/` because the rule IDs overlap.

Ruleset generated from public Kubernetes security advisories (2019-2024).
Each fence below is a standalone semgrep config. The scanner extracts every
fenced `yaml` block and passes each one to semgrep as a `--config`.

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
      - pattern: "($V : *v1.Volume).GitRepo"
      - pattern: "($V : *v1.GitRepoVolumeSource).Revision"
      - pattern: "($P : *v1.Pod).Spec.Volumes"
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
      - pattern: "($Q : *v1.NodeLogQuery)"
      - pattern: "($P : *v1.Pod).Spec"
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
      - pattern: "($M : *v1.VolumeMount).SubPath"
      - pattern: "($M : *v1.VolumeMount).SubPathExpr"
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
      - pattern: "($A : *apiregistration.APIService).Spec"
      - pattern: "($S : *apiregistration.ServiceReference).Port"
      - pattern: "($S : *apiregistration.ServiceReference).Name"
    pattern-sinks:
      - pattern: http.Get($URL)
      - pattern: http.Post($URL, ...)
      - pattern: http.NewRequest($METHOD, $URL, ...)
      - pattern: "($C : *http.Client).Do($REQ)"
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

---

## Deployment hardening — hostPath volume

**Root cause:** a `hostPath` volume exposes a node directory to a pod. Combined
with a tenant-controlled workload this is the same escape class as
CVE-2021-25741 and friends: the pod gets read/write reach outside its volume.

```yaml
rules:
  - id: k8s-hostpath-volume-mounted
    languages: [yaml]
    message: |
      hostPath volume grants a pod access to the node filesystem; avoid it for
      tenant-controlled workloads.
    severity: WARNING
    pattern: |
      hostPath:
        ...
```

---

## Deployment hardening — SYS_ADMIN capability

**Root cause:** `CAP_SYS_ADMIN` is effectively root on the node for container
escape purposes; it defeats most isolation mechanisms (including some seccomp
profiles).

```yaml
rules:
  - id: k8s-sys-admin-capability
    languages: [yaml]
    message: |
      Container requests CAP_SYS_ADMIN — effectively root; enables container
      escape and mount manipulation.
    severity: ERROR
    pattern: |
      capabilities:
        ...
        add:
          - ...
          - SYS_ADMIN
          - ...
```
