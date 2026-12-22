# Coverage Gap Analysis and Implementation Plan

## 1. Current coverage

The scanner currently loads **113 Semgrep rules**:

| Source | Count | Scope |
| ------ | ----- | ----- |
| `rules/*.yaml` | 13 | Kubernetes CVE taint/structural checks + 4 generic hardening checks (Go + YAML) |
| `patterns_100.md` | 100 | Go application patterns (1-73, 89-100) and Kubernetes manifest/Go patterns (74-88) |

The rules cover the catalogue in `100_pattern.md` plus these Kubernetes
advisories: CVE-2024-10220, CVE-2024-9042, CVE-2023-3676/3955,
CVE-2022-3172, CVE-2021-25741, CVE-2019-11253, CVE-2020-8554,
CVE-2023-2431/2024-3177, and CVE-2021-25737.

This is a useful baseline, but it leaves substantial blind spots: many
advisory classes, most Kubernetes manifest hardening rules for RBAC/webhooks/
NetworkPolicy/images, controller-specific confused-deputy flaws, and several
common Go application vulnerability families. It also has detection-quality
gaps (intra-procedural taint only, broad noisy rules, no rule tests).

---

## 2. Missing vulnerability coverage

Priority: **P0** = high impact and straightforward Semgrep rule; **P1** =
high impact but needs taint/context work; **P2** = broader engineering or
external tooling.

### 2.1 Kubernetes advisories and component misconfigurations

| Gap | Why it matters | Suggested detection | Priority |
| --- | -------------- | ------------------- | -------- |
| **CVE-2019-11250** (client-go credential leak on redirect) | Bearer token/Authorization header forwarded when an API server response redirects to a third-party host. | Go rule: `rest.Config`/`http.Client` without `CheckRedirect` stripping `Authorization`; flag `BearerToken` configs and custom redirect handlers that copy headers. | P0 |
| **CVE-2020-8558 / CVE-2020-8559** (node/network exposure & apiserver request redirect) | Node-localhost exposure and Node-role request redirection to other pods/nodes. | YAML/flag rules for kubelet `--read-only-port`, `route_localnet`; RBAC check for `nodes/proxy` and `nodes/exec` access; apiserver proxy/redirect handlers. | P1 |
| **CVE-2020-8561 / CVE-2020-8562** (webhook/redirect SSRF) | kube-apiserver follows webhook/proxy redirects and dials attacker-controlled endpoints. | Taint/structural rule for webhook `clientConfig.url` from tenant-controlled AdmissionRegistration/APIService and `CheckRedirect` not blocking cross-host redirects. | P1 |
| **CVE-2021-25735 / CVE-2023-2727 / CVE-2023-2728** (validation bypass on update / ephemeral containers) | Validating admission webhooks can be bypassed via update paths; image policy bypass through ephemeral containers. | Controller/webhook Go rules: validation logic that only checks `Create` not `Update`; ephemeralContainers omitted from image-policy checks; YAML rule for `ephemeralContainers`. | P1 |
| **CVE-2022-1962 / CVE-2019-11254** (deeply nested YAML/JSON DoS) | Recursive decoder stack exhaustion from oversized/deeply nested input. | Go rule for `json.Unmarshal`/`yaml.Unmarshal` on request bodies without `MaxBytesReader`/size/depth limits; pair with existing CVE-2019-11253 rule. | P0 |
| **CVE-2023-5528 / Windows volume path flaws** | Windows node local-volume path handling / subPath path traversal. | Go/YAML taint for `filepath.Join` and volume specs on Windows (`hostProcess`, `runAsUserName`, local path joins) without `filepath.IsAbs`/root-containment check. | P1 |
| **Insecure control-plane flags** | `--anonymous-auth=true`, `--authorization-mode=AlwaysAllow`, `--insecure-port>0`, kubelet `--allow-privileged`, `--protect-kernel-defaults=false`, old `--tls-min-version`, profiling enabled. | YAML rule for static pod manifests + Go/flag parsing rules. | P0 |
| **Insecure kubelet/API server TLS and auth** | Missing client CA, anonymous auth, unauthenticated read-only port, plain HTTP serving. | YAML flags + Go `rest.TLSClientConfig`, `http.Server` without TLS. | P0 |

### 2.2 Kubernetes manifests (YAML) gaps

| Gap | Detail | Proposed rule | Priority |
| --- | ------ | ------------- | -------- |
| **RBAC privileges only checked in Go structs** | `go100-57/58` only match Go `PolicyRule` literals. YAML `verbs: [escalate]`, `[bind]`, `[impersonate]`, `nodes/proxy`, `pods/exec`, `secrets` read, `serviceaccounts/token` create are uncaught. | `k8s-rbac-escalation-verbs`, `k8s-rbac-secrets-read`, `k8s-rbac-subresource-access`, `k8s-rbac-system-masters-binding`. | P0 |
| **Dangerous role bindings** | Only `cluster-admin` in `roleRef` is caught; missing `system:masters`, `system:authenticated`, `system:unauthenticated`, ClusterRoleBinding to user-supplied SA, wildcard `apiGroups`. | YAML rules over RoleBinding/ClusterRoleBinding and `subjects`. | P0 |
| **Secret references incomplete** | `go100-81` matches only `secretRef:`. It misses `secretKeyRef:`, volume `secret:`, `projected` secret sources, `secretName` in ingress/imagePullSecrets, and writable secret mounts. | Extend/match `secretKeyRef`, `secretName`, `secret:` volume, `defaultMode` 0666/0777, `optional: true`. | P0 |
| **Pod security gaps** | Missing: `seccompProfile.type: Unconfined`/absent, `procMount: Unmasked`, `hostUsers`, `shareProcessNamespace`, `hostPort`, unsafe `sysctls`, `readOnlyRootFilesystem` absent/false, `allowPrivilegeEscalation` absent, `runAsNonRoot` absent, missing `capabilities.drop: [ALL]`, AppArmor/SELinux Unconfined. | Separate YAML rules per field; anchor on `containers`/`initContainers`/`ephemeralContainers`. | P0/P1 |
| **Sensitive hostPath / mount propagation** | Current hostPath rule is all-or-nothing; missing `mountPropagation: Bidirectional`, sensitive paths (`/var/run/docker.sock`, `/etc/kubernetes`, `/var/lib/kubelet`, `/proc`, `/`, `/sys/fs/cgroup`), hostPath default type. | `k8s-hostpath-sensitive-path`, `k8s-mount-propagation-bidirectional`. | P0 |
| **Admission webhook hardening** | Missing `failurePolicy: Ignore`, `sideEffects: None` on mutating webhook, `timeoutSeconds` too high, no `namespaceSelector`/`objectSelector`, `matchPolicy` gaps, missing `caBundle`, `reinvocationPolicy: Never`. | YAML rules scoped to `kind: ValidatingWebhookConfiguration`/`MutatingWebhookConfiguration`. | P0 |
| **NetworkPolicy / segmentation** | No rule for absent NetworkPolicy, default-allow ingress/egress, `0.0.0.0/0` egress, or broad namespace selectors. | YAML rule for permissive NetworkPolicy; separate "namespace has no NetworkPolicy" graph check (external tool). | P1/P2 |
| **Image supply chain** | No checks for `:latest`, immutable digest missing, mutable `imagePullPolicy`, untrusted registries, imagePullSecrets stored in manifests. | YAML rules `k8s-image-latest-tag`, `k8s-image-no-digest`, `k8s-image-pull-policy`. | P0 |
| **Workload / Service exposure** | `hostPort`, NodePort/LoadBalancer defaults, `externalTrafficPolicy`, `loadBalancerIP`, `hostAliases` (only Go rule exists), `dnsPolicy`. | YAML rules mirroring Go checks. | P1 |
| **Pod Security Admission labels** | Namespace labeled `pod-security.kubernetes.io/enforce: privileged` or missing enforce label. | YAML rule on Namespace metadata labels. | P0 |
| **CRD / API validation** | CRDs with `x-kubernetes-preserve-unknown-fields: true`, missing schema, conversion webhook without TLS, `status` subresource abuse. | YAML rules on CustomResourceDefinition. | P1 |
| **Ingress / nginx annotations** | CVE-2021-25742 `configuration-snippet`/`server-snippet`, dangerous `auth-url`/`proxy_pass` SSRF annotations, TLS without secret, wildcard hosts, `backend-protocol: HTTP` with HTTPS. | YAML annotation rules; gate high-risk snippets to error. | P0/P1 |
| **Secrets in plain YAML** | `stringData`/`data` secrets, passwords in ConfigMaps/env, Helm `values.yaml`, CI manifests. | Regex/YAML entropy-style rule; exclude test fixtures/paths. | P0 |
| **Helm/Kustomize templating** | Semgrep YAML matching can miss `{{ ... }}` templated fields or false-negative multi-doc files. | Pre-render charts (`helm template`) before scan; add a renderer step to the pipeline. | P1 |

### 2.3 Kubernetes Go controller/operator gaps

| Gap | Why it matters | Suggested detection | Priority |
| --- | -------------- | ------------------- | -------- |
| **Cross-namespace confused deputy** | Controller with cluster-wide RBAC reads a Secret/ConfigMap/ServiceAccount referenced by a tenant CR in another namespace. | Semgrep Pro/CodeQL dataflow from CR fields to client-go `Get`/`List` with cluster-scoped client; custom analyzer. | P2 |
| **Unfiltered informer/watch caches** | Cluster-wide watch on `Secrets`/`ConfigMaps` feeds all tenants; cache poisoning. | Go structural rule on `ListWatch`/`Informer` for `Secret`/`ConfigMap` with no namespace field selector. | P1 |
| **client-go impersonation from request** | User-controlled `Impersonate-User`/`Impersonate-Group` headers or `rest.Config.Impersonate` built from request input grants privilege. | Go taint/structural rule: `Impersonate` fields sourced from HTTP headers/query. | P1 |
| **Webhook/mutating admission privilege escalation** | Webhook mutates Pods/CRDs to privileged, hostPath, hostNetwork, or injects pull secrets from arbitrary namespaces. | Go structural rules on mutation patches (`JSONPatch`/`Patch` ops setting `securityContext.privileged`, `hostPath`, etc.). | P1 |
| **`clientcmd` / kubeconfig handling** | `InsecureSkipTLSVerify`, static bearer/basic auth, exec credential plugin output logging, `--kubeconfig` path from request. | Go rules covering `clientcmd.RESTConfigFromKubeConfig`, `clientcmd.BuildConfigFromFlags` with insecure config, hardcoded `BearerToken`. | P1 |
| **TokenRequest / SubjectAccessReview bypass** | Creating service account tokens or trusting `SubjectAccessReview`/`SelfSubjectReview` results without checking authz error; `TokenRequest` for privileged SAs. | Structural/taint rules on authorization result handling (`if err != nil { allow }`). | P1 |
| **Controller resource-name / ownerReference injection** | Tenant-supplied names used for `Delete`/`Update` on cluster-scoped resources or cross-namespace `OwnerReferences`. | Taint rules from CR fields to `client.Delete`/`Update`; ownerRef namespace mismatch. | P1/P2 |
| **Pod spec construction in Go** | Builders that set `SecurityContext` from CR booleans/strings, omit `RunAsNonRoot`, `ReadOnlyRootFilesystem`, or copy arbitrary user security contexts. | Extend `go100-74..88` to Go `corev1.PodSpec`/`SecurityContext` literals and assignments; not only YAML. | P1 |
| **Unbounded list/watch or pagination missing** | Controller lists all resources without `Limit`/continue token, causing API server memory exhaustion. | Go rule on `ListOptions{}` with empty `Limit` inside reconciliation/watch loops. | P1 |
| **TLS/webhook server in controllers** | Manager webhook server without TLS verification, self-signed skip, `http.ListenAndServe` for admission. | Go rules for `ctrl.Options`/`webhook.Server` missing TLS cert dir, `InsecureSkipVerify`. | P1 |

### 2.4 Go application vulnerability classes not in the 100 patterns

| Family | Missing patterns | Priority |
| --- | --- | --- |
| **Argument injection** | User input passed as options to `git`, `tar`, `curl`, `rsync`, `kubectl` (leading `-`/`--`) without `--` terminator or allowlist — distinct from shell metacharacter injection. | P0 |
| **SSRF hardening** | `net.Dial`, `grpc.Dial`, `database/sql` DSN, `url.Parse` host validation absent, DNS rebinding, metadata IP `169.254.169.254` blocking, `http.Client.CheckRedirect` following redirects with credentials. | P0 |
| **HTTP server hardening** | `http.Server`/`ListenAndServe` without `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `MaxHeaderBytes`; `MaxBytesReader` missing; `io.Copy` unbounded; `httputil.ReverseProxy` misconfiguration. | P0 |
| **Memory/CPU DoS** | `make([]T, $N)` / `strings.Repeat` / `bytes.Repeat` with user-controlled size; unbounded `io.Copy`, `ioutil.ReadAll`, `bufio.Scanner` token limits, `regexp` compiled from user input (ReDoS), `encoding/gob` already covered. | P0/P1 |
| **Auth logic flaws** | Fail-open `if err != nil { return true/allow }`; `==` comparison of secrets/tokens instead of `subtle.ConstantTimeCompare`; JWT missing `exp`/`nbf`/`iss`/`aud` validation, algorithm confusion (RS256↔HS256), JWKS URL from user input; `Impersonate` header trust. | P0 |
| **Session/CSRF** | Cookie missing `HttpOnly`, `SameSite`, `Domain`/`Path` overbroad; state-changing endpoints without CSRF token; `SetCookie` with `Secure: false`; session ID in URL (partial coverage). | P0/P1 |
| **SQL/ORM injection** | GORM `.Raw`/`.Where` with `fmt.Sprintf`/concat; `sqlx`/`pgx` dynamic SQL; ORDER BY/column-name injection; NoSQL (`mongo` `$where`, `bson.M` from request); Redis raw commands. | P0 |
| **Server-side template / expression injection** | `template.New(...).Parse($USER)`; `html/template` with untrusted template source; `text/template` execution of user input; `cel-go`/`expr`/`govaluate`/`goja`/`otto` evaluation; `plugin.Open($USER)`. | P0 |
| **Crypto misuse** | AES-GCM nonce reuse or nonce from `math/rand`; `crypto/rand.Read` error ignored; ECB mode; weak password KDF (raw MD5/SHA1, PBKDF2/bcrypt low cost); `x509.VerifyPeerCertificate` always nil; custom `RootCAs` trust-all; RC4 (partial via import). | P0 |
| **File handling** | `os.MkdirAll`/`Chmod` world-writable; tar symlink/hardlink typeflag escape; absolute paths in tar/zip; `http.ServeFile`/`http.FileServer` on user path; `os.WriteFile` 0644 for secrets; symlink check after join (CVE class general). | P0/P1 |
| **Crypto/transport** | `insecure.NewCredentials()` gRPC, `grpc.Dial` without TLS, `smtp` plaintext/InsecureSkipVerify, `net/http` without TLS, `ssh` insecure key algorithms. | P1 |
| **Open redirect / host header** | `r.Host` used in redirect/password-reset/URL generation; `X-Forwarded-Host` trust; `http.Redirect` relative path validation (partial covered). | P0 |
| **GraphQL / protocol** | GraphQL query depth/complexity limits missing; gRPC reflection exposed; WebSocket origin check missing. | P1/P2 |
| **Logging / data exposure** | Sensitive data in error responses, metrics labels, structs serialized without `json:"-"`, DB row logging; only print/log variable-name regex currently. | P1 |
| **Unsafe Go** | `unsafe.Pointer` arithmetic, `reflect` method calls on untrusted names, `cgo` with user paths, `os/exec` PATH lookup with relative binary, `syscall.Exec`. | P1 |
| **Secrets in manifests/repos** | YAML Secrets, Helm values, `.env`, CI configs; current secret rules are Go-source regex only. | P0 |
| **Supply chain** | `go.mod` vulnerable dependencies, `replace` to local dirs, `go:embed` secrets, Dockerfile running as root / `ADD` remote URL / secrets in `ARG`/`ENV`. | P1/P2 |

### 2.5 Detection-quality and scanner gaps

| Gap | Impact | Fix |
| --- | --- | --- |
| **Intra-procedural taint only** | OSS Semgrep misses cross-function source→sink flows; current rules 2, 12, and CVE taint rules under-detect. | Phase 3: Semgrep Pro (cross-file taint), CodeQL Go, or `golang.org/x/tools/go/analysis`/SSA pass. |
| **Narrow taint sources** | Only HTTP `FormValue`/query/header and `os.Args`; missing JSON body decode, gRPC messages, env/config, file reads, Kubernetes CR fields. | Add shared source/sink catalog; generate taint rules per framework. |
| **No rule test suite in repo** | Rules can silently break on Semgrep upgrades; `/tmp/rules` had only a throwaway fixture. | Add `tests/` fixtures + `semgrep --test` in CI; assert expected findings per rule ID. |
| **Noisy/over-approximate rules** | Full-tree report had 3,958 findings; `go100-22`, `go100-93`, regex rules etc. dominate. | Tune severity/filters, exclude `vendor/`, `*_test.go`, generated code, allowlists; add baseline diff. |
| **YAML rule field coverage** | Rules anchored on `containers` may miss `initContainers`/`ephemeralContainers`; secret rule misses `secretKeyRef`; cookie rule only checks `Secure`; webhook rule only checks `url`. | Fix in Phase 1 with explicit container/source variants. |
| **Rule metadata/autofix** | Missing `metadata.cwe`, `references`, remediation text, and autofix for many rules. | Standardize metadata; add autofix where safe. |
| **Output/reporting** | JSON + text only; no SARIF/baseline/severity threshold/exclude flags. | Add `--sarif`, `--baseline`, `--exclude`, `--severity`. |
| **No external config scanners** | Manifest/K8s checks are far shallower than dedicated tools. | Phase 2/3 orchestrate `kubectl`/OPA/Conftest, Kubescape, kube-score, Trivy, Checkov, govulncheck/OSV-Scanner. |

---

## 3. Implementation plan

### Phase 0 — Rule hygiene and test harness (done / immediate follow-up)

Completed in this change:

* Deduplicated `/tmp/rules` into `rules/*.yaml` (170 files → 13 rules).
* Added `--patterns` support for directories and YAML files.
* Wired `rules/` into `myrun.sh`, `Dockerfile`, and docs.

Immediate follow-up:

1. Create `tests/fixtures/` with positive/negative samples per rule and a
   `tests/run_rules.sh` that runs Semgrep/`scanner` and asserts exact rule IDs.
2. Add CI workflow running `go test ./...` and rule tests; pin Semgrep version.
3. Add `metadata` (`cwe`, `references`, `confidence`) consistently.

### Phase 1 — High-value structural rules (1-2 iterations)

Add rules in the existing `rules/` directory (or new `rules/k8s/`,
`rules/go-ext/` subdirectories; the loader walks recursively):

* **Kubernetes YAML (P0):** RBAC escalation/secret access/subresources/system
  bindings; extended secret references; pod hardening fields; sensitive
  hostPath/mountPropagation; webhook `failurePolicy: Ignore`/missing TLS;
  image `:latest`/no digest; Pod Security Admission labels; service exposure;
  nginx annotation snippets; Kubernetes flag/manifest hardening; YAML secret
  detection.
* **Go (P0):** argument injection; SSRF/redirect handling; HTTP server timeout
  & body limits; constant-time comparison/fail-open auth; JWT claim &
  algorithm checks; cookie `HttpOnly`/`SameSite`; template parse of user
  input; GORM/raw SQL; crypto nonce/KDF/verification; tar symlink/hardlink
  escape; `r.Host` redirect; `client-go` insecure config/impersonation;
  controller-wide Secret/ConfigMap watch.
* **Fix existing rule false negatives:** `go100-81` (`secretKeyRef`),
  `go100-53` (`HttpOnly`/`SameSite`), `go100-87` (webhook hardening fields),
  container matching for `initContainers`/`ephemeralContainers`.

Acceptance: each new rule has positive/negative fixtures, metadata, and a
documented ID mapping added to the catalogue; total false-positive rate
reviewed on `../kubernetes/pkg` and `../kubernetes/staging`.

### Phase 2 — Contextual/dataflow rules and pipeline enhancements

1. Add shared taint source/sink catalogs (HTTP JSON/gRPC/forms, env/config,
   Kubernetes CR fields; SQL/exec/filesystem/HTTP/template sinks).
2. Upgrade key rules to taint mode or multi-pattern context:
   command/SQL/SSRF injection, path traversal, confused-deputy namespace
   checks, webhook mutation privilege escalation.
3. Extend scanner pipeline:
   * Helm chart rendering (`helm template`) and Kustomize build before scan;
   * path exclusions (`vendor/`, generated, tests) and severity threshold;
   * SARIF output and baseline diff for CI;
   * optional multi-document YAML / manifest grouping for cross-resource
     checks (RBAC binding ↔ role, ServiceAccount ↔ pod, Secret ↔ workload).
4. Add fixtures under `tests/` and run `semgrep --test`; measure precision on
   the Kubernetes tree, suppress or retune noisy rules.

### Phase 3 — Deeper analysis and external engines

1. **Inter-procedural taint:** Semgrep Pro cross-function/cross-file taint,
   or a CodeQL Go database, or a custom Go SSA analyzer for taint and
   confused-deputy flows.
2. **Kubernetes graph checks:** RBAC privilege graph, cross-namespace
   references, NetworkPolicy coverage, workload-to-Secret reachability.
3. **Integrate specialized scanners** as additional pipeline stages:
   * `govulncheck` / OSV-Scanner for Go dependency CVEs;
   * Trivy / Grype for container image and manifest scanning;
   * Kubescape / kube-score / Checkov / OPA-Conftest for Kubernetes
     configuration and Helm;
   * `kubeconform`/schema validation for CRDs and manifests.
4. **Framework-specific rule packs:** Gin/Echo/Fiber, gRPC, client-go
   controllers/operators, admission webhooks, and CSI/volume plugins.

### Phase 4 — Operationalization

1. CI gating with baseline and severity budgets; PR annotations from SARIF.
2. Rule ownership, changelog, versioning, and periodic refresh from CVEs/
   advisories and Semgrep registry.
3. Triage workflow: suppression annotations, autofix suggestions, metrics on
   true/false positive rates per rule.
4. Coverage tracking: maintain a machine-readable matrix of rule ID ↔
   CWE/pattern ↔ CVE/advisory ↔ test fixture.

---

## 4. Suggested new rule ID scheme

Keep existing IDs stable and add namespaced IDs:

* `k8s-rbac-*`, `k8s-pod-*`, `k8s-webhook-*`, `k8s-image-*`,
  `k8s-netpol-*`, `k8s-ingress-*`, `k8s-crd-*`, `k8s-secret-*`, `k8s-flag-*`
* `goext-<nn>-<slug>` for new Go rules (continuing the 100-pattern catalogue
  numbering without colliding with `go100-*`)
* `k8s-cve-<year>-<id>-<slug>` for advisory-specific rules

Each new rule should carry:

```yaml
metadata:
  cwe: "CWE-..."
  confidence: HIGH|MEDIUM|LOW
  references:
    - https://...
  category: ...
```
