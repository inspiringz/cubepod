# CEP-0032: Egress Upstream Proxy, Full HTTP(S) Traffic Audit, and Header Operations

| Field | Value |
| :--- | :--- |
| **CEP Number** | `0032` |
| **Status** | `implementable` (`alpha`) |
| **Owning Area** | `egress` |
| **Participating Areas** | `controller`, `gateway`, `sdk` |
| **Authors** | @cubepod-maintainers |
| **Created** | 2026-11-29 |
| **Last Updated** | 2026-11-29 |

<!-- toc -->
- [Release Signoff Checklist](#release-signoff-checklist)
- [Summary](#summary)
- [Motivation](#motivation)
  - [Goals](#goals)
  - [Non-Goals](#non-goals)
- [Proposal](#proposal)
  - [User Stories](#user-stories)
  - [Notes / Constraints / Caveats](#notes--constraints--caveats)
  - [Risks and Mitigations](#risks-and-mitigations)
- [Design Details](#design-details)
  - [API / CRD / Wire Changes](#api--crd--wire-changes)
  - [Architecture & Data Flow](#architecture--data-flow)
  - [Header Operations Semantics](#header-operations-semantics)
  - [Dual-Runtime Behavior (K8s Kata vs. Local Docker)](#dual-runtime-behavior-k8s-kata-vs-local-docker)
  - [Test Plan](#test-plan)
  - [Graduation Criteria](#graduation-criteria)
  - [Upgrade / Downgrade Strategy](#upgrade--downgrade-strategy)
- [Production Readiness Review Questionnaire (PRR)](#production-readiness-review-questionnaire-prr)
- [Implementation History](#implementation-history)
- [Drawbacks](#drawbacks)
- [Alternatives](#alternatives)
<!-- /toc -->

---

## Release Signoff Checklist

- [x] Enhancement scope, Goals, and Non-Goals are agreed upon (`provisional` -> `implementable`)
- [x] API / CRD (`pod.cubeplex.ai/v1alpha1`) and E2B-superset OpenAPI changes are specified
- [x] Dual-runtime behavior (Kubernetes Kata + CSI Block AND Local Docker Loopback) is defined
- [x] Security boundary (MicroVM isolation, UID/GID privilege separation, Egress secret safety) is reviewed
- [x] Test plan includes unit tests (`cargo test` / `go test`) and real invariant E2E tests
- [x] Production Readiness Review (PRR) section is complete

---

## Summary

This CEP adds three operator-facing capabilities to the `cubepod-egress` sidecar. First, a **per-sandbox upstream proxy with selective bypass**, so `sandbox -> egress -> upstream proxy -> target` can be configured per `PodBox` while cluster-internal destinations (gateway exchange, volume NFS, kube DNS) never traverse the proxy. Second, a **full HTTP(S) traffic audit pipeline** that terminates every outbound HTTP and HTTPS connection on any TCP port and streams normalized request/response records in real time to an external recorder over mTLS. Third, a **composable header operation engine** (`add` / `set` / `del` / `replace`) with ordered rules, per-host match, and per-rule bypass, replacing the current `Set`-only `headerTransforms` model.

The three capabilities are independent. Together they turn the egress sidecar from a selective secret-swap proxy into a policy-driven egress gateway usable for corporate proxy chaining, compliance traffic recording, and client-identity normalization.

---

## Motivation

Today `cubepod-egress` accepts a single `networkPolicy.upstreamProxy` string, records no traffic at all, and `headerTransforms` can only overwrite a header with a static or `cpodref_`-templated value. Three concrete gaps follow:

1. **Proxy chaining is all-or-nothing and incomplete.** `upstreamProxy` is only consulted inside `dialUpstream`, which the MITM upstream leg and the plain-HTTP forwarder use. Passthrough TLS connections (`spliceUpstream`) dial directly, so a "global" proxy silently skips every host without a secret binding. There is also no bypass list, so cluster-internal traffic would be forced through the corporate proxy.

2. **No visibility into what agents do.** Selective MITM means `pypi.org` and any host without a `SecretBinding` is spliced as opaque bytes. Compliance-sensitive operators need a complete HTTP(S) request/response journal delivered in real time — every header, every body — not a redacted summary.

3. **Header manipulation is not expressive.** `applyHeaderTransforms` calls `headers.Set` for every entry. Operators cannot add a multi-value header, delete an identifying header, or regex-replace a `User-Agent`, and cannot express "everything except these hosts".

### Goals

- Per-`PodBox` upstream HTTP CONNECT proxy with a `bypassHosts` list evaluated with the existing `MatchHost` wildcard semantics. Bypassed hosts dial direct; the sidecar's own Vault exchange client always bypasses.
- Intercept and audit HTTP/HTTPS on **any TCP port**, with the nftables redirect port list made configurable.
- Terminate TLS for **all** outbound HTTPS when audit is enabled, emit one normalized record per request/response to a configured recorder over mTLS, capturing **all** request and response headers and bodies by default. Redaction is an explicit opt-in exception list.
- Ordered header operations with `add` / `set` / `del` / `replace`, per-rule `matchHosts` and `bypassHosts`, and bounded regex `replace` with `$N` capture expansion.
- Preserve zero-trust secret safety: real secrets still never enter the sandbox; audit records leave the sidecar only over mTLS to the recorder.
- Zero behavior change when the new fields are absent.

### Non-Goals

- Transforming responses or response bodies. Only requests are modified.
- Body modification, DLP, or malware scanning. The recorder owns deep inspection.
- HTTP/3 (QUIC) interception. nftables already drops UDP `443`.
- Auditing non-HTTP protocols. They stay subject to `NetworkPolicySpec` allow/deny but are not decoded.
- A built-in recorder. This CEP defines the wire protocol and the sidecar client only.
- Secret rotation or revocation from the audit pipeline.

---

## Proposal

Add three optional blocks to `NetworkPolicySpec` and wire them through the controller into the sidecar:

```yaml
networkPolicy:
  upstreamProxy: "http://corp-proxy.corp.svc:3128"
  proxyBypassHosts: ["*.svc.cluster.local", "cubepod-gateway.cubepod.svc", "10.96.0.10"]
  trafficAudit:
    enabled: true
    recorderUrl: "https://traffic-recorder.corp.svc:9443/v1/records"
    recordBodies: true
    maxBodyBytes: 16384
    interceptPorts: [80, 443, 8080, 8443]
    nonHttpPolicy: passthrough
  headerOps:
    - name: normalize-ua
      action: replace
      header: User-Agent
      matchRegex: "^Mozilla/.*$"
      value: "CubePod-Agent/1.0"
      bypassHosts: ["api.ipify.org"]
    - name: drop-x-forwarded
      action: del
      header: X-Forwarded-For
    - name: add-tenant
      action: add
      header: X-CubePod-Tenant
      value: acme
```

The sidecar evaluates the blocks in a fixed order per connection:

1. **Route decision**: `CheckEgressAllowed` against SNI or Host.
2. **Proxy decision**: bypass list, then `upstreamProxy`, then direct.
3. **TLS decision**: `trafficAudit.enabled` forces MITM on every host; otherwise `shouldMITM` keeps the existing secret-bound/transform-bound rule.
4. **Header ops** on the cloned request headers.
5. **`cpodref_` / `cbxref_` exchange** over mTLS to the gateway.
6. **Upstream round trip** via the route chosen in step 2.
7. **Audit emission** through an asynchronous bounded queue; the request never blocks on the recorder.

### User Stories

#### Story 1: Regional Proxy Chaining with Internal Bypass
As a cluster operator in a restricted region, I set `upstreamProxy` and list `*.svc.cluster.local` in `proxyBypassHosts` so external traffic exits via the corporate proxy while the gateway exchange, volume NFS, and kube DNS stay direct.

#### Story 2: Compliance Traffic Recording
As a compliance engineer, I enable `trafficAudit` and point it at my recorder so every HTTP(S) request the agent makes is journaled in full — including `Authorization`, `Cookie`, and request bodies — so I can replay exactly what the agent did. If I need to keep certain credentials out of the journal, I list them in `redactHeaders` explicitly.

#### Story 3: UA Normalization with Bypass
As a platform operator, I want every outbound `User-Agent` replaced with `CubePod-Agent/1.0` except for `api.ipify.org`, which keeps the original so rate-limit debugging still works.

### Notes / Constraints / Caveats

- **Audit implies full MITM.** With `trafficAudit.enabled=true`, the per-pod MITM CA signs leaf certificates for every audited host. The private key still lives only in the egress sidecar's `/etc/cubepod/certs`.
- **Non-HTTP TLS.** Full MITM means the sidecar will also decrypt TLS flows that are not HTTP (SSH-over-TLS, database TLS, custom binary RPCs). After termination the sidecar inspects the decrypted first bytes. If they are neither an HTTP/1.x request line nor the `h2` preface, the flow is handled by `nonHttpPolicy`:
  - `passthrough` (default): re-splice the decrypted stream to the origin. The flow works but produces **no audit record** — an explicit audit blind spot, chosen to avoid breaking non-HTTP TLS applications.
  - `block`: close the connection and emit a metadata-only record with `protocol=other`. Use when audit completeness matters more than protocol compatibility.
- **Audit records are sensitive by design.** With no redaction, records contain live credentials. The security boundary is the mTLS link to the recorder and the recorder's own access control and retention policy. Records are never written to sidecar logs or local disk.
- **Recorder TLS material is deployment-level.** The recorder client certificate and CA are mounted into every egress sidecar via a controller flag, not per `PodBox`. The Vault exchange client TLS config is not reused.
- **Audit is per-sidecar, not per-host.** Enabling audit affects all outbound HTTP(S) from that sandbox; there is no host-scoped audit subset in this version.
- **QUIC stays blocked.** UDP `443` rejection in `egress-init.sh` is unchanged, so browsers fall back to TCP TLS.
- **SNI/Host mismatch is a policy decision, not a hard rejection.** `sniHostMismatch` defaults to `allow` so API gateways that require a Host override work out of the box. Operators who need the CEP-0020 domain-fronting defence set `reject`, and `audit` flags mismatches without blocking while deciding.

### Risks and Mitigations

| Risk | Impact | Likelihood | Mitigation |
| :--- | :--- | :--- | :--- |
| Recorder unavailable | Requests block if emission were synchronous | Medium | Async bounded queue; drop-on-overflow increments `cubepod_egress_traffic_log_queue_drops_total`; request path never waits on the recorder |
| Audit records contain live credentials | Credential disclosure if recorder is compromised | Medium | Recorder link is mTLS only; records never hit sidecar logs or disk; `redactHeaders` available for operators who must exclude specific headers; recorder ACL and retention are operator responsibilities documented in PRR |
| Non-HTTP TLS flow loses its audit record | Compliance blind spot | Medium | `nonHttpPolicy=passthrough` default keeps non-HTTP TLS apps working; set `block` when audit completeness outweighs compatibility; `cubepod_egress_audit_non_http_total` exposes how often this happens |
| Full MITM raises sidecar CPU | Saturation at high rps | Medium | LRU-capped leaf cert cache; one `http.Transport` per `(host, port)`; async emission; emission rate limit |
| Header regex catastrophic backtracking | Sidecar CPU exhaustion | Low | Go `regexp` (RE2, linear time); 8 KB cap on header value input; rules validated at admission and rejected on compile error |
| Header op writes a real secret | Secret leak to guest or wrong host | Low | Admission rejects `cpodref_`/`cbxref_` literals in operator-supplied `headerOps[].value`; placeholders originate only from `secretBindings` or `network.rules` transforms |
| Torn policy view during `SetPolicy` | Inconsistent decision within one request | Low | Each request reads one policy snapshot under `RLock` and uses it throughout |
| Default `allow` leaves domain-fronting undefended | Request routed to an attacker-controlled backend behind a cooperative CDN | Medium | `reject` restores the CEP-0020 defence and is documented for tenants that need it; `audit` flags mismatches without blocking so operators can measure exposure first; counter exported as `cubepod_egress_sni_host_mismatch_total{decision}` |
| Streaming protocols lose header ops and body audit | Compliance blind spot for WebSocket/SSE/gRPC frames | Medium | Handshake (method, path, headers, status, response headers) is still recorded with `protocol` label; frame capture is a separate future CEP |
| h2 streaming passthrough lacks full bidirectional backpressure | Slow consumer on one stream stalls its own relay | Low | Per-stream buffer cap and `ResponseController.Flush`; documented as Alpha limitation |

---

## Design Details

### API / CRD / Wire Changes

#### `api/v1alpha1/types.go`

```go
// TrafficAuditConfig configures full-decryption HTTP(S) recording to an external recorder.
// Enabling audit implies TLS termination for every outbound HTTPS host. Real secrets never
// enter the sandbox; records leave the sidecar only over mTLS to the configured recorder.
type TrafficAuditConfig struct {
	Enabled        bool     `json:"enabled"`
	RecorderURL    string   `json:"recorderUrl,omitempty"`
	RecordBodies   bool     `json:"recordBodies,omitempty"`
	MaxBodyBytes   int64    `json:"maxBodyBytes,omitempty"`
	InterceptPorts []int32  `json:"interceptPorts,omitempty"`
	NonHTTPPolicy  string   `json:"nonHttpPolicy,omitempty"` // "passthrough" (default) | "block"
	RedactHeaders  []string `json:"redactHeaders,omitempty"`
}

// HeaderOpAction is the operation applied to a request header.
type HeaderOpAction string

const (
	HeaderOpAdd     HeaderOpAction = "add"
	HeaderOpSet     HeaderOpAction = "set"
	HeaderOpDel     HeaderOpAction = "del"
	HeaderOpReplace HeaderOpAction = "replace"
)

// HeaderOp is one ordered request-header operation. Rules are evaluated in array order;
// the first matching rule for a header wins for set/del/replace, and add always appends.
type HeaderOp struct {
	Name         string         `json:"name,omitempty"`
	Action       HeaderOpAction `json:"action"`
	Header       string         `json:"header"`
	Value        string         `json:"value,omitempty"`
	MatchRegex   string         `json:"matchRegex,omitempty"`
	MatchHosts   []string       `json:"matchHosts,omitempty"`
	BypassHosts  []string       `json:"bypassHosts,omitempty"`
}

// NetworkPolicySpec gains:
//   ProxyBypassHosts []string           `json:"proxyBypassHosts,omitempty"`
//   TrafficAudit      *TrafficAuditConfig `json:"trafficAudit,omitempty"`
//   HeaderOps         []HeaderOp        `json:"headerOps,omitempty"`
//   SNIHostMismatch   string            `json:"sniHostMismatch,omitempty"` // reject | allow | audit
```

`HeaderTransforms` stays as a deprecated alias for `HeaderOps` with `action: set`. The gateway continues accepting it for E2B `network.rules` compatibility.

Validation performed at admission (gateway `createSandboxReq` and controller `PodBox` sync):

- `trafficAudit.enabled=true` requires `recorderUrl` with an `https` scheme.
- `interceptPorts` defaults to `[80, 443]`; values must be in `1..65535`; `443` cannot be removed while audit is enabled.
- `recordBodies` defaults to `true`. Bodies are captured up to `maxBodyBytes`, then streamed without further capture and flagged `truncated: true`.
- `maxBodyBytes` is the per-body capture cap (request and response are each capped independently, so one record can reach roughly twice the value). Defaults to `16384` (16 KiB) via `DefaultAuditMaxBodyBytes`; values above `8388608` (8 MiB, `MaxAuditMaxBodyBytes`) are clamped. Capture stops at the cap and the record is flagged `truncated`; the body still flows to its destination unmodified. The cap protects the emitter queue, not content visibility — raise it when full bodies are required.
- `nonHttpPolicy` defaults to `passthrough`; rejects any other value than `passthrough` or `block`.
- `redactHeaders` defaults to empty (no redaction). Header names are case-insensitive; a listed header's value is replaced with `[REDACTED]` before emission.
- `headerOps[].action` must be one of the four constants; `replace` requires `matchRegex` that compiles; `value` length is capped at 8 KB; `value` must not contain `cpodref_` or `cbxref_`.
- `matchHosts` defaults to `["*"]`; host patterns reuse `MatchHost` dot-boundary wildcard semantics.
- `headerOps[].header` must not be a hop-by-hop header, must not start with `:` (h2 pseudo-header), and must not be one of `Sec-WebSocket-Key`, `Sec-WebSocket-Version`, or `Sec-WebSocket-Protocol`.
- `sniHostMismatch` defaults to `allow`; an unrecognised value also resolves to `allow` so a typo cannot lock out traffic. Admission still rejects unknown values at the gateway.

#### OpenAPI

`api/openapi/cubepod-v1.yaml` gains the three properties under `networkPolicy.properties` and the `HeaderOp` / `TrafficAuditConfig` schemas.

#### Controller flags and sidecar env

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--egress-ca-secret-name` / `--egress-ca-secret-namespace` | `cubepod-egress-ca` / release namespace | Persists the egress root CA (`ca.crt`, `ca.key`) in a Secret. When the Secret exists its CA is loaded; otherwise the gateway mints one and writes it once. All gateway/controller replicas and restarts converge on the same CA. Takes precedence over the ephemeral in-memory CA. |
| `--recorder-server-hosts` | _empty_ | Comma-separated DNS names. The gateway issues a recorder server certificate from the egress CA into `<caSecretName>-recorder` (`ca.crt`, `tls.crt`, `tls.key`). Still-valid certificates covering all hosts are reused; otherwise re-issued. Empty disables issuance (bring your own). |
| `--egress-audit-recorder-secret` | _empty_ | Optional Secret with `tls.crt`, `tls.key`, `ca.crt` mounted at `/etc/cubepod/recorder/certs`. When empty, every sidecar reuses its **own** sandbox mTLS certificate (same egress CA, CN = sandboxID), so recorder mTLS needs no operator-managed client material. |
| `--egress-audit-enabled` | `false` | Deployment-level kill switch; per-`PodBox` `trafficAudit.enabled` must also be true |

The sidecar reads `CUBEPOD_RECORDER_URL`, `CUBEPOD_RECORDER_CERT_DIR` (defaults to `/etc/cubepod/recorder/certs`, falling back to the egress mTLS directory `/etc/cubepod/certs` when no dedicated recorder secret is mounted), and `CUBEPOD_RECORDER_SERVER_NAME`. Intercept ports reach `egress-init.sh` as `CUBEPOD_INTERCEPT_PORTS` (comma-separated), and the nftables `output_nat` chain gains one `redirect` rule per port.

**Recorder identity.** Because the sidecar presents its sandbox certificate to the recorder, the recorder can read the sandbox ID from the client certificate CN and authenticate records per sandbox, reject unknown CAs, and (with a CRL or short TTL) revoke a single sandbox. This replaces the single shared client key of the earlier design.

#### Audit record wire format

`POST <recorderUrl>` with `Content-Type: application/json`, one record per request. Batching, if a later version adds it, uses `application/x-ndjson`.

Every record carries an `id`: a **UUIDv7** (RFC 9562) minted by the sidecar. The 48-bit millisecond timestamp in the high bits keeps IDs time-ordered, so column-store inserts stay sequential and records sort by creation time without a secondary index. The remaining 74 random bits make collisions negligible. The `id` is the collector's idempotency key: the sidecar emits a record at most once, but a recorder that re-reads a queue must deduplicate on `id` to tolerate producer retries and at-least-once delivery downstream.

```json
{
  "id": "0192f3a1-7b4c-7d2e-9f01-23456789abcd",
  "version": 1,
  "sandboxId": "cpod-abc123",
  "timestamp": "2026-11-29T10:00:00.123Z",
  "protocol": "http/1.1",
  "scheme": "https",
  "host": "api.github.com",
  "port": 443,
  "method": "GET",
  "path": "/user",
  "query": "",
  "requestHeaders": {"User-Agent": "CubePod-Agent/1.0", "Authorization": "Bearer ghp_realTokenValue"},
  "requestBody": "{\"title\":\"demo\"}",
  "requestBodyTruncated": false,
  "status": 200,
  "responseHeaders": {"Content-Type": "application/json"},
  "responseBody": "{\"id\":123}",
  "responseBodyTruncated": false,
  "durationMs": 42,
  "upstreamBytes": 1024,
  "downstreamBytes": 2048,
  "viaProxy": true
}
```

Headers are captured **after** header ops and placeholder exchange, which is what actually left the sandbox — so the record shows the real credential the upstream received, not the `cpodref_` placeholder. All headers are captured by default; `redactHeaders` is the only filter and replaces a listed header's value with `[REDACTED]`. `protocol=other` records carry only identity, host, port, and timestamp.

#### PodTemplate-level defaults

`PodTemplateSpec` gains an optional `networkPolicy` (`*NetworkPolicySpec`) so an operator can configure proxy routing, header ops and audit **once per template** instead of on every `POST /sandboxes`. The CRD schema mirrors the `PodBox` one minus `secretBindings` / `secretRefBindings`, which are per-API-key and never inherited.

When a sandbox is created, the gateway resolves the template and calls `controller.MergeTemplateNetworkPolicy(template, request)` before E2B `network.rules` compilation and validation:

| Field | Merge rule |
| :--- | :--- |
| `defaultAction`, `upstreamProxy`, `sniHostMismatch` | request wins when non-empty, otherwise inherited |
| `allowHosts`, `denyHosts`, `egress`, `proxyBypassHosts` | request replaces the list when it carries any entry, otherwise inherited |
| `headerOps`, `headerTransforms` | request entries are **appended** to the template's, so an operator-level default (e.g. UA rewrite) cannot be removed by a single sandbox; later ops win |
| `trafficAudit` | request scalar fields win when set; `interceptPorts` / `redactHeaders` replace when the request carries any; otherwise inherited. `enabled` is sticky: a request cannot turn off a template-level audit |
| `secretBindings`, `secretRefBindings` | **never** inherited; taken exclusively from the request |

The merged value is persisted into `PodBox.spec.networkPolicy`, so resume/fork keep it without re-resolving the template, and the response of `POST /sandboxes` returns the effective policy.

A template with a `networkPolicy` disables warm-pool claim for sandboxes created from it (same as a per-sandbox policy): warm pods are provisioned without a policy and a mismatch would leave the sidecar with the wrong `policy.json`. Pre-provisioning warm pods with the template policy is a follow-up.

The `EgressProxyAudit` feature gate also inspects the template policy, so a template that carries `trafficAudit` or `headerOps` is rejected while the gate is off — a template cannot smuggle the feature past a disabled gate.

### Runtime Policy Updates

A sandbox's policy lives in two places: `PodBox.spec.networkPolicy` (the source
of truth, written at create time) and `policy.json` inside the
`<sandboxID>-egress-mtls` Secret, which kubelet projects into the egress
sidecar at `/etc/cubepod/certs/policy.json`. Before this change the Secret was
only written when the Pod was created, so changing `upstreamProxy`, `headerOps`
or `trafficAudit` meant recreating the sandbox.

The gateway exposes two resources, both returning
`{networkPolicy, requiresRestart: [], propagation}`:

| Route | Effect |
|---|---|
| `GET /sandboxes/{id}/network-policy` | The policy currently in effect (per-sandbox spec, else template). |
| `POST /sandboxes/{id}/network-policy` | Body is a **JSON Merge Patch** (RFC 7386) applied to the current policy; the result is written to `PodBox.spec.networkPolicy` and reconciled. `propagation: "async"`. |
| `GET /templates/{id}/network-policy` | The template-level default. |
| `POST /templates/{id}/network-policy` | Merge-patch the template default. Affects sandboxes created afterwards only. `propagation: "template"`. |

The body may be `{"networkPolicy": {...}}` or a bare policy object. Merge rules:
objects merge recursively, `null` deletes a member, arrays replace wholesale,
and `false` / `0` are explicit values (not "unset"). The **merged result** is
validated with the same rules as create (`headerOps` compile, `recorderUrl`
https, `maxBodyBytes ≤ 8 MiB`, enum fields, ports `1..65535`, `upstreamProxy`
http(s)); a rejected patch leaves the stored policy untouched. Errors use the
E2B JSON shape (`{"code", "message"}`).

Propagation for a **running** sandbox: gateway → `Reconciler.UpdateNetworkPolicy`
→ `Reconcile` persists the `PodBox` → the `reusingPod` branch compares the
serialized policy with the last written hash → the egress-mtls Secret is updated
(kubelet syncs the volume, typically well under a minute) → the sidecar's
`WatchPolicyFile` (15s poll on a sha256 of the content, so the kubelet
`..data` symlink switch is detected) calls `SetPolicy` and
`AuditEmitter.UpdateConfig`. **The Pod is not recreated and in-flight
connections are not interrupted.** The policy `upstreamProxy` takes precedence
over the `CUBEPOD_UPSTREAM_PROXY` env default; the env is only used when the
policy leaves it empty.

| Field | Hot-reload | Notes |
|---|---|---|
| `defaultAction`, `allowHosts`, `denyHosts`, `egress` | yes | Applied to the next connection. |
| `upstreamProxy`, `proxyBypassHosts` | yes | New connections dial via the new proxy. |
| `headerOps`, `sniHostMismatch` | yes | Next request. |
| `trafficAudit.enabled`, `recorderUrl`, `recordBodies`, `maxBodyBytes`, `redactHeaders`, `nonHttpPolicy` | yes | `recorderUrl` change rebuilds the emitter's HTTP client; the sidecar must already hold recorder client certs (issued when audit is enabled at start). |
| `trafficAudit.interceptPorts` | **no** | `nftables` rules are installed once at container start. Reported in `requiresRestart`; takes effect after the sandbox restarts. |
| `exchangeUrl`, egress / MITM CA, per-pod certificates | **no** | Pod identity; changing them requires a new Pod. Not settable through this API. |

Paused sandboxes accept updates too: the Secret is written on the next
`Reconcile` that brings the Pod back. Terminated sandboxes return `409`.

Design notes:

- The gateway does **not** re-run `MergeTemplateNetworkPolicy` on update. That
  merge is a create-time inheritance (template baseline + request overlay);
  an update replaces the sandbox's effective policy field-by-field, which is
  what an operator patching a running sandbox expects.
- The 2s reconcile loop only rewrites the Secret when the serialized policy
  hash changes (`Reconciler.egressPolicyHashes`), so steady state adds no
  Secret API traffic.
- `WatchPolicyFile` treats a transient read error as "keep the current policy"
  and logs it; a parse error is reported through `OnError` but the sidecar
  keeps serving with the previous policy.

### Architecture & Data Flow

```mermaid
flowchart TD
    G["Guest process"] -->|"TCP :any intercept port"| N["nftables output_nat redirect"]
    N --> E["cubepod-egress"]
    E --> P{"CheckEgressAllowed"}
    P -->|deny| X["403 / close"]
    P -->|allow| R{"Proxy route"}
    R -->|bypassHosts| D["direct dial"]
    R -->|else| U["upstreamProxy CONNECT"]
    R --> T{"Audit or secret-bound?"}
    T -->|no| S["TLS passthrough splice"]
    T -->|yes| M["TLS terminate (per-pod MITM CA)"]
    M --> SP{"streaming / upgrade?"}
    SP -->|yes| SR["skip ops, relay streaming, record handshake"]
    SP -->|no| SM{"SNI == Host?"}
    SM -->|reject| X421["421"]
    SM -->|allow / audit| H["headerOps → placeholder exchange"]
    H --> O["round trip via D or U"]
    O --> A["capture status/headers/body"]
    SR --> A
    A --> Q["async bounded queue"]
    Q -->|"mTLS POST"| REC["traffic recorder"]
    E -.->|"never proxied, never audited"| V["gateway Vault exchange"]
```

Routing and TLS decisions are independent. A connection may use the upstream proxy and still be spliced (audit off, no secret binding), or be MITM'd and dial direct (audit on, host in bypass list).

#### State: audit emitter

```mermaid
stateDiagram-v2
    [*] --> Disabled: trafficAudit.enabled=false
    Disabled --> Running: enabled + recorder URL set
    Running --> Degraded: queue full or emit error
    Degraded --> Running: next successful emit
    Running --> Running: SIGHUP policy reload
    Running --> [*]: SIGTERM, drain queue up to 2s
```

The emitter owns one goroutine and a channel with capacity 1024. `enqueue` is non-blocking: a full channel increments the drop counter and returns. The sender goroutine retries failed posts twice with backoff, then drops and increments the error counter. SIGTERM drains for up to two seconds.

### Header Operations Semantics

Rules are evaluated in array order against the request's `Host` (for HTTP/1.1) or `:authority` (for h2), after the SNI-equals-Host check. For each rule:

1. Skip if `matchHosts` does not match the host (default `*`).
2. Skip if `bypassHosts` matches the host.
3. Apply by action:
   - `add`: `headers.Add(header, value)`; always appends, never deduplicates.
   - `set`: `headers.Set(header, value)`; replaces all existing values.
   - `del`: `headers.Del(header)`; `value` must be empty.
   - `replace`: for each existing value, if `matchRegex` matches, substitute via `regexp.ExpandString` with `$1`..`$N`; non-matching values are left unchanged; a missing header is a no-op.

The result then flows into `replaceHeaderPlaceholders`, so an operation on a header carrying a placeholder is applied to the placeholder text and the exchange still validates host and header name against the binding.

Example: the `normalize-ua` rule above rewrites `Mozilla/5.0 ...` to `CubePod-Agent/1.0` on every host except `api.ipify.org`, which keeps the original UA. `drop-x-forwarded` removes the identifying header everywhere, and `add-tenant` appends `X-CubePod-Tenant: acme` to every request.

### Streaming & Protocol Upgrade Exemption

Header operations and body audit apply only to the plain request/response model of HTTP/1.0, HTTP/1.1, HTTP/2, and cleartext HTTP. Requests that upgrade the connection or hold it open as a stream bypass header ops and have only their handshake recorded. This is what guarantees the three capabilities do not break other protocols.

| Category | Detection | Header ops | Audit |
| :--- | :--- | :--- | :--- |
| Plain HTTP/1.0, HTTP/1.1, HTTP/2 | default | applied | full record |
| Cleartext HTTP | default | applied | full record |
| WebSocket over HTTP/1.1 | `Upgrade` header, `Connection: upgrade`, or `Sec-WebSocket-Version` | skipped | handshake only |
| WebSocket over HTTP/2 (RFC 8441) | `CONNECT` with `:protocol` pseudo-header | skipped | handshake only |
| Server-Sent Events | request `Accept` contains `text/event-stream` | skipped | handshake only |
| gRPC / gRPC-Web | request `Content-Type` prefix `application/grpc` | skipped | handshake only |
| Any other protocol upgrade | non-empty `Upgrade` header | skipped | handshake only |
| Non-HTTP TLS | decrypted bytes are not an HTTP request line or h2 preface | n/a | `nonHttpPolicy` |

```go
// isStreamingOrUpgrade reports whether req must bypass header ops and body audit.
// The handshake is still recorded. kind is exported as the record's protocol label.
func isStreamingOrUpgrade(r *http.Request) (bool, string) {
	if r.Header.Get("Upgrade") != "" ||
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") ||
		r.Header.Get("Sec-WebSocket-Version") != "" {
		return true, "upgrade"
	}
	if r.Method == http.MethodConnect && r.Header.Get(":protocol") != "" {
		return true, "extended-connect"
	}
	if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
		return true, "sse"
	}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/grpc") {
		return true, "grpc"
	}
	return false, ""
}
```

SSE is detected from the request `Accept` because header ops must be applied before the request leaves the sidecar, and the response `Content-Type` is not known yet. A client that sends `Accept: text/event-stream` but receives plain JSON is misclassified as SSE; the cost is one request without header ops, not a functional break.

gRPC is exempt for two independent reasons: its metadata (`authorization`, `x-api-key`) is request semantics and rewriting it breaks authentication, and its body is length-prefixed protobuf frames that a `maxBodyBytes` truncation cannot turn into a meaningful record.

The handshake record for an exempted request carries method, path, request headers (unmodified), status, response headers, and a `note` field. Response status is available because the SSE and gRPC handshake is an ordinary HTTP response; only the body is streamed.

```json
{
  "id": "0192f3a1-7b4c-7d2e-9f01-23456789abce",
  "version": 1,
  "protocol": "sse",
  "sandboxId": "cpod-abc123",
  "host": "api.example.com",
  "port": 443,
  "method": "GET",
  "path": "/v1/stream",
  "requestHeaders": {"Accept": "text/event-stream", "Authorization": "Bearer ghp_real"},
  "status": 200,
  "responseHeaders": {"Content-Type": "text/event-stream"},
  "note": "streaming/upgrade: headers and handshake only; body frames not captured"
}
```

#### Implementation per path

| Path | Change |
| :--- | :--- |
| `serveMITMHTTP1` | Detect after `http.ReadRequest`. Exempted requests write the upstream response headers and then relay the raw connection bidirectionally instead of returning to the `ReadRequest` loop. This also fixes the existing defect where a `101 Switching Protocols` response had its body closed immediately and every subsequent frame was dropped. |
| `serveMITMH2` | Detect at handler entry. `http2.Server` does not support `Hijacker`, so streaming uses `ResponseController.Flush` after writing headers and copies the body incrementally, with a per-stream buffer cap. |
| `forwardPlainHTTP` | Same detection for cleartext SSE, gRPC, and upgrades. |

### SNI / Host Mismatch Policy

`NetworkPolicySpec.sniHostMismatch` controls what happens when the TLS SNI differs from the HTTP `Host` (HTTP/1.1) or `:authority` (HTTP/2).

| Value | Behaviour |
| :--- | :--- |
| `allow` (default) | Forward the request. Header ops and audit apply as usual. Required by API gateways and reverse proxies where the `Host` override is intentional. |
| `reject` | Return `421 Misdirected Request`. Restores the CEP-0020 domain-fronting defence: a client cannot present an allowlisted SNI while routing the request to a different `Host` behind a cooperative CDN. |
| `audit` | Forward the request but flag the mismatch in the record and increment `cubepod_egress_sni_host_mismatch_total{decision="audit"}`. Use it to observe before switching to `allow` or back to `reject`. |

The mismatch counter is exported for every decision, so operators can observe the mismatch rate before choosing a policy. `audit` is the recommended first step when rolling this out: it forwards traffic and flags mismatches, and `reject` can be enabled once the observed mismatches are understood.

### Dual-Runtime Behavior (K8s Kata vs. Local Docker)

| Aspect | Kubernetes + Kata | Local Docker loopback |
| :--- | :--- | :--- |
| Proxy config source | `PodBox.spec.networkPolicy` -> `policy.json` in `<box>-egress-mtls` | `--upstream-proxy` / `--policy-file` flags |
| nftables redirect | `egress-init.sh` with `CUBEPOD_INTERCEPT_PORTS`, `NET_ADMIN` on sidecar | Same script inside the compose `egress` container; requires `NET_ADMIN` |
| Recorder TLS material | Sidecar's own mTLS cert at `/etc/cubepod/certs` (optional dedicated Secret at `/etc/cubepod/recorder/certs`) | Same sidecar material; `--recorder-cert-dir` points at an explicit directory |
| Vault exchange bypass | Hard-coded: `exchangeURL` host always dials direct | Same |
| Behaviour without `NET_ADMIN` | Pod fails `CreateContainerConfigError`; controller surfaces `Reason=EgressInitFailed` | Proxy still serves explicit `HTTP_PROXY` clients; transparent redirect absent |

#### Kata Guest Specifics (verified on kata-qemu 4.4 / guest 6.18)

Two behaviours observed only inside the Kata guest are handled by `egress-init.sh`
and the DNS listener, and are transparent on runc:

- **UDP DNS uses explicit loopback DNAT, not `redirect`.** With `redirect` the reply
  leaves through `lo` sourced from the pod IP, which does not match the conntrack
  tuple, so the sandbox resolver never sees the response and times out. The rule
  set now emits `udp dport 53 dnat ip to 127.0.0.1:<dns>` (and `dnat ip6 to [::1]`),
  and in transparent mode the DNS forwarder binds UDP to `127.0.0.1` and `::1`
  (`ListenAndServeTransparent`) so the reply source is deterministic and conntrack
  reverse-NATs it. TCP DNS and TCP 80/443 keep `redirect`; they work unchanged.
- **Host search domains are pruned from the pod `resolv.conf`.** kubelet appends the
  host's search list (for example `search localdomain` from systemd-resolved) to the
  pod's `resolv.conf`. CoreDNS forwards `<name>.localdomain` upstream and receives
  NODATA, which makes the Go resolver stop searching and fail with `no such host`
  before trying the bare name. The init script keeps only `*.cluster.local` search
  entries and rewrites the bind-mounted file in place (it is shared by every
  container in the pod, so the inode must not be replaced).

### Test Plan

#### Unit Tests

- `pkg/egress`: proxy route decision (bypass wins over proxy; proxy wins over direct; exchange host always direct); `dialViaHTTPProxy` with auth and CONNECT rejection; header ops for all four actions, ordered evaluation, `matchHosts`/`bypassHosts` precedence, regex `replace` with capture groups, admission rejection of placeholder literals; audit record captures all headers by default and `redactHeaders` replaces only listed names, body capture up to `maxBodyBytes` with `truncated` flag, queue drop accounting, `nonHttpPolicy` passthrough vs block; h2 `:authority` path through header ops.
- `pkg/gateway`: `createSandboxReq` validation for the new fields; `HeaderTransforms` alias continues to compile into `HeaderOp{Action: set}`.
- `pkg/controller`: manifest env injection for recorder and intercept ports; nftables rule rendering per port; `<box>-egress-mtls` includes `trafficAudit` and `headerOps` in `policy.json`.
- `cmd/cubepod-egress`: flag/env precedence; SIGHUP reload keeps in-flight requests consistent.

#### Integration / E2E Tests

- `test/e2e`: sandbox behind a fake corporate CONNECT proxy; assert proxy sees external hosts and does not see `cubepod-gateway`; assert bypass host connects directly.
- `test/e2e`: fake recorder over mTLS; assert one record per request with `Authorization` and both bodies captured verbatim, `User-Agent` rewritten except on the bypass host; add `redactHeaders: ["Authorization"]` and assert only that header is masked; kill the recorder and assert requests still succeed with drop counter increasing.
- `test/e2e`: HTTPS on port `8443` with `interceptPorts: [8443]` is audited; non-HTTP TLS on that port is blocked under `nonHttpPolicy=block` and spliced under `passthrough`.
- `test/e2e`: WebSocket over HTTPS on a secret-bound host completes a handshake and exchanges ten frames in both directions; same for a non-secret host with audit enabled; h2 extended CONNECT (`:protocol: websocket`) relays bidirectionally.
- `test/e2e`: SSE endpoint streams twenty events over five seconds; the recorder receives exactly one handshake record with `protocol=sse` and the correct response headers; header ops configured for the host are not applied.
- `test/e2e`: gRPC unary and streaming calls succeed through the sidecar with `sniHostMismatch=reject`; only handshake records are emitted.
- `test/e2e`: with `sniHostMismatch` unset a request whose `Host` differs from SNI is forwarded (default `allow`); with `reject` it returns `421`; with `audit` it is forwarded and flagged; in every case the mismatch counter increments for the matching decision.
- `test/e2b-compat`: existing `network.rules` header transform behavior unchanged.
- `pkg/gateway`: JSON Merge Patch (nested merge, `null` delete, array replace, `false` kept, non-object rejected); `GET`/`POST .../network-policy` round-trip, validation of the merged result, rejected patch leaves the policy unchanged, `requiresRestart` for `interceptPorts`, template route not shadowed by the `/templates/{a}/{b}` catch-all.
- `pkg/controller`: a running Pod's policy change rewrites `policy.json` without recreating the Pod; an unchanged policy does not touch the Secret; `UpdateNetworkPolicy` does not deadlock on the box lock; `SetTemplateNetworkPolicy` persists on the template without touching running sandboxes.
- `pkg/egress`: `WatchPolicyFile` detects kubelet symlink switches, tolerates transient errors; `SetPolicy` syncs the audit emitter; `UpdateConfig` is race-free under `-race`.

### Graduation Criteria

#### Alpha

- Feature behind the `EgressProxyAudit` gate, which defaults **on** because every capability is already per-`PodBox` opt-in (`trafficAudit.enabled` must be set explicitly). The gate exists as a cluster-wide kill switch, not as a rollout guard. Unit and e2e suites above pass. Per-`PodBox` fields round-trip through CRD and OpenAPI.

#### Beta

- Enabled by default in Helm for new installs. soak: 24h at 50 rps per sandbox with audit on, zero OOM, drop rate below 0.1%. Recorder outage drill passes. Docs for proxy bypass, audit, and header ops published.

#### Stable

- Two releases of production bake in CubePlex. `HeaderTransforms` alias documented as deprecated with migration guide.

### Upgrade / Downgrade Strategy

- **CRD**: all new fields are optional; older controllers ignore them. No change to `RootFS Upper` or `Workspace` PVCs.
- **Upgrade**: enable the feature gate, set `egress.caSecretName` (Helm default `cubepod-egress-ca`) so the egress CA is persisted, point the recorder at `<caSecretName>-recorder` (or set `egress.recorder.serverHosts` to have the gateway issue it), then set `trafficAudit` per `PodBox`. No client Secret is required. Existing sandboxes keep running with their existing `policy.json` until the next reconcile writes the new fields; a reconcile is triggered by any spec change. Deployments that previously set `egress.caSecretName` to a user-managed Secret keep working: the gateway now loads it through the API instead of a file mount, and `upstreamCAEnabled` still mounts `ca.crt` as a file.
- **Downgrade**: remove `trafficAudit` and `headerOps` from specs. A downgraded controller drops the fields on write, and the sidecar falls back to pre-CEP behavior because the fields are absent from `policy.json`. `HeaderTransforms` continues to work on both versions.
- **Gate off**: `EgressProxyAudit=false` (Helm `featureGates.egressProxyAudit=false`) makes the gateway reject specs containing `trafficAudit` or `headerOps` with `501`, matching the existing `TransparentEgress` gate pattern.

---

## Production Readiness Review Questionnaire (PRR)

### Feature Enablement and Rollback

- Cluster-wide kill switch `EgressProxyAudit` (default on) plus per-`PodBox` `trafficAudit.enabled`. Either can disable audit independently; `headerOps` and `proxyBypassHosts` are always-on fields with no gate.
- In Helm the switch is `featureGates.egressProxyAudit`. Setting it to `false` makes the gateway reject any sandbox spec carrying `trafficAudit` or `headerOps` with `501`, matching the existing `TransparentEgress` pattern. No other chart value is needed: all CEP-0032 policy lives in `PodBox.spec.networkPolicy`, not in chart values.
- Rollback is a spec edit followed by a reconcile. No PVC, `rootfsGeneration`, or `rootfs-pvc` interaction. `/workspace` is never touched.

### Rollout, Upgrade and Rollback Planning

- Controller rollout: new env keys are additive; existing sidecars ignore unknown env. New sidecars with old `policy.json` see no `trafficAudit` and behave as before.
- Gateway rollout: validation is additive; older replicas ignore the new request fields, so during a mixed rollout some sandboxes may be created without audit. Operators should finish the gateway rollout before relying on audit.
- Paused sandboxes: `policy.json` lives in `<box>-egress-mtls`, which is deleted on pause and recreated on resume from spec, so paused boxes pick up the new fields on resume.

### Monitoring Requirements

| Metric | Meaning |
| :--- | :--- |
| `cubepod_egress_traffic_log_records_total{outcome}` | Records emitted, dropped, or errored |
| `cubepod_egress_traffic_log_queue_drops_total` | Queue overflow; recorder too slow |
| `cubepod_egress_traffic_log_emit_errors_total` | mTLS or HTTP failures to the recorder |
| `cubepod_egress_proxy_dials_total{route}` | `direct`, `proxy`, `bypass` |
| `cubepod_egress_header_ops_applied_total{action}` | Header ops by action |
| `cubepod_egress_audit_non_http_total{policy}` | Non-HTTP TLS flows by `passthrough`/`block`; alert if `passthrough` is nonzero under a compliance requirement |
| `cubepod_egress_sni_host_mismatch_total{decision}` | SNI vs Host mismatches by `reject`/`allow`/`audit` |
| `cubepod_egress_streaming_exempt_total{kind}` | Requests exempted from header ops by `upgrade`/`extended-connect`/`sse`/`grpc` |

Alert on `queue_drops > 0` for 5m and on `emit_errors` rate above zero for 10m.

### Dependencies

- Go `regexp` (RE2) for `replace`; no PCRE.
- `nftables` in the egress image (already present).
- A recorder implementing `POST /v1/records` over mTLS.
- No new CSI, kernel, or Kata requirements.

### Scalability

- One goroutine per in-flight MITM connection, same as today. Audit adds one emitter goroutine and a 1024-slot queue per sidecar.
- Leaf cert cache is LRU-capped per host; full MITM increases cache pressure linearly with distinct hosts, bounded by the cap.
- Record size is bounded by `maxBodyBytes` and header count. With default `maxBodyBytes=16 KiB` a record can reach roughly 32 KiB (request + response bodies); operators needing smaller records lower the cap rather than disabling capture.

### Troubleshooting

- Requests fail with `502` after enabling audit: check sidecar logs for `recorder` errors and `cubepod_egress_traffic_log_emit_errors_total`. Requests should still succeed; if they fail, the cause is upstream, not the recorder.
- No records at recorder: verify `CUBEPOD_RECORDER_URL`, and that the recorder trusts the **egress root CA** (`cubepod-egress-ca` / `ca.crt`) for client certificates. With the default configuration the sidecar presents its sandbox certificate, so a recorder still trusting the old shared client CA rejects the handshake; a recorder that requires a specific client CN must accept sandbox IDs.
- `failed to load recorder mTLS material` in sidecar logs: no dedicated recorder Secret is mounted **and** `/etc/cubepod/certs/tls.crt` is missing (the `<box>-egress-mtls` Secret was not created). Check gateway logs for `failed to ensure egress mTLS secret`.
- Proxy not used: confirm host is not matched by `proxyBypassHosts`; check `cubepod_egress_proxy_dials_total{route}`.
- Header op not applied: confirm host matches `matchHosts` and not `bypassHosts`; check `cubepod_egress_header_ops_applied_total`.

---

## Implementation History

- 2026-11-29: Proposal drafted (`provisional`).
- 2026-11-29: Implemented and verified end-to-end on a single-node k3s + kata-qemu 4.4
  + OpenEBS LVM-LocalPV (block) test bed: MITM HTTPS, header ops, body capture and
  recorder mTLS delivery all pass. Added Kata-specific DNS handling (loopback DNAT,
  loopback-bound UDP listener, host search-domain pruning) and a bounded retry for
  `EnsureSeededTemplates` so a freshly installed cluster whose CRD storage is still
  initializing does not silently end up without the default templates.
- 2026-11-30: Installed from the fork's published OCI chart + GHCR images on the
  same test bed. Fixed: seeded/fallback templates now carry
  `networkPolicy.defaultAction=Allow` when the egress sidecar is enabled (an
  empty policy denies every host, so a fresh install's sandboxes could not
  resolve DNS); the published chart's split-form image defaults pointed at the
  upstream owner; `04-install-cubepod.sh` now installs the OCI chart in registry
  mode and no longer pre-creates the workload Namespace (Helm refuses to adopt it).
  The gateway runs a Reconciler too and raced the controller to seed the
  PodTemplates without `--default-egress-enabled`, so which process started
  first decided whether templates had the sidecar; the gateway now takes the
  same egress defaults as the controller.
- 2026-11-30: Runtime policy updates. `cubepod-egress` hot-reloads
  `policy.json` (`--policy-watch`, default on) and `AuditEmitter.UpdateConfig`
  swaps the recorder client under a lock; the controller re-syncs the egress
  Secret when a running sandbox's policy hash changes; the gateway adds
  `GET|POST /sandboxes/{id}/network-policy` and `/templates/{id}/network-policy`
  with JSON Merge Patch semantics and a `requiresRestart` hint. Python and
  TypeScript SDKs expose `get/update_network_policy` and
  `get/updateNetworkPolicy`.
- 2026-11-30: Verified on the k3s + kata-qemu test bed with the fork's
  `main-57653aa` images: enabling audit, switching and removing an upstream
  proxy, replacing `User-Agent` except on a bypass host, `requiresRestart`
  for `interceptPorts`, sibling preservation on a partial patch and a rejected
  invalid patch all pass with the sidecar at `restartCount=0`; the Secret's
  `resourceVersion` changes exactly once per patch and not at all otherwise.
  End-to-end reload latency measured 15–75s (kubelet sync period + 15s poll).
  Fixed during the test: the sidecar panicked on a start-up policy without a
  `trafficAudit` block, and refused to build the emitter when the recorder URL
  arrived only through the policy (the flag is now just the default).

---

## Drawbacks

- Full MITM for audit costs CPU and breaks certificate-pinning clients for every host, not just secret-bound ones.
- Another external dependency (recorder) with its own TLS material and availability profile.
- Header ops add a second header-mutation mechanism alongside `HeaderTransforms`; the alias mitigates but does not eliminate the overlap.
- Non-HTTP TLS on intercepted ports needs an explicit policy choice; either choice is wrong for some workload.

---

## Alternatives

### Keep selective MITM and audit only secret-bound hosts

Rejected. It leaves the majority of agent traffic unrecorded, which defeats the compliance use case. The cost is acceptable because the operator opts in per `PodBox`.

### Audit via `tc`/eBPF on the host instead of TLS termination in the sidecar

Rejected. In Kata the Pod netns lives inside the guest VM, so host-side eBPF cannot see plaintext. Inside the guest, eBPF would need to be loaded by `podd-init`, which must stay single-threaded before `pivot_root`, and would put audit logic in PID 1. The sidecar already owns the TLS path.

### Global `upstreamProxy` on the controller only, no per-`PodBox` config

Rejected. Different tenants need different proxies, and a global value forces internal traffic through the corporate proxy. Per-`PodBox` with a bypass list is the minimum viable model.

### Replace `HeaderTransforms` outright instead of aliasing

Rejected. `network.rules` in the E2B-compatible API compiles into `HeaderTransforms`. Removing it breaks the official SDK path. An alias keeps that contract while `HeaderOps` becomes the expressive surface.

### Synchronous audit emission with fail-closed

Rejected as default. A recorder outage would take down every sandbox's egress. Async with drop accounting preserves availability; a later version can add `mode: fail-closed` for tenants that require it.

### Redact sensitive headers by default

Rejected. The audit use case exists to show exactly what left the sandbox; a redacted record cannot answer "which credential was used". Redaction is available as an explicit `redactHeaders` list for operators with a regulatory reason to exclude specific headers, but the default is complete capture and the security boundary is the mTLS recorder link plus recorder-side ACL.

### Record bodies off by default

Rejected for the same reason. Bodies are the bulk of an agent's intent and are the point of the audit. `maxBodyBytes` caps per-record size to protect the emitter queue; it is a sizing knob, not a visibility knob.

### Remove the SNI/Host check unconditionally

Partially adopted. The default is `allow` because Host overrides are a legitimate, common requirement behind API gateways, and a default `reject` breaks those deployments out of the box. What was rejected is *silently* removing the check: `reject` remains available and documented as the domain-fronting defence, `audit` provides an observation mode, and the mismatch counter keeps the property visible. An operator who needs the defence declares it in the spec, and the declaration is reviewable.

### Audit WebSocket and gRPC frames

Deferred. Frame capture needs WebSocket frame parsing (including masking) and protobuf-aware gRPC framing, plus a per-stream buffer policy for long-lived connections. The handshake record already answers "which endpoint, which credentials, what status". Frame-level audit is a separate CEP if a tenant requires it.
