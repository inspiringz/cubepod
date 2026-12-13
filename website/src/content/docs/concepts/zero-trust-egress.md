---
title: Zero-Trust Egress & Secret Vault
description: How CubePod keeps real API secrets out of sandbox memory and disk using cpodref_ placeholders, per-pod mTLS, nftables transparent interception, DNS blocking, and selective HTTPS MITM.
---

AI agents routinely call external APIs (OpenAI, Anthropic, GitHub, Slack, internal SaaS gateways) using privileged credentials. Giving an agent real API keys inside environment variables exposes those keys to prompt injection, untrusted code execution, `env` dumps, and `/proc/self/environ` reads.

CubePod enforces a strict **Zero-Trust Egress Secret Safety** invariant ([CEP-0005](/ceps/0005-zero-trust-egress-and-sdk/), [CEP-0020](/ceps/0020-transparent-zero-trust-egress/)):

> **Real external credentials must never enter the sandbox environment, filesystem, or guest process memory.** Inside the MicroVM, agents receive only opaque `cpodref_` placeholders swapped at the Pod egress boundary over per-sandbox mTLS.

## Architecture Overview

```mermaid
flowchart LR
    GUEST["Guest Process (cpodref_xxx in env)"] -->|"Outbound HTTP/HTTPS/DNS"| NFT["nftables cubepod_egress (excludes UID 65532 & lo)"]
    NFT -->|"TCP 80 -> :18081, TCP 443 -> :18443, DNS 53 -> :18053"| EGRESS["cubepod-egress Sidecar (UID 65532)"]

    EGRESS -->|"Policy Denied"| BLOCK["DNS RCODE=5 Refused / HTTP 403"]
    EGRESS -->|"Allowed, No Secret Binding"| SPLICE["Zero-Copy TCP Passthrough (spliceUpstream)"]
    EGRESS -->|"Allowed + SecretBindings Match"| MITM["Selective TLS MITM (verify Host == SNI)"]

    MITM <-->|"Per-pod mTLS POST /internal/v1/egress/exchange"| VAULT["cubepod-gateway Secret Vault"]
    MITM -->|"Inject Real Secret on the Wire"| EXT["Bound Upstream API (api.github.com, api.openai.com)"]
```

## 1. `cpodref_` Placeholders & Secret Binding

When creating a sandbox with `secretBindings`, you bind an environment variable (e.g., `GITHUB_TOKEN`) to a real secret, `allowedHosts` (e.g., `["api.github.com"]`), and optional `allowedHeaders` (e.g., `["Authorization"]`):

- `Vault.BindSecret` (`pkg/egress/vault.go`) stores the raw credential inside the control-plane vault and returns a deterministic opaque placeholder formatted as **`cpodref_` followed by 32 lowercase Base32 characters**.
- Only `GITHUB_TOKEN=cpodref_<32chars>` is injected into the sandbox environment. If untrusted code prints `os.environ` or attempts to send the placeholder to an attacker-controlled server (`evil.example.com`), `evil.example.com` receives only the useless `cpodref_` string — never the real credential.

## 2. Per-Pod Cryptographic Identity (`mTLS` + `MITM CA`)

In `pkg/controller/reconciler.go` (`ensureEgressSecretsLocked`), `cubepod-controller` provisions two distinct Kubernetes `Secret` objects for each sandbox using **ECDSA P-256** cryptography:

| Kubernetes Secret | Contents | Mounted Where | Purpose |
| :--- | :--- | :--- | :--- |
| **`<box>-egress-mtls`** | Per-pod client leaf cert/key (`CN = <sandboxID>`), CA cert, plus per-pod MITM CA private key & cert | **Only** inside the `cubepod-egress` sidecar at `/etc/cubepod/certs` | Authenticates the sidecar to `cubepod-gateway` over mTLS and signs short-lived leaf certificates during selective MITM. |
| **`<box>-egress-ca`** | **Public `mitm-ca.crt` only** (zero private keys) | Sandbox user container at `/etc/cubepod/ca` | Exported via `NODE_EXTRA_CA_CERTS` and `CUBEPOD_EXTRA_CA_CERT` (plus proxy envs `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:18080`) so guest TLS clients trust the sidecar's selective MITM certs without touching private key material. |

## 3. Dual Interception: Explicit Proxy & Transparent `nftables`

`cubepod-egress` (`cmd/cubepod-egress/`, `pkg/egress/`) supports both explicit HTTP proxy clients and proxy-unaware binaries (such as static Go/Rust tools, `curl --noproxy`, or raw sockets):

- **Explicit Proxy Listener (`:18080`)**: Serves HTTP proxy and `HTTPS CONNECT` tunnels via `HTTP_PROXY` / `HTTPS_PROXY`.
- **Transparent Interception (`CUBEPOD_TRANSPARENT=1`, *Changed in v0.6.0*)**: When `TransparentEgress` is enabled (`cubepod-controller` `--transparent-egress=true` / `--feature-gate=TransparentEgress=true`, Helm `egress.transparent: true` and `featureGates.transparentEgress: true`), `cubepod-controller` injects `CUBEPOD_TRANSPARENT=1` and `securityContext.capabilities.add: ["NET_ADMIN"]` on the `egress` sidecar container (`pkg/controller/manifests.go`), while an init hook (`images/egress/egress-init.sh`) installs the `nftables` table `cubepod_egress` in the Pod network namespace before guest workload start:
  - Redirects outbound **TCP port `80`** -> **`:18081`** (`cubepod-egress` transparent HTTP)
  - Redirects outbound **TCP port `443`** -> **`:18443`** (`cubepod-egress` transparent TLS SNI router)
  - Redirects outbound **UDP/TCP port `53`** -> **`:18053`** (`cubepod-egress` policy-enforcing DNS proxy)
  - Drops/rejects outbound **UDP port `443`** to prevent HTTP/3 QUIC bypasses, transparently falling back to TLS over TCP
  - Excludes loopback traffic and **`skuid 65532`** (the `cubepod-egress` sidecar user ID) so the sidecar's own upstream connections exit normally without redirect loops

## 4. Policy Evaluation & DNS Tunneling Defense

Every destination host is evaluated against `spec.networkPolicy` (`pkg/egress/policy.go`) using deterministic precedence:

1. **`DenyHosts`** is evaluated first and always wins.
2. **`AllowHosts`** is checked next.
3. **`DefaultAction`** (`Allow` or `Deny`) acts as fallback.

Wildcard rules follow strict **dot-boundary matching**: `*.github.com` matches `api.github.com` and `uploads.github.com`, while rejecting lookalikes such as `evilgithub.com`.

On port **`:18053`**, `cubepod-egress` inspects DNS queries in flight (`pkg/egress/dns.go`) and immediately replies with **`RCODE=5` (`Refused`)** for policy-denied domains — blocking DNS exfiltration even when TCP/HTTP is never opened.

## 5. Selective HTTPS MITM vs. Zero-Copy Passthrough

For allowed TLS connections (`CONNECT :18080` or transparent `:18443`), `pkg/egress/sni.go` peeks the raw TLS `ClientHello` **SNI** via `prefixConn` before deciding how to handle the stream (`pkg/egress/proxy.go`):

- **Non-Secret Destinations -> Zero-Copy Passthrough (`spliceUpstream`)**: If the SNI host does not match any `SecretBindings[].AllowedHosts`, `cubepod-egress` **never decrypts TLS**. It replays the peeked bytes into a zero-copy TCP splice (optionally chaining through `spec.networkPolicy.upstreamProxy`), preserving native end-to-end TLS certificates and WebSocket/HTTP2 fidelity.
- **Secret-Bound Destinations -> Selective MITM (`serveMITMTLS`)**: Only hosts listed in `SecretBindings[].AllowedHosts` undergo TLS termination using the per-pod MITM CA:
  1. Enforces **`HTTP Host == TLS SNI`**, immediately returning **`HTTP 421 Misdirected Request`** if a compromised client attempts domain fronting across a mismatched Host header.
  2. Scans headers (respecting `AllowedHeaders` restrictions when set) for `cpodref_` tokens.
  3. Calls `cubepod-gateway` (`POST /internal/v1/egress/exchange`) over **per-sandbox mTLS**, where the gateway verifies that the sidecar's client certificate **`CN` matches `sandboxID`**, along with `sniHost` and `headerName`.
  4. Replaces `cpodref_...` with the real secret solely in transit buffers and forwards upstream; real credentials are never logged or sent back to the guest.

**HTTP/2 (`h2`) ALPN support** *(Added in v0.7.0.)*: The client-facing MITM listener advertises `h2` and `http/1.1` via ALPN, so modern HTTP/2 clients (`curl --http2`, Go `net/http`, `httpx`, `undici`, gRPC-over-HTTPS) are served natively and can multiplex many streams over one connection, while HTTP/1.1-only clients keep working. Each `h2` stream goes through the same checks as HTTP/1.1: `:authority` must equal the TLS SNI (`421 Misdirected Request` otherwise), `HeaderTransforms` are applied, and `cpodref_` / `cbxref_` placeholders are exchanged only for allowed hosts and headers (`403 Forbidden` otherwise, and nothing is forwarded upstream). Streaming responses such as SSE are flushed incrementally. The negotiated protocol is exported as `cubepod_egress_mitm_alpn_total{proto="h2|http/1.1"}`.

## 6. Multi-Replica Gateway HA Secrets & Strict mTLS Exchange *(Added / Changed in v0.6.0)*

To support horizontally scaled `cubepod-gateway` deployments (`gateway.replicaCount > 1`) without local state drift:

- **`KubeSecretBackend` Cross-Replica HA Sync (`pkg/secret/kube_backend.go`)**: When `CUBEPOD_SECRETS_BACKEND=k8s` (the Kubernetes default when `CUBEPOD_SECRETS_DIR` is unset), `/secrets` entries are persisted as `core/v1` `Secret` objects named `cubepod-e2b-sec-<id>` (labeled `cubepod.io/resource=e2b-secret` and `cubepod.io/tenant=<prefix>`). Every gateway replica runs `StartSecretsSync` (every `5s`) to keep its in-memory store synchronized and propagate secret rotations/revocations (`OnUpdate` / `OnRevoke`) into its local `Vault`.
- **On-Demand Vault Re-Hydration (`rehydrateVaultBinding`)**: If a `cubepod-egress` sidecar hits a gateway replica whose in-memory `Vault` does not yet hold the `cpodref_` binding (for example after a Pod rollout or round-robin routing), the gateway fetches the `PodBox` CR from Kubernetes, inspects `spec.networkPolicy.secretRefBindings`, syncs the secret store, restores the managed binding into `Vault`, and completes the exchange without failing the outbound request.
- **Strict mTLS Exchange Listener (`--egress-mtls-addr`)**: When running with Kubernetes or `--egress-ca-cert` / `--egress-mtls-addr`, `cubepod-gateway` enforces `SetStrictEgressMTLS(true)`, rejecting any non-mTLS header/body sandbox identity fallbacks. Passing `--egress-mtls-addr` (optionally with `--egress-tls-cert` / `--egress-tls-key`, otherwise auto-minted from `EgressCA`) starts a dedicated `POST /internal/v1/egress/exchange` HTTPS server configured with `tls.RequireAndVerifyClientCert`.

Prometheus metrics and liveness probes are exposed by `cubepod-egress` on **`:19090`** (`/metrics` and `/healthz`).

## 7. Declarative Local-to-mTLS Forwarders (`localForwards`) *(Added in v0.8.3)*

`PodTemplate.spec.egress.localForwards` (`CUBEPOD_EGRESS_LOCAL_FORWARDS` / `--local-forwards`) lets `cubepod-egress` expose loopback-only HTTP listeners inside the sandbox pod and forward requests upstream using the sidecar's per-sandbox mTLS client certificate and Vault CA without exposing private keys to the workload container.

- **`listen`**: Loopback `host:port` (e.g., `127.0.0.1:8319`); non-loopback binds are rejected.
- **`targetPath` / `targetUrl`**: Mutually exclusive HTTPS destination (`targetPath` resolves against `spec.egress.exchangeUrl`'s scheme and host).
- **`maxBodyBytes`**: Optional request body size cap (defaults to `4 MiB`; oversized requests return `413`).
- **`forwardHeaders`**: Optional allowlist of incoming header names forwarded upstream (`Content-Type` is always forwarded when present).
## 8. Template-Level Network Policy *(Added in vNEXT)*

`PodTemplate.spec.networkPolicy` carries an operator-level default for every sandbox created from that template: `upstreamProxy` / `proxyBypassHosts`, `headerOps`, `trafficAudit` and `sniHostMismatch`. This lets you configure a global proxy and global audit once instead of passing the full policy on every `POST /sandboxes`.

When a sandbox request carries its own `networkPolicy`, it is merged on top of the template:

- Scalars (`defaultAction`, `upstreamProxy`, `sniHostMismatch`) — request wins when non-empty.
- Lists (`allowHosts`, `denyHosts`, `egress`, `proxyBypassHosts`) — request replaces when non-empty.
- `headerOps` / `headerTransforms` — request entries are **appended** to the template's, so a template-level UA rewrite cannot be dropped by a single sandbox; later ops win.
- `trafficAudit` — request fields win when set; `enabled` is sticky (a request cannot disable a template-level audit).
- `secretBindings` / `secretRefBindings` — **never** inherited; always resolved per API key from the request.

The merged policy is stored on the `PodBox` and returned in the `POST /sandboxes` response. Sandboxes created from a template with a `networkPolicy` do not claim warm-pool standbys. See [CEP-0033](/ceps/0033-egress-proxy-traffic-audit-header-ops/).

## 9. Runtime Policy Updates *(Added in vNEXT)*

A sandbox's `networkPolicy` is not frozen at create time. The gateway exposes
`GET` / `POST /sandboxes/{id}/network-policy` and `GET` / `POST /templates/{id}/network-policy`.
`POST` takes a **JSON Merge Patch** (RFC 7386): nested objects merge, `null`
removes a member, arrays replace wholesale, and `false` / `0` are explicit
values. The merged result is validated with the same rules as create; an
invalid patch is rejected with `400` and the current policy is untouched.

```bash
curl -X POST "$CUBEPOD_URL/sandboxes/$SANDBOX_ID/network-policy" \
  -H "X-API-Key: $CUBEPOD_API_KEY" -H "Content-Type: application/json" \
  -d '{"upstreamProxy":"http://proxy.corp.svc:3128","trafficAudit":{"maxBodyBytes":65536}}'
# {"networkPolicy":{...},"requiresRestart":[],"propagation":"async"}
```

Propagation for a running sandbox is **asynchronous and non-disruptive**: the
gateway writes the merged policy to `PodBox.spec.networkPolicy`, the controller
updates the `<sandboxID>-egress-mtls` Secret, kubelet syncs the volume, and the
sidecar (15s poll on the file's content hash) picks up the new `policy.json`
after the sync. Measured on k3s: 15–75 seconds end to end depending on where
in kubelet's sync period the write lands. The Pod is not recreated and
in-flight connections are not interrupted.

| Field | Hot-reload |
|---|---|
| `defaultAction`, `allowHosts`, `denyHosts`, `egress`, `upstreamProxy`, `proxyBypassHosts` | ✅ next connection |
| `headerOps`, `sniHostMismatch` | ✅ next request |
| `trafficAudit.enabled`, `recorderUrl`, `recordBodies`, `maxBodyBytes`, `redactHeaders`, `nonHttpPolicy` | ✅ next record |
| `trafficAudit.interceptPorts` | ❌ listed in `requiresRestart`; applies after the sandbox restarts (nftables rules are installed at start) |
| `exchangeUrl`, egress / MITM CA, per-pod certificates | ❌ pod identity; not settable through this API |

Template updates only affect sandboxes created afterwards; running sandboxes keep
their policy until updated individually. Paused sandboxes accept updates (the
Secret is written when they resume); terminated ones return `409`.

## Next Steps

- Review `networkPolicy` and `secretBindings` schemas in **[CRD Reference](/reference/crds/)**.
- Inspect the underlying architecture specs in **[CEP-0005](/ceps/0005-zero-trust-egress-and-sdk/)** and **[CEP-0020](/ceps/0020-transparent-zero-trust-egress/)**.
