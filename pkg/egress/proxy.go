// Package egress implements zero-trust egress network policies, mTLS sandbox
// client certificate issuance and verification, and secret placeholder vault exchange.
package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

// CubePlexPlaceholderPrefix is the prefix for opaque sandbox secret references minted by CubePlex.
const CubePlexPlaceholderPrefix = "cbxref_"

// ExchangeRequest represents the wire request to POST /internal/v1/egress/exchange.
type ExchangeRequest struct {
	SandboxID   string `json:"sandboxID"`
	Placeholder string `json:"placeholder"`
	Host        string `json:"host,omitempty"`
	SNIHost     string `json:"sniHost"`
	HeaderName  string `json:"headerName"`
}

// ExchangeResponse represents the wire response from POST /internal/v1/egress/exchange.
type ExchangeResponse struct {
	Secret      string   `json:"secret,omitempty"`
	HeaderNames []string `json:"header_names,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// VaultRehydrator attempts to re-hydrate a missing Vault binding (e.g., after an HA gateway
// replica failover) for (sandboxID, placeholder). Returning nil indicates the binding has been
// restored in Vault and Vault.Exchange should be retried.
type VaultRehydrator func(ctx context.Context, sandboxID, placeholder string) error

// RestoreManagedSecret restores an existing placeholder binding into the Vault
// (used during HA cache-miss re-hydration from PodBox.Spec.NetworkPolicy.SecretRefBindings).
func (v *Vault) RestoreManagedSecret(placeholder, sandboxID, tenantHash, secretID, envName, rawSecret string, allowedHosts, allowedHeaders []string) error {
	if placeholder == "" {
		return errors.New("placeholder cannot be empty")
	}
	if sandboxID == "" {
		return errors.New("sandboxID cannot be empty")
	}
	if rawSecret == "" {
		return errors.New("rawSecret cannot be empty")
	}

	hostsCopy := make([]string, len(allowedHosts))
	copy(hostsCopy, allowedHosts)

	headersCopy := make([]string, len(allowedHeaders))
	copy(headersCopy, allowedHeaders)

	v.mu.Lock()
	if v.bindings == nil {
		v.bindings = make(map[vaultKey]*SecretBinding)
	}
	v.bindings[vaultKey{sandboxID: sandboxID, placeholder: placeholder}] = &SecretBinding{
		SandboxID:      sandboxID,
		TenantHash:     tenantHash,
		SecretID:       secretID,
		EnvName:        envName,
		RawSecret:      rawSecret,
		AllowedHosts:   hostsCopy,
		AllowedHeaders: headersCopy,
	}
	v.mu.Unlock()
	return nil
}

// VaultExchangeHandler returns an http.HandlerFunc implementing the mTLS secret exchange endpoint.
// When ca is non-nil, strict mTLS is enforced (requiring a verified peer certificate). When ca is nil
// (local/unit testing), it falls back to X-CubePod-Sandbox-ID or req.SandboxID if no peer cert is present.
func VaultExchangeHandler(vault *Vault, ca *CA) http.HandlerFunc {
	return VaultExchangeHandlerWithRehydrator(vault, ca, nil)
}

// VaultExchangeHandlerWithRehydrator returns an http.HandlerFunc implementing the mTLS secret
// exchange endpoint with an optional cache-miss rehydrator callback for HA gateway replicas.
func VaultExchangeHandlerWithRehydrator(vault *Vault, ca *CA, rehydrate VaultRehydrator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// 1. Extract sandboxID from mTLS peer certificate CommonName.
		// When ca != nil, strict mTLS is required and non-mTLS header/body fallbacks are rejected.
		var clientSandboxID string
		if ca != nil {
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				http.Error(w, "mTLS client certificate required", http.StatusForbidden)
				return
			}
			if len(r.TLS.VerifiedChains) == 0 {
				if _, err := r.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{
					Roots:     ca.CertPool(),
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
				}); err != nil {
					http.Error(w, "invalid mTLS client certificate", http.StatusForbidden)
					return
				}
			}
			clientSandboxID = r.TLS.PeerCertificates[0].Subject.CommonName
		}

		var req ExchangeRequest
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
			return
		}

		if ca == nil {
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				clientSandboxID = r.TLS.PeerCertificates[0].Subject.CommonName
			}
			if clientSandboxID == "" {
				clientSandboxID = r.Header.Get("X-CubePod-Sandbox-ID")
			}
			if clientSandboxID == "" {
				clientSandboxID = req.SandboxID
			}
		}

		if clientSandboxID == "" {
			http.Error(w, "unauthenticated sandbox identity", http.StatusForbidden)
			return
		}

		// If sandboxID was also sent in the request body, it must match client identity
		if req.SandboxID != "" && req.SandboxID != clientSandboxID {
			http.Error(w, "sandbox identity mismatch", http.StatusForbidden)
			return
		}

		if vault == nil {
			http.Error(w, "egress vault is not initialized", http.StatusInternalServerError)
			return
		}

		sniHost := req.SNIHost
		if sniHost == "" {
			sniHost = req.Host
		}

		// 2. Perform zero-trust exchange via Vault (with optional HA re-hydration on cache miss or inherited fork binding)
		secret, err := vault.Exchange(clientSandboxID, req.Placeholder, sniHost, req.HeaderName)
		if (errors.Is(err, ErrUnknownPlaceholder) || errors.Is(err, ErrSandboxMismatch)) && rehydrate != nil {
			if rErr := rehydrate(r.Context(), clientSandboxID, req.Placeholder); rErr == nil {
				secret, err = vault.Exchange(clientSandboxID, req.Placeholder, sniHost, req.HeaderName)
			}
		}
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(ExchangeResponse{Error: err.Error()})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(ExchangeResponse{Secret: secret})
	}
}

// EgressProxyConfig defines configuration options for EgressProxy.
type EgressProxyConfig struct {
	SandboxID        string
	Policy           v1alpha1.NetworkPolicySpec
	ExchangeURL      string
	ExchangeHandler  http.Handler
	ClientTLSConfig  *tls.Config
	MITMCA           *CA
	UpstreamRootCAs  *x509.CertPool
	UpstreamProxy    string
	UpstreamDialAddr map[string]string
	Transport        http.RoundTripper
	Metrics          *Metrics
	Audit            *AuditEmitter
}

// EgressProxy is the Zero-Trust Egress sidecar proxy.
type EgressProxy struct {
	sandboxID         string
	policy            v1alpha1.NetworkPolicySpec
	exchangeURL       string
	exchangeHandler   http.Handler
	clientTLSConfig   *tls.Config
	mitmCA            *CA
	upstreamRootCAs   *x509.CertPool
	upstreamProxy     string
	upstreamDialAddr  map[string]string
	transport         http.RoundTripper
	httpClient        *http.Client
	metrics           *Metrics
	audit             *AuditEmitter
	headerOpsCompiled []*regexp.Regexp
	mu                sync.RWMutex

	certMu    sync.RWMutex
	certCache map[string]tls.Certificate
}

// NewEgressProxy creates and initializes an EgressProxy instance.
func NewEgressProxy(cfg EgressProxyConfig) *EgressProxy {
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = NewMetrics()
	}

	httpClient := &http.Client{Timeout: 10 * time.Second}
	if cfg.ClientTLSConfig != nil {
		httpClient.Transport = &http.Transport{
			TLSClientConfig: cfg.ClientTLSConfig,
		}
	}

	dialOverrides := make(map[string]string, len(cfg.UpstreamDialAddr))
	for k, v := range cfg.UpstreamDialAddr {
		dialOverrides[strings.ToLower(strings.TrimSpace(k))] = v
	}

	p := &EgressProxy{
		sandboxID:        cfg.SandboxID,
		policy:           cfg.Policy,
		exchangeURL:      cfg.ExchangeURL,
		exchangeHandler:  cfg.ExchangeHandler,
		clientTLSConfig:  cfg.ClientTLSConfig,
		mitmCA:           cfg.MITMCA,
		upstreamRootCAs:  cfg.UpstreamRootCAs,
		upstreamProxy:    strings.TrimSpace(cfg.UpstreamProxy),
		upstreamDialAddr: dialOverrides,
		httpClient:       httpClient,
		metrics:          metrics,
		audit:            cfg.Audit,
		certCache:        make(map[string]tls.Certificate),
	}
	if compiled, err := ValidateHeaderOps(cfg.Policy.HeaderOps); err == nil {
		p.headerOpsCompiled = compiled
	}

	if cfg.Transport != nil {
		p.transport = cfg.Transport
	} else {
		tr := &http.Transport{
			DialContext: p.dialUpstreamAddr,
		}
		if cfg.UpstreamRootCAs != nil {
			tr.TLSClientConfig = &tls.Config{
				RootCAs:    cfg.UpstreamRootCAs,
				MinVersion: tls.VersionTLS12,
			}
		}
		p.transport = tr
	}

	return p
}

// Metrics returns the Prometheus metrics registry for this proxy.
func (p *EgressProxy) Metrics() *Metrics {
	return p.metrics
}

// MetricsHandler returns an http.Handler serving Prometheus /metrics exposition.
func (p *EgressProxy) MetricsHandler() http.Handler {
	return p.metrics
}

// SetPolicy updates the network policy at runtime.
func (p *EgressProxy) SetPolicy(policy v1alpha1.NetworkPolicySpec) {
	compiled, err := ValidateHeaderOps(policy.HeaderOps)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.policy = policy
	if err == nil {
		p.headerOpsCompiled = compiled
	} else {
		slog.Error("invalid headerOps in reloaded policy; header ops disabled", "err", err)
		p.headerOpsCompiled = nil
		p.policy.HeaderOps = nil
	}
	// Keep the audit emitter aligned with the new policy's trafficAudit block.
	// Enabled additionally requires that the sidecar was started with recorder
	// mTLS material (p.audit != nil); without it no records can be delivered.
	if p.audit != nil && policy.TrafficAudit != nil {
		recorderURL := strings.TrimSpace(policy.TrafficAudit.RecorderURL)
		p.audit.UpdateConfig(AuditConfig{
			Enabled:       policy.TrafficAudit.Enabled && recorderURL != "",
			RecorderURL:   recorderURL,
			RecordBodies:  policy.TrafficAudit.AuditRecordBodies(),
			MaxBodyBytes:  policy.TrafficAudit.MaxBodyBytes,
			RedactHeaders: policy.TrafficAudit.RedactHeaders,
		})
	} else if p.audit != nil && policy.TrafficAudit == nil {
		// trafficAudit removed: disable, keep the remaining settings so a
		// later reload that re-enables audit does not start from defaults.
		cur := p.audit.Config()
		cur.Enabled = false
		p.audit.UpdateConfig(cur)
	}
}

// GetPolicy returns the current network policy.
func (p *EgressProxy) GetPolicy() v1alpha1.NetworkPolicySpec {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.policy
}

// MetricsRegistry returns the sidecar metrics registry.
func (p *EgressProxy) MetricsRegistry() *Metrics {
	return p.metrics
}

// ConfigureAudit attaches (or replaces) the audit emitter and starts it.
// May be called at any time, including from a policy hot reload; the hot
// path reads the emitter through Audit() under p.mu, so a replaced emitter
// applies to requests that start after the call. A nil emitter leaves the
// current one in place.
func (p *EgressProxy) ConfigureAudit(e *AuditEmitter) {
	if e == nil {
		return
	}
	e.Start()
	p.mu.Lock()
	p.audit = e
	p.mu.Unlock()
}

// Audit returns the configured emitter, or nil. Callers keep the returned
// pointer for the duration of one request so capture and emission use the
// same configuration.
func (p *EgressProxy) Audit() *AuditEmitter {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.audit
}

func headerNameAllowed(allowed []string, headerName string) bool {
	if len(allowed) == 0 {
		return true
	}
	if headerName == "" {
		return false
	}
	for _, h := range allowed {
		trimmed := strings.TrimSpace(h)
		if trimmed == "*" || strings.EqualFold(trimmed, headerName) {
			return true
		}
	}
	return false
}

func decodeAndValidateExchangeResponse(body io.Reader, headerName string) (string, error) {
	var exResp ExchangeResponse
	if err := json.NewDecoder(body).Decode(&exResp); err != nil {
		return "", fmt.Errorf("failed to decode exchange response: %w", err)
	}
	if exResp.Secret == "" {
		return "", errors.New("empty secret returned from exchange")
	}
	if !headerNameAllowed(exResp.HeaderNames, headerName) {
		return "", fmt.Errorf("exchange rejected: header %q not allowed", headerName)
	}
	return exResp.Secret, nil
}

// exchangeSecret invokes the Vault exchange endpoint over mTLS (or in-memory handler).
func (p *EgressProxy) exchangeSecret(ctx context.Context, placeholder, host, headerName string) (string, error) {
	p.mu.RLock()
	sandboxID := p.sandboxID
	exchangeURL := p.exchangeURL
	handler := p.exchangeHandler
	client := p.httpClient
	p.mu.RUnlock()

	reqPayload := ExchangeRequest{
		SandboxID:   sandboxID,
		Placeholder: placeholder,
		Host:        host,
		SNIHost:     host,
		HeaderName:  headerName,
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return "", err
	}

	// 1. In-memory handler execution if provided without ExchangeURL
	if handler != nil && exchangeURL == "" {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/internal/v1/egress/exchange", bytes.NewReader(bodyBytes))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CubePod-Sandbox-ID", sandboxID)
		handler.ServeHTTP(rec, r)

		if rec.Code != http.StatusOK {
			return "", fmt.Errorf("exchange returned status %d: %s", rec.Code, strings.TrimSpace(rec.Body.String()))
		}
		return decodeAndValidateExchangeResponse(rec.Body, headerName)
	}

	if exchangeURL == "" {
		return "", errors.New("no exchange URL or handler configured")
	}

	// 2. Out-of-process HTTP/mTLS exchange
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, exchangeURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CubePod-Sandbox-ID", sandboxID)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("exchange connection error: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("exchange rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	return decodeAndValidateExchangeResponse(resp.Body, headerName)
}

func isBase32TokenChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '2' && b <= '7')
}

func findNextPlaceholder(s string, start int) (int, int, bool) {
	prefixes := []string{DefaultPlaceholderPrefix, CubePlexPlaceholderPrefix}
	pos := start
	for pos < len(s) {
		bestIdx := -1
		bestPrefixLen := 0
		for _, pfx := range prefixes {
			if rel := strings.Index(s[pos:], pfx); rel != -1 {
				cand := pos + rel
				if bestIdx == -1 || cand < bestIdx {
					bestIdx = cand
					bestPrefixLen = len(pfx)
				}
			}
		}
		if bestIdx == -1 {
			return 0, 0, false
		}
		end := bestIdx + bestPrefixLen + 32
		if end <= len(s) {
			valid := true
			for i := bestIdx + bestPrefixLen; i < end; i++ {
				if !isBase32TokenChar(s[i]) {
					valid = false
					break
				}
			}
			if valid {
				return bestIdx, end, true
			}
		}
		pos = bestIdx + bestPrefixLen
	}
	return 0, 0, false
}

// replaceHeaderPlaceholders clones src headers and replaces all cpodref_/cbxref_ placeholders via Vault exchange.
func (p *EgressProxy) replaceHeaderPlaceholders(ctx context.Context, src http.Header, targetHost string) (http.Header, error) {
	newHeaders := make(http.Header, len(src))
	for key, values := range src {
		for _, val := range values {
			replacedVal := val
			searchFrom := 0
			for {
				idx, end, ok := findNextPlaceholder(replacedVal, searchFrom)
				if !ok {
					break
				}
				placeholder := replacedVal[idx:end]
				realSecret, err := p.exchangeSecret(ctx, placeholder, targetHost, key)
				if err != nil {
					if strings.Contains(err.Error(), "rejected") || strings.Contains(err.Error(), "status 403") {
						p.metrics.IncSecretExchange("denied")
					} else {
						p.metrics.IncSecretExchange("error")
					}
					return nil, fmt.Errorf("header %q: %w", key, err)
				}
				p.metrics.IncSecretExchange("ok")
				if !isValidHeaderValue(realSecret) {
					return nil, fmt.Errorf("header %q: exchanged secret contains invalid control characters", key)
				}
				replacedVal = replacedVal[:idx] + realSecret + replacedVal[end:]
				searchFrom = idx + len(realSecret)
			}
			newHeaders.Add(key, replacedVal)
		}
	}
	return newHeaders, nil
}

// ServeHTTP handles outbound requests, enforcing AllowedHosts/DeniedHosts,
// scanning headers for cpodref_ tokens, exchanging them over mTLS, and forwarding upstream.
func sameHostPort(a, b, defaultPort string) bool {
	na, nb := normalizeHost(a), normalizeHost(b)
	if na == "" || nb == "" || na != nb {
		return false
	}
	_, pa := splitHostPortDefault(a, defaultPort)
	_, pb := splitHostPortDefault(b, defaultPort)
	return pa == pb
}

func resolvePlainHTTPTarget(r *http.Request, preferHeader bool) (string, string, int, string) {
	if r.URL.Scheme != "" && !strings.EqualFold(r.URL.Scheme, "http") {
		return "", "", http.StatusBadRequest, fmt.Sprintf("unsupported URL scheme %q on HTTP proxy listener", r.URL.Scheme)
	}
	urlHost := r.URL.Host
	headerHost := r.Host
	if headerHost == "" {
		headerHost = r.Header.Get("Host")
	}
	if urlHost != "" && headerHost != "" && !sameHostPort(urlHost, headerHost, "80") {
		return "", "", http.StatusBadRequest, "mismatched request URL host and Host header"
	}
	rawHost := urlHost
	if preferHeader {
		rawHost = headerHost
		if rawHost == "" {
			rawHost = urlHost
		}
	} else if rawHost == "" {
		rawHost = headerHost
	}
	if rawHost == "" {
		if preferHeader {
			return "", "", http.StatusBadRequest, "missing Host header"
		}
		return "", "", http.StatusBadRequest, "missing destination host"
	}
	targetHost := normalizeHost(rawHost)
	if targetHost == "" {
		return "", "", http.StatusBadRequest, "invalid destination host"
	}
	return rawHost, targetHost, 0, ""
}

func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var rawHost, targetHost string
	if r.Method == http.MethodConnect {
		if r.URL.Scheme != "" {
			http.Error(w, "CONNECT target must not include URL scheme", http.StatusBadRequest)
			return
		}
		urlHost := r.URL.Host
		headerHost := r.Host
		if headerHost == "" {
			headerHost = r.Header.Get("Host")
		}
		if urlHost != "" && headerHost != "" && !sameHostPort(urlHost, headerHost, "443") {
			http.Error(w, "mismatched CONNECT target and Host header", http.StatusBadRequest)
			return
		}
		rawHost = urlHost
		if rawHost == "" {
			rawHost = headerHost
		}
		if rawHost == "" {
			http.Error(w, "missing destination host", http.StatusBadRequest)
			return
		}
		targetHost = normalizeHost(rawHost)
		r.Host = rawHost
	} else {
		var status int
		var errMsg string
		rawHost, targetHost, status, errMsg = resolvePlainHTTPTarget(r, false)
		if status != 0 {
			http.Error(w, errMsg, status)
			return
		}
	}

	policy := p.GetPolicy()

	if !CheckEgressAllowed(policy, targetHost) {
		mode := "http"
		if r.Method == http.MethodConnect {
			mode = "connect"
		}
		p.metrics.IncRequest(mode, "deny")
		p.metrics.IncBlockedHost(targetHost)
		http.Error(w, fmt.Sprintf("egress to host %q is forbidden by network policy", targetHost), http.StatusForbidden)
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}

	p.metrics.IncRequest("http", "allow")
	p.forwardPlainHTTP(w, r, rawHost, targetHost)
}

// TransparentHTTPHandler returns an http.Handler for transparent HTTP (:18081) interception.
func (p *EgressProxy) TransparentHTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, "CONNECT not allowed on transparent HTTP listener", http.StatusMethodNotAllowed)
			return
		}
		rawHost, targetHost, status, errMsg := resolvePlainHTTPTarget(r, true)
		if status != 0 {
			http.Error(w, errMsg, status)
			return
		}

		policy := p.GetPolicy()
		if !CheckEgressAllowed(policy, targetHost) {
			p.metrics.IncRequest("http", "deny")
			p.metrics.IncBlockedHost(targetHost)
			http.Error(w, fmt.Sprintf("egress to host %q is forbidden by network policy", targetHost), http.StatusForbidden)
			return
		}

		p.metrics.IncRequest("http", "allow")
		p.forwardPlainHTTP(w, r, rawHost, targetHost)
	})
}

func (p *EgressProxy) forwardPlainHTTP(w http.ResponseWriter, r *http.Request, rawHost, targetHost string) {
	if streaming, kind := isStreamingOrUpgrade(r); streaming {
		p.forwardPlainStreaming(w, r, rawHost, targetHost, kind)
		return
	}

	hdr := r.Header.Clone()
	if r.Host != "" {
		p.applyHeaderOpsLocked(hdr, normalizeHost(r.Host))
	}
	newHeaders, err := p.replaceHeaderPlaceholders(r.Context(), hdr, targetHost)
	if err != nil {
		http.Error(w, fmt.Sprintf("egress secret exchange forbidden: %v", err), http.StatusForbidden)
		return
	}

	outURL := *r.URL
	outURL.Scheme = "http"
	outURL.Host = rawHost

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		http.Error(w, "failed to build upstream request: "+err.Error(), http.StatusInternalServerError)
		return
	}
	outReq.Header = newHeaders
	outReq.Host = rawHost

	route, _ := p.routeFor(targetHost)
	capture := newAuditCapture(p.Audit(), r, targetHost, parsePortOr(portOf(rawHost, "80"), 80), route)
	outReq.Body = capture.wrapRequestBody(outReq.Body)
	start := time.Now()
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream connection error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	capture.recordResponseHeaders(resp)
	resp.Body = capture.wrapResponseBody(resp.Body)

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	capture.finish(start)
}

// forwardPlainStreaming relays a cleartext SSE/gRPC/upgrade request without header ops.
func (p *EgressProxy) forwardPlainStreaming(w http.ResponseWriter, r *http.Request, rawHost, targetHost, kind string) {
	outURL := *r.URL
	outURL.Scheme = "http"
	outURL.Host = rawHost
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		http.Error(w, "failed to build upstream request: "+err.Error(), http.StatusInternalServerError)
		return
	}
	outReq.Header = r.Header.Clone()
	outReq.Host = rawHost
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "upstream connection error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	route, _ := p.routeFor(targetHost)
	auditHandshakeOnly(p.Audit(), r, targetHost, parsePortOr(portOf(rawHost, "80"), 80), resp.StatusCode, resp.Header, route, kind)

	if hijacker, ok := w.(http.Hijacker); ok && resp.StatusCode == http.StatusSwitchingProtocols {
		upstream, ok := resp.Body.(io.ReadWriteCloser)
		if !ok {
			return
		}
		clientConn, clientBr, err := hijacker.Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		if err := writeUpgradeResponse(clientConn, resp); err != nil {
			_ = upstream.Close()
			_ = clientConn.Close()
			return
		}
		relayBidirectional(clientBr.Reader, clientConn, upstream)
		return
	}

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if rerr != nil {
			return
		}
	}
}

// portOf extracts the port from a host:port string, falling back to def.
func portOf(hostPort string, def string) string {
	if _, port, err := net.SplitHostPort(hostPort); err == nil && port != "" {
		return port
	}
	return def
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetHost, targetPort := splitHostPortDefault(r.Host, "443")

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}

	// Send 200 Connection Established so the client begins its TLS ClientHello.
	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		return
	}

	sniHost, replayedConn, err := peekClientHelloSNI(clientConn)
	if err != nil || sniHost == "" {
		p.metrics.IncRequest("connect", "deny")
		p.metrics.IncBlockedHost(targetHost)
		_ = replayedConn.Close()
		return
	}

	// Fail closed if ClientHello SNI does not match the CONNECT authority host.
	if sniHost != targetHost {
		p.metrics.IncRequest("connect", "deny")
		p.metrics.IncBlockedHost(sniHost)
		_ = replayedConn.Close()
		return
	}

	policy := p.GetPolicy()
	if !CheckEgressAllowed(policy, sniHost) {
		p.metrics.IncRequest("connect", "deny")
		p.metrics.IncBlockedHost(sniHost)
		_ = replayedConn.Close()
		return
	}

	if p.shouldMITM(policy, sniHost) {
		p.metrics.IncRequest("mitm", "allow")
		p.serveMITMTLS(replayedConn, sniHost, targetPort)
		return
	}

	p.metrics.IncRequest("passthrough", "allow")
	p.spliceUpstream(replayedConn, sniHost, targetPort)
}

// ListenAndServeTransparentTLS listens on addr and dispatches incoming TLS connections to ServeTransparentTLS.
func (p *EgressProxy) ListenAndServeTransparentTLS(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return p.ServeTransparentTLSListener(ln)
}

// ServeTransparentTLSListener accepts TLS connections from ln and handles them via ServeTransparentTLS.
func (p *EgressProxy) ServeTransparentTLSListener(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go p.ServeTransparentTLS(conn)
	}
}

// ServeTransparentTLS inspects the TLS ClientHello SNI of an intercepted connection,
// enforces NetworkPolicySpec, and routes to selective MITM or zero-copy passthrough.
func (p *EgressProxy) ServeTransparentTLS(conn net.Conn) {
	sniHost, replayedConn, err := peekClientHelloSNI(conn)
	if err != nil || sniHost == "" {
		p.metrics.IncRequest("transparent_tls", "deny")
		p.metrics.IncBlockedHost("unknown")
		_ = replayedConn.Close()
		return
	}

	policy := p.GetPolicy()
	if !CheckEgressAllowed(policy, sniHost) {
		p.metrics.IncRequest("transparent_tls", "deny")
		p.metrics.IncBlockedHost(sniHost)
		_ = replayedConn.Close()
		return
	}

	if p.shouldMITM(policy, sniHost) {
		p.metrics.IncRequest("mitm", "allow")
		p.serveMITMTLS(replayedConn, sniHost, "443")
		return
	}

	p.metrics.IncRequest("passthrough", "allow")
	p.spliceUpstream(replayedConn, sniHost, "443")
}

func (p *EgressProxy) spliceUpstream(clientConn net.Conn, host, port string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	destConn, err := p.dialUpstream(ctx, host, port)
	cancel()
	if err != nil {
		_ = clientConn.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer destConn.Close()
		defer clientConn.Close()
		_, _ = io.Copy(destConn, clientConn)
	}()
	go func() {
		defer wg.Done()
		defer clientConn.Close()
		defer destConn.Close()
		_, _ = io.Copy(clientConn, destConn)
	}()
	wg.Wait()
}

// mitmReject describes a MITM request refused before reaching the upstream.
type mitmReject struct {
	status int
	body   string
}

// hopByHopHeaders are connection-scoped headers that must not be forwarded by a proxy (RFC 9110 §7.6.1).
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Connection",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Transfer-Encoding",
	"Upgrade",
}

// headerHasToken reports whether header key contains a comma-separated token
// matching token case-insensitively (RFC 9110 §7.6.1).
func headerHasToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// upgradeType returns the requested protocol from an HTTP/1.1 Upgrade request
// (e.g. "websocket"), or "" if the request is not an upgrade.
func upgradeType(h http.Header) string {
	if !headerHasToken(h, "Connection", "upgrade") {
		return ""
	}
	return strings.TrimSpace(h.Get("Upgrade"))
}

// stripHopByHopHeaders removes hop-by-hop headers (and any header named by the
// Connection header) in place. TE is retained only when its value is "trailers".
func stripHopByHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.TrimSpace(tok); t != "" {
				h.Del(t)
			}
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
	if te := h.Values("Te"); len(te) > 0 {
		if len(te) == 1 && strings.EqualFold(strings.TrimSpace(te[0]), "trailers") {
			h.Set("Te", "trailers")
		} else {
			h.Del("Te")
		}
	}
}

// prepareMITMRequest is shared by the HTTP/1.1 and HTTP/2 MITM paths. It enforces
// the sniHostMismatch policy, applies header ops, exchanges cpodref_/cbxref_
// placeholders, strips hop-by-hop headers, and builds the upstream request.
// It never closes req.Body; callers own the body lifecycle.
func (p *EgressProxy) prepareMITMRequest(req *http.Request, sniHost, port string) (*http.Request, *mitmReject) {
	policy := p.GetPolicy()
	if req.Host == "" {
		p.metrics.IncBlockedHost(req.Host)
		return nil, &mitmReject{http.StatusMisdirectedRequest, "421 Misdirected Request: missing Host header\n"}
	}
	mismatch := normalizeHost(req.Host) != sniHost
	if mismatch {
		switch policy.SNIHostMismatchPolicy() {
		case v1alpha1.SNIHostMismatchAllow:
			p.metrics.IncSNIHostMismatch("allow")
		case v1alpha1.SNIHostMismatchAudit:
			p.metrics.IncSNIHostMismatch("audit")
		default:
			p.metrics.IncSNIHostMismatch("reject")
			p.metrics.IncBlockedHost(req.Host)
			return nil, &mitmReject{http.StatusMisdirectedRequest, "421 Misdirected Request: Host header does not match TLS SNI\n"}
		}
	}
	// URL host, when present, must agree with the Host header. This check is
	// independent of the SNI policy: an absolute-form URL that disagrees with
	// Host is a request-smuggling signal, not a SNI override.
	if (req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, "https")) ||
		(req.URL.Host != "" && !sameHostPort(req.URL.Host, req.Host, port)) {
		p.metrics.IncBlockedHost(req.Host)
		return nil, &mitmReject{http.StatusMisdirectedRequest, "421 Misdirected Request: URL host does not match Host header\n"}
	}
	if mismatch {
		// The request will be forwarded to req.Host, not to the SNI host, so the
		// network policy must be evaluated against the host that actually receives
		// the traffic. Otherwise an allowlist entry for the SNI host would authorize
		// traffic to an unrelated Host.
		if !CheckEgressAllowed(policy, normalizeHost(req.Host)) {
			p.metrics.IncBlockedHost(req.Host)
			return nil, &mitmReject{http.StatusForbidden, "403 Forbidden: egress to Host is denied by network policy\n"}
		}
	}
	streaming, streamKind := isStreamingOrUpgrade(req)
	if streaming {
		p.metrics.IncStreamingExempt(streamKind)
	}

	hdr := req.Header.Clone()
	if hdr == nil {
		hdr = make(http.Header)
	}
	if !streaming {
		p.applyHeaderOpsLocked(hdr, req.Host)
	}

	exchangeHost := sniHost
	if mismatch {
		exchangeHost = normalizeHost(req.Host)
	}
	newHeaders, err := p.replaceHeaderPlaceholders(req.Context(), hdr, exchangeHost)
	if err != nil {
		return nil, &mitmReject{http.StatusForbidden, fmt.Sprintf("403 Forbidden: %v\n", err)}
	}
	stripHopByHopHeaders(newHeaders)

	outURL := *req.URL
	outURL.Scheme = "https"
	outURL.Host = req.Host

	outReq, err := http.NewRequestWithContext(req.Context(), req.Method, outURL.String(), req.Body)
	if err != nil {
		return nil, &mitmReject{http.StatusInternalServerError, "500 Internal Server Error\n"}
	}
	outReq.Header = newHeaders
	outReq.Host = req.Host
	outReq.ContentLength = req.ContentLength
	return outReq, nil
}

func (p *EgressProxy) newMITMUpstreamTransport(sniHost, port string) *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName: sniHost,
			RootCAs:    p.upstreamRootCAs,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{http2.NextProtoTLS, "http/1.1"},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return p.dialUpstream(ctx, sniHost, port)
		},
		// A custom DialContext/TLSClientConfig disables automatic HTTP/2 unless forced.
		ForceAttemptHTTP2: true,
	}
}

// newMITMUpstreamHTTP1Transport builds an HTTP/1.1-only transport for protocol
// upgrades (such as WebSocket) because HTTP/2 does not support HTTP/1.1 Upgrade.
func (p *EgressProxy) newMITMUpstreamHTTP1Transport(sniHost, port string) *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName: sniHost,
			RootCAs:    p.upstreamRootCAs,
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return p.dialUpstream(ctx, sniHost, port)
		},
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
	}
}

func (p *EgressProxy) serveMITMTLS(clientConn net.Conn, sniHost, port string) {
	leafCert, err := p.getMITMCert(sniHost)
	if err != nil {
		_ = clientConn.Close()
		return
	}

	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{leafCert},
		NextProtos:   []string{http2.NextProtoTLS, "http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	defer tlsConn.Close()

	_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	upstreamTransport := p.newMITMUpstreamTransport(sniHost, port)
	defer upstreamTransport.CloseIdleConnections()

	proto := tlsConn.ConnectionState().NegotiatedProtocol
	if proto == http2.NextProtoTLS {
		p.metrics.IncMITMALPN("h2")
		p.serveMITMH2(tlsConn, upstreamTransport, sniHost, port)
		return
	}
	p.metrics.IncMITMALPN("http/1.1")
	p.serveMITMHTTP1(tlsConn, upstreamTransport, sniHost, port)
}

func (p *EgressProxy) serveMITMHTTP1(tlsConn *tls.Conn, upstreamTransport *http.Transport, sniHost, port string) {
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}

		streaming, streamKind := isStreamingOrUpgrade(req)
		if streaming {
			p.relayStreamingHTTP1(br, tlsConn, upstreamTransport, req, sniHost, port, streamKind)
			return
		}

		reqUpgrade := upgradeType(req.Header)
		outReq, rej := p.prepareMITMRequest(req, sniHost, port)
		if rej != nil {
			_ = req.Body.Close()
			_ = writeMITMErrorResponse(tlsConn, rej.status, rej.body)
			return
		}

		route, _ := p.routeFor(sniHost)
		capture := newAuditCapture(p.Audit(), req, sniHost, parsePortOr(port, 443), route)
		outReq.Body = capture.wrapRequestBody(outReq.Body)

		start := time.Now()

		rt := upstreamTransport
		if reqUpgrade != "" {
			// Preserve HTTP/1.1 Upgrade headers (e.g. WebSocket) and force an
			// HTTP/1.1 upstream leg so net/http can return a 101 ReadWriteCloser.
			outReq.Header.Set("Connection", "Upgrade")
			outReq.Header.Set("Upgrade", reqUpgrade)
			h1Transport := p.newMITMUpstreamHTTP1Transport(sniHost, port)
			defer h1Transport.CloseIdleConnections()
			rt = h1Transport
		}

		resp, err := rt.RoundTrip(outReq)
		_ = req.Body.Close()
		if err != nil {
			_ = writeMITMErrorResponse(tlsConn, http.StatusBadGateway, fmt.Sprintf("502 Bad Gateway: %v\n", err))
			return
		}
		capture.recordResponseHeaders(resp)
		resp.Body = capture.wrapResponseBody(resp.Body)

		if resp.StatusCode == http.StatusSwitchingProtocols {
			// Defensive: upgrade requests normally take the streaming path above.
			// If one still reaches a 101 here, relay it the same way.
			if upstream, ok := resp.Body.(io.ReadWriteCloser); ok && writeUpgradeResponse(tlsConn, resp) == nil {
				_ = resp.Body.Close()
				relayBidirectional(br, tlsConn, upstream)
				return
			}
			_ = resp.Body.Close()
			return
		}

		// The upstream leg may have negotiated HTTP/2; always frame the reply as HTTP/1.1.
		resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
		bodyAllowed := respBodyAllowed(resp.StatusCode) && req.Method != http.MethodHead
		// If an HTTP/1.1 response has unknown length without chunked framing (for
		// example, an HTTP/2 SSE stream), Response.Write falls back to
		// EOF-delimited framing on an internal clone without updating resp.Close.
		// Promote it to chunked transfer encoding for HTTP/1.1 clients so the
		// stream terminates with 0\r\n\r\n and preserves keep-alive.
		if bodyAllowed && resp.ContentLength < 0 && !isChunkedTE(resp.TransferEncoding) && req.ProtoAtLeast(1, 1) {
			resp.Header.Del("Content-Length")
			resp.TransferEncoding = []string{"chunked"}
		}
		eofDelimited := bodyAllowed && resp.ContentLength < 0 && !isChunkedTE(resp.TransferEncoding)
		writeErr := resp.Write(tlsConn)
		_ = resp.Body.Close()
		capture.finish(start)
		if writeErr != nil || req.Close || resp.Close || eofDelimited || !req.ProtoAtLeast(1, 1) {
			return
		}
	}
}

// relayStreamingHTTP1 handles WebSocket, SSE, gRPC and other upgrade requests on the
// HTTP/1.x MITM path. Header ops and placeholder exchange are skipped; only the handshake
// is recorded. For a 101 response the raw connection is relayed bidirectionally, which the
// previous ReadRequest loop could not do because it closed resp.Body immediately.
func (p *EgressProxy) relayStreamingHTTP1(br *bufio.Reader, clientConn net.Conn, transport *http.Transport, req *http.Request, sniHost, port, kind string) {
	outReq, rej := p.prepareStreamingMITMRequest(req, sniHost, port)
	if rej != nil {
		_ = req.Body.Close()
		_ = writeMITMErrorResponse(clientConn, rej.status, rej.body)
		return
	}
	portNum := parsePortOr(port, 443)
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		_ = req.Body.Close()
		_ = writeMITMErrorResponse(clientConn, http.StatusBadGateway, fmt.Sprintf("502 Bad Gateway: %v\n", err))
		return
	}
	route, _ := p.routeFor(sniHost)
	auditHandshakeOnly(p.Audit(), req, sniHost, portNum, resp.StatusCode, resp.Header, route, kind)

	if resp.StatusCode != http.StatusSwitchingProtocols {
		// SSE and gRPC: ordinary response with a streamed body. Relay it incrementally.
		resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
		if err := resp.Write(clientConn); err != nil {
			_ = resp.Body.Close()
			_ = req.Body.Close()
			return
		}
		_ = resp.Body.Close()
		_ = req.Body.Close()
		return
	}

	// 101 Switching Protocols: upstream body is a bidirectional raw stream.
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		_ = resp.Body.Close()
		_ = req.Body.Close()
		return
	}
	if err := writeUpgradeResponse(clientConn, resp); err != nil {
		_ = upstream.Close()
		_ = req.Body.Close()
		return
	}
	_ = req.Body.Close()
	relayBidirectional(br, clientConn, upstream)
}

// prepareStreamingMITMRequest builds an upstream request for a streaming or upgrade
// request. It preserves Upgrade/Connection/Sec-WebSocket-* headers, runs the
// cpodref_ placeholder exchange (the handshake is a plain HTTP request) and
// applies neither header ops nor hop-by-hop stripping.
func (p *EgressProxy) prepareStreamingMITMRequest(req *http.Request, sniHost, port string) (*http.Request, *mitmReject) {
	if req.Host == "" {
		return nil, &mitmReject{http.StatusMisdirectedRequest, "421 Misdirected Request: missing Host header\n"}
	}
	if normalizeHost(req.Host) != sniHost {
		switch p.GetPolicy().SNIHostMismatchPolicy() {
		case v1alpha1.SNIHostMismatchAllow, v1alpha1.SNIHostMismatchAudit:
		default:
			// reject is the only remaining resolved policy.
			p.metrics.IncSNIHostMismatch("reject")
			p.metrics.IncBlockedHost(req.Host)
			return nil, &mitmReject{http.StatusMisdirectedRequest, "421 Misdirected Request: Host header does not match TLS SNI\n"}
		}
		// Forwarding targets req.Host, so the policy must be evaluated against it.
		if !CheckEgressAllowed(p.GetPolicy(), normalizeHost(req.Host)) {
			p.metrics.IncBlockedHost(req.Host)
			return nil, &mitmReject{http.StatusForbidden, "403 Forbidden: egress to Host is denied by network policy\n"}
		}
	}
	// Placeholder exchange still runs on the handshake: it is a regular HTTP
	// request and the secret must be swapped before the tunnel is established
	// (frames sent afterwards cannot be rewritten). Header ops stay disabled so
	// a replace/del rule cannot break the Upgrade handshake.
	hdr := req.Header.Clone()
	if hdr == nil {
		hdr = make(http.Header)
	}
	exchangeHost := sniHost
	if normalizeHost(req.Host) != sniHost {
		exchangeHost = normalizeHost(req.Host)
	}
	newHeaders, err := p.replaceHeaderPlaceholders(req.Context(), hdr, exchangeHost)
	if err != nil {
		return nil, &mitmReject{http.StatusForbidden, fmt.Sprintf("403 Forbidden: %v\n", err)}
	}

	outURL := *req.URL
	outURL.Scheme = "https"
	outURL.Host = req.Host
	outReq, err := http.NewRequestWithContext(req.Context(), req.Method, outURL.String(), req.Body)
	if err != nil {
		return nil, &mitmReject{http.StatusInternalServerError, "500 Internal Server Error\n"}
	}
	outReq.Header = newHeaders
	outReq.Host = req.Host
	outReq.ContentLength = req.ContentLength
	return outReq, nil
}

// writeUpgradeResponse writes a 101 response header block to the client.
func writeUpgradeResponse(w io.Writer, resp *http.Response) error {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	for k, vs := range resp.Header {
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// relayBidirectional copies in both directions until either side closes.
func relayBidirectional(clientReader *bufio.Reader, clientConn net.Conn, upstream io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstream)
		done <- struct{}{}
	}()
	<-done
	_ = clientConn.Close()
	_ = upstream.Close()
	<-done
}

// parsePortOr parses port as an int32, falling back to def.
func parsePortOr(port string, def int32) int32 {
	if n, err := strconv.ParseInt(strings.TrimSpace(port), 10, 32); err == nil && n > 0 && n <= 65535 {
		return int32(n)
	}
	return def
}

// serveMITMH2 serves an already-handshaken client TLS connection that negotiated
// ALPN "h2". Each stream passes through the same SNI/:authority, header-transform
// and placeholder-exchange checks as HTTP/1.1 before being relayed upstream.
func (p *EgressProxy) serveMITMH2(tlsConn *tls.Conn, upstreamTransport *http.Transport, sniHost, port string) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if streaming, kind := isStreamingOrUpgrade(r); streaming {
			p.serveMITMH2Streaming(w, r, upstreamTransport, sniHost, port, kind)
			return
		}

		outReq, rej := p.prepareMITMRequest(r, sniHost, port)
		if rej != nil {
			http.Error(w, strings.TrimSuffix(rej.body, "\n"), rej.status)
			return
		}

		route, _ := p.routeFor(sniHost)
		capture := newAuditCapture(p.Audit(), r, sniHost, parsePortOr(port, 443), route)
		outReq.Body = capture.wrapRequestBody(outReq.Body)
		start := time.Now()
		resp, err := upstreamTransport.RoundTrip(outReq)
		if err != nil {
			http.Error(w, fmt.Sprintf("502 Bad Gateway: %v", err), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		stripHopByHopHeaders(resp.Header)
		dst := w.Header()
		for k, vs := range resp.Header {
			dst[k] = append([]string(nil), vs...)
		}
		w.WriteHeader(resp.StatusCode)
		capture.recordResponseHeaders(resp)
		resp.Body = capture.wrapResponseBody(resp.Body)

		rc := http.NewResponseController(w)
		_ = rc.Flush()

		buf := make([]byte, 32*1024)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				_ = rc.Flush()
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				// Reset the stream instead of signalling a clean end of a truncated body.
				panic(http.ErrAbortHandler)
			}
		}

		for k, vs := range resp.Trailer {
			dst[http.TrailerPrefix+k] = append([]string(nil), vs...)
		}
		capture.finish(start)
	})

	(&http2.Server{}).ServeConn(tlsConn, &http2.ServeConnOpts{Handler: handler})
}

// serveMITMH2Streaming relays a streaming or upgrade request on an h2 stream.
// http2.Server does not support Hijacker, so this writes headers and copies the body
// incrementally with Flush. RFC 8441 extended CONNECT is passed through as a stream.
func (p *EgressProxy) serveMITMH2Streaming(w http.ResponseWriter, r *http.Request, transport *http.Transport, sniHost, port, kind string) {
	outReq, rej := p.prepareStreamingMITMRequest(r, sniHost, port)
	if rej != nil {
		http.Error(w, strings.TrimSuffix(rej.body, "\n"), rej.status)
		return
	}
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("502 Bad Gateway: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	route, _ := p.routeFor(sniHost)
	auditHandshakeOnly(p.Audit(), r, sniHost, parsePortOr(port, 443), resp.StatusCode, resp.Header, route, kind)

	stripHopByHopHeaders(resp.Header)
	dst := w.Header()
	for k, vs := range resp.Header {
		dst[k] = append([]string(nil), vs...)
	}
	w.WriteHeader(resp.StatusCode)

	rc := http.NewResponseController(w)
	_ = rc.Flush()
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if rerr != nil {
			return
		}
	}
}

func writeMITMErrorResponse(w io.Writer, statusCode int, body string) error {
	resp := &http.Response{
		StatusCode:    statusCode,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
	}
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp.Header.Set("Connection", "close")
	return resp.Write(w)
}

func respBodyAllowed(status int) bool {
	if status >= 100 && status <= 199 {
		return false
	}
	return status != http.StatusNoContent && status != http.StatusNotModified
}

func isChunkedTE(te []string) bool {
	return len(te) > 0 && strings.EqualFold(te[0], "chunked")
}

func (p *EgressProxy) getMITMCert(host string) (tls.Certificate, error) {
	h := normalizeHost(host)
	p.certMu.RLock()
	cached, ok := p.certCache[h]
	p.certMu.RUnlock()
	if ok && cached.Leaf != nil && time.Until(cached.Leaf.NotAfter) > time.Hour {
		return cached, nil
	}

	p.certMu.Lock()
	defer p.certMu.Unlock()
	if cached, ok := p.certCache[h]; ok && cached.Leaf != nil && time.Until(cached.Leaf.NotAfter) > time.Hour {
		return cached, nil
	}

	certPEM, keyPEM, err := p.mitmCA.MintServerCert([]string{h}, 24*time.Hour)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(cert.Certificate) > 0 {
		cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	p.certCache[h] = cert
	return cert, nil
}

func (p *EgressProxy) dialUpstreamAddr(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port := splitHostPortDefault(addr, "80")
	return p.dialUpstream(ctx, host, port)
}

func (p *EgressProxy) dialUpstream(ctx context.Context, host, port string) (net.Conn, error) {
	h := normalizeHost(host)
	if port == "" {
		port = "443"
	}

	hostPort := net.JoinHostPort(h, port)
	if override, ok := p.upstreamDialAddr[hostPort]; ok && override != "" {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", override)
	}
	if override, ok := p.upstreamDialAddr[h]; ok && override != "" {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", override)
	}

	route, proxyStr := p.routeFor(h)
	if route == routeProxy {
		return dialViaHTTPProxy(ctx, proxyStr, hostPort)
	}

	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", hostPort)
}

// proxyRoute is the upstream route chosen for a host.
type proxyRoute string

const (
	routeDirect proxyRoute = "direct"
	routeProxy  proxyRoute = "proxy"
	routeBypass proxyRoute = "bypass"
)

// routeFor decides how traffic to host leaves the sidecar. The Vault exchange
// client never goes through this path; it dials the gateway directly.
func (p *EgressProxy) routeFor(host string) (proxyRoute, string) {
	policy := p.GetPolicy()
	for _, pattern := range policy.ProxyBypassHosts {
		if MatchHost(host, pattern) {
			return routeBypass, ""
		}
	}
	// The policy's upstreamProxy wins; the --upstream-proxy flag / env is only
	// the default when the policy leaves it empty (so a policy hot reload can
	// change the proxy even though the env is immutable).
	proxyStr := strings.TrimSpace(policy.UpstreamProxy)
	if proxyStr == "" {
		p.mu.RLock()
		proxyStr = p.upstreamProxy
		p.mu.RUnlock()
	}
	if proxyStr != "" {
		return routeProxy, proxyStr
	}
	return routeDirect, ""
}

func dialViaHTTPProxy(ctx context.Context, proxyURLStr, targetHostPort string) (net.Conn, error) {
	if !strings.Contains(proxyURLStr, "://") {
		proxyURLStr = "http://" + proxyURLStr
	}
	u, err := url.Parse(proxyURLStr)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream proxy URL %q: %w", proxyURLStr, err)
	}
	proxyAddr := u.Host
	if !strings.Contains(proxyAddr, ":") {
		proxyAddr = net.JoinHostPort(proxyAddr, "8080")
	}

	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream proxy %q: %w", proxyAddr, err)
	}

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetHostPort, targetHostPort)
	if _, err := io.WriteString(conn, connectReq); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT response error: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT rejected with status %d", resp.StatusCode)
	}

	if buffered := br.Buffered(); buffered > 0 {
		peeked, _ := br.Peek(buffered)
		return newPrefixConn(conn, peeked), nil
	}
	return conn, nil
}

func (p *EgressProxy) shouldMITM(policy v1alpha1.NetworkPolicySpec, sniHost string) bool {
	if p.mitmCA == nil {
		return false
	}
	if policy.TrafficAudit != nil && policy.TrafficAudit.Enabled {
		return true
	}
	if hostMatchesSecretBinding(policy, sniHost) || hostMatchesHeaderTransform(policy, sniHost) || hostMatchesHeaderOps(policy, sniHost) {
		return true
	}
	p.mu.RLock()
	hasExchange := p.exchangeURL != "" || p.exchangeHandler != nil
	p.mu.RUnlock()
	return hasExchange && len(policy.SecretBindings) == 0 && len(policy.HeaderTransforms) == 0
}

func hostMatchesSecretBinding(policy v1alpha1.NetworkPolicySpec, host string) bool {
	for _, sb := range policy.SecretBindings {
		for _, pattern := range sb.AllowedHosts {
			if MatchHost(host, pattern) {
				return true
			}
		}
	}
	return false
}

func hostMatchesHeaderTransform(policy v1alpha1.NetworkPolicySpec, host string) bool {
	for _, ht := range policy.HeaderTransforms {
		if MatchHost(host, ht.Host) {
			return true
		}
	}
	return false
}

// hostMatchesHeaderOps reports whether any headerOp would apply to host.
func hostMatchesHeaderOps(policy v1alpha1.NetworkPolicySpec, host string) bool {
	for _, op := range policy.HeaderOps {
		if headerOpMatchesHost(op, host) {
			return true
		}
	}
	return false
}

// applyHeaderTransforms is retained as the legacy alias; new code uses ApplyHeaderOps.
func applyHeaderTransforms(headers http.Header, policy v1alpha1.NetworkPolicySpec, host string) {
	compiled, err := ValidateHeaderOps(policy.HeaderOps)
	if err != nil {
		compiled = nil
		policy.HeaderOps = nil
	}
	ApplyHeaderOps(headers, policy, host, compiled)
}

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

// protocolKind returns the protocol label for an audit record.
func protocolKind(r *http.Request) string {
	if kind := r.Proto; kind != "" {
		return kind
	}
	return "http/1.1"
}

// applyHeaderOpsLocked reads one policy snapshot and applies header ops to headers.
func (p *EgressProxy) applyHeaderOpsLocked(headers http.Header, host string) {
	p.mu.RLock()
	policy := p.policy
	compiled := p.headerOpsCompiled
	p.mu.RUnlock()
	ApplyHeaderOps(headers, policy, host, compiled)
}

func isValidHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		b := v[i]
		if b == '\t' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

func splitHostPortDefault(raw, defaultPort string) (string, string) {
	trimmed := strings.TrimSpace(raw)
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		return normalizeHost(host), port
	}
	return normalizeHost(trimmed), defaultPort
}
