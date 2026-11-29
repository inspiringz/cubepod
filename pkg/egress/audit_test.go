package egress

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

func TestIsStreamingOrUpgrade(t *testing.T) {
	cases := []struct {
		name string
		req  *http.Request
		want bool
		kind string
	}{
		{"plain", httptest.NewRequest(http.MethodGet, "http://x/", nil), false, ""},
		{"websocket upgrade", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "http://x/ws", nil)
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Sec-WebSocket-Version", "13")
			return r
		}(), true, "upgrade"},
		{"sse", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "http://x/stream", nil)
			r.Header.Set("Accept", "text/event-stream")
			return r
		}(), true, "sse"},
		{"grpc", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://x/svc", nil)
			r.Header.Set("Content-Type", "application/grpc")
			return r
		}(), true, "grpc"},
		{"grpc-web", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://x/svc", nil)
			r.Header.Set("Content-Type", "application/grpc-web+proto")
			return r
		}(), true, "grpc"},
		{"extended connect", func() *http.Request {
			r := httptest.NewRequest(http.MethodConnect, "http://x/", nil)
			r.Header.Set(":protocol", "websocket")
			return r
		}(), true, "extended-connect"},
		{"regular post json", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://x/", nil)
			r.Header.Set("Content-Type", "application/json")
			return r
		}(), false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, kind := isStreamingOrUpgrade(tc.req)
			if got != tc.want || kind != tc.kind {
				t.Errorf("got (%v, %q), want (%v, %q)", got, kind, tc.want, tc.kind)
			}
		})
	}
}

func TestAuditEmitterRedaction(t *testing.T) {
	e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", RedactHeaders: []string{"Authorization", "cookie"}}, "sbx", nil, NewMetrics())
	in := map[string]string{"Authorization": "Bearer real", "Cookie": "sid=1", "User-Agent": "ua"}
	got := e.Redact(in)
	if got["Authorization"] != "[REDACTED]" || got["Cookie"] != "[REDACTED]" || got["User-Agent"] != "ua" {
		t.Fatalf("unexpected redaction result: %v", got)
	}
	if in["Authorization"] != "Bearer real" {
		t.Error("Redact must not mutate its input")
	}
}

func TestAuditEmitterNoRedactionByDefault(t *testing.T) {
	e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records"}, "sbx", nil, NewMetrics())
	in := map[string]string{"Authorization": "Bearer real"}
	if got := e.Redact(in); got["Authorization"] != "Bearer real" {
		t.Fatalf("expected no redaction by default, got %v", got)
	}
}

func TestAuditMaxBodyBytesConfiguration(t *testing.T) {
	t.Run("unset uses default", func(t *testing.T) {
		e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records"}, "sbx", nil, NewMetrics())
		if got := e.MaxBodyBytes(); got != v1alpha1.DefaultAuditMaxBodyBytes {
			t.Errorf("MaxBodyBytes = %d, want %d", got, v1alpha1.DefaultAuditMaxBodyBytes)
		}
	})

	t.Run("explicit value is honoured", func(t *testing.T) {
		e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", MaxBodyBytes: 4096}, "sbx", nil, NewMetrics())
		if got := e.MaxBodyBytes(); got != 4096 {
			t.Errorf("MaxBodyBytes = %d, want 4096", got)
		}
	})

	t.Run("above cap is clamped", func(t *testing.T) {
		e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", MaxBodyBytes: v1alpha1.MaxAuditMaxBodyBytes * 2}, "sbx", nil, NewMetrics())
		if got := e.MaxBodyBytes(); got != v1alpha1.MaxAuditMaxBodyBytes {
			t.Errorf("MaxBodyBytes = %d, want clamp to %d", got, v1alpha1.MaxAuditMaxBodyBytes)
		}
	})

	t.Run("zero and negative use default", func(t *testing.T) {
		for _, v := range []int64{0, -1} {
			e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", MaxBodyBytes: v}, "sbx", nil, NewMetrics())
			if got := e.MaxBodyBytes(); got != v1alpha1.DefaultAuditMaxBodyBytes {
				t.Errorf("MaxBodyBytes(%d) = %d, want default %d", v, got, v1alpha1.DefaultAuditMaxBodyBytes)
			}
		}
	})
}

// TestCaptureReaderRespectsConfiguredLimit verifies the configured cap actually
// bounds what lands in the record while the full body still reaches its destination.
func TestCaptureReaderRespectsConfiguredLimit(t *testing.T) {
	const limit = 8
	e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", RecordBodies: true, MaxBodyBytes: limit}, "sbx", nil, NewMetrics())
	body := strings.NewReader("0123456789ABCDEFGHIJ")
	captured := newCaptureReader(body, e.MaxBodyBytes())
	out, err := io.ReadAll(captured)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "0123456789ABCDEFGHIJ" {
		t.Errorf("pass-through body corrupted: %q", out)
	}
	if got := captured.buf.String(); got != "01234567" {
		t.Errorf("captured = %q, want first %d bytes", got, limit)
	}
	if !captured.truncated {
		t.Error("truncated flag not set")
	}
}

func TestAuditEmitterEnqueueDropsWhenFull(t *testing.T) {
	m := NewMetrics()
	e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records"}, "sbx", &http.Client{Transport: failingTransport{}}, m)
	// Do not Start; the sender goroutine is not running, so the queue fills.
	for i := 0; i < auditQueueCapacity+5; i++ {
		e.Enqueue(&AuditRecord{Version: 1})
	}
	m.mu.RLock()
	dropped := m.trafficLog["dropped"]
	m.mu.RUnlock()
	if dropped != 5 {
		t.Errorf("dropped = %d, want 5", dropped)
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestAuditEmitterEmitsRecord(t *testing.T) {
	var mu sync.Mutex
	var records []AuditRecord
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var rec AuditRecord
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			t.Errorf("decode: %v", err)
		}
		mu.Lock()
		records = append(records, rec)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	m := NewMetrics()
	e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: srv.URL + "/v1/records", RecordBodies: true, MaxBodyBytes: 16}, "sbx", srv.Client(), m)
	e.Start()
	e.Enqueue(&AuditRecord{Version: 1, SandboxID: "sbx", Host: "h", Path: "/p"})
	e.Stop()

	mu.Lock()
	defer mu.Unlock()
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	if records[0].Host != "h" || records[0].SandboxID != "sbx" {
		t.Errorf("unexpected record: %+v", records[0])
	}
}

func TestCaptureReaderTruncates(t *testing.T) {
	src := strings.NewReader("0123456789abcdef")
	c := newCaptureReader(src, 4)
	out, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "0123456789abcdef" {
		t.Errorf("pass-through lost data: %q", out)
	}
	if c.buf.String() != "0123" || !c.truncated {
		t.Errorf("captured %q truncated=%v, want 0123 true", c.buf.String(), c.truncated)
	}
}

func TestAuditDefaults(t *testing.T) {
	var cfg *v1alpha1.TrafficAuditConfig
	if !cfg.AuditRecordBodies() {
		t.Error("nil config must default recordBodies to true")
	}
	if got := cfg.AuditNonHTTPPolicy(); got != "passthrough" {
		t.Errorf("nil config nonHttpPolicy = %q, want passthrough", got)
	}
	f := false
	cfg = &v1alpha1.TrafficAuditConfig{RecordBodies: &f}
	if cfg.AuditRecordBodies() {
		t.Error("explicit false must be honoured")
	}
	pol := v1alpha1.NetworkPolicySpec{}
	if pol.SNIHostMismatchPolicy() != v1alpha1.SNIHostMismatchAllow {
		t.Error("empty sniHostMismatch must default to allow")
	}
	pol.SNIHostMismatch = "reject"
	if pol.SNIHostMismatchPolicy() != v1alpha1.SNIHostMismatchReject {
		t.Error("reject must resolve to reject")
	}
	pol.SNIHostMismatch = "bogus"
	if pol.SNIHostMismatchPolicy() != v1alpha1.SNIHostMismatchAllow {
		t.Error("bogus value must fall back to allow")
	}
}

func TestNewAuditRecordIDFormat(t *testing.T) {
	id, err := newAuditRecordID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 36 {
		t.Fatalf("id length = %d, want 36: %q", len(id), id)
	}
	for i, c := range id {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				t.Fatalf("expected '-' at %d in %q", i, id)
			}
		default:
			if !strings.ContainsRune("0123456789abcdef", c) {
				t.Fatalf("unexpected rune %q at %d in %q", c, i, id)
			}
		}
	}
	if id[14] != '7' {
		t.Errorf("version nibble = %q, want '7'", id[14])
	}
	// Variant: first char of the fourth group must be 8, 9, a, or b.
	if !strings.ContainsRune("89ab", rune(id[19])) {
		t.Errorf("variant nibble = %q, want one of 8/9/a/b", id[19])
	}
}

func TestNewAuditRecordIDTimeOrdered(t *testing.T) {
	first, err := newAuditRecordID()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	second, err := newAuditRecordID()
	if err != nil {
		t.Fatal(err)
	}
	// The first 12 hex chars encode the 48-bit millisecond timestamp.
	if first[:8] > second[:8] {
		t.Errorf("ids not time-ordered: %q then %q", first, second)
	}
}

func TestNewAuditRecordIDUnique(t *testing.T) {
	seen := make(map[string]struct{}, 1000)
	for i := 0; i < 1000; i++ {
		id, err := newAuditRecordID()
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate id after %d: %q", i, id)
		}
		seen[id] = struct{}{}
	}
}

func TestAuditRecordCarriesID(t *testing.T) {
	e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records"}, "sbx", nil, NewMetrics())
	req := httptest.NewRequest(http.MethodGet, "https://example.com/p", nil)
	c := newAuditCapture(e, req, "example.com", 443, routeDirect)
	if c.record == nil || c.record.ID == "" {
		t.Fatal("capture record must carry a non-empty id")
	}
}

func TestAuditEmitterStopWithoutStartDoesNotHang(t *testing.T) {
	e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records"}, "sbx", nil, NewMetrics())
	done := make(chan struct{})
	go func() {
		e.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop hung")
	}
}

func TestRouteForProxyBypass(t *testing.T) {
	p := NewEgressProxy(EgressProxyConfig{
		Policy: v1alpha1.NetworkPolicySpec{
			UpstreamProxy:    "http://corp:3128",
			ProxyBypassHosts: []string{"*.svc.cluster.local", "10.96.0.10"},
		},
	})
	cases := []struct {
		host string
		want proxyRoute
	}{
		{"api.github.com", routeProxy},
		{"cubepod-gateway.cubepod.svc.cluster.local", routeBypass},
		{"10.96.0.10", routeBypass},
	}
	for _, tc := range cases {
		got, _ := p.routeFor(tc.host)
		if got != tc.want {
			t.Errorf("routeFor(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestRouteForDirectWhenNoProxy(t *testing.T) {
	p := NewEgressProxy(EgressProxyConfig{Policy: v1alpha1.NetworkPolicySpec{}})
	got, _ := p.routeFor("example.com")
	if got != routeDirect {
		t.Errorf("routeFor = %q, want direct", got)
	}
}

func TestShouldMITMForcedByAudit(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(EgressProxyConfig{
		MITMCA: ca,
		Policy: v1alpha1.NetworkPolicySpec{
			TrafficAudit: &v1alpha1.TrafficAuditConfig{Enabled: true, RecorderURL: "https://r/v1/records"},
		},
	})
	if !p.shouldMITM(p.GetPolicy(), "pypi.org") {
		t.Error("audit enabled must force MITM on every host")
	}
	p.SetPolicy(v1alpha1.NetworkPolicySpec{})
	if p.shouldMITM(p.GetPolicy(), "pypi.org") {
		t.Error("audit disabled must not MITM a host without bindings")
	}
}

func TestShouldMITMForHeaderOps(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(EgressProxyConfig{
		MITMCA: ca,
		Policy: v1alpha1.NetworkPolicySpec{
			HeaderOps: []v1alpha1.HeaderOp{
				{Name: "ua", Action: v1alpha1.HeaderOpSet, Header: "User-Agent", Value: "CubePod", MatchHosts: []string{"api.github.com"}},
			},
		},
	})
	if !p.shouldMITM(p.GetPolicy(), "api.github.com") {
		t.Error("header op host must MITM")
	}
	if p.shouldMITM(p.GetPolicy(), "other.example.com") {
		t.Error("host without header op must not MITM")
	}
}

func TestPrepareMITMRequestSNIHostMismatchPolicies(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	newReq := func() *http.Request {
		// A real origin-form request line has no URL host; the Host header is the
		// only host signal. httptest.NewRequest needs an absolute URL to build the
		// request, so strip URL.Host to model an origin-form request.
		r := httptest.NewRequest(http.MethodGet, "https://allowed.example.com/path", nil)
		r.URL.Host = ""
		r.Host = "evil.example.com"
		r.Header.Set("User-Agent", "orig")
		return r
	}

	t.Run("reject", func(t *testing.T) {
		p := NewEgressProxy(EgressProxyConfig{MITMCA: ca, Policy: v1alpha1.NetworkPolicySpec{SNIHostMismatch: v1alpha1.SNIHostMismatchReject}})
		_, rej := p.prepareMITMRequest(newReq(), "allowed.example.com", "443")
		if rej == nil || rej.status != http.StatusMisdirectedRequest {
			t.Fatalf("expected 421, got %+v", rej)
		}
	})

	t.Run("unset defaults to allow", func(t *testing.T) {
		// DefaultAction is explicitly Allow so the forwarded host passes the
		// network-policy check that runs against req.Host.
		p := NewEgressProxy(EgressProxyConfig{MITMCA: ca, Policy: v1alpha1.NetworkPolicySpec{DefaultAction: v1alpha1.NetworkDefaultAllow}})
		out, rej := p.prepareMITMRequest(newReq(), "allowed.example.com", "443")
		if rej != nil {
			t.Fatalf("expected default allow, got %+v", rej)
		}
		if out.Host != "evil.example.com" {
			t.Errorf("upstream Host = %q, want evil.example.com", out.Host)
		}
	})

	t.Run("allow", func(t *testing.T) {
		p := NewEgressProxy(EgressProxyConfig{MITMCA: ca, Policy: v1alpha1.NetworkPolicySpec{
			DefaultAction:   v1alpha1.NetworkDefaultAllow,
			SNIHostMismatch: v1alpha1.SNIHostMismatchAllow,
		}})
		out, rej := p.prepareMITMRequest(newReq(), "allowed.example.com", "443")
		if rej != nil {
			t.Fatalf("expected allow, got %+v", rej)
		}
		if out.Host != "evil.example.com" {
			t.Errorf("upstream Host = %q, want evil.example.com", out.Host)
		}
	})

	t.Run("audit", func(t *testing.T) {
		p := NewEgressProxy(EgressProxyConfig{MITMCA: ca, Policy: v1alpha1.NetworkPolicySpec{
			DefaultAction:   v1alpha1.NetworkDefaultAllow,
			SNIHostMismatch: v1alpha1.SNIHostMismatchAudit,
		}})
		if _, rej := p.prepareMITMRequest(newReq(), "allowed.example.com", "443"); rej != nil {
			t.Fatalf("expected audit to forward, got %+v", rej)
		}
		p.metrics.mu.RLock()
		auditCount := p.metrics.sniMismatch["audit"]
		p.metrics.mu.RUnlock()
		if auditCount != 1 {
			t.Errorf("audit mismatch counter = %d, want 1", auditCount)
		}
	})
}

// TestPrepareMITMRequestPolicyCheckedAgainstForwardedHost is a security regression
// test: with sniHostMismatch defaulting to allow, the network policy must be evaluated
// against the Host that actually receives the traffic, not the SNI. Otherwise a client
// could present an allowlisted SNI and route to any Host.
func TestPrepareMITMRequestPolicyCheckedAgainstForwardedHost(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(EgressProxyConfig{
		MITMCA: ca,
		Policy: v1alpha1.NetworkPolicySpec{
			DefaultAction: v1alpha1.NetworkDefaultDeny,
			AllowHosts:    []string{"allowed.example.com"},
		},
	})
	r := httptest.NewRequest(http.MethodGet, "https://allowed.example.com/path", nil)
	r.URL.Host = ""
	r.Host = "evil.example.com"
	out, rej := p.prepareMITMRequest(r, "allowed.example.com", "443")
	if rej == nil {
		t.Fatalf("expected the forwarded Host to be denied by policy, got upstream request %v", out)
	}
	if rej.status != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rej.status)
	}
}

func TestPrepareMITMRequestSkipsHeaderOpsForStreaming(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(EgressProxyConfig{
		MITMCA: ca,
		Policy: v1alpha1.NetworkPolicySpec{
			HeaderOps: []v1alpha1.HeaderOp{
				{Name: "ua", Action: v1alpha1.HeaderOpSet, Header: "User-Agent", Value: "CubePod"},
			},
		},
	})
	r := httptest.NewRequest(http.MethodGet, "https://example.com/stream", nil)
	r.Header.Set("Accept", "text/event-stream")
	r.Header.Set("User-Agent", "orig")
	out, rej := p.prepareMITMRequest(r, "example.com", "443")
	if rej != nil {
		t.Fatalf("unexpected reject: %+v", rej)
	}
	if got := out.Header.Get("User-Agent"); got != "orig" {
		t.Errorf("User-Agent = %q, want orig (streaming must bypass header ops)", got)
	}
}

func TestPrepareMITMRequestAppliesHeaderOpsForPlainHTTP(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(EgressProxyConfig{
		MITMCA: ca,
		Policy: v1alpha1.NetworkPolicySpec{
			HeaderOps: []v1alpha1.HeaderOp{
				{Name: "ua", Action: v1alpha1.HeaderOpSet, Header: "User-Agent", Value: "CubePod"},
				{Name: "drop", Action: v1alpha1.HeaderOpDel, Header: "X-Forwarded-For"},
			},
		},
	})
	r := httptest.NewRequest(http.MethodGet, "https://example.com/path", nil)
	r.Header.Set("User-Agent", "orig")
	r.Header.Set("X-Forwarded-For", "public-ip-abcdefg")
	out, rej := p.prepareMITMRequest(r, "example.com", "443")
	if rej != nil {
		t.Fatalf("unexpected reject: %+v", rej)
	}
	if got := out.Header.Get("User-Agent"); got != "CubePod" {
		t.Errorf("User-Agent = %q, want CubePod", got)
	}
	if got := out.Header.Get("X-Forwarded-For"); got != "" {
		t.Errorf("X-Forwarded-For = %q, want removed", got)
	}
}

func TestHeadersToMap(t *testing.T) {
	h := http.Header{"Set-Cookie": {"a=1", "b=2"}, "Accept": {"x", "y"}, "Single": {"s"}}
	got := headersToMap(h)
	if got["Set-Cookie"] != "a=1\nb=2" {
		t.Errorf("Set-Cookie = %q", got["Set-Cookie"])
	}
	if got["Accept"] != "x, y" {
		t.Errorf("Accept = %q", got["Accept"])
	}
	if got["Single"] != "s" {
		t.Errorf("Single = %q", got["Single"])
	}
}
