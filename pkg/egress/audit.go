package egress

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

const (
	auditRecordVersion = 1
	auditQueueCapacity = 1024
	auditEmitTimeout   = 5 * time.Second
	auditDrainTimeout  = 2 * time.Second
	auditMaxRetries    = 2
	auditRedactedValue = "[REDACTED]"
	auditHandshakeNote = "streaming/upgrade: headers and handshake only; body frames not captured"
)

// newAuditRecordID mints a UUIDv7 (RFC 9562): 48-bit big-endian unix milliseconds
// in the high bits, then version/variant nibbles and 74 random bits. Time-ordered
// IDs keep inserts sequential for column stores and make records sortable by
// creation time without a separate index.
func newAuditRecordID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	ms := time.Now().UnixMilli()
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return formatUUID(b), nil
}

// formatUUID renders a 16-byte UUID in canonical 8-4-4-4-12 form.
func formatUUID(b [16]byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 36)
	pos := 0
	for i, v := range b {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out[pos] = '-'
			pos++
		}
		out[pos] = hexdigits[v>>4]
		out[pos+1] = hexdigits[v&0x0f]
		pos += 2
	}
	return string(out)
}

// AuditRecord is one normalized request/response record sent to the recorder.
type AuditRecord struct {
	ID                    string            `json:"id"`
	Version               int               `json:"version"`
	SandboxID             string            `json:"sandboxId"`
	Timestamp             time.Time         `json:"timestamp"`
	Protocol              string            `json:"protocol"`
	Scheme                string            `json:"scheme"`
	Host                  string            `json:"host"`
	Port                  int32             `json:"port"`
	Method                string            `json:"method,omitempty"`
	Path                  string            `json:"path,omitempty"`
	Query                 string            `json:"query,omitempty"`
	RequestHeaders        map[string]string `json:"requestHeaders,omitempty"`
	RequestBody           string            `json:"requestBody,omitempty"`
	RequestBodyTruncated  bool              `json:"requestBodyTruncated"`
	Status                int               `json:"status,omitempty"`
	ResponseHeaders       map[string]string `json:"responseHeaders,omitempty"`
	ResponseBody          string            `json:"responseBody,omitempty"`
	ResponseBodyTruncated bool              `json:"responseBodyTruncated"`
	DurationMs            *int64            `json:"durationMs"`
	UpstreamBytes         int64             `json:"upstreamBytes"`
	DownstreamBytes       int64             `json:"downstreamBytes"`
	ViaProxy              bool              `json:"viaProxy"`
	SNIHostMismatch       bool              `json:"sniHostMismatch,omitempty"`
	Note                  string            `json:"note,omitempty"`
}

// AuditConfig is the resolved sidecar audit configuration.
type AuditConfig struct {
	Enabled       bool
	RecorderURL   string
	RecordBodies  bool
	MaxBodyBytes  int64
	RedactHeaders []string
}

// AuditEmitter owns the asynchronous record queue and the recorder client.
//
// cfg and client are guarded by mu so the configuration can be replaced at
// runtime (policy hot reload); the request path reads them through the
// accessor methods below.
type AuditEmitter struct {
	mu        sync.RWMutex
	cfg       AuditConfig
	client    *http.Client
	tlsConfig *tls.Config
	sandboxID string
	queue     chan *AuditRecord
	metrics   *Metrics
	stop      chan struct{}
	stopOnce  sync.Once
	done      chan struct{}
	doneOnce  sync.Once
	startOnce sync.Once
}

// NewAuditEmitter builds an emitter. A nil cfg or disabled audit returns a no-op emitter.
func NewAuditEmitter(cfg AuditConfig, sandboxID string, client *http.Client, metrics *Metrics) *AuditEmitter {
	cfg = normalizeAuditConfig(cfg)
	var tlsCfg *tls.Config
	if client != nil {
		if tr, ok := client.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
			tlsCfg = tr.TLSClientConfig.Clone()
		}
	}
	return &AuditEmitter{
		cfg:       cfg,
		client:    client,
		tlsConfig: tlsCfg,
		sandboxID: sandboxID,
		queue:     make(chan *AuditRecord, auditQueueCapacity),
		metrics:   metrics,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
}

// normalizeAuditConfig applies the same defaults and clamps the sidecar
// applies at construction, so a reloaded config is treated identically.
func normalizeAuditConfig(cfg AuditConfig) AuditConfig {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = v1alpha1.DefaultAuditMaxBodyBytes
	}
	if cfg.MaxBodyBytes > v1alpha1.MaxAuditMaxBodyBytes {
		cfg.MaxBodyBytes = v1alpha1.MaxAuditMaxBodyBytes
	}
	return cfg
}

// UpdateConfig replaces the audit configuration at runtime. The queue and
// sender goroutine are kept; when the recorder URL changes a new HTTP client
// is built for it (same TLS settings). Returns true when anything changed.
func (e *AuditEmitter) UpdateConfig(cfg AuditConfig) bool {
	if e == nil {
		return false
	}
	cfg = normalizeAuditConfig(cfg)
	e.mu.Lock()
	defer e.mu.Unlock()
	if reflect.DeepEqual(e.cfg, cfg) {
		return false
	}
	if cfg.RecorderURL != e.cfg.RecorderURL && e.tlsConfig != nil {
		e.client = &http.Client{Transport: &http.Transport{TLSClientConfig: e.tlsConfig.Clone()}}
	}
	e.cfg = cfg
	return true
}

// Enabled reports whether audit is active for this sidecar.
func (e *AuditEmitter) Enabled() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg.Enabled && e.cfg.RecorderURL != ""
}

// Start launches the sender goroutine once.
func (e *AuditEmitter) Start() {
	if e == nil {
		return
	}
	e.startOnce.Do(func() {
		select {
		case <-e.stop:
			// Already stopped; no sender will run. Resolve done so Stop returns.
			e.doneOnce.Do(func() { close(e.done) })
			return
		default:
		}
		go e.run()
	})
}

// Stop drains the queue for up to auditDrainTimeout and waits for the sender.
func (e *AuditEmitter) Stop() {
	if e == nil {
		return
	}
	e.stopOnce.Do(func() { close(e.stop) })
	// If Start was never called, no sender goroutine will close done; invoke
	// Start so its stopped branch closes done. run() also closes via doneOnce.
	e.startOnce.Do(func() { e.doneOnce.Do(func() { close(e.done) }) })
	select {
	case <-e.done:
	case <-time.After(auditDrainTimeout + time.Second):
	}
}

func (e *AuditEmitter) run() {
	defer e.doneOnce.Do(func() { close(e.done) })
	for {
		select {
		case rec := <-e.queue:
			if err := e.emit(context.Background(), rec); err != nil {
				e.metrics.IncTrafficLog("error")
			} else {
				e.metrics.IncTrafficLog("emitted")
			}
		case <-e.stop:
			// Drain remaining records up to the deadline.
			deadline := time.Now().Add(auditDrainTimeout)
			for {
				select {
				case rec := <-e.queue:
					ctx, cancel := context.WithDeadline(context.Background(), deadline)
					if err := e.emit(ctx, rec); err != nil {
						e.metrics.IncTrafficLog("error")
					} else {
						e.metrics.IncTrafficLog("emitted")
					}
					cancel()
				default:
					return
				}
			}
		}
	}
}

func (e *AuditEmitter) emit(ctx context.Context, rec *AuditRecord) error {
	e.mu.RLock()
	client := e.client
	recorderURL := e.cfg.RecorderURL
	e.mu.RUnlock()
	if client == nil {
		return errors.New("audit recorder client not configured")
	}
	body, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt <= auditMaxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			}
		}
		emitCtx, cancel := context.WithTimeout(ctx, auditEmitTimeout)
		req, err := http.NewRequestWithContext(emitCtx, http.MethodPost, recorderURL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("recorder returned status %d", resp.StatusCode)
		if resp.StatusCode < 500 {
			return lastErr
		}
	}
	return lastErr
}

// Enqueue adds a record without blocking. A full queue drops the record and
// increments the drop counter; the request path never waits on the recorder.
func (e *AuditEmitter) Enqueue(rec *AuditRecord) {
	if !e.Enabled() {
		return
	}
	select {
	case e.queue <- rec:
	default:
		e.metrics.IncTrafficLog("dropped")
	}
}

// Config returns a copy of the current audit configuration.
func (e *AuditEmitter) Config() AuditConfig {
	if e == nil {
		return normalizeAuditConfig(AuditConfig{})
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg
}

// MaxBodyBytes returns the per-record body cap.
func (e *AuditEmitter) MaxBodyBytes() int64 {
	if e == nil {
		return v1alpha1.DefaultAuditMaxBodyBytes
	}
	e.mu.RLock()
	n := e.cfg.MaxBodyBytes
	e.mu.RUnlock()
	if n <= 0 {
		return v1alpha1.DefaultAuditMaxBodyBytes
	}
	return n
}

// RecordBodies reports whether bodies are captured.
func (e *AuditEmitter) RecordBodies() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg.RecordBodies
}

// Redact applies the configured redaction to a header map.
func (e *AuditEmitter) Redact(headers map[string]string) map[string]string {
	if e == nil {
		return headers
	}
	e.mu.RLock()
	names := e.cfg.RedactHeaders
	e.mu.RUnlock()
	if len(names) == 0 {
		return headers
	}
	redact := make(map[string]struct{}, len(names))
	for _, h := range names {
		redact[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		if _, ok := redact[strings.ToLower(k)]; ok {
			out[k] = auditRedactedValue
		} else {
			out[k] = v
		}
	}
	return out
}

// headersToMap flattens an http.Header into a single-value map for the record.
// Multi-value headers are joined with ", " except for Set-Cookie, which is joined with "\n".
func headersToMap(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		if len(vs) == 1 {
			out[k] = vs[0]
		} else if strings.EqualFold(k, "Set-Cookie") {
			out[k] = strings.Join(vs, "\n")
		} else {
			out[k] = strings.Join(vs, ", ")
		}
	}
	return out
}

// captureReader tees up to limit bytes into a buffer while passing everything through.
type captureReader struct {
	source    io.Reader
	buf       bytes.Buffer
	limited   int64
	truncated bool
}

func newCaptureReader(source io.Reader, limit int64) *captureReader {
	return &captureReader{source: source, limited: limit}
}

// Read implements io.Reader, tee-ing into the buffer until the cap is reached.
func (c *captureReader) Read(p []byte) (int, error) {
	n, err := c.source.Read(p)
	if n > 0 && int64(c.buf.Len()) < c.limited {
		room := c.limited - int64(c.buf.Len())
		if int64(n) > room {
			c.buf.Write(p[:room])
			c.truncated = true
		} else {
			c.buf.Write(p[:n])
		}
	}
	return n, err
}

// recorderTLSConfig loads the recorder mTLS material from dir.
func RecorderTLSConfig(dir string) (*tls.Config, error) {
	if dir == "" {
		return nil, errors.New("recorder cert dir not configured")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return nil, fmt.Errorf("load recorder client certificate: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("load recorder CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("no certificates found in recorder ca.crt")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// auditCapture accumulates one request/response record for the audit pipeline.
type auditCapture struct {
	emitter  *AuditEmitter
	record   *AuditRecord
	reqBody  *captureReader
	respBody *captureReader
}

// newAuditCapture builds the record skeleton. Bodies are captured only when the
// emitter is enabled and configured to record them.
func newAuditCapture(e *AuditEmitter, req *http.Request, host string, port int32, route proxyRoute) *auditCapture {
	if !e.Enabled() {
		return &auditCapture{}
	}
	id, err := newAuditRecordID()
	if err != nil {
		// crypto/rand failure is exceptional; keep the record (audit must not
		// silently drop traffic) but make the missing ID visible to the collector.
		slog.Error("failed to mint audit record id", "err", err)
		id = ""
	}
	rec := &AuditRecord{
		ID:             id,
		Version:        auditRecordVersion,
		SandboxID:      e.sandboxID,
		Timestamp:      time.Now().UTC(),
		Protocol:       protocolKind(req),
		Scheme:         schemeOf(req),
		Host:           host,
		Port:           port,
		Method:         req.Method,
		Path:           req.URL.Path,
		Query:          req.URL.RawQuery,
		RequestHeaders: e.Redact(headersToMap(req.Header)),
		ViaProxy:       route == routeProxy,
	}
	return &auditCapture{emitter: e, record: rec}
}

// wrapRequestBody tees the request body into the record up to maxBodyBytes.
func (c *auditCapture) wrapRequestBody(body io.ReadCloser) io.ReadCloser {
	if c == nil || c.record == nil || !c.emitter.RecordBodies() || body == nil {
		return body
	}
	c.reqBody = newCaptureReader(body, c.emitter.MaxBodyBytes())
	return io.NopCloser(c.reqBody)
}

// recordResponseHeaders snapshots the upstream response status and headers.
func (c *auditCapture) recordResponseHeaders(resp *http.Response) {
	if c == nil || c.record == nil {
		return
	}
	c.record.Status = resp.StatusCode
	c.record.ResponseHeaders = c.emitter.Redact(headersToMap(resp.Header))
}

// wrapResponseBody tees the response body into the record up to maxBodyBytes.
func (c *auditCapture) wrapResponseBody(body io.ReadCloser) io.ReadCloser {
	if c == nil || c.record == nil || !c.emitter.RecordBodies() || body == nil {
		return body
	}
	c.respBody = newCaptureReader(body, c.emitter.MaxBodyBytes())
	return io.NopCloser(c.respBody)
}

// finish attaches body bytes, duration, and enqueues the record.
func (c *auditCapture) finish(start time.Time) {
	if c == nil || c.record == nil {
		return
	}
	if c.reqBody != nil {
		c.record.RequestBody = c.reqBody.buf.String()
		c.record.RequestBodyTruncated = c.reqBody.truncated
	}
	if c.respBody != nil {
		c.record.ResponseBody = c.respBody.buf.String()
		c.record.ResponseBodyTruncated = c.respBody.truncated
	}
	ms := time.Since(start).Milliseconds()
	c.record.DurationMs = &ms
	c.emitter.Enqueue(c.record)
}

// auditHandshakeOnly emits a handshake-only record for a streaming or upgrade request.
func auditHandshakeOnly(e *AuditEmitter, req *http.Request, host string, port int32, status int, respHeader http.Header, route proxyRoute, kind string) {
	if !e.Enabled() {
		return
	}
	id, err := newAuditRecordID()
	if err != nil {
		slog.Error("failed to mint audit record id", "err", err)
		id = ""
	}
	e.Enqueue(&AuditRecord{
		ID:              id,
		Version:         auditRecordVersion,
		SandboxID:       e.sandboxID,
		Timestamp:       time.Now().UTC(),
		Protocol:        kind,
		Scheme:          schemeOf(req),
		Host:            host,
		Port:            port,
		Method:          req.Method,
		Path:            req.URL.Path,
		Query:           req.URL.RawQuery,
		RequestHeaders:  e.Redact(headersToMap(req.Header)),
		Status:          status,
		ResponseHeaders: e.Redact(headersToMap(respHeader)),
		ViaProxy:        route == routeProxy,
		Note:            auditHandshakeNote,
	})
}

// schemeOf resolves the record scheme for a request that may have a relative URL.
func schemeOf(req *http.Request) string {
	if req.URL.Scheme != "" {
		return strings.ToLower(req.URL.Scheme)
	}
	if req.TLS != nil {
		return "https"
	}
	return "http"
}
