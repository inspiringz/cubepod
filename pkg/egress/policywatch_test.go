package egress

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

// The env-provided proxy (immutable Pod spec) must not override a proxy set
// in the policy, otherwise a policy reload could never change the proxy.
func TestRouteForPolicyProxyWinsOverConfigDefault(t *testing.T) {
	p := NewEgressProxy(EgressProxyConfig{
		UpstreamProxy: "http://from-env:3128",
		Policy:        v1alpha1.NetworkPolicySpec{UpstreamProxy: "http://from-policy:8080"},
	})
	route, proxyURL := p.routeFor("example.com")
	if route != routeProxy || proxyURL != "http://from-policy:8080" {
		t.Fatalf("routeFor with both set = %q %q, want proxy http://from-policy:8080", route, proxyURL)
	}

	// Policy cleared: fall back to the env default.
	p.SetPolicy(v1alpha1.NetworkPolicySpec{})
	route, proxyURL = p.routeFor("example.com")
	if route != routeProxy || proxyURL != "http://from-env:3128" {
		t.Fatalf("routeFor with policy cleared = %q %q, want proxy http://from-env:3128", route, proxyURL)
	}
}

func TestSetPolicyUpdatesAuditCaptureSettings(t *testing.T) {
	p := NewEgressProxy(EgressProxyConfig{Metrics: NewMetrics()})
	p.ConfigureAudit(NewAuditEmitter(AuditConfig{Enabled: false, RecorderURL: "https://r/v1/records"}, "sbx", nil, NewMetrics()))

	// Turn audit on and raise the body cap via a policy reload.
	p.SetPolicy(v1alpha1.NetworkPolicySpec{TrafficAudit: &v1alpha1.TrafficAuditConfig{
		Enabled:       true,
		RecorderURL:   "https://r2/v1/records",
		MaxBodyBytes:  65536,
		RedactHeaders: []string{"Authorization"},
	}})
	if !p.Audit().Enabled() {
		t.Fatal("audit should be enabled after policy reload")
	}
	if got := p.Audit().MaxBodyBytes(); got != 65536 {
		t.Fatalf("MaxBodyBytes = %d, want 65536", got)
	}
	if got := p.Audit().Config().RecorderURL; got != "https://r2/v1/records" {
		t.Fatalf("RecorderURL = %q, want https://r2/v1/records", got)
	}
	if red := p.Audit().Redact(map[string]string{"Authorization": "secret", "X-Other": "v"}); red["Authorization"] != auditRedactedValue {
		t.Fatalf("Redact did not apply reloaded redactHeaders: %v", red)
	}

	// TrafficAudit removed: audit disabled, other settings kept.
	p.SetPolicy(v1alpha1.NetworkPolicySpec{})
	if p.Audit().Enabled() {
		t.Fatal("audit should be disabled when trafficAudit is removed")
	}
	if got := p.Audit().MaxBodyBytes(); got != 65536 {
		t.Fatalf("MaxBodyBytes should be retained after disable, got %d", got)
	}
}

func TestAuditEmitterUpdateConfigConcurrent(t *testing.T) {
	e := NewAuditEmitter(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records"}, "sbx", nil, NewMetrics())
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				e.UpdateConfig(AuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", MaxBodyBytes: int64(1024 + i), RedactHeaders: []string{"a", "b"}})
				_ = e.MaxBodyBytes()
				_ = e.Enabled()
				_ = e.Redact(map[string]string{"A": "x"})
			}
		}(i)
	}
	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestWatchPolicyFileDetectsContentChange(t *testing.T) {
	dir := t.TempDir()
	// Mirror a Kubernetes Secret volume: <dir>/..data/<file> symlinked
	// from <dir>/<file>; kubelet swaps ..data on update.
	dataDir := filepath.Join(dir, "..data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(p v1alpha1.NetworkPolicySpec) {
		b, _ := json.Marshal(p)
		if err := os.WriteFile(filepath.Join(dataDir, "policy.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "policy.json")
	if err := os.Symlink(filepath.Join("..data", "policy.json"), link); err != nil {
		t.Fatal(err)
	}
	write(v1alpha1.NetworkPolicySpec{DefaultAction: v1alpha1.NetworkDefaultAllow})

	var mu sync.Mutex
	var reloaded []v1alpha1.NetworkPolicySpec
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- WatchPolicyFile(ctx, PolicyWatchConfig{
			Path:     link,
			Interval: 20 * time.Millisecond,
			OnReload: func(p v1alpha1.NetworkPolicySpec) { mu.Lock(); reloaded = append(reloaded, p); mu.Unlock() },
			OnError:  func(err error) { t.Errorf("unexpected OnError: %v", err) },
		})
	}()

	count := func() int { mu.Lock(); defer mu.Unlock(); return len(reloaded) }
	waitFor := func(n int) bool {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if count() >= n {
				return true
			}
			time.Sleep(5 * time.Millisecond)
		}
		return false
	}
	if !waitFor(1) || count() != 1 {
		t.Fatalf("initial load: reloaded %d times, want 1", count())
	}

	// kubelet-style swap: new ..data_tmp dir, rename over ..data (same path, new inode).
	tmp := filepath.Join(dir, "..data_tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v1alpha1.NetworkPolicySpec{DefaultAction: v1alpha1.NetworkDefaultAllow, UpstreamProxy: "http://new:3128"})
	if err := os.WriteFile(filepath.Join(tmp, "policy.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dataDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, dataDir); err != nil {
		t.Fatal(err)
	}

	if !waitFor(2) || count() != 2 {
		t.Fatalf("after swap: reloaded %d times, want 2", count())
	}
	mu.Lock()
	got := reloaded[1]
	mu.Unlock()
	if got.UpstreamProxy != "http://new:3128" {
		t.Fatalf("reloaded policy did not pick up the swap: %+v", got)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("WatchPolicyFile returned %v", err)
	}
}

func TestWatchPolicyFileKeepsPolicyOnTransientError(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "policy.json")
	b, _ := json.Marshal(v1alpha1.NetworkPolicySpec{DefaultAction: v1alpha1.NetworkDefaultAllow})
	if err := os.WriteFile(link, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var reloads, errCount atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = WatchPolicyFile(ctx, PolicyWatchConfig{
			Path:     link,
			Interval: 20 * time.Millisecond,
			OnReload: func(v1alpha1.NetworkPolicySpec) { reloads.Add(1) },
			OnError:  func(error) { errCount.Add(1) },
		})
	}()
	time.Sleep(50 * time.Millisecond)
	// A half-written file: parse error must be reported, not applied.
	if err := os.WriteFile(link, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if reloads.Load() != 1 {
		t.Fatalf("reloads = %d, want 1 (invalid content must not be applied)", reloads.Load())
	}
	if errCount.Load() == 0 {
		t.Fatal("parse error was not reported via OnError")
	}
	// File removed (volume swap window): not an error, policy kept.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if reloads.Load() != 1 {
		t.Fatalf("reloads after removal = %d, want 1", reloads.Load())
	}
}

func TestDescribePolicyChange(t *testing.T) {
	old := v1alpha1.NetworkPolicySpec{
		DefaultAction: v1alpha1.NetworkDefaultAllow,
		TrafficAudit:  &v1alpha1.TrafficAuditConfig{Enabled: true, MaxBodyBytes: 16384, RecorderURL: "https://a"},
	}
	new := v1alpha1.NetworkPolicySpec{
		DefaultAction: v1alpha1.NetworkDefaultAllow,
		UpstreamProxy: "http://p:3128",
		TrafficAudit:  &v1alpha1.TrafficAuditConfig{Enabled: true, MaxBodyBytes: 65536, RecorderURL: "https://a"},
	}
	got := DescribePolicyChange(old, new)
	want := map[string]bool{"upstreamProxy": true, "trafficAudit.maxBodyBytes": true}
	if len(got) != len(want) {
		t.Fatalf("DescribePolicyChange = %v, want %v", got, want)
	}
	for _, f := range got {
		if !want[f] {
			t.Fatalf("unexpected field %q in %v", f, got)
		}
	}
	if d := DescribePolicyChange(old, old); len(d) != 0 {
		t.Fatalf("identical policies reported changes: %v", d)
	}
}
