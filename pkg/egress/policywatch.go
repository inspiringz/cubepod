package egress

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

// PolicyWatchConfig controls the policy file watcher.
type PolicyWatchConfig struct {
	// Path is the policy JSON file. In Kubernetes it lives on a Secret
	// volume, where kubelet publishes updates by swapping the ..data
	// symlink: the file path stays the same but its inode changes, so
	// the watcher compares content hashes rather than mtime or identity.
	Path string
	// Interval is the poll interval. Secret volume propagation itself
	// takes up to a minute, so a short interval buys little; 15s keeps
	// the reload well under the kubelet sync time.
	Interval time.Duration
	// OnReload is invoked with the newly loaded policy when the file
	// content changed and parsed. It is called on the watcher goroutine.
	OnReload func(v1alpha1.NetworkPolicySpec)
	// OnError is invoked when the file changed but cannot be read or
	// parsed; the previous policy stays in effect.
	OnError func(error)
}

// LoadPolicyFile reads and parses a NetworkPolicySpec JSON file.
func LoadPolicyFile(path string) (v1alpha1.NetworkPolicySpec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return v1alpha1.NetworkPolicySpec{}, err
	}
	var policy v1alpha1.NetworkPolicySpec
	if err := json.Unmarshal(data, &policy); err != nil {
		return v1alpha1.NetworkPolicySpec{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return policy, nil
}

// WatchPolicyFile polls the policy file until ctx is done and invokes
// OnReload whenever its content changes. The first invocation reports the
// initial content so the caller can apply it before serving.
func WatchPolicyFile(ctx context.Context, cfg PolicyWatchConfig) error {
	if cfg.Path == "" {
		return errors.New("policy watch: path is empty")
	}
	interval := cfg.Interval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	last := ""
	// Load once up front so a missing file at startup is reported
	// immediately instead of on the first tick.
	policy, sum, err := readPolicyHashed(cfg.Path)
	if err != nil {
		return err
	}
	last = sum
	if cfg.OnReload != nil {
		cfg.OnReload(policy)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			policy, sum, err := readPolicyHashed(cfg.Path)
			if err != nil {
				// A Secret volume swap can make the file briefly
				// absent; keep the current policy and retry.
				if !errors.Is(err, fs.ErrNotExist) && cfg.OnError != nil {
					cfg.OnError(err)
				}
				continue
			}
			if sum == last {
				continue
			}
			last = sum
			if cfg.OnReload != nil {
				cfg.OnReload(policy)
			}
		}
	}
}

func readPolicyHashed(path string) (v1alpha1.NetworkPolicySpec, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return v1alpha1.NetworkPolicySpec{}, "", err
	}
	var policy v1alpha1.NetworkPolicySpec
	if err := json.Unmarshal(data, &policy); err != nil {
		return v1alpha1.NetworkPolicySpec{}, "", fmt.Errorf("parse %s: %w", path, err)
	}
	return policy, fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// DescribePolicyChange returns a short human-readable summary of which
// top-level policy fields differ between old and new, for reload logs.
func DescribePolicyChange(old, new v1alpha1.NetworkPolicySpec) []string {
	var changed []string
	if old.DefaultAction != new.DefaultAction {
		changed = append(changed, "defaultAction")
	}
	if old.UpstreamProxy != new.UpstreamProxy {
		changed = append(changed, "upstreamProxy")
	}
	if old.SNIHostMismatch != new.SNIHostMismatch {
		changed = append(changed, "sniHostMismatch")
	}
	if !sameStrings(old.AllowHosts, new.AllowHosts) {
		changed = append(changed, "allowHosts")
	}
	if !sameStrings(old.DenyHosts, new.DenyHosts) {
		changed = append(changed, "denyHosts")
	}
	if !sameStrings(old.ProxyBypassHosts, new.ProxyBypassHosts) {
		changed = append(changed, "proxyBypassHosts")
	}
	if len(old.Egress) != len(new.Egress) {
		changed = append(changed, "egress")
	}
	if len(old.HeaderOps) != len(new.HeaderOps) {
		changed = append(changed, "headerOps")
	}
	if len(old.HeaderTransforms) != len(new.HeaderTransforms) {
		changed = append(changed, "headerTransforms")
	}
	if len(old.SecretBindings) != len(new.SecretBindings) || len(old.SecretRefBindings) != len(new.SecretRefBindings) {
		changed = append(changed, "secretBindings")
	}
	ot, nt := old.TrafficAudit, new.TrafficAudit
	switch {
	case ot == nil && nt != nil:
		changed = append(changed, "trafficAudit.enabled")
	case ot != nil && nt == nil:
		changed = append(changed, "trafficAudit.enabled")
	case ot != nil && nt != nil:
		if ot.Enabled != nt.Enabled {
			changed = append(changed, "trafficAudit.enabled")
		}
		if ot.RecorderURL != nt.RecorderURL {
			changed = append(changed, "trafficAudit.recorderUrl")
		}
		if ot.MaxBodyBytes != nt.MaxBodyBytes {
			changed = append(changed, "trafficAudit.maxBodyBytes")
		}
		if !equalInt32(ot.InterceptPorts, nt.InterceptPorts) {
			changed = append(changed, "trafficAudit.interceptPorts")
		}
		if !sameStrings(ot.RedactHeaders, nt.RedactHeaders) {
			changed = append(changed, "trafficAudit.redactHeaders")
		}
	}
	return changed
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalInt32(a, b []int32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
