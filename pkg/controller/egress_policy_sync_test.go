package controller

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
	"github.com/cubeplexai/cubepod/pkg/egress"
)

func mustCA(t *testing.T) *egress.CA {
	t.Helper()
	ca, err := egress.NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	return ca
}

func (m *MemoryKubeClient) secretWrites(ns, name string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.SecretWrites[podKey(ns, name)]
}

// A running sandbox's policy change must reach its egress-mtls Secret
// (policy.json) without recreating the Pod, and an unchanged policy must not
// touch the Secret on every reconcile tick.
func TestRunningPodPolicyChangeSyncsSecret(t *testing.T) {
	ctx := context.Background()
	mem := NewMemoryKubeClient()
	r := NewReconciler(
		WithKubeClient(mem),
		WithNamespace("wl"),
		WithDefaultEgressEnabled(true),
		WithDefaultEgressImage("egress:test"),
		WithEgressCA(mustCA(t)),
	)
	r.RegisterTemplate("tpl", v1alpha1.PodTemplateSpec{
		Image:            "sandbox:test",
		PoddImage:        "podd:test",
		Names:            []string{"tpl"},
		CPUCount:         1,
		MemoryMB:         256,
		DiskSizeMB:       1024,
		RuntimeClassName: "runc",
		Egress: v1alpha1.EgressConfig{
			Enabled:     true,
			Image:       "egress:test",
			ExchangeURL: "https://gw/internal/v1/egress/exchange",
		},
	})

	spec := v1alpha1.PodBoxSpec{
		TemplateRef:      "tpl",
		DesiredState:     v1alpha1.DesiredStateRunning,
		RootfsGeneration: 1,
		NetworkPolicy: &v1alpha1.NetworkPolicySpec{
			DefaultAction: v1alpha1.NetworkDefaultAllow,
			TrafficAudit:  &v1alpha1.TrafficAuditConfig{Enabled: true, RecorderURL: "https://rec/v1/records", MaxBodyBytes: 16384},
		},
	}
	st, err := r.Reconcile(ctx, "box", spec)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if st.Phase != v1alpha1.PodBoxPhaseRunning || st.PodName == "" {
		t.Fatalf("expected a running pod, got %+v", st)
	}
	secretName := "box-egress-mtls"
	sec, err := mem.GetSecret(ctx, "wl", secretName)
	if err != nil || sec == nil {
		t.Fatalf("egress secret missing after create: %v", err)
	}
	assertPolicyJSON := func(t *testing.T, wantMax int64) {
		t.Helper()
		sec, err := mem.GetSecret(ctx, "wl", secretName)
		if err != nil {
			t.Fatalf("GetSecret: %v", err)
		}
		var got v1alpha1.NetworkPolicySpec
		if err := json.Unmarshal(sec.Data["policy.json"], &got); err != nil {
			t.Fatalf("policy.json: %v", err)
		}
		if got.TrafficAudit == nil || got.TrafficAudit.MaxBodyBytes != wantMax {
			t.Fatalf("policy.json maxBodyBytes = %+v, want %d", got.TrafficAudit, wantMax)
		}
	}
	assertPolicyJSON(t, 16384)
	podBefore := st.PodName

	// Unchanged policy on the next reconcile: Secret must not be rewritten.
	updatesBefore := mem.secretWrites("wl", secretName)
	if _, err := r.Reconcile(ctx, "box", spec); err != nil {
		t.Fatalf("Reconcile (unchanged): %v", err)
	}
	if got := mem.secretWrites("wl", secretName); got != updatesBefore {
		t.Fatalf("unchanged policy rewrote the Secret (%d -> %d)", updatesBefore, got)
	}

	// Policy change while the pod is running: Secret updated, pod kept.
	spec.NetworkPolicy.TrafficAudit.MaxBodyBytes = 65536
	spec.NetworkPolicy.UpstreamProxy = "http://proxy:3128"
	st, err = r.Reconcile(ctx, "box", spec)
	if err != nil {
		t.Fatalf("Reconcile (changed): %v", err)
	}
	if st.PodName != podBefore {
		t.Fatalf("pod was recreated on policy change: %q -> %q", podBefore, st.PodName)
	}
	assertPolicyJSON(t, 65536)
	if got := mem.secretWrites("wl", secretName); got == updatesBefore {
		t.Fatal("policy change did not update the Secret")
	}
	sec, _ = mem.GetSecret(ctx, "wl", secretName)
	var got v1alpha1.NetworkPolicySpec
	_ = json.Unmarshal(sec.Data["policy.json"], &got)
	if got.UpstreamProxy != "http://proxy:3128" {
		t.Fatalf("policy.json upstreamProxy = %q", got.UpstreamProxy)
	}

	// Reconcile again with the same (now applied) policy: no further writes.
	afterChange := mem.secretWrites("wl", secretName)
	if _, err := r.Reconcile(ctx, "box", spec); err != nil {
		t.Fatalf("Reconcile (settled): %v", err)
	}
	if got := mem.secretWrites("wl", secretName); got != afterChange {
		t.Fatalf("settled policy rewrote the Secret again (%d -> %d)", afterChange, got)
	}
}
