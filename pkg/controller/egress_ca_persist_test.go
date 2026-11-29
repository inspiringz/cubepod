package controller

import (
	"context"
	"testing"
)

func TestPersistEgressCACreatesOnceAndAdoptsExisting(t *testing.T) {
	ctx := context.Background()
	mem := NewMemoryKubeClient()
	r := NewReconciler(
		WithKubeClient(mem),
		WithNamespace("cubepod-workloads"),
		WithEgressCASecret("cubepod-egress-ca", ""),
	)

	firstCA := r.EgressCA()
	if firstCA == nil {
		t.Fatal("expected reconciler to auto-initialize an egress CA")
	}
	if err := r.PersistEgressCA(ctx); err != nil {
		t.Fatalf("PersistEgressCA: %v", err)
	}
	stored, err := mem.GetSecret(ctx, "cubepod-workloads", "cubepod-egress-ca")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if string(stored.Data["ca.crt"]) != string(firstCA.CACertPEM()) {
		t.Fatal("persisted ca.crt does not match in-memory CA")
	}
	if len(stored.Data["ca.key"]) == 0 {
		t.Fatal("persisted secret is missing ca.key")
	}

	// A fresh reconciler (e.g. a second replica) must adopt the persisted CA
	// instead of overwriting the Secret with its own ephemeral one.
	replica := NewReconciler(
		WithKubeClient(mem),
		WithNamespace("cubepod-workloads"),
		WithEgressCASecret("cubepod-egress-ca", ""),
	)
	if string(replica.EgressCA().CACertPEM()) == string(firstCA.CACertPEM()) {
		t.Fatal("test setup: replica unexpectedly shares the primary CA")
	}
	if err := replica.PersistEgressCA(ctx); err != nil {
		t.Fatalf("replica PersistEgressCA: %v", err)
	}
	if string(replica.EgressCA().CACertPEM()) != string(firstCA.CACertPEM()) {
		t.Fatal("replica did not adopt the persisted CA")
	}
	after, _ := mem.GetSecret(ctx, "cubepod-workloads", "cubepod-egress-ca")
	if string(after.Data["ca.crt"]) != string(firstCA.CACertPEM()) {
		t.Fatal("replica overwrote the persisted CA secret")
	}
}

func TestPersistEgressCADisabledWithoutSecret(t *testing.T) {
	mem := NewMemoryKubeClient()
	r := NewReconciler(WithKubeClient(mem), WithNamespace("cubepod-workloads"))
	if err := r.PersistEgressCA(context.Background()); err != nil {
		t.Fatalf("PersistEgressCA should be a no-op: %v", err)
	}
	secrets, _ := mem.ListSecrets(context.Background(), "cubepod-workloads", "")
	if len(secrets) != 0 {
		t.Fatalf("expected no secrets, got %d", len(secrets))
	}
}

func TestEnsureRecorderServerCertIssuesAndReuses(t *testing.T) {
	ctx := context.Background()
	mem := NewMemoryKubeClient()
	r := NewReconciler(
		WithKubeClient(mem),
		WithNamespace("cubepod-system"),
		WithEgressCASecret("cubepod-egress-ca", ""),
	)
	if err := r.PersistEgressCA(ctx); err != nil {
		t.Fatalf("PersistEgressCA: %v", err)
	}
	hosts := []string{"traffic-recorder.cubepod-system.svc", "traffic-recorder.cubepod-system.svc.cluster.local"}
	if err := r.EnsureRecorderServerCert(ctx, hosts); err != nil {
		t.Fatalf("EnsureRecorderServerCert: %v", err)
	}
	name := RecorderServerCertSecret("cubepod-egress-ca")
	if name != "cubepod-egress-ca-recorder" {
		t.Fatalf("unexpected recorder secret name %q", name)
	}
	sec, err := mem.GetSecret(ctx, "cubepod-system", name)
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if len(sec.Data["tls.crt"]) == 0 || len(sec.Data["tls.key"]) == 0 || len(sec.Data["ca.crt"]) == 0 {
		t.Fatal("recorder secret is missing tls.crt/tls.key/ca.crt")
	}
	// Second call must reuse the still-valid certificate, not rotate it.
	if err := r.EnsureRecorderServerCert(ctx, hosts); err != nil {
		t.Fatalf("second EnsureRecorderServerCert: %v", err)
	}
	again, _ := mem.GetSecret(ctx, "cubepod-system", name)
	if string(again.Data["tls.crt"]) != string(sec.Data["tls.crt"]) {
		t.Fatal("recorder server certificate was rotated although still valid")
	}
	// Requesting an uncovered host forces re-issuance.
	if err := r.EnsureRecorderServerCert(ctx, append(hosts, "recorder.example.internal")); err != nil {
		t.Fatalf("EnsureRecorderServerCert with new host: %v", err)
	}
	rotated, _ := mem.GetSecret(ctx, "cubepod-system", name)
	if string(rotated.Data["tls.crt"]) == string(sec.Data["tls.crt"]) {
		t.Fatal("recorder server certificate was not re-issued for the new host")
	}
}
