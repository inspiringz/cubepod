package controller

import (
	"context"
	"testing"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

func TestDefaultVolumeSizesApplyToSeedAndTemplateDefaults(t *testing.T) {
	r := NewReconciler(
		WithDefaultVolumeSizes("3Gi", "5Gi"),
		WithDefaultStorageClass("cubepod-lvm-block"),
	)
	if r.defaultRootfsSize != "3Gi" || r.defaultWorkspaceSize != "5Gi" {
		t.Fatalf("WithDefaultVolumeSizes not applied: %q %q", r.defaultRootfsSize, r.defaultWorkspaceSize)
	}

	// Seeded templates must pick up the cluster-level sizes.
	if err := r.EnsureSeededTemplates(context.Background()); err != nil {
		t.Fatalf("EnsureSeededTemplates: %v", err)
	}
	tpl, ok := r.GetTemplate("ubuntu-24-04")
	if !ok {
		t.Fatal("seeded template ubuntu-24-04 not registered")
	}
	if tpl.Storage.RootfsSize != "3Gi" || tpl.Storage.WorkspaceSize != "5Gi" {
		t.Fatalf("seeded template sizes = %q/%q, want 3Gi/5Gi", tpl.Storage.RootfsSize, tpl.Storage.WorkspaceSize)
	}
	if tpl.Storage.StorageClassName != "cubepod-lvm-block" {
		t.Fatalf("seeded template storageClass = %q", tpl.Storage.StorageClassName)
	}

	// Fallback default template (used when no template matches) too.
	fallback := r.defaultTemplate("does-not-exist")
	if fallback.Storage.RootfsSize != "3Gi" || fallback.Storage.WorkspaceSize != "5Gi" {
		t.Fatalf("default template sizes = %q/%q", fallback.Storage.RootfsSize, fallback.Storage.WorkspaceSize)
	}
}

func TestSeededTemplatesDefaultToAllowWhenEgressEnabled(t *testing.T) {
	r := NewReconciler(
		WithDefaultEgressEnabled(true),
		WithDefaultEgressImage("ghcr.io/example/cubepod-egress:test"),
	)
	if err := r.EnsureSeededTemplates(context.Background()); err != nil {
		t.Fatalf("EnsureSeededTemplates: %v", err)
	}
	tpl, ok := r.GetTemplate("ubuntu-24-04")
	if !ok {
		t.Fatal("seeded template ubuntu-24-04 not registered")
	}
	if tpl.NetworkPolicy == nil || tpl.NetworkPolicy.DefaultAction != v1alpha1.NetworkDefaultAllow {
		t.Fatalf("seeded template networkPolicy = %+v, want defaultAction Allow", tpl.NetworkPolicy)
	}

	fallback := r.defaultTemplate("does-not-exist")
	if fallback.NetworkPolicy == nil || fallback.NetworkPolicy.DefaultAction != v1alpha1.NetworkDefaultAllow {
		t.Fatalf("default template networkPolicy = %+v, want defaultAction Allow", fallback.NetworkPolicy)
	}
}

func TestSeededTemplatesKeepEgressOffWhenDisabled(t *testing.T) {
	r := NewReconciler(WithDefaultEgressEnabled(false))
	if err := r.EnsureSeededTemplates(context.Background()); err != nil {
		t.Fatalf("EnsureSeededTemplates: %v", err)
	}
	tpl, ok := r.GetTemplate("ubuntu-24-04")
	if !ok {
		t.Fatal("seeded template ubuntu-24-04 not registered")
	}
	if tpl.NetworkPolicy != nil {
		t.Fatalf("seeded template networkPolicy = %+v, want nil when egress is disabled", tpl.NetworkPolicy)
	}
}

func TestDefaultVolumeSizesDoNotOverrideExplicitTemplateSizes(t *testing.T) {
	r := NewReconciler(WithDefaultVolumeSizes("3Gi", "5Gi"))
	tpl := &v1alpha1.PodTemplateSpec{
		Storage: v1alpha1.StorageSpec{RootfsSize: "40Gi", WorkspaceSize: "60Gi"},
	}
	r.applyTemplateDefaults(tpl)
	if tpl.Storage.RootfsSize != "40Gi" || tpl.Storage.WorkspaceSize != "60Gi" {
		t.Fatalf("explicit template sizes were overridden: %q/%q", tpl.Storage.RootfsSize, tpl.Storage.WorkspaceSize)
	}

	empty := &v1alpha1.PodTemplateSpec{}
	r.applyTemplateDefaults(empty)
	if empty.Storage.RootfsSize != "3Gi" || empty.Storage.WorkspaceSize != "5Gi" {
		t.Fatalf("empty storage block not filled from defaults: %q/%q", empty.Storage.RootfsSize, empty.Storage.WorkspaceSize)
	}
}

func TestDefaultVolumeSizesKeepBuiltInWhenUnset(t *testing.T) {
	r := NewReconciler()
	if r.defaultRootfsSize != "3Gi" || r.defaultWorkspaceSize != "5Gi" {
		t.Fatalf("built-in defaults changed: %q/%q", r.defaultRootfsSize, r.defaultWorkspaceSize)
	}
	// Blank values must not clobber the defaults.
	r2 := NewReconciler(WithDefaultVolumeSizes("", "  "))
	if r2.defaultRootfsSize != "3Gi" || r2.defaultWorkspaceSize != "5Gi" {
		t.Fatalf("blank sizes clobbered defaults: %q/%q", r2.defaultRootfsSize, r2.defaultWorkspaceSize)
	}
	// Explicit larger sizes must still be honoured (production clusters).
	r3 := NewReconciler(WithDefaultVolumeSizes("10Gi", "20Gi"))
	if r3.defaultRootfsSize != "10Gi" || r3.defaultWorkspaceSize != "20Gi" {
		t.Fatalf("explicit sizes not applied: %q/%q", r3.defaultRootfsSize, r3.defaultWorkspaceSize)
	}
}

func TestSeededTemplatesUseDefaultSandboxImage(t *testing.T) {
	r := NewReconciler(
		WithDefaultSandboxImage("docker.io/cubepod-local/sandbox:dev"),
		WithE2BTemplateAPI(true),
	)
	if err := r.EnsureSeededTemplates(context.Background()); err != nil {
		t.Fatalf("EnsureSeededTemplates: %v", err)
	}
	// Every seeded template and alias resolves to the configured image so an
	// operator swaps the sandbox image with a single Helm value.
	for _, id := range []string{"cubeplex-ubuntu24-desktop", "ubuntu-24-04", "debian-12", "base", "ubuntu:24.04"} {
		res, err := r.ResolveTemplate(id)
		if err != nil {
			t.Fatalf("ResolveTemplate(%q): %v", id, err)
		}
		if res.Image != "docker.io/cubepod-local/sandbox:dev" {
			t.Fatalf("ResolveTemplate(%q).Image = %q, want default sandbox image", id, res.Image)
		}
	}
	tpl, _ := r.GetPodTemplate("ubuntu-24-04")
	if tpl.Status.ReadyImage != "docker.io/cubepod-local/sandbox:dev" {
		t.Fatalf("seeded status.readyImage = %q", tpl.Status.ReadyImage)
	}
}
