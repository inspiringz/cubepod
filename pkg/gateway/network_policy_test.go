package gateway

import (
	"testing"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

func TestValidateNetworkPolicyAuditAcceptsValid(t *testing.T) {
	policy := &v1alpha1.NetworkPolicySpec{
		UpstreamProxy:    "http://corp:3128",
		ProxyBypassHosts: []string{"*.svc.cluster.local"},
		SNIHostMismatch:  v1alpha1.SNIHostMismatchAudit,
		HeaderOps: []v1alpha1.HeaderOp{
			{Name: "ua", Action: v1alpha1.HeaderOpReplace, Header: "User-Agent", MatchRegex: "^Mozilla/.*$", Value: "CubePod/1.0"},
		},
		TrafficAudit: &v1alpha1.TrafficAuditConfig{
			Enabled:        true,
			RecorderURL:    "https://recorder.corp.svc/v1/records",
			MaxBodyBytes:   4096,
			InterceptPorts: []int32{80, 443, 8443},
			NonHTTPPolicy:  "block",
			RedactHeaders:  []string{"Authorization"},
		},
	}
	if err := validateNetworkPolicyAudit(policy); err != nil {
		t.Fatalf("expected valid, got %v", err)
	}
}

func TestValidateNetworkPolicyAuditRejectsInvalid(t *testing.T) {
	cases := []struct {
		name   string
		policy *v1alpha1.NetworkPolicySpec
	}{
		{
			name:   "nil policy",
			policy: nil,
		},
		{
			name: "recorder URL not https",
			policy: &v1alpha1.NetworkPolicySpec{
				TrafficAudit: &v1alpha1.TrafficAuditConfig{Enabled: true, RecorderURL: "http://recorder/v1/records"},
			},
		},
		{
			name: "max body bytes too large",
			policy: &v1alpha1.NetworkPolicySpec{
				TrafficAudit: &v1alpha1.TrafficAuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", MaxBodyBytes: v1alpha1.MaxAuditMaxBodyBytes + 1},
			},
		},
		{
			name: "bad nonHttpPolicy",
			policy: &v1alpha1.NetworkPolicySpec{
				TrafficAudit: &v1alpha1.TrafficAuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", NonHTTPPolicy: "drop"},
			},
		},
		{
			name: "invalid intercept port",
			policy: &v1alpha1.NetworkPolicySpec{
				TrafficAudit: &v1alpha1.TrafficAuditConfig{Enabled: true, RecorderURL: "https://r/v1/records", InterceptPorts: []int32{70000}},
			},
		},
		{
			name: "bad sniHostMismatch",
			policy: &v1alpha1.NetworkPolicySpec{
				SNIHostMismatch: "ignore",
			},
		},
		{
			name: "invalid header op action",
			policy: &v1alpha1.NetworkPolicySpec{
				HeaderOps: []v1alpha1.HeaderOp{{Action: "modify", Header: "X"}},
			},
		},
		{
			name: "header op targets pseudo header",
			policy: &v1alpha1.NetworkPolicySpec{
				HeaderOps: []v1alpha1.HeaderOp{{Action: v1alpha1.HeaderOpSet, Header: ":authority", Value: "x"}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateNetworkPolicyAudit(tc.policy)
			if tc.policy == nil {
				if err != nil {
					t.Fatalf("nil policy must be accepted, got %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestValidateNetworkPolicyAuditDisabledSkipsTrafficChecks(t *testing.T) {
	policy := &v1alpha1.NetworkPolicySpec{
		TrafficAudit: &v1alpha1.TrafficAuditConfig{
			Enabled:       false,
			RecorderURL:   "not-a-url",
			NonHTTPPolicy: "garbage",
		},
	}
	if err := validateNetworkPolicyAudit(policy); err != nil {
		t.Fatalf("disabled audit must not be validated, got %v", err)
	}
}

func TestEgressProxyAuditGateDefaultEnabled(t *testing.T) {
	if !DefaultFeatureGates()[FeatureGateEgressProxyAudit] {
		t.Error("EgressProxyAudit must default to enabled")
	}
}

func TestEgressProxyAuditGateRegistered(t *testing.T) {
	// The gate name must match what the Helm chart and controller emit, otherwise
	// --feature-gate=EgressProxyAudit=false silently does nothing.
	if FeatureGateEgressProxyAudit != "EgressProxyAudit" {
		t.Errorf("gate name = %q, want EgressProxyAudit", FeatureGateEgressProxyAudit)
	}
}
