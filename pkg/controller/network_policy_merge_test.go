package controller

import (
	"reflect"
	"testing"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

func headerOp(action, header, value string) v1alpha1.HeaderOp {
	return v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpAction(action), Header: header, Value: value}
}

func TestMergeTemplateNetworkPolicyNilCases(t *testing.T) {
	if got := MergeTemplateNetworkPolicy(nil, nil); got != nil {
		t.Fatalf("both nil should yield nil, got %+v", got)
	}
	req := &v1alpha1.NetworkPolicySpec{UpstreamProxy: "http://p:3128"}
	got := MergeTemplateNetworkPolicy(nil, req)
	if got == req || got.UpstreamProxy != req.UpstreamProxy {
		t.Fatalf("nil template should clone request, got %+v", got)
	}
	tpl := &v1alpha1.NetworkPolicySpec{
		UpstreamProxy:     "http://t:3128",
		SecretBindings:    []v1alpha1.SecretBinding{{EnvName: "K", Placeholder: "cpodref_x"}},
		SecretRefBindings: []v1alpha1.SecretRefBinding{{Placeholder: "cpodref_y", TenantHash: "h", SecretID: "s"}},
	}
	got = MergeTemplateNetworkPolicy(tpl, nil)
	if got.UpstreamProxy != "http://t:3128" {
		t.Fatalf("nil request should inherit template proxy, got %q", got.UpstreamProxy)
	}
	if len(got.SecretBindings) != 0 || len(got.SecretRefBindings) != 0 {
		t.Fatal("secret bindings must never be inherited from the template")
	}
}

func TestMergeTemplateNetworkPolicyScalarsAndLists(t *testing.T) {
	tpl := &v1alpha1.NetworkPolicySpec{
		DefaultAction:    v1alpha1.NetworkDefaultDeny,
		UpstreamProxy:    "http://t:3128",
		ProxyBypassHosts: []string{"*.internal"},
		AllowHosts:       []string{"a.example"},
		DenyHosts:        []string{"b.example"},
		SNIHostMismatch:  v1alpha1.SNIHostMismatchReject,
	}
	req := &v1alpha1.NetworkPolicySpec{
		DefaultAction:    v1alpha1.NetworkDefaultAllow,
		UpstreamProxy:    "http://r:3128",
		ProxyBypassHosts: []string{"*.internal", "api.example"},
	}
	got := MergeTemplateNetworkPolicy(tpl, req)
	if got.DefaultAction != v1alpha1.NetworkDefaultAllow {
		t.Fatalf("request defaultAction should win, got %q", got.DefaultAction)
	}
	if got.UpstreamProxy != "http://r:3128" {
		t.Fatalf("request upstreamProxy should win, got %q", got.UpstreamProxy)
	}
	if got.SNIHostMismatch != v1alpha1.SNIHostMismatchReject {
		t.Fatalf("template sniHostMismatch should be inherited, got %q", got.SNIHostMismatch)
	}
	if !reflect.DeepEqual(got.AllowHosts, []string{"a.example"}) {
		t.Fatalf("allowHosts should be inherited, got %v", got.AllowHosts)
	}
	if !reflect.DeepEqual(got.ProxyBypassHosts, []string{"*.internal", "api.example"}) {
		t.Fatalf("request proxyBypassHosts should replace, got %v", got.ProxyBypassHosts)
	}
	// Inputs must be untouched.
	if len(tpl.ProxyBypassHosts) != 1 || tpl.DefaultAction != v1alpha1.NetworkDefaultDeny {
		t.Fatalf("template input mutated: %+v", tpl)
	}
	if len(req.AllowHosts) != 0 {
		t.Fatalf("request input mutated: %+v", req)
	}
}

func TestMergeTemplateNetworkPolicyAppendsHeaderOps(t *testing.T) {
	tpl := &v1alpha1.NetworkPolicySpec{
		HeaderOps:        []v1alpha1.HeaderOp{headerOp("replace", "User-Agent", "CubePod/1.0")},
		HeaderTransforms: []v1alpha1.HeaderTransformRule{{Host: "x.example", Headers: map[string]string{"X-A": "1"}}},
	}
	req := &v1alpha1.NetworkPolicySpec{
		HeaderOps:        []v1alpha1.HeaderOp{headerOp("add", "X-Tenant", "42")},
		HeaderTransforms: []v1alpha1.HeaderTransformRule{{Host: "y.example", Headers: map[string]string{"X-B": "2"}}},
	}
	got := MergeTemplateNetworkPolicy(tpl, req)
	if len(got.HeaderOps) != 2 || got.HeaderOps[0].Header != "User-Agent" || got.HeaderOps[1].Header != "X-Tenant" {
		t.Fatalf("headerOps should be template then request, got %+v", got.HeaderOps)
	}
	if len(got.HeaderTransforms) != 2 || got.HeaderTransforms[0].Host != "x.example" || got.HeaderTransforms[1].Host != "y.example" {
		t.Fatalf("headerTransforms should be appended, got %+v", got.HeaderTransforms)
	}
	// Deep copy: mutating the result must not leak into inputs.
	got.HeaderTransforms[0].Headers["X-A"] = "mutated"
	if tpl.HeaderTransforms[0].Headers["X-A"] != "1" {
		t.Fatal("headerTransforms map was shared with template")
	}
}

func TestMergeTemplateNetworkPolicyTrafficAudit(t *testing.T) {
	no := false
	tpl := &v1alpha1.NetworkPolicySpec{TrafficAudit: &v1alpha1.TrafficAuditConfig{
		Enabled:        true,
		RecorderURL:    "https://rec.default/v1/records",
		RecordBodies:   &no,
		MaxBodyBytes:   1024,
		InterceptPorts: []int32{80, 443},
		NonHTTPPolicy:  "passthrough",
		RedactHeaders:  []string{"Authorization"},
	}}
	req := &v1alpha1.NetworkPolicySpec{TrafficAudit: &v1alpha1.TrafficAuditConfig{
		RecorderURL:    "https://rec.override/v1/records",
		InterceptPorts: []int32{80, 443, 8080},
	}}
	got := MergeTemplateNetworkPolicy(tpl, req)
	ta := got.TrafficAudit
	if ta == nil {
		t.Fatal("trafficAudit should be present")
	}
	if !ta.Enabled {
		t.Fatal("enabled should be inherited as true")
	}
	if ta.RecorderURL != "https://rec.override/v1/records" {
		t.Fatalf("request recorderUrl should win, got %q", ta.RecorderURL)
	}
	if ta.RecordBodies == nil || *ta.RecordBodies {
		t.Fatal("recordBodies=false should be inherited from template")
	}
	if ta.MaxBodyBytes != 1024 {
		t.Fatalf("maxBodyBytes should be inherited, got %d", ta.MaxBodyBytes)
	}
	if !reflect.DeepEqual(ta.InterceptPorts, []int32{80, 443, 8080}) {
		t.Fatalf("interceptPorts should be replaced by request, got %v", ta.InterceptPorts)
	}
	if ta.NonHTTPPolicy != "passthrough" || !reflect.DeepEqual(ta.RedactHeaders, []string{"Authorization"}) {
		t.Fatalf("nonHttpPolicy/redactHeaders should be inherited, got %+v", ta)
	}
	// Template-only audit (request has no trafficAudit) is inherited wholesale.
	got = MergeTemplateNetworkPolicy(tpl, &v1alpha1.NetworkPolicySpec{})
	if got.TrafficAudit == nil || !got.TrafficAudit.Enabled || got.TrafficAudit.RecorderURL != "https://rec.default/v1/records" {
		t.Fatalf("template trafficAudit should be inherited, got %+v", got.TrafficAudit)
	}
}

func TestMergeTemplateNetworkPolicyBindingsComeFromRequest(t *testing.T) {
	tpl := &v1alpha1.NetworkPolicySpec{
		SecretBindings:    []v1alpha1.SecretBinding{{EnvName: "TPL", Placeholder: "cpodref_tpl"}},
		SecretRefBindings: []v1alpha1.SecretRefBinding{{Placeholder: "cpodref_tpl"}},
	}
	req := &v1alpha1.NetworkPolicySpec{
		SecretBindings: []v1alpha1.SecretBinding{
			{EnvName: "REQ", Placeholder: "cpodref_req", AllowedHosts: []string{"h"}, AllowedHeaders: []string{"X"}},
		},
	}
	got := MergeTemplateNetworkPolicy(tpl, req)
	if len(got.SecretBindings) != 1 || got.SecretBindings[0].EnvName != "REQ" {
		t.Fatalf("secretBindings should come from request only, got %+v", got.SecretBindings)
	}
	if len(got.SecretRefBindings) != 0 {
		t.Fatalf("secretRefBindings should be dropped, got %+v", got.SecretRefBindings)
	}
}
