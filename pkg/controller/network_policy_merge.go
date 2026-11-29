package controller

import (
	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

// MergeTemplateNetworkPolicy overlays a per-sandbox request policy on top of the
// template-level default. It returns a fresh value and never mutates either input.
//
// Merge rules:
//   - Scalar fields (defaultAction, upstreamProxy, sniHostMismatch): the request
//     value wins when non-empty; otherwise the template value is kept.
//   - List fields (allowHosts, denyHosts, egress, proxyBypassHosts): when the
//     request carries any entry the list is replaced, otherwise inherited.
//   - headerOps and headerTransforms: request entries are appended to the
//     template's so an operator-level default (e.g. UA rewrite) cannot be
//     removed by a single sandbox.
//   - trafficAudit: when both are set, the request's scalar fields win when
//     non-zero/non-empty and interceptPorts/redactHeaders are replaced when the
//     request carries any; otherwise the template's are inherited.
//   - secretBindings / secretRefBindings: never inherited from the template.
//     They are per-API-key and resolved by the gateway.
//
// A nil request returns the template policy (cloned); a nil template returns the
// request policy (cloned); both nil returns nil.
func MergeTemplateNetworkPolicy(tpl, req *v1alpha1.NetworkPolicySpec) *v1alpha1.NetworkPolicySpec {
	if tpl == nil {
		return cloneNetworkPolicySpec(req)
	}
	if req == nil {
		out := cloneNetworkPolicySpec(tpl)
		if out != nil {
			out.SecretBindings = nil
			out.SecretRefBindings = nil
		}
		return out
	}

	out := cloneNetworkPolicySpec(tpl)
	out.SecretBindings = nil
	out.SecretRefBindings = nil

	if req.DefaultAction != "" {
		out.DefaultAction = req.DefaultAction
	}
	if req.UpstreamProxy != "" {
		out.UpstreamProxy = req.UpstreamProxy
	}
	if req.SNIHostMismatch != "" {
		out.SNIHostMismatch = req.SNIHostMismatch
	}
	if len(req.AllowHosts) > 0 {
		out.AllowHosts = append([]string(nil), req.AllowHosts...)
	}
	if len(req.DenyHosts) > 0 {
		out.DenyHosts = append([]string(nil), req.DenyHosts...)
	}
	if len(req.Egress) > 0 {
		out.Egress = append([]v1alpha1.NetworkEgressRule(nil), req.Egress...)
	}
	if len(req.ProxyBypassHosts) > 0 {
		out.ProxyBypassHosts = append([]string(nil), req.ProxyBypassHosts...)
	}
	if len(req.HeaderOps) > 0 {
		out.HeaderOps = append(out.HeaderOps, cloneHeaderOps(req.HeaderOps)...)
	}
	if len(req.HeaderTransforms) > 0 {
		out.HeaderTransforms = append(out.HeaderTransforms, cloneHeaderTransforms(req.HeaderTransforms)...)
	}
	if req.TrafficAudit != nil {
		out.TrafficAudit = mergeTrafficAudit(out.TrafficAudit, req.TrafficAudit)
	}
	// Per-API-key bindings come exclusively from the request.
	out.SecretBindings = cloneSecretBindings(req.SecretBindings)
	out.SecretRefBindings = cloneSecretRefBindings(req.SecretRefBindings)
	return out
}

func mergeTrafficAudit(tpl, req *v1alpha1.TrafficAuditConfig) *v1alpha1.TrafficAuditConfig {
	if tpl == nil {
		c := *req
		return cloneTrafficAudit(&c)
	}
	out := cloneTrafficAudit(tpl)
	if req.Enabled {
		out.Enabled = true
	}
	if req.RecorderURL != "" {
		out.RecorderURL = req.RecorderURL
	}
	if req.RecordBodies != nil {
		out.RecordBodies = req.RecordBodies
	}
	if req.MaxBodyBytes != 0 {
		out.MaxBodyBytes = req.MaxBodyBytes
	}
	if len(req.InterceptPorts) > 0 {
		out.InterceptPorts = append([]int32(nil), req.InterceptPorts...)
	}
	if req.NonHTTPPolicy != "" {
		out.NonHTTPPolicy = req.NonHTTPPolicy
	}
	if len(req.RedactHeaders) > 0 {
		out.RedactHeaders = append([]string(nil), req.RedactHeaders...)
	}
	return out
}

func cloneNetworkPolicySpec(p *v1alpha1.NetworkPolicySpec) *v1alpha1.NetworkPolicySpec {
	if p == nil {
		return nil
	}
	cp := *p
	if len(p.AllowHosts) > 0 {
		cp.AllowHosts = append([]string(nil), p.AllowHosts...)
	}
	if len(p.DenyHosts) > 0 {
		cp.DenyHosts = append([]string(nil), p.DenyHosts...)
	}
	if len(p.Egress) > 0 {
		cp.Egress = append([]v1alpha1.NetworkEgressRule(nil), p.Egress...)
	}
	if len(p.ProxyBypassHosts) > 0 {
		cp.ProxyBypassHosts = append([]string(nil), p.ProxyBypassHosts...)
	}
	cp.HeaderOps = cloneHeaderOps(p.HeaderOps)
	cp.HeaderTransforms = cloneHeaderTransforms(p.HeaderTransforms)
	if p.TrafficAudit != nil {
		cp.TrafficAudit = cloneTrafficAudit(p.TrafficAudit)
	}
	cp.SecretBindings = cloneSecretBindings(p.SecretBindings)
	cp.SecretRefBindings = cloneSecretRefBindings(p.SecretRefBindings)
	return &cp
}

func cloneHeaderOps(ops []v1alpha1.HeaderOp) []v1alpha1.HeaderOp {
	if len(ops) == 0 {
		return nil
	}
	out := make([]v1alpha1.HeaderOp, len(ops))
	for i, op := range ops {
		if len(op.MatchHosts) > 0 {
			op.MatchHosts = append([]string(nil), op.MatchHosts...)
		}
		if len(op.BypassHosts) > 0 {
			op.BypassHosts = append([]string(nil), op.BypassHosts...)
		}
		out[i] = op
	}
	return out
}

func cloneHeaderTransforms(rules []v1alpha1.HeaderTransformRule) []v1alpha1.HeaderTransformRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]v1alpha1.HeaderTransformRule, len(rules))
	for i, r := range rules {
		rc := v1alpha1.HeaderTransformRule{Host: r.Host}
		if r.Headers != nil {
			rc.Headers = make(map[string]string, len(r.Headers))
			for k, v := range r.Headers {
				rc.Headers[k] = v
			}
		}
		out[i] = rc
	}
	return out
}

func cloneTrafficAudit(ta *v1alpha1.TrafficAuditConfig) *v1alpha1.TrafficAuditConfig {
	if ta == nil {
		return nil
	}
	cp := *ta
	if len(ta.InterceptPorts) > 0 {
		cp.InterceptPorts = append([]int32(nil), ta.InterceptPorts...)
	}
	if len(ta.RedactHeaders) > 0 {
		cp.RedactHeaders = append([]string(nil), ta.RedactHeaders...)
	}
	if ta.RecordBodies != nil {
		rb := *ta.RecordBodies
		cp.RecordBodies = &rb
	}
	return &cp
}

func cloneSecretBindings(in []v1alpha1.SecretBinding) []v1alpha1.SecretBinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]v1alpha1.SecretBinding, len(in))
	for i, sb := range in {
		if len(sb.AllowedHosts) > 0 {
			sb.AllowedHosts = append([]string(nil), sb.AllowedHosts...)
		}
		if len(sb.AllowedHeaders) > 0 {
			sb.AllowedHeaders = append([]string(nil), sb.AllowedHeaders...)
		}
		out[i] = sb
	}
	return out
}

func cloneSecretRefBindings(in []v1alpha1.SecretRefBinding) []v1alpha1.SecretRefBinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]v1alpha1.SecretRefBinding, len(in))
	for i, rb := range in {
		if len(rb.AllowedHosts) > 0 {
			rb.AllowedHosts = append([]string(nil), rb.AllowedHosts...)
		}
		if len(rb.AllowedHeaders) > 0 {
			rb.AllowedHeaders = append([]string(nil), rb.AllowedHeaders...)
		}
		out[i] = rb
	}
	return out
}
