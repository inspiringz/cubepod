package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
	"github.com/cubeplexai/cubepod/pkg/egress"
)

const networkPolicyBodyLimit = 1 << 20

// networkPolicyUpdateRequest is the body of POST .../network-policy. The
// patch follows JSON Merge Patch semantics: members present override the
// current policy, nested objects merge recursively, null removes, arrays
// replace wholesale. Either {"networkPolicy": {...}} or a bare policy
// object is accepted.
type networkPolicyUpdateRequest struct {
	NetworkPolicy json.RawMessage `json:"networkPolicy"`
}

// networkPolicyUpdateResponse is returned by GET and POST.
//
// propagation is "async": the policy is persisted and will be picked up by
// the sidecar through its Secret volume (kubelet sync, typically under a
// minute). requiresRestart lists the fields whose change cannot be applied
// live and takes effect only after the sandbox is restarted.
type networkPolicyUpdateResponse struct {
	NetworkPolicy   *v1alpha1.NetworkPolicySpec `json:"networkPolicy"`
	RequiresRestart []string                    `json:"requiresRestart"`
	Propagation     string                      `json:"propagation"`
}

// policyFieldsRequiringRestart lists the policy fields the sidecar cannot
// hot-reload (nft intercept rules are installed at container start).
func policyFieldsRequiringRestart(old, new *v1alpha1.NetworkPolicySpec) []string {
	var restart []string
	var oldPorts, newPorts []int32
	if old != nil && old.TrafficAudit != nil {
		oldPorts = old.TrafficAudit.InterceptPorts
	}
	if new != nil && new.TrafficAudit != nil {
		newPorts = new.TrafficAudit.InterceptPorts
	}
	if !slices.Equal(oldPorts, newPorts) {
		restart = append(restart, "trafficAudit.interceptPorts")
	}
	return restart
}

// validateNetworkPolicy checks a merged policy before it is persisted.
func validateNetworkPolicy(policy *v1alpha1.NetworkPolicySpec) error {
	if policy == nil {
		return nil
	}
	if _, err := egress.ValidateHeaderOps(policy.HeaderOps); err != nil {
		return fmt.Errorf("headerOps: %w", err)
	}
	switch policy.DefaultAction {
	case v1alpha1.NetworkDefaultAllow, v1alpha1.NetworkDefaultDeny, "":
	default:
		return fmt.Errorf("defaultAction must be Allow or Deny, got %q", policy.DefaultAction)
	}
	switch strings.ToLower(strings.TrimSpace(policy.SNIHostMismatch)) {
	case "", v1alpha1.SNIHostMismatchAllow, v1alpha1.SNIHostMismatchReject, v1alpha1.SNIHostMismatchAudit:
	default:
		return fmt.Errorf("sniHostMismatch must be one of allow, reject, audit; got %q", policy.SNIHostMismatch)
	}
	if ta := policy.TrafficAudit; ta != nil {
		if ta.MaxBodyBytes < 0 || ta.MaxBodyBytes > v1alpha1.MaxAuditMaxBodyBytes {
			return fmt.Errorf("trafficAudit.maxBodyBytes must be between 0 and %d", v1alpha1.MaxAuditMaxBodyBytes)
		}
		switch ta.AuditNonHTTPPolicy() {
		case "passthrough", "block":
		default:
			return fmt.Errorf("trafficAudit.nonHttpPolicy must be passthrough or block; got %q", ta.NonHTTPPolicy)
		}
		if ta.Enabled {
			url := strings.TrimSpace(ta.RecorderURL)
			if url == "" {
				return fmt.Errorf("trafficAudit.enabled requires trafficAudit.recorderUrl")
			}
			if !strings.HasPrefix(strings.ToLower(url), "https://") {
				return fmt.Errorf("trafficAudit.recorderUrl must be https")
			}
		}
		for _, p := range ta.InterceptPorts {
			if p <= 0 || p > 65535 {
				return fmt.Errorf("trafficAudit.interceptPorts entries must be 1..65535, got %d", p)
			}
		}
	}
	if up := strings.TrimSpace(policy.UpstreamProxy); up != "" {
		if !(strings.HasPrefix(strings.ToLower(up), "http://") || strings.HasPrefix(strings.ToLower(up), "https://")) {
			return fmt.Errorf("upstreamProxy must be an http(s) URL, got %q", policy.UpstreamProxy)
		}
	}
	return nil
}

// readNetworkPolicyPatch decodes the request body into a merge patch.
func readNetworkPolicyPatch(r *http.Request) (json.RawMessage, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, networkPolicyBodyLimit))
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, fmt.Errorf("request body is required")
	}
	var req networkPolicyUpdateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		// Not an object with networkPolicy; accept a bare policy object.
		return json.RawMessage(body), nil
	}
	if len(req.NetworkPolicy) == 0 {
		return json.RawMessage(body), nil
	}
	return req.NetworkPolicy, nil
}

// applyNetworkPolicyPatch merges patch onto current, validates the result,
// and returns it together with the restart hint.
func applyNetworkPolicyPatch(current *v1alpha1.NetworkPolicySpec, patch json.RawMessage) (*v1alpha1.NetworkPolicySpec, []string, error) {
	var curJSON json.RawMessage
	if current != nil {
		b, err := json.Marshal(current)
		if err != nil {
			return nil, nil, err
		}
		curJSON = b
	}
	mergedJSON, err := mergeJSONPatch(curJSON, patch)
	if err != nil {
		return nil, nil, err
	}
	var merged v1alpha1.NetworkPolicySpec
	if err := json.Unmarshal(mergedJSON, &merged); err != nil {
		return nil, nil, fmt.Errorf("merged policy does not match the NetworkPolicy schema: %w", err)
	}
	// An empty object means "no policy"; keep nil so the API round-trips.
	var mergedPtr *v1alpha1.NetworkPolicySpec
	if string(mergedJSON) != "{}" {
		if err := validateNetworkPolicy(&merged); err != nil {
			return nil, nil, err
		}
		mergedPtr = &merged
	}
	return mergedPtr, policyFieldsRequiringRestart(current, mergedPtr), nil
}

func writeNetworkPolicyResponse(w http.ResponseWriter, status int, policy *v1alpha1.NetworkPolicySpec, requiresRestart []string, propagation string) {
	if requiresRestart == nil {
		requiresRestart = []string{}
	}
	if propagation == "" {
		propagation = "async"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(networkPolicyUpdateResponse{
		NetworkPolicy:   policy,
		RequiresRestart: requiresRestart,
		Propagation:     propagation,
	})
}

// effectiveSandboxPolicy returns the policy in effect for a sandbox: the
// per-sandbox PodBox spec policy when present, otherwise the template's.
func (s *Server) effectiveSandboxPolicy(rec *SandboxRecord) *v1alpha1.NetworkPolicySpec {
	if rec == nil {
		return nil
	}
	if s.reconciler != nil {
		if spec, ok := s.reconciler.GetBoxSpec(rec.SandboxID); ok && spec.NetworkPolicy != nil {
			return spec.NetworkPolicy
		}
	}
	if rec.NetworkPolicy != nil {
		return rec.NetworkPolicy
	}
	if s.reconciler != nil && rec.TemplateID != "" {
		if resolved, err := s.reconciler.ResolveTemplate(rec.TemplateID); err == nil && resolved != nil && resolved.TemplateSpec.NetworkPolicy != nil {
			return resolved.TemplateSpec.NetworkPolicy
		}
	}
	return nil
}

// handleGetSandboxNetworkPolicy: GET /sandboxes/{id}/network-policy
func (s *Server) handleGetSandboxNetworkPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sandboxID")
	rec, ok := s.resolveSandbox(r.Context(), id)
	if !ok {
		writeError(w, http.StatusNotFound, "sandbox not found")
		return
	}
	writeNetworkPolicyResponse(w, http.StatusOK, s.effectiveSandboxPolicy(rec), nil, "async")
}

// handleUpdateSandboxNetworkPolicy: POST /sandboxes/{id}/network-policy
//
// The merged policy is written to the PodBox spec and reconciled; for a
// running sandbox the controller re-syncs the egress-mtls Secret and the
// sidecar hot-reloads it. Changes to trafficAudit.interceptPorts are
// reported in requiresRestart (nft rules are installed at start).
func (s *Server) handleUpdateSandboxNetworkPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sandboxID")
	if s.reconciler == nil {
		writeError(w, http.StatusServiceUnavailable, "policy updates require the controller")
		return
	}
	patch, err := readNetworkPolicyPatch(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	unlock := s.acquireSandboxLock(id)
	defer unlock()

	rec, ok := s.resolveSandbox(r.Context(), id)
	if !ok {
		writeError(w, http.StatusNotFound, "sandbox not found")
		return
	}
	s.mu.RLock()
	state := rec.State
	s.mu.RUnlock()
	if state == string(v1alpha1.PodBoxPhaseTerminated) || state == "error" {
		writeError(w, http.StatusConflict, "sandbox is "+state)
		return
	}

	current := s.effectiveSandboxPolicy(rec)
	merged, requiresRestart, err := applyNetworkPolicyPatch(current, patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if _, err := s.reconciler.UpdateNetworkPolicy(r.Context(), id, merged); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Keep the gateway's record consistent so GET and list views agree.
	s.mu.Lock()
	if live, ok := s.sandboxes[id]; ok && live != nil {
		live.NetworkPolicy = merged
	}
	s.mu.Unlock()

	writeNetworkPolicyResponse(w, http.StatusOK, merged, requiresRestart, "async")
}

// handleGetTemplateNetworkPolicy: GET /templates/{id}/network-policy
func (s *Server) handleGetTemplateNetworkPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("templateID")
	if s.reconciler == nil {
		writeError(w, http.StatusServiceUnavailable, "policy requires the controller")
		return
	}
	s.syncTemplates(r.Context())
	tpl, ok := s.reconciler.GetPodTemplate(id)
	if !ok {
		writeError(w, http.StatusNotFound, "template not found")
		return
	}
	writeNetworkPolicyResponse(w, http.StatusOK, tpl.Spec.NetworkPolicy, nil, "template")
}

// handleUpdateTemplateNetworkPolicy: POST /templates/{id}/network-policy
//
// Applies to sandboxes created from the template afterwards; running
// sandboxes are untouched.
func (s *Server) handleUpdateTemplateNetworkPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("templateID")
	if s.reconciler == nil {
		writeError(w, http.StatusServiceUnavailable, "policy updates require the controller")
		return
	}
	patch, err := readNetworkPolicyPatch(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.syncTemplates(r.Context())
	tpl, ok := s.reconciler.GetPodTemplate(id)
	if !ok {
		writeError(w, http.StatusNotFound, "template not found")
		return
	}
	merged, _, err := applyNetworkPolicyPatch(tpl.Spec.NetworkPolicy, patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.reconciler.SetTemplateNetworkPolicy(r.Context(), id, merged)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(networkPolicyUpdateResponse{
		NetworkPolicy:   updated.Spec.NetworkPolicy,
		RequiresRestart: []string{},
		Propagation:     "template",
	})
}
