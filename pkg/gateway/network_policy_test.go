package gateway_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
	"github.com/cubeplexai/cubepod/pkg/controller"
	"github.com/cubeplexai/cubepod/pkg/gateway"
)

type policyResponse struct {
	NetworkPolicy   json.RawMessage `json:"networkPolicy"`
	RequiresRestart []string        `json:"requiresRestart"`
	Propagation     string          `json:"propagation"`
}

func doJSON(t *testing.T, method, url, body string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func createPolicyTestSandbox(t *testing.T, srvURL string) string {
	t.Helper()
	code, b := doJSON(t, "POST", srvURL+"/sandboxes", `{"templateID":"base","networkPolicy":{"defaultAction":"Deny","upstreamProxy":"http://p:3128","trafficAudit":{"enabled":false,"recorderUrl":"https://rec/v1/records","maxBodyBytes":16384}}}`)
	if code != http.StatusCreated {
		t.Fatalf("create sandbox: %d %s", code, b)
	}
	var r struct {
		SandboxID string `json:"sandboxID"`
	}
	_ = json.Unmarshal(b, &r)
	if r.SandboxID == "" {
		t.Fatalf("no sandboxID in %s", b)
	}
	return r.SandboxID
}

func TestNetworkPolicyAPI_GetAndMergePatch(t *testing.T) {
	reconciler := controller.NewReconciler(
		controller.WithDefaultEgressEnabled(true),
		controller.WithDefaultEgressImage("egress:test"),
	)
	gw := gateway.NewServer(reconciler)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	id := createPolicyTestSandbox(t, srv.URL)

	// GET returns the creation-time policy.
	code, b := doJSON(t, "GET", srv.URL+"/sandboxes/"+id+"/network-policy", "")
	if code != http.StatusOK {
		t.Fatalf("GET: %d %s", code, b)
	}
	var got policyResponse
	_ = json.Unmarshal(b, &got)
	var pol v1alpha1.NetworkPolicySpec
	_ = json.Unmarshal(got.NetworkPolicy, &pol)
	if pol.DefaultAction != v1alpha1.NetworkDefaultDeny || pol.TrafficAudit == nil || pol.TrafficAudit.MaxBodyBytes != 16384 {
		t.Fatalf("GET policy = %s", got.NetworkPolicy)
	}

	// Field-level patch: only maxBodyBytes; everything else preserved.
	code, b = doJSON(t, "POST", srv.URL+"/sandboxes/"+id+"/network-policy",
		`{"trafficAudit":{"maxBodyBytes":65536}}`)
	if code != http.StatusOK {
		t.Fatalf("POST patch: %d %s", code, b)
	}
	got = policyResponse{}
	_ = json.Unmarshal(b, &got)
	pol = v1alpha1.NetworkPolicySpec{}
	_ = json.Unmarshal(got.NetworkPolicy, &pol)
	if pol.TrafficAudit == nil || pol.TrafficAudit.MaxBodyBytes != 65536 {
		t.Fatalf("maxBodyBytes not applied: %s", got.NetworkPolicy)
	}
	if pol.TrafficAudit.RecorderURL != "https://rec/v1/records" || pol.TrafficAudit.Enabled {
		t.Fatalf("sibling fields clobbered: %s", got.NetworkPolicy)
	}
	if pol.UpstreamProxy != "http://p:3128" || pol.DefaultAction != v1alpha1.NetworkDefaultDeny {
		t.Fatalf("top-level fields clobbered: %s", got.NetworkPolicy)
	}
	if len(got.RequiresRestart) != 0 || got.Propagation != "async" {
		t.Fatalf("unexpected hints: %+v", got)
	}

	// Enabling audit with a bare policy body (no networkPolicy wrapper) works
	// and still preserves the rest.
	code, b = doJSON(t, "POST", srv.URL+"/sandboxes/"+id+"/network-policy", `{"trafficAudit":{"enabled":true}}`)
	if code != http.StatusOK {
		t.Fatalf("POST enable: %d %s", code, b)
	}
	_ = json.Unmarshal(b, &got)
	pol = v1alpha1.NetworkPolicySpec{}
	_ = json.Unmarshal(got.NetworkPolicy, &pol)
	if pol.TrafficAudit == nil || !pol.TrafficAudit.Enabled || pol.TrafficAudit.MaxBodyBytes != 65536 {
		t.Fatalf("enable clobbered settings: %s", got.NetworkPolicy)
	}

	// interceptPorts change is reported as requiring a restart.
	code, b = doJSON(t, "POST", srv.URL+"/sandboxes/"+id+"/network-policy", `{"trafficAudit":{"interceptPorts":[80,443,8080]}}`)
	if code != http.StatusOK {
		t.Fatalf("POST ports: %d %s", code, b)
	}
	_ = json.Unmarshal(b, &got)
	if len(got.RequiresRestart) != 1 || got.RequiresRestart[0] != "trafficAudit.interceptPorts" {
		t.Fatalf("requiresRestart = %v", got.RequiresRestart)
	}

	// Null removes the audit block entirely.
	code, b = doJSON(t, "POST", srv.URL+"/sandboxes/"+id+"/network-policy", `{"trafficAudit":null}`)
	if code != http.StatusOK {
		t.Fatalf("POST null: %d %s", code, b)
	}
	_ = json.Unmarshal(b, &got)
	pol = v1alpha1.NetworkPolicySpec{}
	_ = json.Unmarshal(got.NetworkPolicy, &pol)
	if pol.TrafficAudit != nil {
		t.Fatalf("null did not remove trafficAudit: %s", got.NetworkPolicy)
	}
	if pol.UpstreamProxy != "http://p:3128" {
		t.Fatalf("null removed more than trafficAudit: %s", got.NetworkPolicy)
	}

	// GET after POST reflects the merged state.
	code, b = doJSON(t, "GET", srv.URL+"/sandboxes/"+id+"/network-policy", "")
	_ = json.Unmarshal(b, &got)
	pol = v1alpha1.NetworkPolicySpec{}
	_ = json.Unmarshal(got.NetworkPolicy, &pol)
	if pol.TrafficAudit != nil || pol.UpstreamProxy != "http://p:3128" {
		t.Fatalf("GET after POST stale: %s", got.NetworkPolicy)
	}
}

func TestNetworkPolicyAPI_Validation(t *testing.T) {
	reconciler := controller.NewReconciler(controller.WithDefaultEgressEnabled(true))
	gw := gateway.NewServer(reconciler)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	id := createPolicyTestSandbox(t, srv.URL)

	cases := []struct {
		name string
		body string
		want string
	}{
		{"non-object patch", `[1,2]`, "patch must be a JSON object"},
		{"empty body", ``, "request body is required"},
		{"bad sniHostMismatch", `{"sniHostMismatch":"maybe"}`, "sniHostMismatch"},
		{"bad defaultAction", `{"defaultAction":"Maybe"}`, "defaultAction"},
		{"body cap too large", `{"trafficAudit":{"maxBodyBytes":99999999}}`, "maxBodyBytes"},
		{"audit enabled without url", `{"trafficAudit":{"enabled":true,"recorderUrl":""}}`, "recorderUrl"},
		{"audit url not https", `{"trafficAudit":{"enabled":true,"recorderUrl":"http://rec"}}`, "https"},
		{"bad nonHttpPolicy", `{"trafficAudit":{"nonHttpPolicy":"drop"}}`, "nonHttpPolicy"},
		{"bad intercept port", `{"trafficAudit":{"interceptPorts":[70000]}}`, "interceptPorts"},
		{"bad headerOp action", `{"headerOps":[{"action":"remove","header":"X-A"}]}`, "headerOps"},
		{"bad headerOp regex", `{"headerOps":[{"action":"replace","header":"User-Agent","pattern":"(","value":"x"}]}`, "headerOps"},
		{"bad proxy scheme", `{"upstreamProxy":"socks5://p:1080"}`, "upstreamProxy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, b := doJSON(t, "POST", srv.URL+"/sandboxes/"+id+"/network-policy", tc.body)
			if code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", code, b)
			}
			var e map[string]any
			_ = json.Unmarshal(b, &e)
			if msg, _ := e["message"].(string); !strings.Contains(msg, tc.want) {
				t.Fatalf("message %q does not mention %q", msg, tc.want)
			}
			if e["code"].(float64) != float64(http.StatusBadRequest) {
				t.Fatalf("error body is not E2B JSON: %s", b)
			}
		})
	}
	// A rejected patch must not have changed the policy.
	code, b := doJSON(t, "GET", srv.URL+"/sandboxes/"+id+"/network-policy", "")
	var got policyResponse
	_ = json.Unmarshal(b, &got)
	var pol v1alpha1.NetworkPolicySpec
	_ = json.Unmarshal(got.NetworkPolicy, &pol)
	if pol.SNIHostMismatch != "" || pol.TrafficAudit.MaxBodyBytes != 16384 {
		t.Fatalf("rejected patch leaked into policy: %s (status %d)", got.NetworkPolicy, code)
	}

	// Unknown sandbox / template -> 404 E2B JSON.
	if code, b := doJSON(t, "GET", srv.URL+"/sandboxes/nope/network-policy", ""); code != http.StatusNotFound || !bytes.Contains(b, []byte(`"message"`)) {
		t.Fatalf("unknown sandbox: %d %s", code, b)
	}
	if code, _ := doJSON(t, "POST", srv.URL+"/templates/nope/network-policy", `{"defaultAction":"Deny"}`); code != http.StatusNotFound {
		t.Fatalf("unknown template: %d", code)
	}
}

func TestNetworkPolicyAPI_TemplatePolicy(t *testing.T) {
	reconciler := controller.NewReconciler(controller.WithDefaultEgressEnabled(true))
	gw := gateway.NewServer(reconciler)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()

	// Seeded templates exist (EnsureSeededTemplates runs in NewReconciler).
	code, b := doJSON(t, "GET", srv.URL+"/templates/ubuntu-24-04/network-policy", "")
	if code != http.StatusOK {
		t.Fatalf("GET template policy: %d %s", code, b)
	}
	var got policyResponse
	_ = json.Unmarshal(b, &got)
	var pol v1alpha1.NetworkPolicySpec
	_ = json.Unmarshal(got.NetworkPolicy, &pol)
	if pol.DefaultAction != v1alpha1.NetworkDefaultAllow {
		t.Fatalf("seeded template policy = %s", got.NetworkPolicy)
	}
	if got.Propagation != "template" {
		t.Fatalf("template GET propagation = %q, want template", got.Propagation)
	}

	code, b = doJSON(t, "POST", srv.URL+"/templates/ubuntu-24-04/network-policy", `{"defaultAction":"Deny","egress":[{"action":"allow","target":"api.github.com"}]}`)
	if code != http.StatusOK {
		t.Fatalf("POST template policy: %d %s", code, b)
	}
	_ = json.Unmarshal(b, &got)
	pol = v1alpha1.NetworkPolicySpec{}
	_ = json.Unmarshal(got.NetworkPolicy, &pol)
	if pol.DefaultAction != v1alpha1.NetworkDefaultDeny || len(pol.Egress) != 1 {
		t.Fatalf("template policy not applied: %s", got.NetworkPolicy)
	}
	// Persisted on the PodTemplate object.
	tpl, ok := reconciler.GetPodTemplate("ubuntu-24-04")
	if !ok || tpl.Spec.NetworkPolicy == nil || tpl.Spec.NetworkPolicy.DefaultAction != v1alpha1.NetworkDefaultDeny {
		t.Fatalf("template object not updated: %+v", tpl)
	}

	// The alias route must not shadow /network-policy (seg1/seg2 catch-all).
	if code, _ := doJSON(t, "GET", srv.URL+"/templates/base/network-policy", ""); code != http.StatusOK {
		t.Fatalf("alias GET shadowed by catch-all: %d", code)
	}
}

// The official e2b SDK (>= 2.67) requires pausedRetentionSeconds and expiresAt
// to be present (nullable) on ListedSandbox; omitting them breaks list().
func TestListSandboxesCarriesNullableE2BFields(t *testing.T) {
	reconciler := controller.NewReconciler(controller.WithDefaultEgressEnabled(true))
	gw := gateway.NewServer(reconciler)
	srv := httptest.NewServer(gw.Handler())
	defer srv.Close()
	id := createPolicyTestSandbox(t, srv.URL)

	code, b := doJSON(t, "GET", srv.URL+"/sandboxes", "")
	if code != http.StatusOK {
		t.Fatalf("list: %d %s", code, b)
	}
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil || len(raw) != 1 {
		t.Fatalf("list body: %v %s", err, b)
	}
	for _, key := range []string{"pausedRetentionSeconds", "expiresAt"} {
		v, ok := raw[0][key]
		if !ok || string(v) != "null" {
			t.Fatalf("%s = %s (present=%v), want null", key, v, ok)
		}
	}
	if _, ok := raw[0]["sandboxID"]; !ok || id == "" {
		t.Fatalf("sandboxID missing in %s", b)
	}
}
