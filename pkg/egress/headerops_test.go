package egress

import (
	"net/http"
	"testing"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

func TestApplyHeaderOpsActions(t *testing.T) {
	tests := []struct {
		name    string
		initial http.Header
		ops     []v1alpha1.HeaderOp
		host    string
		want    http.Header
	}{
		{
			name:    "add appends without dedup",
			initial: http.Header{"X-Tag": {"a"}},
			ops: []v1alpha1.HeaderOp{
				{Name: "t", Action: v1alpha1.HeaderOpAdd, Header: "X-Tag", Value: "b"},
			},
			host: "example.com",
			want: http.Header{"X-Tag": {"a", "b"}},
		},
		{
			name:    "set replaces all values",
			initial: http.Header{"X-Tag": {"a", "b"}},
			ops: []v1alpha1.HeaderOp{
				{Name: "t", Action: v1alpha1.HeaderOpSet, Header: "X-Tag", Value: "c"},
			},
			host: "example.com",
			want: http.Header{"X-Tag": {"c"}},
		},
		{
			name:    "set creates when absent",
			initial: http.Header{},
			ops: []v1alpha1.HeaderOp{
				{Name: "t", Action: v1alpha1.HeaderOpSet, Header: "X-New", Value: "v"},
			},
			host: "example.com",
			want: http.Header{"X-New": {"v"}},
		},
		{
			name:    "del removes all values",
			initial: http.Header{"X-Tag": {"a", "b"}, "Keep": {"k"}},
			ops: []v1alpha1.HeaderOp{
				{Name: "t", Action: v1alpha1.HeaderOpDel, Header: "X-Tag"},
			},
			host: "example.com",
			want: http.Header{"Keep": {"k"}},
		},
		{
			name:    "del is a no-op when absent",
			initial: http.Header{"Keep": {"k"}},
			ops: []v1alpha1.HeaderOp{
				{Name: "t", Action: v1alpha1.HeaderOpDel, Header: "X-Tag"},
			},
			host: "example.com",
			want: http.Header{"Keep": {"k"}},
		},
		{
			name:    "replace rewrites matching values only",
			initial: http.Header{"User-Agent": {"Mozilla/5.0 (X11)", "curl/8.0"}},
			ops: []v1alpha1.HeaderOp{
				{Name: "t", Action: v1alpha1.HeaderOpReplace, Header: "User-Agent", MatchRegex: `^Mozilla/(.*)$`, Value: "CubePod/$1"},
			},
			host: "example.com",
			want: http.Header{"User-Agent": {"CubePod/5.0 (X11)", "curl/8.0"}},
		},
		{
			name:    "replace is a no-op when header absent",
			initial: http.Header{},
			ops: []v1alpha1.HeaderOp{
				{Name: "t", Action: v1alpha1.HeaderOpReplace, Header: "User-Agent", MatchRegex: `.*`, Value: "CubePod"},
			},
			host: "example.com",
			want: http.Header{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			compiled, err := ValidateHeaderOps(tc.ops)
			if err != nil {
				t.Fatalf("ValidateHeaderOps: %v", err)
			}
			got := tc.initial.Clone()
			ApplyHeaderOps(got, v1alpha1.NetworkPolicySpec{HeaderOps: tc.ops}, tc.host, compiled)
			if len(got) != len(tc.want) {
				t.Fatalf("header count = %d, want %d; got %v", len(got), len(tc.want), got)
			}
			for k, vs := range tc.want {
				if !equalStrings(got.Values(k), vs) {
					t.Errorf("%s = %v, want %v", k, got.Values(k), vs)
				}
			}
		})
	}
}

func TestApplyHeaderOpsHostMatching(t *testing.T) {
	ops := []v1alpha1.HeaderOp{
		{Name: "ua", Action: v1alpha1.HeaderOpSet, Header: "User-Agent", Value: "CubePod", BypassHosts: []string{"api.ipify.org"}},
		{Name: "fw", Action: v1alpha1.HeaderOpDel, Header: "X-Forwarded-For"},
		{Name: "api", Action: v1alpha1.HeaderOpAdd, Header: "X-Api-Flag", Value: "1", MatchHosts: []string{"api.github.com"}},
	}
	compiled, err := ValidateHeaderOps(ops)
	if err != nil {
		t.Fatalf("ValidateHeaderOps: %v", err)
	}
	policy := v1alpha1.NetworkPolicySpec{HeaderOps: ops}

	t.Run("bypass host keeps UA", func(t *testing.T) {
		h := http.Header{"User-Agent": {"orig"}, "X-Forwarded-For": {"1.2.3.4"}}
		ApplyHeaderOps(h, policy, "api.ipify.org", compiled)
		if got := h.Get("User-Agent"); got != "orig" {
			t.Errorf("User-Agent = %q, want orig", got)
		}
		if got := h.Get("X-Forwarded-For"); got != "" {
			t.Errorf("X-Forwarded-For = %q, want removed", got)
		}
		if got := h.Get("X-Api-Flag"); got != "" {
			t.Errorf("X-Api-Flag = %q, want absent on non-matching host", got)
		}
	})

	t.Run("normal host rewrites UA", func(t *testing.T) {
		h := http.Header{"User-Agent": {"orig"}}
		ApplyHeaderOps(h, policy, "example.com", compiled)
		if got := h.Get("User-Agent"); got != "CubePod" {
			t.Errorf("User-Agent = %q, want CubePod", got)
		}
	})

	t.Run("match host gets api flag", func(t *testing.T) {
		h := http.Header{}
		ApplyHeaderOps(h, policy, "api.github.com", compiled)
		if got := h.Get("X-Api-Flag"); got != "1" {
			t.Errorf("X-Api-Flag = %q, want 1", got)
		}
	})
}

func TestValidateHeaderOpsRejects(t *testing.T) {
	cases := []struct {
		name string
		op   v1alpha1.HeaderOp
	}{
		{"unknown action", v1alpha1.HeaderOp{Action: "modify", Header: "X"}},
		{"empty header", v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpSet, Header: ""}},
		{"pseudo header", v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpSet, Header: ":authority"}},
		{"hop by hop", v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpSet, Header: "Upgrade"}},
		{"websocket key", v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpSet, Header: "Sec-WebSocket-Key"}},
		{"del with value", v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpDel, Header: "X", Value: "v"}},
		{"placeholder in value", v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpSet, Header: "X", Value: "cpodref_ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"}},
		{"replace without regex", v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpReplace, Header: "X"}},
		{"replace bad regex", v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpReplace, Header: "X", MatchRegex: "("}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateHeaderOps([]v1alpha1.HeaderOp{tc.op}); err == nil {
				t.Fatalf("expected rejection")
			}
		})
	}
}

func TestValidateHeaderOpsRejectsDuplicateNames(t *testing.T) {
	ops := []v1alpha1.HeaderOp{
		{Name: "dup", Action: v1alpha1.HeaderOpSet, Header: "X", Value: "1"},
		{Name: "dup", Action: v1alpha1.HeaderOpSet, Header: "Y", Value: "2"},
	}
	if _, err := ValidateHeaderOps(ops); err == nil {
		t.Fatal("expected duplicate name rejection")
	}
}

func TestHeaderOpMatchesHostWildcard(t *testing.T) {
	op := v1alpha1.HeaderOp{Action: v1alpha1.HeaderOpSet, Header: "X", Value: "1", MatchHosts: []string{"*.github.com"}}
	if !headerOpMatchesHost(op, "api.github.com") {
		t.Error("expected api.github.com to match *.github.com")
	}
	if headerOpMatchesHost(op, "evilgithub.com") {
		t.Error("evilgithub.com must not match *.github.com")
	}
}

func TestLegacyHeaderTransformsAlias(t *testing.T) {
	policy := v1alpha1.NetworkPolicySpec{
		HeaderTransforms: []v1alpha1.HeaderTransformRule{
			{Host: "example.com", Headers: map[string]string{"X-Legacy": "yes"}},
		},
	}
	h := http.Header{"X-Legacy": {"no"}}
	ApplyHeaderOps(h, policy, "example.com", nil)
	if got := h.Get("X-Legacy"); got != "yes" {
		t.Errorf("X-Legacy = %q, want yes", got)
	}
}

func equalStrings(a, b []string) bool {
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
