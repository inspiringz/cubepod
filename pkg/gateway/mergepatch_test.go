package gateway

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestMergeJSONPatch(t *testing.T) {
	cases := []struct {
		name   string
		target string
		patch  string
		want   string
	}{
		{
			name:   "nested scalar only",
			target: `{"defaultAction":"Allow","trafficAudit":{"enabled":true,"recorderUrl":"https://r","maxBodyBytes":16384}}`,
			patch:  `{"trafficAudit":{"maxBodyBytes":65536}}`,
			want:   `{"defaultAction":"Allow","trafficAudit":{"enabled":true,"recorderUrl":"https://r","maxBodyBytes":65536}}`,
		},
		{
			name:   "null removes member",
			target: `{"a":"x","trafficAudit":{"enabled":true}}`,
			patch:  `{"trafficAudit":null}`,
			want:   `{"a":"x"}`,
		},
		{
			name:   "false is kept, not treated as unset",
			target: `{"trafficAudit":{"enabled":true,"maxBodyBytes":1}}`,
			patch:  `{"trafficAudit":{"enabled":false}}`,
			want:   `{"trafficAudit":{"enabled":false,"maxBodyBytes":1}}`,
		},
		{
			name:   "array replaced wholesale",
			target: `{"allowHosts":["a","b"],"defaultAction":"Deny"}`,
			patch:  `{"allowHosts":["c"]}`,
			want:   `{"allowHosts":["c"],"defaultAction":"Deny"}`,
		},
		{
			name:   "empty array clears",
			target: `{"allowHosts":["a"]}`,
			patch:  `{"allowHosts":[]}`,
			want:   `{"allowHosts":[]}`,
		},
		{
			name:   "object replaces scalar",
			target: `{"x":"s"}`,
			patch:  `{"x":{"y":1}}`,
			want:   `{"x":{"y":1}}`,
		},
		{
			name:   "empty patch is a no-op",
			target: `{"a":1}`,
			patch:  `{}`,
			want:   `{"a":1}`,
		},
		{
			name:   "empty target",
			target: ``,
			patch:  `{"a":1}`,
			want:   `{"a":1}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mergeJSONPatch(json.RawMessage(tc.target), json.RawMessage(tc.patch))
			if err != nil {
				t.Fatalf("mergeJSONPatch: %v", err)
			}
			var g, w any
			_ = json.Unmarshal(got, &g)
			_ = json.Unmarshal([]byte(tc.want), &w)
			if !reflect.DeepEqual(g, w) {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMergeJSONPatchRejectsNonObject(t *testing.T) {
	for _, patch := range []string{`[1,2]`, `"str"`, `null`, `3`} {
		if _, err := mergeJSONPatch(json.RawMessage(`{"a":1}`), json.RawMessage(patch)); err == nil {
			t.Fatalf("patch %s should be rejected", patch)
		}
	}
}
