package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newSDKTestServer routes every endpoint the SDK touches and records requests.
func newSDKTestServer(t *testing.T) (*Client, *[]*http.Request) {
	t.Helper()
	var reqs []*http.Request
	mux := http.NewServeMux()
	rec := func(w http.ResponseWriter, r *http.Request) {
		reqs = append(reqs, r)
	}
	wrote := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("GET /sandboxes/{id}/endpoints/{port}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, map[string]any{"host": "8080-cpod-1.example", "endpoint": "8080-cpod-1.example", "port": 8080})
	})
	mux.HandleFunc("GET /sandboxes/{id}/files", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		if r.URL.Query().Get("path") != "/workspace/a.txt" {
			http.Error(w, `{"code":404,"message":"file not found"}`, 404)
			return
		}
		_, _ = w.Write([]byte("hello"))
	})
	mux.HandleFunc("POST /sandboxes/{id}/code/execute", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		w.Header().Set("Content-Type", "application/x-ndjson")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if lang, _ := body["language"].(string); lang != "" {
			_, _ = w.Write([]byte(`{"type":"stdout","text":"lang=` + lang + `"}` + "\n" + `{"type":"number_of_executions","execution_count":3}` + "\n"))
			return
		}
		_, _ = w.Write([]byte(`{"type":"stdout","text":"hi"}` + "\n" + `{"type":"result","text":"42","is_main_result":true}` + "\n" + `{"type":"error","name":"NameError","value":"x","traceback":"tb","exit_code":1}` + "\n"))
	})
	mux.HandleFunc("POST /sandboxes/{id}/code/contexts", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, CodeContext{ID: "ctx-1", Language: "python", Cwd: "/workspace"})
	})
	mux.HandleFunc("GET /sandboxes/{id}/code/contexts", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, []CodeContext{{ID: "ctx-1", Language: "python"}})
	})
	mux.HandleFunc("GET /sandboxes/{id}/code/contexts/{cid}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, CodeContext{ID: r.PathValue("cid"), Language: "python"})
	})
	mux.HandleFunc("POST /sandboxes/{id}/code/contexts/{cid}/restart", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, CodeContext{ID: r.PathValue("cid"), Language: "python"})
	})
	mux.HandleFunc("DELETE /sandboxes/{id}/code/contexts/{cid}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		w.WriteHeader(204)
	})

	mux.HandleFunc("GET /sandboxes/{id}/network-policy", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, NetworkPolicyResponse{NetworkPolicy: map[string]any{"defaultAction": "Deny"}, Propagation: "async"})
	})
	mux.HandleFunc("POST /sandboxes/{id}/network-policy", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, NetworkPolicyResponse{NetworkPolicy: map[string]any{"defaultAction": "Deny", "upstreamProxy": "http://p:3128"}, RequiresRestart: []string{"trafficAudit.interceptPorts"}, Propagation: "async"})
	})
	mux.HandleFunc("GET /templates/{id}/network-policy", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, NetworkPolicyResponse{NetworkPolicy: map[string]any{"defaultAction": "Deny"}, Propagation: "template"})
	})
	mux.HandleFunc("POST /templates/{id}/network-policy", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, NetworkPolicyResponse{NetworkPolicy: map[string]any{"defaultAction": "Deny"}, Propagation: "template"})
	})

	mux.HandleFunc("GET /sandboxes/{id}/metrics", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, map[string]any{"metrics": []map[string]any{{"timestamp": "2026-01-01T00:00:00Z", "cpuCount": 2, "cpuUsedPct": 12.5}}})
	})
	mux.HandleFunc("POST /sandboxes/{id}/desktop/start", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, DesktopSession{Status: "started", DesktopURL: "/d", TransportUsed: "webrtc"})
	})
	mux.HandleFunc("GET /sandboxes/{id}/desktop/status", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, map[string]any{"status": "running"})
	})
	mux.HandleFunc("POST /sandboxes/{id}/desktop/stop", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		w.WriteHeader(204)
	})

	mux.HandleFunc("POST /secrets", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, map[string]any{"secretID": "sec_1", "name": "k", "currentVersion": 1, "metadata": map[string]string{}})
	})
	mux.HandleFunc("GET /secrets", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		if r.URL.Query().Get("nextToken") == "" {
			w.Header().Set("X-Next-Token", "tok-2")
			wrote(w, []map[string]any{{"secretID": "sec_1", "name": "a"}})
			return
		}
		wrote(w, []map[string]any{{"id": "sec_2", "name": "b", "version": 3}})
	})
	mux.HandleFunc("POST /secrets/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, map[string]any{"secretID": r.PathValue("id"), "currentVersion": 2})
	})
	mux.HandleFunc("GET /secrets/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, map[string]any{"secretID": r.PathValue("id"), "currentVersion": 2})
	})
	mux.HandleFunc("DELETE /secrets/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		w.WriteHeader(204)
	})

	mux.HandleFunc("POST /volumes", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, map[string]any{"volumeID": "vol_1", "name": "data", "token": "tok"})
	})
	mux.HandleFunc("GET /volumes", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, []map[string]any{{"id": "vol_1", "name": "data"}})
	})
	mux.HandleFunc("GET /volumes/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, map[string]any{"volumeID": r.PathValue("id"), "name": "data", "token": "vtok"})
	})
	mux.HandleFunc("DELETE /volumes/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		w.WriteHeader(204)
	})
	mux.HandleFunc("PUT /volumecontent/{id}/file", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		if r.Header.Get("Authorization") != "Bearer vtok" {
			http.Error(w, "unauthorized", 401)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /volumecontent/{id}/file", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		if r.Header.Get("Authorization") != "Bearer vtok" {
			http.Error(w, "unauthorized", 401)
			return
		}
		_, _ = w.Write([]byte("volume bytes"))
	})

	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, []map[string]any{{"id": "evt_1", "type": "sandbox.lifecycle.created", "sandboxId": "cpod-1"}})
	})
	mux.HandleFunc("GET /sandboxes/{id}/events", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		if r.URL.Query().Get("nextToken") == "" {
			w.Header().Set("X-Next-Token", "evt-next")
			wrote(w, map[string]any{"events": []map[string]any{{"id": "evt_1"}}, "nextToken": "evt-next"})
			return
		}
		wrote(w, map[string]any{"events": []map[string]any{{"id": "evt_2"}}})
	})

	mux.HandleFunc("POST /webhooks", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, WebhookInfo{ID: "whk_1", Name: "h", URL: "https://x", Events: []string{"a"}, Enabled: true, SignatureKey: "whsec"})
	})
	mux.HandleFunc("GET /webhooks", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, []WebhookInfo{{ID: "whk_1", Events: []string{"a"}}})
	})
	mux.HandleFunc("GET /webhooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		wrote(w, WebhookInfo{ID: r.PathValue("id")})
	})
	mux.HandleFunc("PATCH /webhooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		enabled, _ := body["enabled"].(bool)
		wrote(w, WebhookInfo{ID: r.PathValue("id"), Enabled: enabled, SignatureKey: "rotated"})
	})
	mux.HandleFunc("DELETE /webhooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		rec(w, r)
		w.WriteHeader(204)
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"code":404,"message":"no route: `+r.Method+` `+r.URL.Path+`"}`, 404)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return New(srv.URL, WithAPIKey("k")), &reqs
}

func TestSDK_NetworkPolicyMetricsDesktop(t *testing.T) {
	c, _ := newSDKTestServer(t)
	ctx := context.Background()

	pol, err := c.GetNetworkPolicy(ctx, "cpod-1")
	if err != nil || pol.NetworkPolicy["defaultAction"] != "Deny" || pol.Propagation != "async" {
		t.Fatalf("GetNetworkPolicy: %+v %v", pol, err)
	}
	pol, err = c.UpdateNetworkPolicy(ctx, "cpod-1", map[string]any{"trafficAudit": map[string]any{"enabled": true}})
	if err != nil || pol.NetworkPolicy["upstreamProxy"] != "http://p:3128" || len(pol.RequiresRestart) != 1 {
		t.Fatalf("UpdateNetworkPolicy: %+v %v", pol, err)
	}
	pol, err = c.GetTemplateNetworkPolicy(ctx, "base")
	if err != nil || pol.Propagation != "template" {
		t.Fatalf("GetTemplateNetworkPolicy: %+v %v", pol, err)
	}
	if _, err := c.UpdateTemplateNetworkPolicy(ctx, "base", map[string]any{"defaultAction": "Deny"}); err != nil {
		t.Fatalf("UpdateTemplateNetworkPolicy: %v", err)
	}

	metrics, err := c.GetMetrics(ctx, "cpod-1", &GetMetricsOptions{Start: time.Unix(100, 0), End: time.Unix(200, 0)})
	if err != nil || len(metrics) != 1 || metrics[0].CPUUsedPct != 12.5 {
		t.Fatalf("GetMetrics: %+v %v", metrics, err)
	}
	desk, err := c.StartDesktop(ctx, "cpod-1", StartDesktopOptions{Transport: "webrtc"})
	if err != nil || desk.TransportUsed != "webrtc" {
		t.Fatalf("StartDesktop: %+v %v", desk, err)
	}
	if st, err := c.GetDesktopStatus(ctx, "cpod-1"); err != nil || st["status"] != "running" {
		t.Fatalf("GetDesktopStatus: %v %v", st, err)
	}
	if err := c.StopDesktop(ctx, "cpod-1"); err != nil {
		t.Fatalf("StopDesktop: %v", err)
	}
}

func TestSDK_SecretsPaginationAndAliases(t *testing.T) {
	c, _ := newSDKTestServer(t)
	ctx := context.Background()

	sec, err := c.CreateSecret(ctx, "k", "v")
	if err != nil || sec.SecretID != "sec_1" || sec.ID != "sec_1" || sec.Version != 1 {
		t.Fatalf("CreateSecret: %+v %v", sec, err)
	}
	page, err := c.ListSecretsPage(ctx, ListSecretsOptions{})
	if err != nil || page.NextToken != "tok-2" || len(page.Items) != 1 {
		t.Fatalf("ListSecretsPage: %+v %v", page, err)
	}
	all, err := c.ListSecrets(ctx)
	if err != nil || len(all) != 2 || all[1].SecretID != "sec_2" || all[1].CurrentVersion != 3 {
		t.Fatalf("ListSecrets: %+v %v", all, err)
	}
	sec, err = c.UpdateSecret(ctx, "sec_1", "v2")
	if err != nil || sec.CurrentVersion != 2 {
		t.Fatalf("UpdateSecret: %+v %v", sec, err)
	}
	if _, err := c.GetSecret(ctx, "sec_1"); err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if err := c.DeleteSecret(ctx, "sec_1"); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if FillSecret("k") != "${e2b.secrets.k}" {
		t.Fatalf("FillSecret = %q", FillSecret("k"))
	}
}

func TestSDK_VolumesContentToken(t *testing.T) {
	c, _ := newSDKTestServer(t)
	ctx := context.Background()

	vol, err := c.CreateVolume(ctx, "data")
	if err != nil || vol.VolumeID != "vol_1" || vol.ID != "vol_1" {
		t.Fatalf("CreateVolume: %+v %v", vol, err)
	}
	vols, err := c.ListVolumes(ctx)
	if err != nil || len(vols) != 1 || vols[0].VolumeID != "vol_1" {
		t.Fatalf("ListVolumes: %+v %v", vols, err)
	}
	// Token is fetched automatically when not supplied.
	uid := 1000
	if err := c.WriteVolumeFile(ctx, "vol_1", "/d.txt", []byte("x"), &WriteVolumeFileOptions{UID: &uid, Force: true}); err != nil {
		t.Fatalf("WriteVolumeFile: %v", err)
	}
	b, err := c.ReadVolumeFile(ctx, "vol_1", "/d.txt")
	if err != nil || string(b) != "volume bytes" {
		t.Fatalf("ReadVolumeFile: %q %v", b, err)
	}
	if err := c.DeleteVolume(ctx, "vol_1"); err != nil {
		t.Fatalf("DeleteVolume: %v", err)
	}
}

func TestSDK_EventsPaginationAndWebhooks(t *testing.T) {
	c, _ := newSDKTestServer(t)
	ctx := context.Background()

	evts, err := c.ListEvents(ctx, ListEventsOptions{})
	if err != nil || len(evts) != 1 || evts[0].SandboxID != "cpod-1" {
		t.Fatalf("ListEvents: %+v %v", evts, err)
	}
	page, err := c.ListSandboxEventsPage(ctx, "cpod-1", ListSandboxEventsOptions{Limit: 1})
	if err != nil || page.NextToken != "evt-next" {
		t.Fatalf("ListSandboxEventsPage: %+v %v", page, err)
	}
	all, err := c.ListSandboxEvents(ctx, "cpod-1", ListSandboxEventsOptions{})
	if err != nil || len(all) != 2 || all[1].ID != "evt_2" {
		t.Fatalf("ListSandboxEvents: %+v %v", all, err)
	}

	hook, err := c.CreateWebhook(ctx, CreateWebhookRequest{Name: "h", URL: "https://x", Events: []string{"a"}})
	if err != nil || hook.ID != "whk_1" || !hook.Enabled || hook.SignatureKey != "whsec" {
		t.Fatalf("CreateWebhook: %+v %v", hook, err)
	}
	if hooks, err := c.ListWebhooks(ctx); err != nil || len(hooks) != 1 {
		t.Fatalf("ListWebhooks: %v %v", hooks, err)
	}
	enabled := false
	hook, err = c.UpdateWebhook(ctx, "whk_1", UpdateWebhookRequest{Enabled: &enabled, RotateSecret: true})
	if err != nil || hook.Enabled || hook.SignatureKey != "rotated" {
		t.Fatalf("UpdateWebhook: %+v %v", hook, err)
	}
	if _, err := c.GetWebhook(ctx, "whk_1"); err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}
	if err := c.DeleteWebhook(ctx, "whk_1"); err != nil {
		t.Fatalf("DeleteWebhook: %v", err)
	}
}

func TestSDK_CodeInterpreterStream(t *testing.T) {
	c, _ := newSDKTestServer(t)
	ctx := context.Background()

	res, err := c.RunCode(ctx, "cpod-1", "print('hi')", nil)
	if err != nil {
		t.Fatalf("RunCode: %v", err)
	}
	if res.Stdout != "hi" || len(res.Results) != 1 || res.Results[0].Text != "42" || !res.Results[0].IsMainResult {
		t.Fatalf("RunCode result: %+v", res)
	}
	if res.Error == nil || res.Error.Name != "NameError" || res.Error.ExitCode == nil || *res.Error.ExitCode != 1 {
		t.Fatalf("RunCode error: %+v", res.Error)
	}

	res, err = c.RunCode(ctx, "cpod-1", "1", &RunCodeOptions{Language: "python"})
	if err != nil || res.Stdout != "lang=python" || res.ExecutionCount == nil || *res.ExecutionCount != 3 {
		t.Fatalf("RunCode language/executionCount: %+v %v", res, err)
	}

	stream, err := c.RunCodeStream(ctx, "cpod-1", "1", nil)
	if err != nil {
		t.Fatalf("RunCodeStream: %v", err)
	}
	defer stream.Close()
	seen := 0
	for {
		_, err := stream.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		seen++
	}
	if seen != 3 {
		t.Fatalf("streamed %d events, want 3", seen)
	}

	ctx1, err := c.CreateContext(ctx, "cpod-1", CreateContextOptions{Language: "python"})
	if err != nil || ctx1.ID != "ctx-1" {
		t.Fatalf("CreateContext: %+v %v", ctx1, err)
	}
	ctxs, err := c.ListContexts(ctx, "cpod-1")
	if err != nil || len(ctxs) != 1 {
		t.Fatalf("ListContexts: %+v %v", ctxs, err)
	}
	if _, err := c.GetContext(ctx, "cpod-1", "ctx-1"); err != nil {
		t.Fatalf("GetContext: %v", err)
	}
	if _, err := c.RestartContext(ctx, "cpod-1", "ctx-1"); err != nil {
		t.Fatalf("RestartContext: %v", err)
	}
	if err := c.DeleteContext(ctx, "cpod-1", "ctx-1"); err != nil {
		t.Fatalf("DeleteContext: %v", err)
	}
}

func TestSDK_SandboxHandleAndFiles(t *testing.T) {
	c, _ := newSDKTestServer(t)
	ctx := context.Background()

	host, err := c.GetHost(ctx, "cpod-1", 8080)
	if err != nil || host != "8080-cpod-1.example" {
		t.Fatalf("GetHost: %q %v", host, err)
	}

	rc, err := c.StreamFile(ctx, "cpod-1", "/workspace/a.txt")
	if err != nil {
		t.Fatalf("StreamFile: %v", err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "hello" {
		t.Fatalf("StreamFile body = %q", b)
	}

	_, err = c.StreamFile(ctx, "cpod-1", "/missing")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 404 || apiErr.Message != "file not found" {
		t.Fatalf("expected 404 APIError with message, got %v", err)
	}
	if !NotFound(err) {
		t.Fatalf("NotFound() = false for %v", err)
	}

	sb := NewSandbox(c, "cpod-1")
	if sb.ID != "cpod-1" || sb.Use() != c {
		t.Fatalf("handle: %+v", sb)
	}
	txt, err := sb.Files().ReadText(ctx, "/workspace/a.txt")
	if err != nil || txt != "hello" {
		t.Fatalf("Files().ReadText: %q %v", txt, err)
	}
	res, err := sb.Code().Run(ctx, "1", nil)
	if err != nil || res.Stdout != "hi" {
		t.Fatalf("Code().Run: %+v %v", res, err)
	}
	pol, err := sb.GetNetworkPolicy(ctx)
	if err != nil || pol.Propagation != "async" {
		t.Fatalf("sb.GetNetworkPolicy: %+v %v", pol, err)
	}
	if _, err := sb.GetMetrics(ctx, nil); err != nil {
		t.Fatalf("sb.GetMetrics: %v", err)
	}
	if _, err := sb.ListEvents(ctx, ListSandboxEventsOptions{}); err != nil {
		t.Fatalf("sb.ListEvents: %v", err)
	}
}

func TestSDK_CreateSandboxExtensionPayload(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"sandboxID":"cpod-1","templateID":"base","state":"running"}`))
	}))
	defer srv.Close()
	c := New(srv.URL)
	timeout := 120
	_, err := c.CreateSandbox(context.Background(), CreateSandboxRequest{
		TemplateID:     "base",
		TimeoutSeconds: &timeout,
		VolumeKey:      "vol",
		WarmPoolRef:    "wp",
		NetworkPolicy:  map[string]any{"defaultAction": "Deny"},
		SecretBindings: []map[string]any{{"envName": "API_KEY"}},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	ext, _ := got["extension"].(map[string]any)
	if got["timeoutSeconds"] != float64(120) || ext["volumeKey"] != "vol" || ext["warmPoolRef"] != "wp" {
		t.Fatalf("payload = %v", got)
	}
	np, _ := ext["networkPolicy"].(map[string]any)
	if np["defaultAction"] != "Deny" || np["secretBindings"] == nil {
		t.Fatalf("extension.networkPolicy = %v", np)
	}
	if _, topLevel := got["networkPolicy"]; topLevel {
		t.Fatal("networkPolicy should only be sent under extension")
	}
}

// The gateway (exit_code / execution_count) and the E2B interpreter (is_main_result)
// spell result fields differently; the SDK must fill the canonical field from either.
func TestSDK_CodeEventAcceptsBothSpellings(t *testing.T) {
	cases := []struct {
		raw            string
		mainResult     bool
		exitCode       int
		executionCount int
	}{
		{`{"type":"result","is_main_result":false}`, false, 0, 0},
		{`{"type":"result","isMainResult":false}`, false, 0, 0},
		{`{"type":"error","exit_code":7}`, true, 7, 0},
		{`{"type":"error","exitCode":7}`, true, 7, 0},
		{`{"type":"number_of_executions","execution_count":3}`, true, 0, 3},
	}
	for _, tc := range cases {
		var ev CodeEvent
		if err := json.Unmarshal([]byte(tc.raw), &ev); err != nil {
			t.Fatalf("%s: %v", tc.raw, err)
		}
		if tc.exitCode != 0 && (ev.ExitCode == nil || *ev.ExitCode != tc.exitCode) {
			t.Fatalf("%s: ExitCode = %v", tc.raw, ev.ExitCode)
		}
		if tc.executionCount != 0 && (ev.ExecutionCount == nil || *ev.ExecutionCount != tc.executionCount) {
			t.Fatalf("%s: ExecutionCount = %v", tc.raw, ev.ExecutionCount)
		}
		if ev.IsMainResult != nil && *ev.IsMainResult != tc.mainResult {
			t.Fatalf("%s: IsMainResult = %v", tc.raw, ev.IsMainResult)
		}
	}
}

// The code endpoint may answer with a single JSON object instead of NDJSON.
func TestSDK_RunCodeAcceptsJSONResponse(t *testing.T) {
	var gotLanguage string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotLanguage, _ = body["language"].(string)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"result","text":"done","is_main_result":true}`))
	}))
	defer srv.Close()
	res, err := New(srv.URL).RunCode(context.Background(), "cpod-1", "1", &RunCodeOptions{Language: "python"})
	if err != nil || res.Text != "done" || len(res.Results) != 1 || gotLanguage != "python" {
		t.Fatalf("RunCode json fallback: %+v %v (lang=%q)", res, err, gotLanguage)
	}
}

// Streaming requests must not be cut off by Client.Timeout; a 50ms client
// timeout with a 150ms response must still succeed on StreamFile and RunCodeStream.
func TestSDK_StreamsIgnoreClientTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		if strings.HasSuffix(r.URL.Path, "/code/execute") {
			w.Header().Set("Content-Type", "application/x-ndjson")
			_, _ = w.Write([]byte(`{"type":"stdout","text":"late"}` + "\n"))
			return
		}
		_, _ = w.Write([]byte("late bytes"))
	}))
	defer srv.Close()
	c := New(srv.URL, WithTimeout(50*time.Millisecond))
	ctx := context.Background()

	rc, err := c.StreamFile(ctx, "cpod-1", "/f")
	if err != nil {
		t.Fatalf("StreamFile: %v", err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "late bytes" {
		t.Fatalf("StreamFile = %q", b)
	}
	res, err := c.RunCode(ctx, "cpod-1", "1", nil)
	if err != nil || res.Stdout != "late" {
		t.Fatalf("RunCode: %+v %v", res, err)
	}
	// Non-stream requests keep honoring the timeout.
	if _, err := c.GetSandbox(ctx, "cpod-1"); err == nil {
		t.Fatal("GetSandbox should have timed out")
	}
}
