package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

// SandboxInfo is the canonical view of a sandbox returned by the list/get
// endpoints. It is the same wire object as SandboxRecord; SandboxInfo is the
// name the other SDKs use and is kept as an alias so both read naturally.
type SandboxInfo = SandboxRecord

// EndpointHost describes how to reach a sandbox port through the gateway.
type EndpointHost struct {
	Endpoint  string `json:"endpoint"`
	Host      string `json:"host"`
	URL       string `json:"url"`
	Port      int    `json:"port"`
	SandboxID string `json:"sandboxID"`
}

// GetEndpointHost returns the gateway host that proxies a sandbox port.
func (c *Client) GetEndpointHost(ctx context.Context, sandboxID string, port int) (*EndpointHost, error) {
	path := fmt.Sprintf("/sandboxes/%s/endpoints/%d", url.PathEscape(sandboxID), port)
	var out EndpointHost
	if err := c.getJSON(ctx, path, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetHost returns the gateway host for a sandbox port as a plain string.
// This is the E2B-compatible `getHost` helper.
func (c *Client) GetHost(ctx context.Context, sandboxID string, port int) (string, error) {
	h, err := c.GetEndpointHost(ctx, sandboxID, port)
	if err != nil {
		return "", err
	}
	if h.Host != "" {
		return h.Host, nil
	}
	return h.Endpoint, nil
}

// CreateEndpoint registers a public endpoint for a sandbox port and returns
// the signed panel URL.
func (c *Client) CreateEndpoint(ctx context.Context, sandboxID string, port int, expiresInSeconds int) (*PanelEndpoint, error) {
	return c.GetPanelEndpoint(ctx, sandboxID, port, expiresInSeconds)
}

// Refresh re-reads the sandbox from the gateway (E2B `sandbox.refresh`).
func (c *Client) RefreshSandbox(ctx context.Context, sandboxID string) (*SandboxRecord, error) {
	return c.GetSandbox(ctx, sandboxID)
}

// StreamFile opens a sandbox file as a stream. The returned ReadCloser must
// be closed by the caller. Reading a missing file fails with a 404 APIError.
//
// Stream requests bypass the client's overall http.Client.Timeout so a large
// file is not cut off; use the context to bound the transfer instead.
func (c *Client) StreamFile(ctx context.Context, sandboxID, path string) (io.ReadCloser, error) {
	req, err := c.newRequest(ctx, http.MethodGet, fmt.Sprintf("/sandboxes/%s/files?path=%s", url.PathEscape(sandboxID), url.QueryEscape(path)), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.doStream(req)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// doStream is do() for long-lived responses: it runs the request with the
// per-request client timeout cleared so Client.Timeout (default 60s) does not
// terminate a stream. The caller's context is the only deadline.
func (c *Client) doStream(req *http.Request) (*http.Response, error) {
	resp, err := c.streamClient().Do(req)
	if err != nil {
		return nil, err
	}
	return resp, checkResponse(resp)
}

// streamClient returns a shallow copy of the http client without Timeout.
func (c *Client) streamClient() *http.Client {
	sc := *c.httpClient
	sc.Timeout = 0
	return &sc
}

// ReadTextFile reads a sandbox file and decodes it as UTF-8 text.
func (c *Client) ReadTextFile(ctx context.Context, sandboxID, path string) (string, error) {
	b, err := c.ReadFile(ctx, sandboxID, path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// DeleteFileParams controls WriteFile ownership.
type WriteFileOptions struct {
	UID  *int
	GID  *int
	Mode string
}

// WriteFileBytes writes a file to the sandbox with optional owner/mode.
func (c *Client) WriteFileBytes(ctx context.Context, sandboxID, path string, content []byte, opts *WriteFileOptions) error {
	q := url.Values{"path": {path}}
	mode := "0644"
	if opts != nil {
		if opts.UID != nil {
			q.Set("uid", strconv.Itoa(*opts.UID))
		}
		if opts.GID != nil {
			q.Set("gid", strconv.Itoa(*opts.GID))
		}
		if opts.Mode != "" {
			mode = opts.Mode
		}
	}
	q.Set("mode", mode)
	return c.putRaw(ctx, fmt.Sprintf("/sandboxes/%s/files?%s", url.PathEscape(sandboxID), q.Encode()), content, "application/octet-stream")
}

// getJSON performs GET and decodes a JSON object.
func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// doJSON sends a JSON body and decodes the JSON response into out (nil skips decoding).
func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(buf)
	}
	req, err := c.newRequest(ctx, method, path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// putRaw sends a raw body with a custom content type and decodes nothing.
func (c *Client) putRaw(ctx context.Context, path string, body []byte, contentType string) error {
	req, err := c.newRequest(ctx, http.MethodPut, path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Sandbox is a stateful handle bound to one sandbox ID. Every method forwards
// to the equivalent Client method; it exists so callers do not thread the ID
// through every call, mirroring the TypeScript `Sandbox` class.
type Sandbox struct {
	ID     string
	client *Client
}

// NewSandbox returns a handle to an existing sandbox.
func NewSandbox(c *Client, sandboxID string) *Sandbox {
	return &Sandbox{ID: sandboxID, client: c}
}

// Use returns the underlying client.
func (s *Sandbox) Use() *Client { return s.client }

// Refresh re-reads the sandbox record.
func (s *Sandbox) Refresh(ctx context.Context) (*SandboxRecord, error) {
	return s.client.GetSandbox(ctx, s.ID)
}

// Kill deletes the sandbox.
func (s *Sandbox) Kill(ctx context.Context) error { return s.client.DeleteSandbox(ctx, s.ID) }

// Pause pauses the sandbox.
func (s *Sandbox) Pause(ctx context.Context) (*SandboxRecord, error) {
	return s.client.PauseSandbox(ctx, s.ID)
}

// ResetRootfs resets the sandbox's RootFS to its template image.
func (s *Sandbox) ResetRootfs(ctx context.Context) (*SandboxRecord, error) {
	return s.client.ResetRootFS(ctx, s.ID)
}

// SetTimeout extends the sandbox's idle timeout.
func (s *Sandbox) SetTimeout(ctx context.Context, seconds int) error {
	return s.client.SetTimeout(ctx, s.ID, seconds)
}

// AcquireLease acquires an exclusive lease on the sandbox.
func (s *Sandbox) AcquireLease(ctx context.Context, seconds int) error {
	return s.client.AcquireLease(ctx, s.ID, seconds)
}

// Fork creates a copy-on-write clone of the sandbox.
func (s *Sandbox) Fork(ctx context.Context) (*SandboxRecord, error) {
	return s.client.ForkSandbox(ctx, s.ID)
}

// GetHost returns the gateway host that proxies a sandbox port.
func (s *Sandbox) GetHost(ctx context.Context, port int) (string, error) {
	return s.client.GetHost(ctx, s.ID, port)
}

// CreateEndpoint returns a signed URL for a sandbox port.
func (s *Sandbox) CreateEndpoint(ctx context.Context, port, expiresInSeconds int) (*PanelEndpoint, error) {
	return s.client.GetPanelEndpoint(ctx, s.ID, port, expiresInSeconds)
}

// Commands returns the command execution namespace for this sandbox.
func (s *Sandbox) Commands() *SandboxCommands { return &SandboxCommands{s: s} }

// Files returns the file namespace for this sandbox.
func (s *Sandbox) Files() *SandboxFiles { return &SandboxFiles{s: s} }

// Code returns the code-interpreter namespace for this sandbox.
func (s *Sandbox) Code() *SandboxCode { return &SandboxCode{s: s} }

// SandboxCommands groups command operations for one sandbox.
type SandboxCommands struct{ s *Sandbox }

// Run executes a command and waits for it to finish.
func (c *SandboxCommands) Run(ctx context.Context, opts RunCommandRequest) (*CommandResult, error) {
	return c.s.client.RunCommand(ctx, c.s.ID, opts)
}

// Start starts a command in the background and returns immediately.
func (c *SandboxCommands) Start(ctx context.Context, opts RunCommandRequest) (*CommandResult, error) {
	opts.Background = true
	return c.s.client.RunCommand(ctx, c.s.ID, opts)
}

// Status returns the current status of a background command.
func (c *SandboxCommands) Status(ctx context.Context, commandID string) (*CommandInfo, error) {
	return c.s.client.GetCommandStatus(ctx, c.s.ID, commandID)
}

// Logs returns incremental output of a background command since cursor.
func (c *SandboxCommands) Logs(ctx context.Context, commandID string, cursor int) (*CommandLogs, error) {
	return c.s.client.GetCommandLogs(ctx, c.s.ID, commandID, cursor)
}

// Kill terminates a running command.
func (c *SandboxCommands) Kill(ctx context.Context, commandID string) error {
	return c.s.client.KillCommand(ctx, c.s.ID, commandID)
}

// Stream tails a background command until it exits, calling onLine for every
// new chunk of output in arrival order. It returns the final exit code.
func (c *SandboxCommands) Stream(ctx context.Context, commandID string, onLine func(chunk string)) (*CommandInfo, error) {
	return c.s.client.StreamCommand(ctx, c.s.ID, commandID, onLine)
}

// SandboxFiles groups file operations for one sandbox.
type SandboxFiles struct{ s *Sandbox }

// Write writes content to a path inside the sandbox.
func (f *SandboxFiles) Write(ctx context.Context, path string, content []byte, opts *WriteFileOptions) error {
	return f.s.client.WriteFileBytes(ctx, f.s.ID, path, content, opts)
}

// Read reads a file from the sandbox.
func (f *SandboxFiles) Read(ctx context.Context, path string) ([]byte, error) {
	return f.s.client.ReadFile(ctx, f.s.ID, path)
}

// ReadText reads a file from the sandbox as UTF-8 text.
func (f *SandboxFiles) ReadText(ctx context.Context, path string) (string, error) {
	return f.s.client.ReadTextFile(ctx, f.s.ID, path)
}

// Stream opens a file as a stream.
func (f *SandboxFiles) Stream(ctx context.Context, path string) (io.ReadCloser, error) {
	return f.s.client.StreamFile(ctx, f.s.ID, path)
}

// Remove deletes a file.
func (f *SandboxFiles) Remove(ctx context.Context, path string) error {
	return f.s.client.DeleteFile(ctx, f.s.ID, path)
}

// List lists entries under a directory.
func (f *SandboxFiles) List(ctx context.Context, path string) ([]FileEntry, error) {
	return f.s.client.ListFiles(ctx, f.s.ID, path)
}

// SandboxCode groups code-interpreter operations for one sandbox.
type SandboxCode struct{ s *Sandbox }

// Run executes code and returns the aggregated result.
func (c *SandboxCode) Run(ctx context.Context, code string, opts *RunCodeOptions) (*ExecutionResult, error) {
	return c.s.client.RunCode(ctx, c.s.ID, code, opts)
}

// Stream executes code and returns a stream of events for the caller to drain.
func (c *SandboxCode) Stream(ctx context.Context, code string, opts *RunCodeOptions) (*CodeStream, error) {
	return c.s.client.RunCodeStream(ctx, c.s.ID, code, opts)
}
