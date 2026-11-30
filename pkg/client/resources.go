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
	"time"
)

// ---------------------------------------------------------------------------
// Network policy (runtime updates)
// ---------------------------------------------------------------------------

// NetworkPolicyResponse is returned by GET/POST .../network-policy.
//
// RequiresRestart lists fields the sidecar cannot hot-reload (e.g.
// "trafficAudit.interceptPorts"); they take effect after the sandbox restarts.
// Propagation is "async" for sandboxes or "template" for template defaults.
type NetworkPolicyResponse struct {
	NetworkPolicy   map[string]any `json:"networkPolicy"`
	RequiresRestart []string       `json:"requiresRestart"`
	Propagation     string         `json:"propagation"`
}

// GetNetworkPolicy reads a sandbox's effective network policy.
func (c *Client) GetNetworkPolicy(ctx context.Context, sandboxID string) (*NetworkPolicyResponse, error) {
	var out NetworkPolicyResponse
	err := c.getJSON(ctx, fmt.Sprintf("/sandboxes/%s/network-policy", url.PathEscape(sandboxID)), &out)
	return &out, err
}

// UpdateNetworkPolicy merge-patches (RFC 7386) a running sandbox's network
// policy. Nested objects merge, nil deletes a member and arrays replace wholesale.
func (c *Client) UpdateNetworkPolicy(ctx context.Context, sandboxID string, patch map[string]any) (*NetworkPolicyResponse, error) {
	var out NetworkPolicyResponse
	err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/sandboxes/%s/network-policy", url.PathEscape(sandboxID)), patch, &out)
	return &out, err
}

// GetTemplateNetworkPolicy reads the policy new sandboxes inherit from a template.
func (c *Client) GetTemplateNetworkPolicy(ctx context.Context, templateID string) (*NetworkPolicyResponse, error) {
	var out NetworkPolicyResponse
	err := c.getJSON(ctx, fmt.Sprintf("/templates/%s/network-policy", url.PathEscape(templateID)), &out)
	return &out, err
}

// UpdateTemplateNetworkPolicy merge-patches a template's network policy.
// Sandboxes that already run keep their own policy.
func (c *Client) UpdateTemplateNetworkPolicy(ctx context.Context, templateID string, patch map[string]any) (*NetworkPolicyResponse, error) {
	var out NetworkPolicyResponse
	err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/templates/%s/network-policy", url.PathEscape(templateID)), patch, &out)
	return &out, err
}

// GetNetworkPolicy on the handle reads this sandbox's policy.
func (s *Sandbox) GetNetworkPolicy(ctx context.Context) (*NetworkPolicyResponse, error) {
	return s.client.GetNetworkPolicy(ctx, s.ID)
}

// UpdateNetworkPolicy on the handle merge-patches this sandbox's policy.
func (s *Sandbox) UpdateNetworkPolicy(ctx context.Context, patch map[string]any) (*NetworkPolicyResponse, error) {
	return s.client.UpdateNetworkPolicy(ctx, s.ID, patch)
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

// SandboxMetric is one resource usage sample of a sandbox.
type SandboxMetric struct {
	Timestamp     string  `json:"timestamp"`
	TimestampUnix int64   `json:"timestampUnix"`
	CPUCount      int     `json:"cpuCount"`
	CPUUsedPct    float64 `json:"cpuUsedPct"`
	MemUsed       int64   `json:"memUsed"`
	MemTotal      int64   `json:"memTotal"`
	MemCache      int64   `json:"memCache"`
	DiskUsed      int64   `json:"diskUsed"`
	DiskTotal     int64   `json:"diskTotal"`
}

// GetMetricsOptions filters metrics by time range. Zero times are omitted.
type GetMetricsOptions struct {
	Start time.Time
	End   time.Time
}

// GetMetrics returns resource usage samples for a sandbox.
func (c *Client) GetMetrics(ctx context.Context, sandboxID string, opts *GetMetricsOptions) ([]SandboxMetric, error) {
	q := url.Values{}
	if opts != nil {
		if !opts.Start.IsZero() {
			q.Set("start", FormatMetricTime(opts.Start))
		}
		if !opts.End.IsZero() {
			q.Set("end", FormatMetricTime(opts.End))
		}
	}
	path := fmt.Sprintf("/sandboxes/%s/metrics", url.PathEscape(sandboxID))
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out struct {
		Metrics []SandboxMetric `json:"metrics"`
	}
	if err := c.getJSON(ctx, path, &out); err != nil {
		return nil, err
	}
	return out.Metrics, nil
}

// GetMetrics on the handle returns this sandbox's samples.
func (s *Sandbox) GetMetrics(ctx context.Context, opts *GetMetricsOptions) ([]SandboxMetric, error) {
	return s.client.GetMetrics(ctx, s.ID, opts)
}

// ---------------------------------------------------------------------------
// Desktop
// ---------------------------------------------------------------------------

// StartDesktopOptions configures a desktop session.
type StartDesktopOptions struct {
	Resolution       string
	InitialURL       string
	ExpiresInSeconds int
	Transport        string // "novnc" or "webrtc"
}

// DesktopSession describes a started desktop.
type DesktopSession struct {
	Status         string `json:"status"`
	DesktopURL     string `json:"desktopUrl"`
	TerminalURL    string `json:"terminalUrl"`
	CdpURL         string `json:"cdpUrl"`
	WebRTCURL      string `json:"webrtcUrl,omitempty"`
	TransportUsed  string `json:"transportUsed,omitempty"`
	FallbackReason string `json:"fallbackReason,omitempty"`
	ExpiresAt      string `json:"expiresAt,omitempty"`
}

func (o StartDesktopOptions) wire() map[string]any {
	m := map[string]any{}
	if o.Resolution != "" {
		m["resolution"] = o.Resolution
	}
	if o.InitialURL != "" {
		m["initialUrl"] = o.InitialURL
	}
	if o.ExpiresInSeconds > 0 {
		m["expiresInSeconds"] = o.ExpiresInSeconds
	}
	if o.Transport != "" {
		m["transport"] = o.Transport
	}
	return m
}

// StartDesktop starts an interactive desktop in the sandbox.
func (c *Client) StartDesktop(ctx context.Context, sandboxID string, opts StartDesktopOptions) (*DesktopSession, error) {
	var out DesktopSession
	err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/sandboxes/%s/desktop/start", url.PathEscape(sandboxID)), opts.wire(), &out)
	return &out, err
}

// GetDesktopStatus returns the current desktop session state.
func (c *Client) GetDesktopStatus(ctx context.Context, sandboxID string) (map[string]any, error) {
	var out map[string]any
	err := c.getJSON(ctx, fmt.Sprintf("/sandboxes/%s/desktop/status", url.PathEscape(sandboxID)), &out)
	return out, err
}

// StopDesktop stops the sandbox's desktop session.
func (c *Client) StopDesktop(ctx context.Context, sandboxID string) error {
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/sandboxes/%s/desktop/stop", url.PathEscape(sandboxID)), nil, nil)
}

// StartDesktop on the handle starts this sandbox's desktop.
func (s *Sandbox) StartDesktop(ctx context.Context, opts StartDesktopOptions) (*DesktopSession, error) {
	return s.client.StartDesktop(ctx, s.ID, opts)
}

// GetDesktopStatus on the handle reads this sandbox's desktop state.
func (s *Sandbox) GetDesktopStatus(ctx context.Context) (map[string]any, error) {
	return s.client.GetDesktopStatus(ctx, s.ID)
}

// StopDesktop on the handle stops this sandbox's desktop.
func (s *Sandbox) StopDesktop(ctx context.Context) error { return s.client.StopDesktop(ctx, s.ID) }

// ---------------------------------------------------------------------------
// Secrets (CEP-0027)
// ---------------------------------------------------------------------------

// SecretInfo is a write-only secret bound to the API key's tenant.
type SecretInfo struct {
	SecretID       string            `json:"secretID"`
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	CurrentVersion int               `json:"currentVersion"`
	Version        int               `json:"version"`
	Metadata       map[string]string `json:"metadata"`
	CreatedAt      string            `json:"createdAt,omitempty"`
	UpdatedAt      string            `json:"updatedAt,omitempty"`
}

type rawSecretInfo struct {
	SecretID       string            `json:"secretID"`
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	CurrentVersion *int              `json:"currentVersion"`
	Version        *int              `json:"version"`
	Metadata       map[string]string `json:"metadata"`
	CreatedAt      string            `json:"createdAt"`
	UpdatedAt      string            `json:"updatedAt"`
}

// UnmarshalJSON accepts both the canonical secretID/currentVersion and the
// id/version spellings and fills both views.
func (s *SecretInfo) UnmarshalJSON(data []byte) error {
	var raw rawSecretInfo
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.SecretID = raw.SecretID
	if s.SecretID == "" {
		s.SecretID = raw.ID
	}
	s.ID = s.SecretID
	s.Name = raw.Name
	s.CurrentVersion = 1
	if raw.CurrentVersion != nil {
		s.CurrentVersion = *raw.CurrentVersion
	} else if raw.Version != nil {
		s.CurrentVersion = *raw.Version
	}
	s.Version = s.CurrentVersion
	if raw.Metadata != nil {
		s.Metadata = raw.Metadata
	} else {
		s.Metadata = map[string]string{}
	}
	s.CreatedAt, s.UpdatedAt = raw.CreatedAt, raw.UpdatedAt
	return nil
}

// ListSecretsOptions paginates GET /secrets.
type ListSecretsOptions struct {
	Limit     int
	NextToken string
}

// SecretPage is one page of secrets.
type SecretPage struct {
	Items     []SecretInfo
	NextToken string
}

// CreateSecret creates a write-only secret.
func (c *Client) CreateSecret(ctx context.Context, name, value string) (*SecretInfo, error) {
	var out SecretInfo
	err := c.doJSON(ctx, http.MethodPost, "/secrets", map[string]string{"name": name, "value": value}, &out)
	return &out, err
}

// ListSecretsPage lists one page of secrets. The next token comes from the
// X-Next-Token header or the body's nextToken field. Accepts a bare array or
// {"secrets": [...], "nextToken": "..."}.
func (c *Client) ListSecretsPage(ctx context.Context, opts ListSecretsOptions) (*SecretPage, error) {
	q := url.Values{}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.NextToken != "" {
		q.Set("nextToken", opts.NextToken)
	}
	path := "/secrets"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	page := &SecretPage{Items: []SecretInfo{}}
	var arr []SecretInfo
	if json.Unmarshal(raw, &arr) == nil && arr != nil {
		page.Items = arr
	} else {
		var wrapped struct {
			Secrets   []SecretInfo `json:"secrets"`
			Items     []SecretInfo `json:"items"`
			NextToken string       `json:"nextToken"`
		}
		if err := json.Unmarshal(raw, &wrapped); err != nil {
			return nil, err
		}
		if len(wrapped.Secrets) > 0 {
			page.Items = wrapped.Secrets
		} else {
			page.Items = wrapped.Items
		}
		page.NextToken = wrapped.NextToken
	}
	if h := resp.Header.Get("X-Next-Token"); h != "" {
		page.NextToken = h
	}
	return page, nil
}

// ListSecrets lists all secrets of the tenant (auto-paginates).
func (c *Client) ListSecrets(ctx context.Context) ([]SecretInfo, error) {
	var all []SecretInfo
	token := ""
	for {
		page, err := c.ListSecretsPage(ctx, ListSecretsOptions{NextToken: token})
		if err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextToken == "" {
			return all, nil
		}
		token = page.NextToken
	}
}

// GetSecret reads a secret's metadata (never its value).
func (c *Client) GetSecret(ctx context.Context, secretID string) (*SecretInfo, error) {
	var out SecretInfo
	err := c.getJSON(ctx, fmt.Sprintf("/secrets/%s", url.PathEscape(secretID)), &out)
	return &out, err
}

// UpdateSecret rotates a secret's value.
func (c *Client) UpdateSecret(ctx context.Context, secretID, value string) (*SecretInfo, error) {
	var out SecretInfo
	err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/secrets/%s", url.PathEscape(secretID)), map[string]string{"value": value}, &out)
	return &out, err
}

// DeleteSecret removes a secret.
func (c *Client) DeleteSecret(ctx context.Context, secretID string) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/secrets/%s", url.PathEscape(secretID)), nil, nil)
}

// FillSecret returns the placeholder an agent uses to reference a secret.
func FillSecret(name string) string { return "${e2b.secrets." + name + "}" }

// ---------------------------------------------------------------------------
// Volumes
// ---------------------------------------------------------------------------

// VolumeInfo is a durable volume.
type VolumeInfo struct {
	VolumeID string `json:"volumeID"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Token    string `json:"token,omitempty"`
}

// UnmarshalJSON accepts volumeID or id.
func (v *VolumeInfo) UnmarshalJSON(data []byte) error {
	var raw struct {
		VolumeID string `json:"volumeID"`
		ID       string `json:"id"`
		Name     string `json:"name"`
		Token    string `json:"token"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	v.VolumeID = raw.VolumeID
	if v.VolumeID == "" {
		v.VolumeID = raw.ID
	}
	v.ID = v.VolumeID
	v.Name, v.Token = raw.Name, raw.Token
	return nil
}

// CreateVolume creates a durable volume.
func (c *Client) CreateVolume(ctx context.Context, name string) (*VolumeInfo, error) {
	var out VolumeInfo
	err := c.doJSON(ctx, http.MethodPost, "/volumes", map[string]string{"name": name}, &out)
	return &out, err
}

// ListVolumes lists the tenant's volumes.
func (c *Client) ListVolumes(ctx context.Context) ([]VolumeInfo, error) {
	var out []VolumeInfo
	err := c.getJSON(ctx, "/volumes", &out)
	return out, err
}

// GetVolume reads a volume (including its content token).
func (c *Client) GetVolume(ctx context.Context, volumeID string) (*VolumeInfo, error) {
	var out VolumeInfo
	err := c.getJSON(ctx, fmt.Sprintf("/volumes/%s", url.PathEscape(volumeID)), &out)
	return &out, err
}

// DeleteVolume removes a volume.
func (c *Client) DeleteVolume(ctx context.Context, volumeID string) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/volumes/%s", url.PathEscape(volumeID)), nil, nil)
}

// WriteVolumeFileOptions controls owner/mode and the content token.
type WriteVolumeFileOptions struct {
	Token string
	UID   *int
	GID   *int
	Mode  string
	Force bool
}

// WriteVolumeFile writes a file into a volume through the content endpoint.
// If opts.Token is empty the token is fetched with GetVolume.
func (c *Client) WriteVolumeFile(ctx context.Context, volumeID, path string, content []byte, opts *WriteVolumeFileOptions) error {
	token := ""
	q := url.Values{"path": {path}}
	if opts != nil {
		token = opts.Token
		if opts.UID != nil {
			q.Set("uid", strconv.Itoa(*opts.UID))
		}
		if opts.GID != nil {
			q.Set("gid", strconv.Itoa(*opts.GID))
		}
		if opts.Mode != "" {
			q.Set("mode", opts.Mode)
		}
		if opts.Force {
			q.Set("force", "true")
		}
	}
	if token == "" {
		vol, err := c.GetVolume(ctx, volumeID)
		if err != nil {
			return err
		}
		if vol.Token == "" {
			return fmt.Errorf("volume %s did not return a content token", volumeID)
		}
		token = vol.Token
	}
	req, err := c.newRequest(ctx, http.MethodPut, fmt.Sprintf("/volumecontent/%s/file?%s", url.PathEscape(volumeID), q.Encode()), bytes.NewReader(content))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// ReadVolumeFile reads a file from a volume through the content endpoint.
func (c *Client) ReadVolumeFile(ctx context.Context, volumeID, path string) ([]byte, error) {
	vol, err := c.GetVolume(ctx, volumeID)
	if err != nil {
		return nil, err
	}
	if vol.Token == "" {
		return nil, fmt.Errorf("volume %s did not return a content token", volumeID)
	}
	req, err := c.newRequest(ctx, http.MethodGet, fmt.Sprintf("/volumecontent/%s/file?%s", url.PathEscape(volumeID), url.Values{"path": {path}}.Encode()), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+vol.Token)
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// ---------------------------------------------------------------------------
// Lifecycle events
// ---------------------------------------------------------------------------

// LifecycleEvent is one sandbox lifecycle event.
type LifecycleEvent struct {
	Version            string         `json:"version"`
	ID                 string         `json:"id"`
	Type               string         `json:"type"`
	Timestamp          string         `json:"timestamp"`
	EventCategory      string         `json:"eventCategory"`
	EventLabel         string         `json:"eventLabel"`
	SandboxID          string         `json:"sandboxId"`
	SandboxTeamID      string         `json:"sandboxTeamId,omitempty"`
	SandboxTemplateID  string         `json:"sandboxTemplateId,omitempty"`
	SandboxBuildID     string         `json:"sandboxBuildId,omitempty"`
	SandboxExecutionID string         `json:"sandboxExecutionId,omitempty"`
	EventData          map[string]any `json:"eventData,omitempty"`
}

// ListSandboxEventsOptions filters and paginates sandbox events.
type ListSandboxEventsOptions struct {
	EventType string
	Limit     int
	NextToken string
}

// ListEventsOptions filters tenant-wide events.
type ListEventsOptions struct {
	SandboxID string
	EventType string
	Limit     int
	NextToken string
}

// EventPage is one page of lifecycle events.
type EventPage struct {
	Items     []LifecycleEvent
	NextToken string
}

// ListSandboxEventsPage lists one page of a sandbox's events.
func (c *Client) ListSandboxEventsPage(ctx context.Context, sandboxID string, opts ListSandboxEventsOptions) (*EventPage, error) {
	q := url.Values{}
	if opts.EventType != "" {
		q.Set("eventType", opts.EventType)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.NextToken != "" {
		q.Set("nextToken", opts.NextToken)
	}
	path := fmt.Sprintf("/sandboxes/%s/events", url.PathEscape(sandboxID))
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return c.eventPage(ctx, path)
}

// ListSandboxEvents lists all events of a sandbox (auto-paginates).
func (c *Client) ListSandboxEvents(ctx context.Context, sandboxID string, opts ListSandboxEventsOptions) ([]LifecycleEvent, error) {
	var all []LifecycleEvent
	token := opts.NextToken
	for {
		opts.NextToken = token
		page, err := c.ListSandboxEventsPage(ctx, sandboxID, opts)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextToken == "" {
			return all, nil
		}
		token = page.NextToken
	}
}

// ListEventsPage lists one page of the tenant's events.
func (c *Client) ListEventsPage(ctx context.Context, opts ListEventsOptions) (*EventPage, error) {
	q := url.Values{}
	if opts.SandboxID != "" {
		q.Set("sandboxID", opts.SandboxID)
	}
	if opts.EventType != "" {
		q.Set("eventType", opts.EventType)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.NextToken != "" {
		q.Set("nextToken", opts.NextToken)
	}
	path := "/events"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return c.eventPage(ctx, path)
}

// ListEvents lists all of the tenant's events (auto-paginates).
func (c *Client) ListEvents(ctx context.Context, opts ListEventsOptions) ([]LifecycleEvent, error) {
	var all []LifecycleEvent
	token := opts.NextToken
	for {
		opts.NextToken = token
		page, err := c.ListEventsPage(ctx, opts)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextToken == "" {
			return all, nil
		}
		token = page.NextToken
	}
}

// ListEventsPage on the handle lists this sandbox's events.
func (s *Sandbox) ListEventsPage(ctx context.Context, opts ListSandboxEventsOptions) (*EventPage, error) {
	return s.client.ListSandboxEventsPage(ctx, s.ID, opts)
}

// ListEvents on the handle lists all of this sandbox's events.
func (s *Sandbox) ListEvents(ctx context.Context, opts ListSandboxEventsOptions) ([]LifecycleEvent, error) {
	return s.client.ListSandboxEvents(ctx, s.ID, opts)
}

func (c *Client) eventPage(ctx context.Context, path string) (*EventPage, error) {
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	page := &EventPage{Items: []LifecycleEvent{}}
	var arr []LifecycleEvent
	if json.Unmarshal(raw, &arr) == nil && arr != nil {
		page.Items = arr
	} else {
		var wrapped struct {
			Events    []LifecycleEvent `json:"events"`
			Items     []LifecycleEvent `json:"items"`
			NextToken string           `json:"nextToken"`
		}
		if err := json.Unmarshal(raw, &wrapped); err != nil {
			return nil, err
		}
		if len(wrapped.Events) > 0 {
			page.Items = wrapped.Events
		} else {
			page.Items = wrapped.Items
		}
		page.NextToken = wrapped.NextToken
	}
	if h := resp.Header.Get("X-Next-Token"); h != "" {
		page.NextToken = h
	}
	return page, nil
}

// ---------------------------------------------------------------------------
// Webhooks
// ---------------------------------------------------------------------------

// WebhookInfo is a lifecycle webhook subscription.
type WebhookInfo struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	URL          string   `json:"url"`
	Events       []string `json:"events"`
	Enabled      bool     `json:"enabled"`
	SignatureKey string   `json:"signatureKey,omitempty"`
	CreatedAt    string   `json:"createdAt,omitempty"`
	UpdatedAt    string   `json:"updatedAt,omitempty"`
}

// CreateWebhookRequest registers a webhook.
type CreateWebhookRequest struct {
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled,omitempty"`
}

// UpdateWebhookRequest changes a webhook; nil fields are left untouched.
type UpdateWebhookRequest struct {
	URL          *string  `json:"url,omitempty"`
	Events       []string `json:"events,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
	RotateSecret bool     `json:"rotateSecret,omitempty"`
}

// CreateWebhook registers a webhook (enabled by default).
func (c *Client) CreateWebhook(ctx context.Context, req CreateWebhookRequest) (*WebhookInfo, error) {
	if req.Enabled == nil {
		t := true
		req.Enabled = &t
	}
	var out WebhookInfo
	err := c.doJSON(ctx, http.MethodPost, "/webhooks", req, &out)
	return &out, err
}

// ListWebhooks lists the tenant's webhooks.
func (c *Client) ListWebhooks(ctx context.Context) ([]WebhookInfo, error) {
	var out []WebhookInfo
	err := c.getJSON(ctx, "/webhooks", &out)
	return out, err
}

// GetWebhook reads one webhook.
func (c *Client) GetWebhook(ctx context.Context, webhookID string) (*WebhookInfo, error) {
	var out WebhookInfo
	err := c.getJSON(ctx, fmt.Sprintf("/webhooks/%s", url.PathEscape(webhookID)), &out)
	return &out, err
}

// UpdateWebhook updates a webhook.
func (c *Client) UpdateWebhook(ctx context.Context, webhookID string, req UpdateWebhookRequest) (*WebhookInfo, error) {
	var out WebhookInfo
	err := c.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/webhooks/%s", url.PathEscape(webhookID)), req, &out)
	return &out, err
}

// DeleteWebhook removes a webhook.
func (c *Client) DeleteWebhook(ctx context.Context, webhookID string) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/webhooks/%s", url.PathEscape(webhookID)), nil, nil)
}
