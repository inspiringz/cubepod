package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// CodeOutputMessage is one stdout/stderr chunk emitted by the interpreter.
type CodeOutputMessage struct {
	Text      string `json:"text"`
	Line      string `json:"line"`
	Timestamp int64  `json:"timestamp,omitempty"`
	Error     bool   `json:"error"`
}

// CodeResult is a rich result (text, image, HTML) produced by the interpreter.
type CodeResult struct {
	Text         string         `json:"text,omitempty"`
	PNG          string         `json:"png,omitempty"`
	HTML         string         `json:"html,omitempty"`
	IsMainResult bool           `json:"isMainResult"`
	Raw          map[string]any `json:"raw"`
}

// CodeExecutionError describes an interpreter failure.
type CodeExecutionError struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Traceback string `json:"traceback"`
	ExitCode  *int   `json:"exitCode,omitempty"`
}

func (e *CodeExecutionError) Error() string {
	return e.Name + ": " + e.Value
}

// ExecutionResult aggregates a streamed code execution.
type ExecutionResult struct {
	Logs           CodeLogs     `json:"logs"`
	Stdout         string       `json:"stdout"`
	Stderr         string       `json:"stderr"`
	Results        []CodeResult `json:"results"`
	Error          *CodeExecutionError
	ExecutionCount *int
	Text           string `json:"text"`
}

// CodeLogs holds the stdout/stderr lines of an execution.
type CodeLogs struct {
	Stdout []string `json:"stdout"`
	Stderr []string `json:"stderr"`
}

// RunCodeOptions configures a code execution.
type RunCodeOptions struct {
	ContextID string
	Language  string
	EnvVars   map[string]string
}

// CodeEvent is one decoded NDJSON event from /code/execute.
//
// The gateway and the E2B interpreter disagree on spelling for a few fields
// (`exitCode` vs `exit_code`, `executionCount` vs `execution_count`), and
// "result" events use the snake-case `is_main_result`. A custom unmarshaler
// fills both views so callers never have to care.
type CodeEvent struct {
	Type            string `json:"type"`
	Text            string `json:"text"`
	Timestamp       int64  `json:"timestamp,omitempty"`
	PNG             string `json:"png,omitempty"`
	HTML            string `json:"html,omitempty"`
	IsMainResult    *bool  `json:"-"`
	IsMainResultAlt *bool  `json:"-"`
	Name            string `json:"name,omitempty"`
	Value           string `json:"value,omitempty"`
	Traceback       string `json:"traceback,omitempty"`
	ExitCode        *int   `json:"exitCode,omitempty"`
	ExitCodeAlt     *int   `json:"-"`
	ExecutionCount  *int   `json:"executionCount,omitempty"`
	ExecutionCountA *int   `json:"-"`
}

// UnmarshalJSON decodes both spellings into the canonical fields.
func (e *CodeEvent) UnmarshalJSON(data []byte) error {
	type alias CodeEvent
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	var extra struct {
		IsMainResult   *bool `json:"is_main_result"`
		ExitCodeAlt    *int  `json:"exit_code"`
		ExecutionCount *int  `json:"execution_count"`
	}
	if err := json.Unmarshal(data, &extra); err != nil {
		return err
	}
	*e = CodeEvent(a)
	if e.IsMainResult == nil {
		e.IsMainResult = extra.IsMainResult
	}
	e.IsMainResultAlt = e.IsMainResult
	e.ExitCodeAlt = firstInt(e.ExitCode, extra.ExitCodeAlt)
	if e.ExitCode == nil {
		e.ExitCode = e.ExitCodeAlt
	}
	e.ExecutionCountA = firstInt(e.ExecutionCount, extra.ExecutionCount)
	if e.ExecutionCount == nil {
		e.ExecutionCount = e.ExecutionCountA
	}
	return nil
}

func firstInt(a, b *int) *int {
	if a != nil {
		return a
	}
	return b
}

// CodeStream is an iterator over the NDJSON events of a running execution.
// Call Next until it returns io.EOF; always call Close.
type CodeStream struct {
	resp   *http.Response
	sc     *bufio.Scanner
	event  CodeEvent
	err    error
	closed bool
}

// Next decodes the next event. It returns io.EOF when the stream ends.
func (s *CodeStream) Next() (*CodeEvent, error) {
	if s.err != nil {
		return nil, s.err
	}
	if !s.sc.Scan() {
		if err := s.sc.Err(); err != nil {
			s.err = err
		} else {
			s.err = io.EOF
		}
		return nil, s.err
	}
	line := strings.TrimSpace(s.sc.Text())
	if line == "" {
		return s.Next()
	}
	s.event = CodeEvent{}
	if err := json.Unmarshal([]byte(line), &s.event); err != nil {
		s.err = fmt.Errorf("decode code event %q: %w", line, err)
		return nil, s.err
	}
	return &s.event, nil
}

// Close releases the underlying response body.
func (s *CodeStream) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.err = io.EOF
	return s.resp.Body.Close()
}

// RunCodeStream starts a code execution and returns its event stream.
func (c *Client) RunCodeStream(ctx context.Context, sandboxID, code string, opts *RunCodeOptions) (*CodeStream, error) {
	payload := map[string]any{"code": code}
	if opts != nil {
		if opts.ContextID != "" {
			payload["context_id"] = opts.ContextID
		}
		if opts.Language != "" {
			payload["language"] = opts.Language
		}
		if len(opts.EnvVars) > 0 {
			payload["env_vars"] = opts.EnvVars
		}
	}
	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := c.newRequest(ctx, http.MethodPost, fmt.Sprintf("/sandboxes/%s/code/execute", url.PathEscape(sandboxID)), bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/x-ndjson, application/json")
	// A long-running execution must not be cut off by the client's overall
	// Timeout; the context is the only deadline.
	resp, err := c.doStream(req)
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	return &CodeStream{resp: resp, sc: sc}, nil
}

// RunCode executes code and aggregates the stream into an ExecutionResult.
func (c *Client) RunCode(ctx context.Context, sandboxID, code string, opts *RunCodeOptions) (*ExecutionResult, error) {
	stream, err := c.RunCodeStream(ctx, sandboxID, code, opts)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	res := &ExecutionResult{Results: []CodeResult{}}
	// Defensive: the endpoint normally streams NDJSON, but a single JSON object
	// (or array of events) is accepted the same way the TypeScript SDK does.
	if ct := stream.resp.Header.Get("Content-Type"); ct != "" && !strings.Contains(ct, "ndjson") && strings.Contains(ct, "json") {
		raw, err := io.ReadAll(stream.resp.Body)
		if err != nil {
			return nil, err
		}
		var one CodeEvent
		if json.Unmarshal(raw, &one) == nil && one.Type != "" {
			aggregateCodeEvent(res, &one)
		} else {
			var many []CodeEvent
			if err := json.Unmarshal(raw, &many); err != nil {
				return nil, fmt.Errorf("decode code response: %w", err)
			}
			for i := range many {
				aggregateCodeEvent(res, &many[i])
			}
		}
		return finishExecutionResult(res), nil
	}
	for {
		ev, err := stream.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		aggregateCodeEvent(res, ev)
	}
	return finishExecutionResult(res), nil
}

func finishExecutionResult(res *ExecutionResult) *ExecutionResult {
	res.Stdout = strings.Join(res.Logs.Stdout, "")
	res.Stderr = strings.Join(res.Logs.Stderr, "")
	// Same as the TypeScript SDK: the last result's text wins, else stdout.
	res.Text = res.Stdout
	if n := len(res.Results); n > 0 && res.Results[n-1].Text != "" {
		res.Text = res.Results[n-1].Text
	}
	return res
}

func aggregateCodeEvent(res *ExecutionResult, ev *CodeEvent) {
	switch ev.Type {
	case "stdout":
		res.Logs.Stdout = append(res.Logs.Stdout, ev.Text)
	case "stderr":
		res.Logs.Stderr = append(res.Logs.Stderr, ev.Text)
	case "result":
		main := true
		if ev.IsMainResult != nil {
			main = *ev.IsMainResult
		}
		raw := map[string]any{}
		_ = json.Unmarshal([]byte(mustJSON(ev)), &raw)
		res.Results = append(res.Results, CodeResult{
			Text: ev.Text, PNG: ev.PNG, HTML: ev.HTML, IsMainResult: main, Raw: raw,
		})
	case "error":
		res.Error = &CodeExecutionError{Name: ev.Name, Value: ev.Value, Traceback: ev.Traceback, ExitCode: ev.ExitCode}
		if res.Error.Name == "" {
			res.Error.Name = "ExecutionError"
		}
	case "number_of_executions":
		res.ExecutionCount = ev.ExecutionCount
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// StreamCommand tails a background command until it exits. onLine is invoked
// for every new chunk of output (stdout and stderr interleaved as delivered
// by podd). It returns the final CommandInfo. Polling every 300ms.
func (c *Client) StreamCommand(ctx context.Context, sandboxID, commandID string, onLine func(chunk string)) (*CommandInfo, error) {
	return c.StreamCommandInterval(ctx, sandboxID, commandID, onLine, 300*time.Millisecond)
}

// StreamCommandInterval is StreamCommand with a custom poll interval.
func (c *Client) StreamCommandInterval(ctx context.Context, sandboxID, commandID string, onLine func(chunk string), interval time.Duration) (*CommandInfo, error) {
	if interval <= 0 {
		interval = 300 * time.Millisecond
	}
	cursor := 0
	var output strings.Builder
	for {
		logs, err := c.GetCommandLogs(ctx, sandboxID, commandID, cursor)
		if err != nil {
			return nil, err
		}
		if logs.Content != "" {
			output.WriteString(logs.Content)
			if onLine != nil {
				onLine(logs.Content)
			}
		}
		cursor = logs.Cursor
		if !logs.Running {
			return &CommandInfo{
				ID: logs.ID, PID: 0, ExitCode: logs.ExitCode, Running: false, Cursor: logs.Cursor, Output: output.String(),
			}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}
}

// CodeContext is a persistent interpreter context.
type CodeContext struct {
	ID       string `json:"id"`
	Language string `json:"language"`
	Cwd      string `json:"cwd"`
}

// CreateContextOptions configures a new interpreter context.
type CreateContextOptions struct {
	ID       string `json:"id,omitempty"`
	Language string `json:"language,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
}

// CreateContext creates a persistent code-interpreter context.
func (c *Client) CreateContext(ctx context.Context, sandboxID string, opts CreateContextOptions) (*CodeContext, error) {
	var out CodeContext
	err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/sandboxes/%s/code/contexts", url.PathEscape(sandboxID)), opts, &out)
	return &out, err
}

// ListContexts lists the interpreter contexts of a sandbox.
func (c *Client) ListContexts(ctx context.Context, sandboxID string) ([]CodeContext, error) {
	var out []CodeContext
	err := c.getJSON(ctx, fmt.Sprintf("/sandboxes/%s/code/contexts", url.PathEscape(sandboxID)), &out)
	return out, err
}

// GetContext reads one interpreter context.
func (c *Client) GetContext(ctx context.Context, sandboxID, contextID string) (*CodeContext, error) {
	var out CodeContext
	err := c.getJSON(ctx, fmt.Sprintf("/sandboxes/%s/code/contexts/%s", url.PathEscape(sandboxID), url.PathEscape(contextID)), &out)
	return &out, err
}

// RestartContext restarts an interpreter context.
func (c *Client) RestartContext(ctx context.Context, sandboxID, contextID string) (*CodeContext, error) {
	var out CodeContext
	err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/sandboxes/%s/code/contexts/%s/restart", url.PathEscape(sandboxID), url.PathEscape(contextID)), nil, &out)
	return &out, err
}

// DeleteContext removes an interpreter context.
func (c *Client) DeleteContext(ctx context.Context, sandboxID, contextID string) error {
	return c.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/sandboxes/%s/code/contexts/%s", url.PathEscape(sandboxID), url.PathEscape(contextID)), nil, nil)
}

// FormatMetricTime renders a metrics start/end parameter the way the gateway
// expects: unix seconds (int) or an RFC 3339 string.
func FormatMetricTime(t time.Time) string {
	return strconv.FormatInt(t.Unix(), 10)
}
