package egress

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/cubeplexai/cubepod/api/v1alpha1"
)

const maxHeaderOpValueLen = 8192

// isValidHeaderName reports whether name is a valid RFC 9110 header field name.
func isValidHeaderName(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

// compileHeaderOpRegex compiles matchRegex for a replace op and validates its size.
func compileHeaderOpRegex(op v1alpha1.HeaderOp) (*regexp.Regexp, error) {
	if op.Action != v1alpha1.HeaderOpReplace {
		return nil, nil
	}
	if strings.TrimSpace(op.MatchRegex) == "" {
		return nil, errHeaderOp("replace requires matchRegex")
	}
	if len(op.MatchRegex) > 1024 {
		return nil, errHeaderOp("matchRegex exceeds 1024 bytes")
	}
	re, err := regexp.Compile(op.MatchRegex)
	if err != nil {
		return nil, errHeaderOp("matchRegex does not compile: " + err.Error())
	}
	return re, nil
}

// ValidateHeaderOps validates operator-supplied header operations at admission.
// It rejects unknown actions, placeholder literals, hop-by-hop and pseudo-headers,
// and non-compiling regexes. Compiled regexes are returned for reuse.
func ValidateHeaderOps(ops []v1alpha1.HeaderOp) ([]*regexp.Regexp, error) {
	compiled := make([]*regexp.Regexp, len(ops))
	seen := make(map[string]struct{}, len(ops))
	for i, op := range ops {
		if op.Name != "" {
			key := strings.ToLower(strings.TrimSpace(op.Name))
			if _, dup := seen[key]; dup {
				return nil, errHeaderOp("duplicate rule name " + op.Name)
			}
			seen[key] = struct{}{}
		}
		switch op.Action {
		case v1alpha1.HeaderOpAdd, v1alpha1.HeaderOpSet, v1alpha1.HeaderOpDel, v1alpha1.HeaderOpReplace:
		default:
			return nil, errHeaderOp("unknown action " + string(op.Action))
		}
		name := strings.TrimSpace(op.Header)
		if name == "" || !isValidHeaderName(name) {
			return nil, errHeaderOp("invalid header name")
		}
		if strings.HasPrefix(name, ":") {
			return nil, errHeaderOp("pseudo-headers cannot be targeted")
		}
		lower := strings.ToLower(name)
		if isHopByHopHeader(lower) || isWebSocketHandshakeHeader(lower) {
			return nil, errHeaderOp("hop-by-hop or handshake header cannot be targeted: " + name)
		}
		if op.Action == v1alpha1.HeaderOpDel && op.Value != "" {
			return nil, errHeaderOp("del must not set value")
		}
		if len(op.Value) > maxHeaderOpValueLen {
			return nil, errHeaderOp("value exceeds 8192 bytes")
		}
		if strings.Contains(op.Value, DefaultPlaceholderPrefix) || strings.Contains(op.Value, CubePlexPlaceholderPrefix) {
			return nil, errHeaderOp("value must not contain secret placeholders")
		}
		if !isValidHeaderValue(op.Value) {
			return nil, errHeaderOp("value contains control characters")
		}
		re, err := compileHeaderOpRegex(op)
		if err != nil {
			return nil, err
		}
		compiled[i] = re
	}
	return compiled, nil
}

type headerOpError string

func (e headerOpError) Error() string { return string(e) }

func errHeaderOp(msg string) error { return headerOpError("invalid headerOp: " + msg) }

func isHopByHopHeader(lower string) bool {
	for _, h := range hopByHopHeaders {
		if strings.ToLower(h) == lower {
			return true
		}
	}
	return false
}

func isWebSocketHandshakeHeader(lower string) bool {
	switch lower {
	case "sec-websocket-key", "sec-websocket-version", "sec-websocket-protocol", "sec-websocket-extensions":
		return true
	}
	return false
}

// headerOpMatchesHost reports whether op applies to host given its match/bypass lists.
// bypassHosts wins over matchHosts.
func headerOpMatchesHost(op v1alpha1.HeaderOp, host string) bool {
	for _, p := range op.BypassHosts {
		if MatchHost(host, p) {
			return false
		}
	}
	if len(op.MatchHosts) == 0 {
		return true
	}
	for _, p := range op.MatchHosts {
		if MatchHost(host, p) {
			return true
		}
	}
	return false
}

// applyHeaderOp applies one operation in place on headers.
func applyHeaderOp(headers map[string][]string, op v1alpha1.HeaderOp, re *regexp.Regexp) {
	key := strings.ToLower(strings.TrimSpace(op.Header))
	switch op.Action {
	case v1alpha1.HeaderOpAdd:
		headers[key] = append(headers[key], op.Value)
	case v1alpha1.HeaderOpSet:
		headers[key] = []string{op.Value}
	case v1alpha1.HeaderOpDel:
		delete(headers, key)
	case v1alpha1.HeaderOpReplace:
		if re == nil {
			return
		}
		vals, ok := headers[key]
		if !ok {
			return
		}
		for i, v := range vals {
			if len(v) > maxHeaderOpValueLen {
				continue
			}
			if re.MatchString(v) {
				vals[i] = re.ReplaceAllString(v, op.Value)
			}
		}
	}
}

// ApplyHeaderOps applies headerOps (then legacy headerTransforms) to headers in place.
// Both maps are lower-cased because HTTP/2 header names are case-insensitive and the
// h2 path serializes them lowercase.
func ApplyHeaderOps(headers http.Header, policy v1alpha1.NetworkPolicySpec, host string, compiled []*regexp.Regexp) {
	if len(policy.HeaderOps) == 0 && len(policy.HeaderTransforms) == 0 {
		return
	}
	lower := make(map[string][]string, len(headers))
	for k, vs := range headers {
		lower[strings.ToLower(k)] = vs
	}
	for i, op := range policy.HeaderOps {
		if !headerOpMatchesHost(op, host) {
			continue
		}
		var re *regexp.Regexp
		if i < len(compiled) {
			re = compiled[i]
		}
		applyHeaderOp(lower, op, re)
	}
	for _, ht := range policy.HeaderTransforms {
		if !MatchHost(host, ht.Host) {
			continue
		}
		for k, v := range ht.Headers {
			lower[strings.ToLower(strings.TrimSpace(k))] = []string{v}
		}
	}
	// Write back: remove originals, re-add from lower map with canonical keys.
	for k := range headers {
		delete(headers, k)
	}
	for k, vs := range lower {
		for _, v := range vs {
			headers.Add(k, v)
		}
	}
}
