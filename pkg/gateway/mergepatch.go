package gateway

import (
	"encoding/json"
	"fmt"
)

// mergeJSONPatch applies a JSON Merge Patch (RFC 7386) to a JSON object:
//
//   - a member in the patch whose value is an object is merged recursively
//     into the corresponding member of the target;
//   - a member with any other value (scalar, array) replaces the target's;
//   - a member set to null removes it from the target.
//
// Arrays are replaced wholesale: there is no meaningful "merge" for lists
// such as headerOps or allowHosts. The patch document itself must be an
// object; patches that are not objects are rejected so a mistyped body
// cannot silently replace the whole policy.
func mergeJSONPatch(target json.RawMessage, patch json.RawMessage) (json.RawMessage, error) {
	var dst map[string]json.RawMessage
	if len(target) > 0 {
		if err := json.Unmarshal(target, &dst); err != nil {
			return nil, fmt.Errorf("current policy is not a JSON object: %w", err)
		}
	}
	if dst == nil {
		dst = map[string]json.RawMessage{}
	}
	var pd map[string]json.RawMessage
	if err := json.Unmarshal(patch, &pd); err != nil {
		return nil, fmt.Errorf("patch must be a JSON object: %w", err)
	}
	if pd == nil {
		return nil, fmt.Errorf("patch must be a JSON object, got null")
	}
	merged, err := mergeMaps(dst, pd)
	if err != nil {
		return nil, err
	}
	return json.Marshal(merged)
}

func mergeMaps(dst, patch map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	for k, pv := range patch {
		if string(pv) == "null" {
			delete(dst, k)
			continue
		}
		var po, to map[string]json.RawMessage
		pIsObj := json.Unmarshal(pv, &po) == nil && po != nil
		tIsObj := false
		if existing, ok := dst[k]; ok {
			tIsObj = json.Unmarshal(existing, &to) == nil && to != nil
		}
		if pIsObj && tIsObj {
			nested, err := mergeMaps(to, po)
			if err != nil {
				return nil, err
			}
			enc, err := json.Marshal(nested)
			if err != nil {
				return nil, err
			}
			dst[k] = enc
			continue
		}
		dst[k] = pv
	}
	return dst, nil
}
