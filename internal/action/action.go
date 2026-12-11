package action

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Provenance tags the trust origin of an action's inputs.
//
// Lattice (least trusted dominates):
//
//	user_instruction < repo_content < untrusted_external
type Provenance string

const (
	// ProvenanceUserInstruction indicates direct instructions from the human operator.
	ProvenanceUserInstruction Provenance = "user_instruction"
	// ProvenanceRepoContent indicates inputs derived from checked-in repository files.
	ProvenanceRepoContent Provenance = "repo_content"
	// ProvenanceUntrustedExternal indicates inputs tainted by issues, web pages, or external tool outputs.
	ProvenanceUntrustedExternal Provenance = "untrusted_external"
)

// CombineProvenance joins multiple provenance tags using the security lattice:
// any untrusted_external (or unknown) tag taints the result as untrusted_external.
func CombineProvenance(tags ...Provenance) Provenance {
	if len(tags) == 0 {
		return ProvenanceUntrustedExternal
	}
	res := ProvenanceUserInstruction
	for _, tag := range tags {
		switch tag {
		case ProvenanceUntrustedExternal:
			return ProvenanceUntrustedExternal
		case ProvenanceRepoContent:
			res = ProvenanceRepoContent
		case ProvenanceUserInstruction:
			// stays at least current level
		default:
			return ProvenanceUntrustedExternal
		}
	}
	return res
}

// Principal identifies the actor requesting an action.
type Principal struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Role string `json:"role,omitempty"`
}

// Action models a normalized tool invocation matching schemas/action.schema.json.
type Action struct {
	Tool                  string         `json:"tool"`
	Params                map[string]any `json:"params"`
	Principal             Principal      `json:"principal"`
	RunID                 string         `json:"run_id"`
	Provenance            Provenance     `json:"provenance"`
	CapabilitiesRequested []string       `json:"capabilities_requested"`
	Timestamp             string         `json:"timestamp"`
	WorkspaceRoot         string         `json:"-"`
}

var pathParamKeys = map[string]bool{
	"path":        true,
	"file_path":   true,
	"target_path": true,
	"target":      true,
}

// NormalizeWorkspacePath cleans p and verifies it stays within workspaceRoot (or has no .. escape).
func NormalizeWorkspacePath(workspaceRoot, p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", fmt.Errorf("empty path")
	}
	cleaned := filepath.ToSlash(filepath.Clean(p))
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path %q escapes workspace", p)
	}
	if workspaceRoot == "" {
		return cleaned, nil
	}
	absRoot, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root: %w", err)
	}
	var candidate string
	if filepath.IsAbs(p) {
		candidate = filepath.Clean(p)
	} else {
		candidate = filepath.Clean(filepath.Join(absRoot, p))
	}
	rel, err := filepath.Rel(absRoot, candidate)
	if err != nil {
		return "", fmt.Errorf("relative path: %w", err)
	}
	relSlash := filepath.ToSlash(rel)
	if relSlash == ".." || strings.HasPrefix(relSlash, "../") {
		return "", fmt.Errorf("path %q escapes workspace %q", p, workspaceRoot)
	}
	return relSlash, nil
}

// Canonicalize encodes an Action into deterministic RFC 8785-style JSON bytes
// (sorted keys, normalized numbers, no whitespace) and validates workspace path params.
func Canonicalize(a Action) ([]byte, error) {
	normParams := make(map[string]any, len(a.Params))
	for k, v := range a.Params {
		if pathParamKeys[k] {
			if s, ok := v.(string); ok {
				np, err := NormalizeWorkspacePath(a.WorkspaceRoot, s)
				if err != nil {
					return nil, err
				}
				v = np
			}
		}
		normParams[k] = v
	}

	caps := slices.Clone(a.CapabilitiesRequested)
	if caps == nil {
		caps = []string{}
	}

	principalMap := map[string]any{"id": a.Principal.ID, "kind": a.Principal.Kind}
	if a.Principal.Role != "" {
		principalMap["role"] = a.Principal.Role
	}

	doc := map[string]any{
		"tool":                   a.Tool,
		"params":                 normParams,
		"principal":              principalMap,
		"run_id":                 a.RunID,
		"provenance":             string(a.Provenance),
		"capabilities_requested": caps,
		"timestamp":              a.Timestamp,
	}

	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Digest computes the approval-binding SHA-256 hex digest over canonical action, snapshotID, and policyVersion.
func Digest(a Action, snapshotID, policyVersion string) (string, error) {
	if !utf8.ValidString(snapshotID) || !utf8.ValidString(policyVersion) {
		return "", fmt.Errorf("invalid UTF-8 snapshot or policy identifier")
	}
	canon, err := Canonicalize(a)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write(canon)
	_, _ = fmt.Fprintf(h, "\x00%d:%s\x00%d:%s", len(snapshotID), snapshotID, len(policyVersion), policyVersion)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeCanonicalString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("invalid UTF-8 string in canonical JSON")
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	buf.Write(b)
	return nil
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		return writeCanonicalString(buf, val)
	case int:
		buf.WriteString(strconv.Itoa(val))
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return fmt.Errorf("non-finite float in canonical JSON")
		}
		if val == 0 {
			buf.WriteByte('0')
		} else {
			buf.WriteString(strconv.FormatFloat(val, 'g', -1, 64))
		}
	case json.Number:
		f, err := val.Float64()
		if err != nil {
			return err
		}
		return writeCanonicalJSON(buf, f)
	case []string:
		buf.WriteByte('[')
		for i, s := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, s); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return err
		}
		var generic any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err := dec.Decode(&generic); err != nil {
			return err
		}
		return writeCanonicalJSON(buf, generic)
	}
	return nil
}
