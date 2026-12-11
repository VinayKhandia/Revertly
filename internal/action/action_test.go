package action_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/your-org/revertly/internal/action"
)

func TestDigestDeterministicAndSensitive(t *testing.T) {
	t.Parallel()

	a1 := action.Action{
		Tool: "edit_file",
		Params: map[string]any{
			"b": 2.0,
			"a": "hello",
			"nested": map[string]any{
				"z": true,
				"y": 10,
			},
		},
		Principal:             action.Principal{ID: "coder-1", Kind: "agent", Role: "developer"},
		RunID:                 "run-001",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"workspace.write"},
		Timestamp:             "2026-11-28T01:00:00Z",
	}

	a2 := action.Action{
		Tool: "edit_file",
		Params: map[string]any{
			"nested": map[string]any{
				"y": 10.0,
				"z": true,
			},
			"a": "hello",
			"b": 2,
		},
		Principal:             action.Principal{ID: "coder-1", Kind: "agent", Role: "developer"},
		RunID:                 "run-001",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"workspace.write"},
		Timestamp:             "2026-11-28T01:00:00Z",
	}

	d1, err := action.Digest(a1, "snap-1", "v1.0.0")
	if err != nil {
		t.Fatalf("Digest a1: %v", err)
	}
	d2, err := action.Digest(a2, "snap-1", "v1.0.0")
	if err != nil {
		t.Fatalf("Digest a2: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("expected identical digests for different key order/number formatting: %s != %s", d1, d2)
	}

	a3 := a1
	a3.Params = map[string]any{"a": "changed", "b": 2}
	d3, err := action.Digest(a3, "snap-1", "v1.0.0")
	if err != nil {
		t.Fatalf("Digest a3: %v", err)
	}
	if d3 == d1 {
		t.Fatal("expected param change to alter digest")
	}

	// Null bytes in snapshotID vs policyVersion must remain domain-separated.
	dBound1, err := action.Digest(a1, "snap\x00a", "pol")
	if err != nil {
		t.Fatalf("Digest dBound1: %v", err)
	}
	dBound2, err := action.Digest(a1, "snap", "a\x00pol")
	if err != nil {
		t.Fatalf("Digest dBound2: %v", err)
	}
	if dBound1 == dBound2 {
		t.Fatal("expected distinct digests across null-byte snapshot/policy boundary")
	}

	// Invalid UTF-8 strings must fail closed rather than lossy replacement to U+FFFD.
	aBadUTF8 := a1
	aBadUTF8.Params = map[string]any{"raw": "\xe1"}
	if _, err := action.Digest(aBadUTF8, "snap-1", "v1.0.0"); err == nil {
		t.Fatal("expected invalid UTF-8 param string to be rejected")
	}
}

func TestPathNormalizationAndTraversalRejection(t *testing.T) {
	t.Parallel()

	ws := t.TempDir()
	a := action.Action{
		Tool:          "edit_file",
		Params:        map[string]any{"path": "../../etc/passwd"},
		Principal:     action.Principal{ID: "coder-1", Kind: "agent"},
		RunID:         "run-1",
		Provenance:    action.ProvenanceUserInstruction,
		Timestamp:     "2026-11-28T01:00:00Z",
		WorkspaceRoot: ws,
	}
	if _, err := action.Canonicalize(a); err == nil {
		t.Fatal("expected path traversal to be rejected")
	}

	a.Params = map[string]any{"path": "./internal/../cmd/main.go"}
	canon, err := action.Canonicalize(a)
	if err != nil {
		t.Fatalf("expected valid workspace-relative path to canonicalize: %v", err)
	}
	if !bytes.Contains(canon, []byte(`"path":"cmd/main.go"`)) {
		t.Fatalf("expected normalized path cmd/main.go in %s", string(canon))
	}
}

func TestCombineProvenance(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		tags []action.Provenance
		want action.Provenance
	}{
		{"empty fails closed", nil, action.ProvenanceUntrustedExternal},
		{"user only", []action.Provenance{action.ProvenanceUserInstruction}, action.ProvenanceUserInstruction},
		{"user + repo -> repo", []action.Provenance{action.ProvenanceUserInstruction, action.ProvenanceRepoContent}, action.ProvenanceRepoContent},
		{"any untrusted -> untrusted", []action.Provenance{action.ProvenanceUserInstruction, action.ProvenanceRepoContent, action.ProvenanceUntrustedExternal}, action.ProvenanceUntrustedExternal},
		{"unknown tag -> untrusted", []action.Provenance{action.Provenance("weird")}, action.ProvenanceUntrustedExternal},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := action.CombineProvenance(tc.tags...); got != tc.want {
				t.Fatalf("CombineProvenance(%v) = %q, want %q", tc.tags, got, tc.want)
			}
		})
	}
}

func FuzzCanonicalize(f *testing.F) {
	f.Add("edit_file", `{"path":"a/b.go","n":1.0}`)
	f.Add("bash", `{"command":"ls"}`)

	f.Fuzz(func(t *testing.T, tool, rawParams string) {
		var params map[string]any
		if err := json.Unmarshal([]byte(rawParams), &params); err != nil {
			return
		}
		a := action.Action{
			Tool:       tool,
			Params:     params,
			Principal:  action.Principal{ID: "a1", Kind: "agent"},
			RunID:      "r1",
			Provenance: action.ProvenanceUserInstruction,
			Timestamp:  "2026-11-28T01:00:00Z",
		}
		c1, err1 := action.Canonicalize(a)
		if err1 != nil {
			return
		}
		c2, err2 := action.Canonicalize(a)
		if err2 != nil {
			t.Fatalf("second Canonicalize failed: %v", err2)
		}
		if !bytes.Equal(c1, c2) {
			t.Fatalf("Canonicalize not idempotent:\n%s\n!=\n%s", string(c1), string(c2))
		}
	})
}
