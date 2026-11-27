package schemas_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/your-org/revertly/internal/schemas"
)

func TestValidateFixtures(t *testing.T) {
	t.Parallel()

	definedKinds := []string{
		"action",
		"action-contract",
		"policy-file",
		"ledger-entry",
		"run",
		"grant",
		"agent-event",
	}

	fixturesRoot := filepath.Join("..", "..", "testdata", "schemas")

	for _, kind := range definedKinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			validDir := filepath.Join(fixturesRoot, kind, "valid")
			validFiles, err := filepath.Glob(filepath.Join(validDir, "*.json"))
			if err != nil {
				t.Fatalf("glob valid fixtures: %v", err)
			}
			slices.Sort(validFiles)
			if len(validFiles) < 3 {
				t.Fatalf("expected at least 3 valid fixtures for %q in %s, got %d", kind, validDir, len(validFiles))
			}

			invalidDir := filepath.Join(fixturesRoot, kind, "invalid")
			invalidFiles, err := filepath.Glob(filepath.Join(invalidDir, "*.json"))
			if err != nil {
				t.Fatalf("glob invalid fixtures: %v", err)
			}
			slices.Sort(invalidFiles)
			if len(invalidFiles) < 5 {
				t.Fatalf("expected at least 5 invalid fixtures for %q in %s, got %d", kind, invalidDir, len(invalidFiles))
			}

			validFS := os.DirFS(validDir)
			for _, path := range validFiles {
				name := filepath.Base(path)
				t.Run("valid/"+name, func(t *testing.T) {
					t.Parallel()
					doc, readErr := fs.ReadFile(validFS, name)
					if readErr != nil {
						t.Fatalf("read fixture %s: %v", path, readErr)
					}
					if valErr := schemas.Validate(kind, doc); valErr != nil {
						t.Fatalf("expected valid fixture %s to pass %q schema, got error: %v", path, kind, valErr)
					}
				})
			}

			invalidFS := os.DirFS(invalidDir)
			for _, path := range invalidFiles {
				name := filepath.Base(path)
				t.Run("invalid/"+name, func(t *testing.T) {
					t.Parallel()
					doc, readErr := fs.ReadFile(invalidFS, name)
					if readErr != nil {
						t.Fatalf("read fixture %s: %v", path, readErr)
					}
					if valErr := schemas.Validate(kind, doc); valErr == nil {
						t.Fatalf("expected invalid fixture %s to fail %q schema, got nil error", path, kind)
					}
				})
			}
		})
	}
}

func TestValidateEdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		kind    string
		doc     []byte
		wantErr error
	}{
		{
			name: "empty kind fails closed",
			kind: "",
			doc:  []byte(`{}`),
		},
		{
			name: "unknown kind fails closed",
			kind: "nonexistent-kind",
			doc:  []byte(`{}`),
		},
		{
			name:    "bench-scenario placeholder fails closed",
			kind:    "bench-scenario",
			doc:     []byte(`{"id":"scenario-1"}`),
			wantErr: schemas.ErrSchemaPlaceholder,
		},
		{
			name: "empty document fails",
			kind: "action",
			doc:  nil,
		},
		{
			name: "whitespace-only document fails",
			kind: "action",
			doc:  []byte("   \n\t "),
		},
		{
			name: "malformed JSON fails",
			kind: "action",
			doc:  []byte(`{"tool":`),
		},
		{
			name: "trailing JSON object smuggling fails",
			kind: "action",
			doc:  []byte(`{"tool":"bash","params":{},"principal":{"id":"a1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"2026-11-28T01:00:00Z"}{"extra":1}`),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := schemas.Validate(tc.kind, tc.doc)
			if err == nil {
				t.Fatalf("expected error for kind=%q, got nil", tc.kind)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestEmbeddedSchemasMatchRepoSchemas(t *testing.T) {
	t.Parallel()

	rootDir := filepath.Join("..", "..", "schemas")
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		t.Fatalf("read schemas dir: %v", err)
	}

	var schemaFiles []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".schema.json") {
			continue
		}
		schemaFiles = append(schemaFiles, entry.Name())
	}
	slices.Sort(schemaFiles)

	if len(schemaFiles) != 8 {
		t.Fatalf("expected 8 schema files in %s, got %d: %v", rootDir, len(schemaFiles), schemaFiles)
	}

	embeddedNames, err := schemas.EmbeddedFiles()
	if err != nil {
		t.Fatalf("list embedded schemas: %v", err)
	}
	if !slices.Equal(schemaFiles, embeddedNames) {
		t.Fatalf("schema files mismatch: repo=%v embedded=%v", schemaFiles, embeddedNames)
	}

	rootFS := os.DirFS(rootDir)
	for _, name := range schemaFiles {
		repoBytes, err := fs.ReadFile(rootFS, name)
		if err != nil {
			t.Fatalf("read repo schema %s: %v", name, err)
		}
		embeddedBytes, err := schemas.ReadEmbedded(name)
		if err != nil {
			t.Fatalf("read embedded schema %s: %v", name, err)
		}
		if !bytes.Equal(repoBytes, embeddedBytes) {
			t.Fatalf("embedded schema %s differs from %s", name, filepath.Join(rootDir, name))
		}
	}
}

func TestSchemaMetadataAndFormatEnforcement(t *testing.T) {
	t.Parallel()

	expectedKinds := []string{
		"action",
		"action-contract",
		"agent-event",
		"bench-scenario",
		"grant",
		"ledger-entry",
		"policy-file",
		"run",
	}
	if got := schemas.SupportedKinds(); !slices.Equal(got, expectedKinds) {
		t.Fatalf("SupportedKinds() = %v, want %v", got, expectedKinds)
	}

	if _, err := schemas.ReadEmbedded("../action.schema.json"); err == nil {
		t.Fatal("expected ReadEmbedded to reject path traversal")
	}

	rootDir := filepath.Join("..", "..", "schemas")
	rootFS := os.DirFS(rootDir)
	for _, kind := range expectedKinds {
		if kind == "bench-scenario" {
			data, err := fs.ReadFile(rootFS, kind+".schema.json")
			if err != nil {
				t.Fatalf("read bench-scenario placeholder: %v", err)
			}
			if len(data) != 0 {
				t.Fatalf("expected bench-scenario.schema.json to be empty placeholder, got %d bytes", len(data))
			}
			continue
		}

		data, err := fs.ReadFile(rootFS, kind+".schema.json")
		if err != nil {
			t.Fatalf("read schema %s: %v", kind, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("unmarshal schema %s: %v", kind, err)
		}
		if doc["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
			t.Errorf("schema %s $schema = %v, want Draft 2020-12", kind, doc["$schema"])
		}
		if ap, ok := doc["additionalProperties"].(bool); !ok || ap {
			t.Errorf("schema %s additionalProperties = %v, want false", kind, doc["additionalProperties"])
		}
	}

	badTimestamp := []byte(`{"tool":"bash","params":{},"principal":{"id":"a1","kind":"agent"},"run_id":"r1","provenance":"user_instruction","capabilities_requested":[],"timestamp":"not-a-timestamp"}`)
	if err := schemas.Validate("action", badTimestamp); err == nil {
		t.Fatal("expected format=date-time enforcement to reject invalid timestamp")
	}
}
