package schemas

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed embedded/*.schema.json
var embeddedFS embed.FS

var (
	// ErrUnknownKind is returned when Validate is called with an unregistered schema kind.
	ErrUnknownKind = errors.New("unknown schema kind")
	// ErrSchemaPlaceholder is returned when validating against a schema reserved as an empty placeholder.
	ErrSchemaPlaceholder = errors.New("schema is a placeholder and not yet defined")
	// ErrInvalidJSON is returned when input bytes cannot be decoded as a single JSON value.
	ErrInvalidJSON = errors.New("invalid JSON document")
)

type schemaEntry struct {
	placeholder bool
	compiled    *jsonschema.Schema
}

type denyLoader struct{}

// Load rejects external schema references so validation never accesses disk or network.
func (denyLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("external schema reference %q is disabled", url)
}

var loadRegistryOnce = sync.OnceValues(loadRegistry)

func loadRegistry() (map[string]schemaEntry, error) {
	entries, err := fs.ReadDir(embeddedFS, "embedded")
	if err != nil {
		return nil, fmt.Errorf("read embedded schemas: %w", err)
	}

	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.AssertFormat()
	compiler.UseLoader(denyLoader{})

	registry := make(map[string]schemaEntry, len(entries))
	toCompile := make(map[string]string, len(entries))

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".schema.json") {
			continue
		}
		kind := strings.TrimSuffix(entry.Name(), ".schema.json")
		raw, readErr := embeddedFS.ReadFile(path.Join("embedded", entry.Name()))
		if readErr != nil {
			return nil, fmt.Errorf("read embedded schema %s: %w", entry.Name(), readErr)
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			registry[kind] = schemaEntry{placeholder: true}
			continue
		}
		doc, unmarshalErr := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if unmarshalErr != nil {
			return nil, fmt.Errorf("parse embedded schema %s: %w", entry.Name(), unmarshalErr)
		}
		resourceURL := "revertly://schemas/" + entry.Name()
		if addErr := compiler.AddResource(resourceURL, doc); addErr != nil {
			return nil, fmt.Errorf("register embedded schema %s: %w", entry.Name(), addErr)
		}
		toCompile[kind] = resourceURL
	}

	for kind, resourceURL := range toCompile {
		compiled, compileErr := compiler.Compile(resourceURL)
		if compileErr != nil {
			return nil, fmt.Errorf("compile schema %s: %w", kind, compileErr)
		}
		registry[kind] = schemaEntry{compiled: compiled}
	}

	return registry, nil
}

// Validate checks a single JSON document against the named embedded Draft 2020-12 schema.
// It fails closed on unknown schema kinds, placeholder schemas, malformed JSON, or trailing tokens.
func Validate(kind string, doc []byte) error {
	if strings.TrimSpace(kind) == "" {
		return fmt.Errorf("%w: empty kind", ErrUnknownKind)
	}
	registry, err := loadRegistryOnce()
	if err != nil {
		return fmt.Errorf("load schemas: %w", err)
	}

	entry, ok := registry[kind]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownKind, kind)
	}
	if entry.placeholder {
		return fmt.Errorf("%w: %q", ErrSchemaPlaceholder, kind)
	}

	instance, err := decodeSingleJSON(doc)
	if err != nil {
		return err
	}

	if err := entry.compiled.Validate(instance); err != nil {
		return fmt.Errorf("validate %s: %w", kind, err)
	}
	return nil
}

func decodeSingleJSON(doc []byte) (any, error) {
	if len(bytes.TrimSpace(doc)) == 0 {
		return nil, fmt.Errorf("%w: empty document", ErrInvalidJSON)
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()

	var instance any
	if err := dec.Decode(&instance); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidJSON, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: unexpected trailing data", ErrInvalidJSON)
	}
	return instance, nil
}

// SupportedKinds returns the sorted list of schema kind names embedded in this package.
func SupportedKinds() []string {
	registry, err := loadRegistryOnce()
	if err != nil {
		return nil
	}
	kinds := make([]string, 0, len(registry))
	for kind := range registry {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return kinds
}

// EmbeddedFiles returns the sorted filenames embedded inside internal/schemas/embedded.
func EmbeddedFiles() ([]string, error) {
	entries, err := fs.ReadDir(embeddedFS, "embedded")
	if err != nil {
		return nil, fmt.Errorf("read embedded directory: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	return names, nil
}

// ReadEmbedded returns the raw bytes of an embedded schema file by filename.
func ReadEmbedded(name string) ([]byte, error) {
	clean := path.Base(name)
	if clean != name || !strings.HasSuffix(clean, ".schema.json") {
		return nil, fmt.Errorf("invalid embedded schema name %q", name)
	}
	data, err := embeddedFS.ReadFile(path.Join("embedded", clean))
	if err != nil {
		return nil, fmt.Errorf("read embedded schema %q: %w", clean, err)
	}
	return data, nil
}
