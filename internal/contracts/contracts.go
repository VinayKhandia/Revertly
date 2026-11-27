package contracts

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/your-org/revertly/internal/schemas"
)

// EffectClass classifies the reversibility and staging behavior of an action.
type EffectClass string

const (
	// EffectReversible indicates workspace-local changes undone by snapshot restore.
	EffectReversible EffectClass = "reversible"
	// EffectDeferrable indicates external effects staged in the outbox until commit.
	EffectDeferrable EffectClass = "deferrable"
	// EffectCompensatable indicates immediate effects with a defined compensation action.
	EffectCompensatable EffectClass = "compensatable"
	// EffectIrreversible indicates default-deny effects requiring scoped grant + approval.
	EffectIrreversible EffectClass = "irreversible"
	// EffectUnknown indicates an uncontracted or unrecognized action (fails closed as irreversible).
	EffectUnknown EffectClass = "unknown"
)

// EffectiveClass is the single source of truth mapping unknown or unrecognized effect classes
// to irreversible (fail closed).
func EffectiveClass(c EffectClass) EffectClass {
	switch c {
	case EffectReversible, EffectDeferrable, EffectCompensatable, EffectIrreversible:
		return c
	default:
		return EffectIrreversible
	}
}

// PreviewSpec describes how an action's effect is previewed before commit.
type PreviewSpec struct {
	Method   string `yaml:"method" json:"method"`
	Template string `yaml:"template,omitempty" json:"template,omitempty"`
}

// UndoSpec describes how an action is undone or compensated.
type UndoSpec struct {
	Method             string `yaml:"method" json:"method"`
	CompensationAction string `yaml:"compensation_action,omitempty" json:"compensation_action,omitempty"`
}

// Contract defines the validated capability and effect contract for a tool.
type Contract struct {
	Name                 string         `yaml:"name" json:"name"`
	Version              string         `yaml:"version" json:"version"`
	InputsSchema         map[string]any `yaml:"inputs_schema" json:"inputs_schema"`
	EffectClass          EffectClass    `yaml:"effect_class" json:"effect_class"`
	Preview              PreviewSpec    `yaml:"preview" json:"preview"`
	Undo                 UndoSpec       `yaml:"undo" json:"undo"`
	IdempotencyKeyField  string         `yaml:"idempotency_key_field,omitempty" json:"idempotency_key_field,omitempty"`
	RequiredCapabilities []string       `yaml:"required_capabilities" json:"required_capabilities"`
}

// Registry stores validated action contracts indexed by name and version.
type Registry struct {
	byName map[string][]Contract
}

// LoadDir loads and validates all .yaml/.yml action contracts in dir.
func LoadDir(dir string) (*Registry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read contracts dir %q: %w", dir, err)
	}

	reg := &Registry{byName: make(map[string][]Contract)}
	rootFS := os.DirFS(dir)
	seen := make(map[string]struct{})

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		raw, readErr := fs.ReadFile(rootFS, name)
		if readErr != nil {
			return nil, fmt.Errorf("read contract %s: %w", name, readErr)
		}
		c, parseErr := parseAndValidate(raw)
		if parseErr != nil {
			return nil, fmt.Errorf("contract %s: %w", name, parseErr)
		}
		key := c.Name + "@" + c.Version
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("duplicate contract %s", key)
		}
		seen[key] = struct{}{}
		reg.byName[c.Name] = append(reg.byName[c.Name], c)
	}

	for name, list := range reg.byName {
		slices.SortFunc(list, func(a, b Contract) int {
			return compareSemver(a.Version, b.Version)
		})
		reg.byName[name] = list
	}
	return reg, nil
}

// Get returns the exact version of a named contract, or a synthetic unknown contract if missing.
func (r *Registry) Get(name, version string) (Contract, bool) {
	if r != nil {
		for _, c := range r.byName[name] {
			if c.Version == version {
				return c, true
			}
		}
	}
	return syntheticUnknown(name), false
}

// Latest returns the highest-versioned contract for name, or a synthetic unknown contract if missing.
func (r *Registry) Latest(name string) (Contract, bool) {
	if r != nil {
		list := r.byName[name]
		if len(list) > 0 {
			return list[len(list)-1], true
		}
	}
	return syntheticUnknown(name), false
}

func syntheticUnknown(name string) Contract {
	return Contract{
		Name:        name,
		Version:     "0.0.0",
		EffectClass: EffectUnknown,
		Preview:     PreviewSpec{Method: "none"},
		Undo:        UndoSpec{Method: "none"},
	}
}

func parseAndValidate(raw []byte) (Contract, error) {
	var c Contract
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return Contract{}, fmt.Errorf("parse YAML: %w", err)
	}
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return Contract{}, fmt.Errorf("parse YAML generic: %w", err)
	}
	jsonBytes, err := json.Marshal(generic)
	if err != nil {
		return Contract{}, fmt.Errorf("marshal JSON for schema check: %w", err)
	}
	if err := schemas.Validate("action-contract", jsonBytes); err != nil {
		return Contract{}, fmt.Errorf("schema validation: %w", err)
	}
	if c.EffectClass == EffectReversible && (c.Undo.Method == "" || c.Undo.Method == "none") {
		return Contract{}, fmt.Errorf("reversible contract %q must declare an undo method", c.Name)
	}
	return c, nil
}

func compareSemver(a, b string) int {
	pa := strings.Split(strings.SplitN(a, "-", 2)[0], ".")
	pb := strings.Split(strings.SplitN(b, "-", 2)[0], ".")
	for i := 0; i < 3; i++ {
		var na, nb int
		if i < len(pa) {
			na, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			nb, _ = strconv.Atoi(pb[i])
		}
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
	}
	return strings.Compare(a, b)
}

// DefaultDir returns the default relative contracts directory path.
func DefaultDir() string {
	return filepath.Clean("contracts")
}
