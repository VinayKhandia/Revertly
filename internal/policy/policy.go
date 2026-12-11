package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"go.yaml.in/yaml/v3"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/cmdparse"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/schemas"
)

// Decision is the policy outcome for an action.
type Decision string

const (
	// DecisionAllow permits execution.
	DecisionAllow Decision = "allow"
	// DecisionAsk pauses for human confirmation.
	DecisionAsk Decision = "ask"
	// DecisionDeny blocks execution.
	DecisionDeny Decision = "deny"
)

const (
	celCostLimit   uint64 = 10000
	celEvalTimeout        = 50 * time.Millisecond
)

// RuleFile represents a validated YAML policy file matching schemas/policy-file.schema.json.
type RuleFile struct {
	Version         string     `yaml:"version" json:"version"`
	Mode            string     `yaml:"mode" json:"mode"`
	Layer           string     `yaml:"layer" json:"layer"`
	DefaultDecision string     `yaml:"default_decision" json:"default_decision"`
	UnknownHandling string     `yaml:"unknown_handling" json:"unknown_handling"`
	Rules           []RuleSpec `yaml:"rules" json:"rules"`
}

// RuleSpec defines one CEL policy rule.
type RuleSpec struct {
	ID          string `yaml:"id" json:"id"`
	Description string `yaml:"description" json:"description"`
	When        string `yaml:"when" json:"when"`
	Decision    string `yaml:"decision" json:"decision"`
	Reason      string `yaml:"reason" json:"reason"`
}

type compiledRule struct {
	spec    RuleSpec
	program cel.Program
}

type compiledLayer struct {
	file  RuleFile
	rules []compiledRule
}

// RunContext carries run-level metadata for policy evaluation.
type RunContext struct {
	ID                 string         `json:"id"`
	BudgetUsed         map[string]any `json:"budget_used"`
	BudgetLimit        map[string]any `json:"budget_limit"`
	GrantedSecretPaths []string       `json:"-"`
}

// Result captures the policy decision, shadow mode details, matched rules, and policy version hash.
type Result struct {
	Decision      Decision            `json:"decision"`
	WouldHave     Decision            `json:"would_have,omitempty"`
	Shadow        bool                `json:"shadow,omitempty"`
	MatchedRules  map[string][]string `json:"matched_rules,omitempty"`
	Reasons       []string            `json:"reasons,omitempty"`
	Reason        string              `json:"reason"`
	PolicyVersion string              `json:"policy_version"`
	Unknown       bool                `json:"unknown,omitempty"`
}

// Engine evaluates non-disableable Go invariants followed by layered CEL policy files.
type Engine struct {
	env           *cel.Env
	layers        map[string][]compiledLayer // org, repo, grant
	policyVersion string
	unknownHandle Decision
	defaultDec    Decision
	shadowMode    bool
}

// NewEngine loads and compiles YAML policy files across org, repo, and grant layers.
func NewEngine(paths ...string) (*Engine, error) {
	env, err := newCELEnv()
	if err != nil {
		return nil, err
	}

	eng := &Engine{
		env:           env,
		layers:        make(map[string][]compiledLayer),
		unknownHandle: DecisionDeny,
		defaultDec:    DecisionDeny,
	}

	h := sha256.New()
	for _, p := range paths {
		raw, readErr := os.ReadFile(filepath.Clean(p))
		if readErr != nil {
			return nil, fmt.Errorf("read policy %s: %w", p, readErr)
		}
		_, _ = h.Write(raw)
		layer, parseErr := compilePolicyFile(env, raw)
		if parseErr != nil {
			return nil, fmt.Errorf("policy %s: %w", p, parseErr)
		}
		eng.layers[layer.file.Layer] = append(eng.layers[layer.file.Layer], layer)
		if layer.file.UnknownHandling == "ask" {
			eng.unknownHandle = DecisionAsk
		}
		if layer.file.DefaultDecision == "ask" {
			eng.defaultDec = DecisionAsk
		}
		if layer.file.Mode == "shadow" {
			eng.shadowMode = true
		}
	}
	eng.policyVersion = "sha256:" + hex.EncodeToString(h.Sum(nil))
	return eng, nil
}

// Snapshot summarizes loaded policy configuration, layers, and compiled rules for control-plane reads.
type Snapshot struct {
	PolicyVersion   string     `json:"policy_version"`
	Mode            string     `json:"mode"`
	UnknownHandling string     `json:"unknown_handling"`
	DefaultDecision string     `json:"default_decision"`
	Files           []RuleFile `json:"files"`
}

// PolicyVersion returns the SHA-256 digest of all loaded policy files.
func (e *Engine) PolicyVersion() string {
	if e == nil {
		return ""
	}
	return e.policyVersion
}

// Snapshot returns an immutable view of the loaded policy files, mode, and version hash.
func (e *Engine) Snapshot() Snapshot {
	if e == nil {
		return Snapshot{
			Mode:            "enforce",
			UnknownHandling: string(DecisionDeny),
			DefaultDecision: string(DecisionDeny),
			Files:           []RuleFile{},
		}
	}
	mode := "enforce"
	if e.shadowMode {
		mode = "shadow"
	}
	files := make([]RuleFile, 0)
	for _, layerName := range []string{"org", "repo", "grant"} {
		for _, cl := range e.layers[layerName] {
			files = append(files, cl.file)
		}
	}
	return Snapshot{
		PolicyVersion:   e.policyVersion,
		Mode:            mode,
		UnknownHandling: string(e.unknownHandle),
		DefaultDecision: string(e.defaultDec),
		Files:           files,
	}
}

// Decide evaluates invariants > org > repo > grant and returns the deterministic policy Result.
func (e *Engine) Decide(act action.Action, effClass contracts.EffectClass, tree cmdparse.Tree, runCtx RunContext) Result {
	if e == nil {
		return Result{Decision: DecisionDeny, Reason: "nil policy engine (fail closed)", Unknown: true}
	}

	res := Result{
		MatchedRules:  make(map[string][]string),
		PolicyVersion: e.policyVersion,
		Unknown:       tree.HasUnknown(),
	}

	// 1. Invariants (always enforced, never shadowed or overridden).
	if dec, reason, hit := evaluateInvariants(act, effClass, tree, e.unknownHandle, runCtx.GrantedSecretPaths); hit {
		if dec == DecisionAsk {
			// Explicit CEL deny rules still beat ask.
			vars := buildCELVars(act, effClass, tree, runCtx)
			var celRes Result
			celRes.MatchedRules = make(map[string][]string)
			if e.evaluateLayers(vars, &celRes) == DecisionDeny && len(celRes.MatchedRules) > 0 {
				res.Decision = DecisionDeny
				res.Reason = celRes.Reason
				res.Reasons = celRes.Reasons
				res.MatchedRules = celRes.MatchedRules
				return res
			}
		}
		res.Decision = dec
		res.Reasons = append(res.Reasons, reason)
		res.Reason = reason
		res.MatchedRules["invariants"] = []string{"go-invariant"}
		return res
	}

	vars := buildCELVars(act, effClass, tree, runCtx)
	realDec := e.evaluateLayers(vars, &res)

	if e.shadowMode {
		res.Shadow = true
		res.WouldHave = realDec
		res.Decision = DecisionAllow
		if res.Reason == "" {
			res.Reason = fmt.Sprintf("shadow mode: would have %s", realDec)
		}
		return res
	}

	res.Decision = realDec
	return res
}

func (e *Engine) evaluateLayers(vars map[string]any, res *Result) Decision {
	hasAsk := false
	hasAllow := false
	var firstAllowReason string

	for _, layerName := range []string{"org", "repo", "grant"} {
		for _, layer := range e.layers[layerName] {
			for _, rule := range layer.rules {
				matched, err := evalCELRule(rule.program, vars)
				if err != nil {
					res.MatchedRules[layerName] = append(res.MatchedRules[layerName], rule.spec.ID)
					reason := fmt.Sprintf("rule %s evaluation error (fail closed): %v", rule.spec.ID, err)
					res.Reasons = append(res.Reasons, reason)
					res.Reason = reason
					return DecisionDeny
				}
				if !matched {
					continue
				}
				res.MatchedRules[layerName] = append(res.MatchedRules[layerName], rule.spec.ID)
				res.Reasons = append(res.Reasons, rule.spec.Reason)

				switch Decision(rule.spec.Decision) {
				case DecisionDeny:
					res.Reason = rule.spec.Reason
					return DecisionDeny
				case DecisionAsk:
					hasAsk = true
					if res.Reason == "" {
						res.Reason = rule.spec.Reason
					}
				case DecisionAllow:
					if !hasAllow {
						hasAllow = true
						firstAllowReason = rule.spec.Reason
					}
				}
			}
		}
	}

	if hasAsk {
		return DecisionAsk
	}
	if hasAllow {
		res.Reason = firstAllowReason
		return DecisionAllow
	}
	res.Reason = "no policy rule matched (fail closed)"
	res.Reasons = append(res.Reasons, res.Reason)
	return e.defaultDec
}

func evalCELRule(prog cel.Program, vars map[string]any) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), celEvalTimeout)
	defer cancel()
	out, _, err := prog.ContextEval(ctx, vars)
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("non-boolean result %T", out.Value())
	}
	return b, nil
}

func compilePolicyFile(env *cel.Env, raw []byte) (compiledLayer, error) {
	var rf RuleFile
	if err := yaml.Unmarshal(raw, &rf); err != nil {
		return compiledLayer{}, fmt.Errorf("parse YAML: %w", err)
	}
	var generic any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return compiledLayer{}, fmt.Errorf("parse YAML generic: %w", err)
	}
	jsonBytes, err := json.Marshal(generic)
	if err != nil {
		return compiledLayer{}, fmt.Errorf("marshal JSON: %w", err)
	}
	if err := schemas.Validate("policy-file", jsonBytes); err != nil {
		return compiledLayer{}, fmt.Errorf("schema validation: %w", err)
	}

	compiled := make([]compiledRule, 0, len(rf.Rules))
	for _, r := range rf.Rules {
		ast, issues := env.Compile(r.When)
		if issues != nil && issues.Err() != nil {
			return compiledLayer{}, fmt.Errorf("rule %q CEL compile: %w", r.ID, issues.Err())
		}
		if ast.OutputType() != cel.BoolType {
			return compiledLayer{}, fmt.Errorf("rule %q must return bool, got %s", r.ID, ast.OutputType())
		}
		prog, progErr := env.Program(ast, cel.CostLimit(celCostLimit))
		if progErr != nil {
			return compiledLayer{}, fmt.Errorf("rule %q CEL program: %w", r.ID, progErr)
		}
		compiled = append(compiled, compiledRule{spec: r, program: prog})
	}
	return compiledLayer{file: rf, rules: compiled}, nil
}

func newCELEnv() (*cel.Env, error) {
	dynMap := cel.MapType(cel.StringType, cel.DynType)
	return cel.NewEnv(
		cel.Variable("action", dynMap),
		cel.Variable("cmd", dynMap),
		cel.Variable("run", dynMap),
		cel.Function("argv_has",
			cel.Overload("argv_has_list_str_str",
				[]*cel.Type{cel.ListType(dynMap), cel.StringType, cel.StringType},
				cel.BoolType,
				cel.FunctionBinding(func(args ...ref.Val) ref.Val {
					list, ok := args[0].Value().([]ref.Val)
					if !ok {
						return types.False
					}
					binVal, ok1 := args[1].(types.String)
					subVal, ok2 := args[2].(types.String)
					if !ok1 || !ok2 {
						return types.False
					}
					bin := string(binVal)
					sub := string(subVal)
					for _, item := range list {
						m, ok := item.Value().(map[ref.Val]ref.Val)
						if !ok {
							continue
						}
						bStr, okB := m[types.String("bin")].(types.String)
						sStr, okS := m[types.String("subcmd")].(types.String)
						if okB && okS && string(bStr) == bin && string(sStr) == sub {
							return types.True
						}
					}
					return types.False
				}),
			),
		),
		cel.Function("any_cmd",
			cel.Overload("any_cmd_list_str",
				[]*cel.Type{cel.ListType(dynMap), cel.StringType},
				cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					list, ok := lhs.Value().([]ref.Val)
					if !ok {
						return types.False
					}
					rhsStr, ok := rhs.(types.String)
					if !ok {
						return types.False
					}
					bin := string(rhsStr)
					for _, item := range list {
						m, ok := item.Value().(map[ref.Val]ref.Val)
						if !ok {
							continue
						}
						if bStr, okB := m[types.String("bin")].(types.String); okB && string(bStr) == bin {
							return types.True
						}
					}
					return types.False
				}),
			),
		),
		cel.Function("path_within",
			cel.Overload("path_within_str_str",
				[]*cel.Type{cel.StringType, cel.StringType},
				cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					lhsStr, ok1 := lhs.(types.String)
					rhsStr, ok2 := rhs.(types.String)
					if !ok1 || !ok2 {
						return types.False
					}
					p := filepath.ToSlash(filepath.Clean(string(lhsStr)))
					dir := filepath.ToSlash(filepath.Clean(string(rhsStr)))
					return types.Bool(p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/"))
				}),
			),
		),
		cel.Function("path_matches",
			cel.Overload("path_matches_str_str",
				[]*cel.Type{cel.StringType, cel.StringType},
				cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					lhsStr, ok1 := lhs.(types.String)
					rhsStr, ok2 := rhs.(types.String)
					if !ok1 || !ok2 {
						return types.False
					}
					ok, _ := filepath.Match(string(rhsStr), string(lhsStr))
					return types.Bool(ok)
				}),
			),
		),
	)
}

func buildCELVars(act action.Action, effClass contracts.EffectClass, tree cmdparse.Tree, runCtx RunContext) map[string]any {
	simples := tree.AllSimple()
	cmds := make([]map[string]any, 0, len(simples))
	var inlineCodes []string
	var redirectTargets []string
	hasInline := false

	for _, s := range simples {
		if s.InlineCode {
			hasInline = true
			inlineCodes = append(inlineCodes, s.Code)
		}
		for _, r := range s.Redirects {
			redirectTargets = append(redirectTargets, r.Target)
		}
		cmds = append(cmds, map[string]any{
			"bin":         s.Bin,
			"argv":        s.Argv,
			"subcmd":      s.Subcmd,
			"flags":       s.Flags,
			"inline_code": s.InlineCode,
			"code":        s.Code,
		})
	}

	caps := slices.Clone(act.CapabilitiesRequested)
	if caps == nil {
		caps = []string{}
	}
	params := act.Params
	if params == nil {
		params = map[string]any{}
	}

	return map[string]any{
		"action": map[string]any{
			"name":         act.Tool,
			"params":       params,
			"principal":    map[string]any{"id": act.Principal.ID, "kind": act.Principal.Kind, "role": act.Principal.Role},
			"effect_class": string(effClass),
			"provenance":   string(act.Provenance),
			"capabilities": caps,
		},
		"cmd": map[string]any{
			"commands":         cmds,
			"has_unknown":      tree.HasUnknown(),
			"inline_code":      hasInline,
			"inline_codes":     inlineCodes,
			"redirect_targets": redirectTargets,
		},
		"run": map[string]any{
			"id":           runCtx.ID,
			"budget_used":  runCtx.BudgetUsed,
			"budget_limit": runCtx.BudgetLimit,
		},
	}
}

// LintFiles validates policy files for schema compliance, CEL compilation, and shadowed/unreachable rules.
func LintFiles(paths ...string) ([]string, error) {
	env, err := newCELEnv()
	if err != nil {
		return nil, err
	}
	var warnings []string
	for _, p := range paths {
		raw, readErr := os.ReadFile(filepath.Clean(p))
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", p, readErr)
		}
		layer, compErr := compilePolicyFile(env, raw)
		if compErr != nil {
			return nil, fmt.Errorf("%s: %w", p, compErr)
		}
		seenWhen := make(map[string]string)
		for _, r := range layer.rules {
			if prev, dup := seenWhen[r.spec.When]; dup {
				warnings = append(warnings, fmt.Sprintf("%s: rule %q has identical condition to %q (potentially shadowed)", p, r.spec.ID, prev))
			}
			seenWhen[r.spec.When] = r.spec.ID
			if strings.TrimSpace(r.spec.When) == "false" {
				warnings = append(warnings, fmt.Sprintf("%s: rule %q is unreachable (when == false)", p, r.spec.ID))
			}
		}
	}
	return warnings, nil
}

// --- Phase 0 Walking Skeleton Compatibility Helper ---

var walkingSkeletonOnce = sync.OnceValues(func() (cel.Program, error) {
	env, err := newCELEnv()
	if err != nil {
		return nil, err
	}
	expr := `cmd.commands.exists(c, c.bin == "git" && c.subcmd == "push" && c.flags.exists(a, a == "--force" || a == "--force-with-lease" || a.startsWith("--force-with-lease=") || (a.startsWith("-") && !a.startsWith("--") && a.contains("f"))))`
	ast, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		return nil, issues.Err()
	}
	prog, err := env.Program(ast, cel.CostLimit(celCostLimit))
	if err != nil {
		return nil, err
	}
	return prog, nil
})

type bashInput struct {
	Command *string `json:"command"`
}

// EvaluateCommand applies the Phase 0 hard-coded fail-closed policy to a tool call.
func EvaluateCommand(tool string, rawInput json.RawMessage) Result {
	toolName := strings.TrimSpace(tool)
	if toolName == "" {
		return Result{Decision: DecisionDeny, Reason: "missing tool name (fail closed)", Unknown: true}
	}
	if toolName != "Bash" {
		return Result{Decision: DecisionAllow, Reason: "allowed by Phase 0 walking skeleton policy"}
	}
	var in bashInput
	if err := json.Unmarshal(rawInput, &in); err != nil || in.Command == nil {
		return Result{Decision: DecisionDeny, Reason: "Bash call missing string command (fail closed)", Unknown: true}
	}
	tree, _ := cmdparse.Analyze(*in.Command)
	prog, err := walkingSkeletonOnce()
	if err != nil {
		return Result{Decision: DecisionDeny, Reason: "policy compiler error (fail closed)", Unknown: true}
	}
	vars := buildCELVars(action.Action{Tool: toolName}, contracts.EffectReversible, tree, RunContext{})
	matched, evalErr := evalCELRule(prog, vars)
	if evalErr != nil {
		return Result{Decision: DecisionDeny, Reason: "policy evaluation error (fail closed)", Unknown: true}
	}
	if matched {
		return Result{Decision: DecisionDeny, Reason: "blocked by Phase 0 policy: git force push detected"}
	}
	if tree.HasUnknown() {
		return Result{Decision: DecisionDeny, Reason: "blocked by Phase 0 policy: dynamic or unparseable command (Unknown)", Unknown: true}
	}
	return Result{Decision: DecisionAllow, Reason: "allowed by Phase 0 walking skeleton policy"}
}
