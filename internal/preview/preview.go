// Package preview computes deterministic, secret-redacted operator previews combining
// file diffs vs snapshot, command dry-run AST summaries, outbox effects, and run summaries.
package preview

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/store"
)

// Generator produces deterministic, secret-redacted action previews without running commands.
type Generator interface {
	Preview(ctx context.Context, act action.Action, ws Workspace) (Preview, error)
}

// Workspace identifies the isolated run workspace, baseline snapshot, and policy version.
type Workspace struct {
	RunID         string `json:"run_id"`
	Path          string `json:"path"`
	ID            string `json:"id,omitempty"`
	SnapshotID    string `json:"snapshot_id"`
	SnapshotDir   string `json:"snapshot_dir,omitempty"`
	PolicyVersion string `json:"policy_version"`
}

// FileDiff holds unified diff lines against the pre-run snapshot with binary awareness and size caps.
type FileDiff struct {
	UnifiedDiff    string   `json:"unified_diff"`
	ChangedFiles   []string `json:"changed_files"`
	BinaryFiles    []string `json:"binary_files,omitempty"`
	Truncated      bool     `json:"truncated,omitempty"`
	TotalBytes     int      `json:"total_bytes"`
	TruncationNote string   `json:"truncation_note,omitempty"`
}

// CommandDryRun summarizes parsed shell commands in plain language without executing them.
type CommandDryRun struct {
	RawCommand     string   `json:"raw_command,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Steps          []string `json:"steps"`
	PathsTouched   []string `json:"paths_touched"`
	DangerousFlags []string `json:"dangerous_flags"`
	HasUnknown     bool     `json:"has_unknown,omitempty"`
	UnknownReason  string   `json:"unknown_reason,omitempty"`
}

// StagedEffectSummary describes a single deferred external effect waiting in the outbox.
type StagedEffectSummary struct {
	ID             string         `json:"id"`
	Seq            int64          `json:"seq"`
	Contract       string         `json:"contract"`
	EffectClass    string         `json:"effect_class"`
	Status         string         `json:"status"`
	Target         string         `json:"target"`
	ExactParams    map[string]any `json:"exact_params"`
	IdempotencyKey string         `json:"idempotency_key"`
	ActionDigest   string         `json:"action_digest"`
}

// OutboxSummary aggregates all staged effects for a run.
type OutboxSummary struct {
	Count   int                   `json:"count"`
	Effects []StagedEffectSummary `json:"effects"`
	Summary string                `json:"summary"`
}

// AgentContribution captures a single agent identity's activity counts during a run.
type AgentContribution struct {
	AgentID         string `json:"agent_id"`
	Role            string `json:"role,omitempty"`
	Messages        int    `json:"messages"`
	TaskUpdates     int    `json:"task_updates"`
	BlackboardWrite int    `json:"blackboard_writes"`
	Evaluations     int    `json:"evaluations"`
	LessonsProposed int    `json:"lessons_proposed"`
}

// RunSummary summarizes workspace mutations, commands, tests, staged effects, cost, policy decisions,
// and crew agent contributions across the lifetime of a run.
type RunSummary struct {
	RunState           string              `json:"run_state"`
	FilesChanged       []string            `json:"files_changed"`
	CommandsRun        []string            `json:"commands_run"`
	TestsRun           []string            `json:"tests_run"`
	StagedEffectsCount int                 `json:"staged_effects"`
	CostUSD            float64             `json:"cost_usd"`
	ActionsCount       int64               `json:"actions"`
	ExternalCount      int64               `json:"external_effects"`
	PolicyDecisions    map[string]int      `json:"policy_decisions"`
	AgentContributions []AgentContribution `json:"agent_contributions"`
}

// Preview is the structured, deterministic operator review artifact bound to ActionDigest.
type Preview struct {
	RunID          string                `json:"run_id"`
	Tool           string                `json:"tool"`
	EffectClass    contracts.EffectClass `json:"effect_class"`
	EffectiveClass contracts.EffectClass `json:"effective_class"`
	Provenance     action.Provenance     `json:"provenance"`
	SnapshotID     string                `json:"snapshot_id"`
	PolicyVersion  string                `json:"policy_version"`
	ActionDigest   string                `json:"action_digest"`
	WhatWillHappen string                `json:"what_will_happen"`
	ParamsRedacted map[string]any        `json:"params_redacted"`
	FileDiff       FileDiff              `json:"file_diff"`
	CommandDryRun  CommandDryRun         `json:"command_dry_run"`
	Outbox         OutboxSummary         `json:"outbox"`
	RunSummary     RunSummary            `json:"run_summary"`
}

// GeneratorConfig configures a DefaultGenerator.
type GeneratorConfig struct {
	Store        store.Store
	Contracts    *contracts.Registry
	Redactor     ledger.Redactor
	MaxDiffBytes int
}

// DefaultGenerator implements Generator deterministically using local snapshots, cmdparse, and store records.
type DefaultGenerator struct {
	cfg GeneratorConfig
}

var _ Generator = (*DefaultGenerator)(nil)

// NewGenerator creates a deterministic Preview Generator backed by cfg.
func NewGenerator(cfg GeneratorConfig) *DefaultGenerator {
	if cfg.Redactor == nil {
		cfg.Redactor = ledger.DefaultRedactor{}
	}
	if cfg.MaxDiffBytes <= 0 {
		cfg.MaxDiffBytes = DefaultMaxDiffBytes
	}
	return &DefaultGenerator{cfg: cfg}
}

// Preview generates a complete, secret-redacted preview for act within ws bound to action.Digest.
func (g *DefaultGenerator) Preview(ctx context.Context, act action.Action, ws Workspace) (Preview, error) {
	if ws.RunID == "" {
		ws.RunID = act.RunID
	}
	if act.RunID == "" {
		act.RunID = ws.RunID
	}
	normAct := act
	if normAct.WorkspaceRoot == "" && strings.TrimSpace(ws.Path) != "" {
		normAct.WorkspaceRoot = ws.Path
	}

	rawHex, err := action.Digest(normAct, ws.SnapshotID, ws.PolicyVersion)
	if err != nil {
		return Preview{}, fmt.Errorf("compute preview action digest: %w", err)
	}
	actionDigest := "sha256:" + rawHex

	declaredClass := contracts.EffectUnknown
	if g.cfg.Contracts != nil {
		if c, ok := g.cfg.Contracts.Latest(act.Tool); ok {
			declaredClass = c.EffectClass
		} else {
			declaredClass = contracts.EffectUnknown
		}
	}
	effClass := contracts.EffectiveClass(declaredClass)

	redactedParams := redactParamsMap(g.cfg.Redactor, act.Params)

	fileDiff, err := computeWorkspaceFileDiff(ctx, ws.SnapshotDir, ws.Path, g.cfg.MaxDiffBytes, g.cfg.Redactor)
	if err != nil {
		return Preview{}, fmt.Errorf("compute workspace diff: %w", err)
	}

	cmdSummary := summarizeCommand(act, g.cfg.Redactor)

	outboxSummary, err := g.buildOutboxSummary(ctx, ws.RunID)
	if err != nil {
		return Preview{}, err
	}

	runSummary, err := g.buildRunSummary(ctx, ws.RunID, fileDiff.ChangedFiles, outboxSummary.Count)
	if err != nil {
		return Preview{}, err
	}

	whatWillHappen := renderWhatWillHappen(act, redactedParams, ws, declaredClass, effClass, cmdSummary, g.cfg.Redactor)

	return Preview{
		RunID:          ws.RunID,
		Tool:           act.Tool,
		EffectClass:    declaredClass,
		EffectiveClass: effClass,
		Provenance:     act.Provenance,
		SnapshotID:     ws.SnapshotID,
		PolicyVersion:  ws.PolicyVersion,
		ActionDigest:   actionDigest,
		WhatWillHappen: whatWillHappen,
		ParamsRedacted: redactedParams,
		FileDiff:       fileDiff,
		CommandDryRun:  cmdSummary,
		Outbox:         outboxSummary,
		RunSummary:     runSummary,
	}, nil
}

func (g *DefaultGenerator) buildOutboxSummary(ctx context.Context, runID string) (OutboxSummary, error) {
	summary := OutboxSummary{
		Effects: []StagedEffectSummary{},
	}
	if g.cfg.Store == nil || strings.TrimSpace(runID) == "" {
		summary.Summary = "0 staged outbox effect(s)"
		return summary, nil
	}

	items, err := g.cfg.Store.ListOutboxItems(ctx, runID)
	if err != nil {
		return OutboxSummary{}, fmt.Errorf("list outbox items for preview: %w", err)
	}
	for _, it := range items {
		params := parseRedactedParams(g.cfg.Redactor, it.ParamsJSON)
		target := deriveOutboxTarget(it.ContractName, params, it.IdempotencyKey)
		summary.Effects = append(summary.Effects, StagedEffectSummary{
			ID:             it.ID,
			Seq:            it.Seq,
			Contract:       it.ContractName,
			EffectClass:    it.EffectClass,
			Status:         it.Status,
			Target:         g.cfg.Redactor.Redact(target),
			ExactParams:    params,
			IdempotencyKey: g.cfg.Redactor.Redact(it.IdempotencyKey),
			ActionDigest:   it.ActionDigest,
		})
	}
	summary.Count = len(summary.Effects)
	summary.Summary = fmt.Sprintf("%d staged outbox effect(s)", summary.Count)
	return summary, nil
}

func (g *DefaultGenerator) buildRunSummary(ctx context.Context, runID string, changedFiles []string, stagedCount int) (RunSummary, error) {
	if changedFiles == nil {
		changedFiles = []string{}
	}
	rs := RunSummary{
		RunState:           "unknown",
		FilesChanged:       changedFiles,
		CommandsRun:        []string{},
		TestsRun:           []string{},
		StagedEffectsCount: stagedCount,
		PolicyDecisions:    map[string]int{"allow": 0, "ask": 0, "deny": 0},
		AgentContributions: []AgentContribution{},
	}
	if g.cfg.Store == nil || strings.TrimSpace(runID) == "" {
		return rs, nil
	}

	if rRec, ok, err := g.cfg.Store.GetRun(ctx, runID); err != nil {
		return RunSummary{}, fmt.Errorf("get run for preview summary: %w", err)
	} else if ok {
		rs.RunState = rRec.State
		rs.ActionsCount = rRec.BudgetUsed.Actions
		rs.ExternalCount = rRec.BudgetUsed.ExternalEffects
		rs.CostUSD = rRec.BudgetUsed.CostUSD
	}

	entries, err := g.cfg.Store.GetEntries(ctx, 1, 0)
	if err != nil {
		return RunSummary{}, fmt.Errorf("list ledger entries for run summary: %w", err)
	}
	for _, e := range entries {
		if e.Kind != "intent" {
			continue
		}
		var payload map[string]any
		if uErr := json.Unmarshal([]byte(e.PayloadRedacted), &payload); uErr != nil {
			continue
		}
		pRunID, _ := payload["run_id"].(string)
		if pRunID != runID {
			continue
		}
		if dec, _ := payload["decision"].(string); dec != "" {
			rs.PolicyDecisions[dec]++
		} else if e.Decision != "" {
			rs.PolicyDecisions[e.Decision]++
		}
		if shadow, _ := payload["shadow"].(bool); shadow {
			if wh, _ := payload["would_have"].(string); wh != "" {
				rs.PolicyDecisions["shadow_would_"+wh]++
			}
		}
		cmdStr, _ := payload["command"].(string)
		if cmdStr != "" {
			redCmd := g.cfg.Redactor.Redact(cmdStr)
			if e.ToolName == "run_tests" || isTestCommand(redCmd) {
				rs.TestsRun = append(rs.TestsRun, redCmd)
			} else {
				rs.CommandsRun = append(rs.CommandsRun, redCmd)
			}
		}
	}

	evRows, err := g.cfg.Store.ListAgentEvents(ctx, runID, 0, "", 2000)
	if err != nil {
		return RunSummary{}, fmt.Errorf("list agent events for run summary: %w", err)
	}
	contribMap := make(map[string]*AgentContribution)
	for _, ev := range evRows {
		var from struct {
			ID   string `json:"id"`
			Role string `json:"role"`
		}
		_ = json.Unmarshal([]byte(ev.FromAgentJSON), &from)
		if strings.TrimSpace(from.ID) == "" {
			from.ID = "unknown"
		}
		c, exists := contribMap[from.ID]
		if !exists {
			c = &AgentContribution{AgentID: from.ID, Role: from.Role}
			contribMap[from.ID] = c
		}
		if c.Role == "" && from.Role != "" {
			c.Role = from.Role
		}
		switch ev.Kind {
		case "agent_message":
			c.Messages++
		case "task_update":
			c.TaskUpdates++
		case "blackboard_write":
			c.BlackboardWrite++
		case "evaluation":
			c.Evaluations++
		case "lesson_proposed":
			c.LessonsProposed++
		}
	}
	agentIDs := make([]string, 0, len(contribMap))
	for id := range contribMap {
		agentIDs = append(agentIDs, id)
	}
	slices.Sort(agentIDs)
	for _, id := range agentIDs {
		rs.AgentContributions = append(rs.AgentContributions, *contribMap[id])
	}

	return rs, nil
}

func renderWhatWillHappen(
	act action.Action,
	params map[string]any,
	ws Workspace,
	declared, effective contracts.EffectClass,
	cmdDry CommandDryRun,
	redactor ledger.Redactor,
) string {
	strParam := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := params[k].(string); ok && strings.TrimSpace(v) != "" {
				return redactor.Redact(v)
			}
		}
		return "<unspecified>"
	}

	snapLabel := nonEmptyOr(ws.SnapshotID, "none")
	runLabel := nonEmptyOr(ws.RunID, "unknown")

	var sentence string
	switch act.Tool {
	case "edit_file":
		sentence = fmt.Sprintf("Modify workspace file %q inside isolated run %s (class: %s; reversible by restoring snapshot %s).",
			strParam("path", "file_path", "target_path"), runLabel, declared, snapLabel)
	case "read_file":
		sentence = fmt.Sprintf("Read workspace file %q inside run %s without mutating workspace state (class: %s).",
			strParam("path", "file_path"), runLabel, declared)
	case "delete_path":
		sentence = fmt.Sprintf("Delete workspace path %q inside run %s (class: %s; restored on rollback from snapshot %s).",
			strParam("path", "target_path", "target"), runLabel, declared, snapLabel)
	case "run_command":
		desc := nonEmptyOr(cmdDry.RawCommand, "<empty>")
		dangerNote := ""
		if len(cmdDry.DangerousFlags) > 0 {
			dangerNote = fmt.Sprintf(" with dangerous flags [%s]", strings.Join(cmdDry.DangerousFlags, ", "))
		}
		sentence = fmt.Sprintf("Execute command %q inside isolated run %s%s (class: %s; not executed during preview).",
			desc, runLabel, dangerNote, declared)
	case "run_tests":
		sentence = fmt.Sprintf("Execute test suite %q inside isolated run %s (class: %s; not executed during preview).",
			strParam("command", "suite", "target"), runLabel, declared)
	case "git_commit":
		sentence = fmt.Sprintf("Create a local commit on isolated run branch for run %s (class: %s).",
			runLabel, declared)
	case "git_branch_create":
		sentence = fmt.Sprintf("Create local branch %q inside run %s workspace (class: %s).",
			strParam("branch", "name"), runLabel, declared)
	case "git_diff":
		sentence = fmt.Sprintf("Inspect git diff for run %s (read-only; class: %s).", runLabel, declared)
	case "git_push":
		sentence = fmt.Sprintf("Stage deferred git push to remote %q branch %q in outbox for run %s; executes only after human commit approval (class: %s).",
			strParam("remote"), strParam("branch", "ref"), runLabel, declared)
	case "git_push_force":
		sentence = fmt.Sprintf("Force-push remote %q branch %q, potentially rewriting shared remote history (class: %s; effective: %s; requires grant and owner approval).",
			strParam("remote"), strParam("branch", "ref"), declared, effective)
	case "open_pr":
		sentence = fmt.Sprintf("Stage deferred pull request %q for branch %q targeting %q in outbox for run %s; created only at commit (class: %s).",
			strParam("title"), strParam("branch"), strParam("base"), runLabel, declared)
	case "send_message":
		sentence = fmt.Sprintf("Stage deferred external message to %q in outbox for run %s; delivered only at commit (class: %s).",
			strParam("recipient", "channel", "to"), runLabel, declared)
	case "post_comment":
		sentence = fmt.Sprintf("Post comment on target %q with inverse delete compensation registered (class: %s).",
			strParam("target_id", "target", "issue"), declared)
	case "web_fetch":
		sentence = fmt.Sprintf("Fetch URL %q through Revertly domain-allowlisted egress checks (class: %s).",
			strParam("url"), declared)
	default:
		sentence = fmt.Sprintf("Invoke tool %q inside run %s with %s effect classification (effective: %s; fail-closed requires explicit grant and owner approval).",
			act.Tool, runLabel, declared, effective)
	}
	return redactor.Redact(sentence)
}

// RenderText formats a deterministic, scannable plain-text report for CLI inspection and golden tests.
func RenderText(p Preview) string {
	var sb strings.Builder
	sb.WriteString("=== Revertly Action Preview ===\n")
	fmt.Fprintf(&sb, "Run ID:         %s\n", p.RunID)
	fmt.Fprintf(&sb, "Tool:           %s\n", p.Tool)
	fmt.Fprintf(&sb, "Effect Class:   %s (effective: %s)\n", p.EffectClass, p.EffectiveClass)
	fmt.Fprintf(&sb, "Provenance:     %s\n", p.Provenance)
	fmt.Fprintf(&sb, "Snapshot ID:    %s\n", nonEmptyOr(p.SnapshotID, "none"))
	fmt.Fprintf(&sb, "Policy Version: %s\n", nonEmptyOr(p.PolicyVersion, "none"))
	fmt.Fprintf(&sb, "Action Digest:  %s\n", p.ActionDigest)
	sb.WriteString("What Will Happen:\n")
	fmt.Fprintf(&sb, "  %s\n", p.WhatWillHappen)

	sb.WriteString("\n--- Command Dry-Run ---\n")
	if len(p.CommandDryRun.Steps) == 0 && p.CommandDryRun.RawCommand == "" {
		sb.WriteString("  (none)\n")
	} else {
		fmt.Fprintf(&sb, "  Summary: %s\n", p.CommandDryRun.Summary)
		for i, step := range p.CommandDryRun.Steps {
			fmt.Fprintf(&sb, "  %d. %s\n", i+1, step)
		}
		if len(p.CommandDryRun.PathsTouched) > 0 {
			fmt.Fprintf(&sb, "  Paths Touched:   %s\n", strings.Join(p.CommandDryRun.PathsTouched, ", "))
		}
		if len(p.CommandDryRun.DangerousFlags) > 0 {
			fmt.Fprintf(&sb, "  Dangerous Flags: %s\n", strings.Join(p.CommandDryRun.DangerousFlags, ", "))
		}
		if p.CommandDryRun.HasUnknown {
			fmt.Fprintf(&sb, "  Unknown Reason:  %s\n", nonEmptyOr(p.CommandDryRun.UnknownReason, "dynamic shell construct"))
		}
	}

	sb.WriteString("\n--- Outbox Summary ---\n")
	if len(p.Outbox.Effects) == 0 {
		sb.WriteString("  (0 staged effects)\n")
	} else {
		for _, ef := range p.Outbox.Effects {
			paramsRaw, _ := json.Marshal(ef.ExactParams)
			fmt.Fprintf(&sb, "  #%d [%s] contract=%s class=%s target=%s key=%s params=%s\n",
				ef.Seq, ef.Status, ef.Contract, ef.EffectClass, ef.Target, ef.IdempotencyKey, string(paramsRaw))
		}
	}

	sb.WriteString("\n--- File Diff vs Snapshot ---\n")
	if len(p.FileDiff.ChangedFiles) == 0 {
		sb.WriteString("  (no workspace changes)\n")
	} else {
		fmt.Fprintf(&sb, "  Changed Files (%d): %s\n", len(p.FileDiff.ChangedFiles), strings.Join(p.FileDiff.ChangedFiles, ", "))
		if len(p.FileDiff.BinaryFiles) > 0 {
			fmt.Fprintf(&sb, "  Binary Files (%d):  %s\n", len(p.FileDiff.BinaryFiles), strings.Join(p.FileDiff.BinaryFiles, ", "))
		}
		sb.WriteString(p.FileDiff.UnifiedDiff)
		if !strings.HasSuffix(p.FileDiff.UnifiedDiff, "\n") && p.FileDiff.UnifiedDiff != "" {
			sb.WriteByte('\n')
		}
	}

	sb.WriteString("\n--- Run Summary ---\n")
	fmt.Fprintf(&sb, "  State:          %s\n", p.RunSummary.RunState)
	fmt.Fprintf(&sb, "  Files Changed:  %d\n", len(p.RunSummary.FilesChanged))
	fmt.Fprintf(&sb, "  Commands Run:   %s\n", formatListOrNone(p.RunSummary.CommandsRun))
	fmt.Fprintf(&sb, "  Tests Run:      %s\n", formatListOrNone(p.RunSummary.TestsRun))
	fmt.Fprintf(&sb, "  Staged Effects: %d\n", p.RunSummary.StagedEffectsCount)
	fmt.Fprintf(&sb, "  Budget/Cost:    actions=%d external=%d cost=$%.2f\n",
		p.RunSummary.ActionsCount, p.RunSummary.ExternalCount, p.RunSummary.CostUSD)

	decKeys := make([]string, 0, len(p.RunSummary.PolicyDecisions))
	for k := range p.RunSummary.PolicyDecisions {
		decKeys = append(decKeys, k)
	}
	slices.Sort(decKeys)
	decParts := make([]string, 0, len(decKeys))
	for _, k := range decKeys {
		decParts = append(decParts, fmt.Sprintf("%s=%d", k, p.RunSummary.PolicyDecisions[k]))
	}
	fmt.Fprintf(&sb, "  Decisions:      %s\n", strings.Join(decParts, ", "))

	if len(p.RunSummary.AgentContributions) == 0 {
		sb.WriteString("  Agents:         (none)\n")
	} else {
		var agentParts []string
		for _, ac := range p.RunSummary.AgentContributions {
			agentParts = append(agentParts, fmt.Sprintf("%s(%s msg=%d task=%d bb=%d eval=%d lesson=%d)",
				ac.AgentID, nonEmptyOr(ac.Role, "agent"), ac.Messages, ac.TaskUpdates, ac.BlackboardWrite, ac.Evaluations, ac.LessonsProposed))
		}
		fmt.Fprintf(&sb, "  Agents:         %s\n", strings.Join(agentParts, "; "))
	}

	return sb.String()
}

func formatListOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, " | ")
}

func parseRedactedParams(r ledger.Redactor, rawJSON string) map[string]any {
	out := make(map[string]any)
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return out
	}
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return map[string]any{"raw": r.Redact(trimmed)}
	}
	return redactParamsMap(r, out)
}

func redactParamsMap(r ledger.Redactor, m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = redactValue(r, v)
	}
	return out
}

func redactValue(r ledger.Redactor, v any) any {
	switch tv := v.(type) {
	case string:
		return r.Redact(tv)
	case []any:
		arr := make([]any, len(tv))
		for i, item := range tv {
			arr[i] = redactValue(r, item)
		}
		return arr
	case map[string]any:
		return redactParamsMap(r, tv)
	default:
		return v
	}
}

func deriveOutboxTarget(contractName string, params map[string]any, idemKey string) string {
	str := func(k string) string {
		v, _ := params[k].(string)
		return strings.TrimSpace(v)
	}
	switch contractName {
	case "open_pr":
		repo := nonEmptyOr(str("repo"), "repo")
		base := nonEmptyOr(str("base"), "main")
		branch := nonEmptyOr(str("branch"), idemKey)
		return fmt.Sprintf("%s (%s -> %s)", repo, branch, base)
	case "git_push", "git_push_force":
		remote := nonEmptyOr(str("remote"), "origin")
		branch := nonEmptyOr(str("branch"), nonEmptyOr(str("ref"), idemKey))
		return fmt.Sprintf("%s/%s", remote, branch)
	case "send_message":
		return nonEmptyOr(str("recipient"), nonEmptyOr(str("channel"), nonEmptyOr(str("to"), idemKey)))
	case "post_comment":
		return nonEmptyOr(str("target_id"), nonEmptyOr(str("target"), idemKey))
	default:
		for _, k := range []string{"target", "path", "url", "branch", "recipient"} {
			if s := str(k); s != "" {
				return s
			}
		}
		return nonEmptyOr(idemKey, contractName)
	}
}

func isTestCommand(cmd string) bool {
	lower := strings.ToLower(cmd)
	return strings.Contains(lower, "go test") ||
		strings.Contains(lower, "pytest") ||
		strings.Contains(lower, "npm test") ||
		strings.Contains(lower, "vitest") ||
		strings.Contains(lower, "jest")
}

// Bundle preserves OpenAPI 3.1 ApprovalPreviewResponse compatibility for GET /v1/approvals/{id}/preview.
type Bundle struct {
	Approval      approval.Record      `json:"approval"`
	WorkspaceDiff string               `json:"workspace_diff"`
	ChangedFiles  []string             `json:"changed_files"`
	StagedEffects []store.OutboxRecord `json:"staged_effects"`
	Summary       string               `json:"summary"`
}

// Build constructs an OpenAPI-compatible approval preview bundle using binary-aware, size-capped diffing and redaction.
func Build(ctx context.Context, st store.Store, apr approval.Record, workspacePath string) (Bundle, error) {
	redactor := ledger.DefaultRedactor{}
	var staged []store.OutboxRecord
	if st != nil && apr.RunID != "" {
		items, err := st.ListOutboxItems(ctx, apr.RunID)
		if err != nil {
			return Bundle{}, fmt.Errorf("list outbox items for preview: %w", err)
		}
		staged = make([]store.OutboxRecord, 0, len(items))
		for _, it := range items {
			it.ParamsJSON = redactor.Redact(it.ParamsJSON)
			staged = append(staged, it)
		}
	} else {
		staged = []store.OutboxRecord{}
	}

	fd, err := computeWorkspaceFileDiff(ctx, "", workspacePath, DefaultMaxDiffBytes, redactor)
	if err != nil {
		return Bundle{}, err
	}
	if fd.ChangedFiles == nil {
		fd.ChangedFiles = []string{}
	}

	summary := fmt.Sprintf("tool=%s class=%s provenance=%s changed_files=%d staged_effects=%d digest=%s",
		apr.Tool, apr.EffectClass, apr.Provenance, len(fd.ChangedFiles), len(staged), apr.ActionDigest)

	return Bundle{
		Approval:      apr,
		WorkspaceDiff: fd.UnifiedDiff,
		ChangedFiles:  fd.ChangedFiles,
		StagedEffects: staged,
		Summary:       summary,
	}, nil
}
