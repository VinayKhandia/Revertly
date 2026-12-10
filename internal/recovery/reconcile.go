package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

// ContainerInfo describes an existing container labeled with revertly.run=<id>.
type ContainerInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	RunID  string `json:"run_id"`
	Status string `json:"status,omitempty"`
}

// ContainerRuntime abstracts container and per-run network inspection/cleanup during reconciliation.
type ContainerRuntime interface {
	ListRevertlyContainers(ctx context.Context) ([]ContainerInfo, error)
	StopAndRemoveContainer(ctx context.Context, id string) error
	RemoveRunNetworks(ctx context.Context, runID string) error
}

// DockerContainerRuntime implements ContainerRuntime using the local docker CLI when available.
type DockerContainerRuntime struct {
	DockerBin string
}

// ListRevertlyContainers returns all containers bearing label `revertly.run`.
// When the docker binary or daemon is unavailable it returns nil, nil cleanly.
func (d DockerContainerRuntime) ListRevertlyContainers(ctx context.Context) ([]ContainerInfo, error) {
	bin := nonEmptyStr(d.DockerBin, "docker")
	if _, err := exec.LookPath(bin); err != nil {
		return nil, nil
	}
	// #nosec G204 -- invokes docker CLI with fixed inspection flags
	if err := exec.CommandContext(ctx, bin, "info", "--format", "{{.ServerVersion}}").Run(); err != nil {
		return nil, nil
	}
	// #nosec G204 -- lists containers matching fixed revertly.run label filter
	cmd := exec.CommandContext(ctx, bin, "ps", "-a", "--filter", "label=revertly.run", "--format", "{{.ID}}\t{{.Names}}\t{{.Label \"revertly.run\"}}\t{{.State}}")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("docker ps revertly.run: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	var res []ContainerInfo
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 4)
		info := ContainerInfo{ID: strings.TrimSpace(parts[0])}
		if len(parts) > 1 {
			info.Name = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			info.RunID = strings.TrimSpace(parts[2])
		}
		if len(parts) > 3 {
			info.Status = strings.TrimSpace(parts[3])
		}
		res = append(res, info)
	}
	return res, nil
}

// StopAndRemoveContainer force-removes the container identified by id.
func (d DockerContainerRuntime) StopAndRemoveContainer(ctx context.Context, id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") {
		return fmt.Errorf("invalid container id %q", id)
	}
	bin := nonEmptyStr(d.DockerBin, "docker")
	// #nosec G204 -- invokes docker rm -f with validated container ID
	out, err := exec.CommandContext(ctx, bin, "rm", "-f", trimmed).CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker rm -f %s: %w (%s)", trimmed, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RemoveRunNetworks deletes internal egress Docker networks labeled revertly.run=<runID>.
func (d DockerContainerRuntime) RemoveRunNetworks(ctx context.Context, runID string) error {
	trimmed := strings.TrimSpace(runID)
	if trimmed == "" {
		return nil
	}
	bin := nonEmptyStr(d.DockerBin, "docker")
	if _, err := exec.LookPath(bin); err != nil {
		return nil
	}
	// #nosec G204 -- lists networks matching fixed revertly.run label filter
	out, err := exec.CommandContext(ctx, bin, "network", "ls", "-q", "--filter", "label=revertly.run="+trimmed).CombinedOutput()
	if err != nil {
		return nil
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}
	args := append([]string{"network", "rm"}, ids...)
	// #nosec G204 -- removes per-run internal egress networks
	rmOut, rmErr := exec.CommandContext(ctx, bin, args...).CombinedOutput()
	if rmErr != nil {
		return fmt.Errorf("docker network rm %s: %w (%s)", trimmed, rmErr, strings.TrimSpace(string(rmOut)))
	}
	return nil
}

// IntentFinding summarizes an unfinished ledger intent discovered at startup reconciliation.
type IntentFinding struct {
	Seq      int64  `json:"seq"`
	ToolName string `json:"tool_name"`
	RunID    string `json:"run_id,omitempty"`
	Decision string `json:"decision"`
	Action   string `json:"action"`
}

// RunFinding summarizes a non-terminal run stuck in executing, awaiting_approval, or crashed state.
type RunFinding struct {
	RunID         string   `json:"run_id"`
	PreviousState string   `json:"previous_state"`
	NewState      string   `json:"new_state"`
	CrashEvidence []string `json:"crash_evidence,omitempty"`
	Action        string   `json:"action"`
}

// ContainerFinding summarizes an orphaned revertly.run container discovered at startup.
type ContainerFinding struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	RunID  string `json:"run_id"`
	Status string `json:"status,omitempty"`
	Action string `json:"action"`
}

// OutboxFinding summarizes an outbox row stuck in executing and its Check(key) outcome.
type OutboxFinding struct {
	ID             string `json:"id"`
	RunID          string `json:"run_id"`
	ContractName   string `json:"contract"`
	IdempotencyKey string `json:"idempotency_key"`
	ResolvedStatus string `json:"resolved_status"`
	Reason         string `json:"reason,omitempty"`
	Action         string `json:"action"`
}

// OrphanWorktreeFinding summarizes an orphan workspace or git worktree without a corresponding run record.
type OrphanWorktreeFinding struct {
	RunID    string `json:"run_id"`
	Path     string `json:"path"`
	RepoRoot string `json:"repo_root,omitempty"`
	Branch   string `json:"branch,omitempty"`
	Mode     string `json:"mode"`
	Action   string `json:"action"`
}

// ReconcileReport captures all crash findings and corrective actions from startup or manual reconciliation.
type ReconcileReport struct {
	Mode              string                  `json:"mode"`
	Prune             bool                    `json:"prune"`
	UnfinishedIntents []IntentFinding         `json:"unfinished_intents,omitempty"`
	StuckRuns         []RunFinding            `json:"stuck_runs,omitempty"`
	OrphanContainers  []ContainerFinding      `json:"orphan_containers,omitempty"`
	StuckOutbox       []OutboxFinding         `json:"stuck_outbox,omitempty"`
	OrphanWorktrees   []OrphanWorktreeFinding `json:"orphan_worktrees,omitempty"`
	Warnings          []string                `json:"warnings,omitempty"`
}

// HasFindings reports whether any unfinished intents, stuck runs, orphan containers,
// stuck outbox rows, or orphan worktrees were detected.
func (r ReconcileReport) HasFindings() bool {
	return len(r.UnfinishedIntents) > 0 ||
		len(r.StuckRuns) > 0 ||
		len(r.OrphanContainers) > 0 ||
		len(r.StuckOutbox) > 0 ||
		len(r.OrphanWorktrees) > 0
}

// ReconcileLedger abstracts ledger queries and recovery appends needed during reconciliation.
type ReconcileLedger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
	AppendRecovery(ctx context.Context, intentSeq int64, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
	Unfinished(ctx context.Context) ([]ledger.Entry, error)
}

// ReconcileDeps provides dependencies for startup and CLI reconciliation.
type ReconcileDeps struct {
	Store        store.Store
	Ledger       ReconcileLedger
	Outbox       *outbox.Store
	Containers   ContainerRuntime
	StateDir     string
	DockerBin    string
	GitBin       string
	ScanRepoDirs []string
}

// ReconcileOptions configures dry-run vs apply and orphan worktree pruning behavior.
type ReconcileOptions struct {
	Apply bool
	Prune bool
}

type diskRunMeta struct {
	RunID    string `json:"run_id"`
	Mode     string `json:"mode"`
	RepoRoot string `json:"repo_root"`
	Branch   string `json:"branch"`
	WorkDir  string `json:"work_dir"`
}

// Reconcile scans for unfinished ledger intents, stuck runs (`executing` or `awaiting_approval`),
// orphaned `revertly.run` containers, stuck `executing` outbox rows, and worktrees without a run record.
// In dry-run (`Apply=false`), it reports findings without mutating state.
func Reconcile(ctx context.Context, deps ReconcileDeps, opts ReconcileOptions) (ReconcileReport, error) {
	if deps.Store == nil || deps.Ledger == nil {
		return ReconcileReport{}, errors.New("store and ledger are required for reconciliation")
	}

	mode := "dry-run"
	if opts.Apply {
		mode = "apply"
	}
	report := ReconcileReport{
		Mode:  mode,
		Prune: opts.Prune,
	}

	gitBin := nonEmptyStr(deps.GitBin, "git")
	containers := deps.Containers
	if containers == nil {
		containers = DockerContainerRuntime{DockerBin: nonEmptyStr(deps.DockerBin, "docker")}
	}

	crashEvidence := make(map[string][]string)

	// 1. Scan unfinished ledger intents -> append "unknown_after_crash" and collect crashed run IDs.
	unfinished, err := deps.Ledger.Unfinished(ctx)
	if err != nil {
		return report, fmt.Errorf("scan unfinished intents: %w", err)
	}
	for _, entry := range unfinished {
		runID := extractRunIDFromJSON(entry.PayloadRedacted)
		if runID != "" {
			crashEvidence[runID] = append(crashEvidence[runID], fmt.Sprintf("unfinished intent seq=%d tool=%s", entry.Seq, entry.ToolName))
		}
		finding := IntentFinding{
			Seq:      entry.Seq,
			ToolName: entry.ToolName,
			RunID:    runID,
			Decision: entry.Decision,
			Action:   "would_mark_unknown_after_crash",
		}
		if opts.Apply {
			payload, _ := json.Marshal(map[string]any{
				"intent_seq": entry.Seq,
				"tool_name":  entry.ToolName,
				"run_id":     runID,
				"status":     "unknown_after_crash",
			})
			reason := fmt.Sprintf("unknown_after_crash: unfinished intent seq=%d (%s) interrupted before result", entry.Seq, entry.ToolName)
			if _, recErr := deps.Ledger.AppendRecovery(ctx, entry.Seq, entry.ToolName, "unknown_after_crash", reason, string(payload)); recErr != nil {
				return report, fmt.Errorf("append unknown_after_crash for intent %d: %w", entry.Seq, recErr)
			}
			finding.Action = "unknown_after_crash"
		}
		report.UnfinishedIntents = append(report.UnfinishedIntents, finding)
	}

	// 2. Scan outbox rows stuck in executing -> runner.Check(key) resolves to done / failed / needs_human.
	stuckOutbox, err := deps.Store.ListOutboxByStatus(ctx, string(outbox.StatusExecuting))
	if err != nil {
		return report, fmt.Errorf("scan executing outbox rows: %w", err)
	}
	for _, rec := range stuckOutbox {
		crashEvidence[rec.RunID] = append(crashEvidence[rec.RunID], fmt.Sprintf("outbox item %s (%s) stuck in executing", rec.ID, rec.ContractName))
		finding := OutboxFinding{
			ID:             rec.ID,
			RunID:          rec.RunID,
			ContractName:   rec.ContractName,
			IdempotencyKey: rec.IdempotencyKey,
			ResolvedStatus: "pending_check",
			Action:         "would_check_idempotency",
		}
		if opts.Apply {
			if deps.Outbox == nil {
				return report, fmt.Errorf("outbox store required to reconcile stuck item %s", rec.ID)
			}
			status, reason, recErr := deps.Outbox.ReconcileEntry(ctx, rec)
			if recErr != nil && status != outbox.StatusNeedsHuman {
				return report, fmt.Errorf("reconcile outbox %s: %w", rec.ID, recErr)
			}
			finding.ResolvedStatus = string(status)
			finding.Reason = reason
			finding.Action = "resolved_" + string(status)
		}
		report.StuckOutbox = append(report.StuckOutbox, finding)
	}

	// 3. Scan containers labeled revertly.run=<id> that are orphaned.
	ctrs, err := containers.ListRevertlyContainers(ctx)
	if err != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("container scan warning: %v", err))
	}
	seenNetworks := make(map[string]bool)
	for _, c := range ctrs {
		if c.RunID != "" {
			crashEvidence[c.RunID] = append(crashEvidence[c.RunID], fmt.Sprintf("orphan container %s (%s)", c.ID, nonEmptyStr(c.Status, "unknown")))
		}
		finding := ContainerFinding{
			ID:     c.ID,
			Name:   c.Name,
			RunID:  c.RunID,
			Status: c.Status,
			Action: "would_stop_and_remove",
		}
		if opts.Apply {
			if rmErr := containers.StopAndRemoveContainer(ctx, c.ID); rmErr != nil {
				return report, fmt.Errorf("remove orphan container %s: %w", c.ID, rmErr)
			}
			if c.RunID != "" && !seenNetworks[c.RunID] {
				seenNetworks[c.RunID] = true
				_ = containers.RemoveRunNetworks(ctx, c.RunID)
			}
			payload, _ := json.Marshal(c)
			if _, lErr := deps.Ledger.AppendEvent(ctx, "recovery", "container.reconcile", "removed", "stopped and removed orphan container "+c.ID, string(payload)); lErr != nil {
				return report, fmt.Errorf("log orphan container removal %s: %w", c.ID, lErr)
			}
			finding.Action = "stopped_and_removed"
		}
		report.OrphanContainers = append(report.OrphanContainers, finding)
	}

	// 4. Scan runs stuck in executing or awaiting_approval (and non-terminal runs with crash evidence).
	runs, err := deps.Store.ListRuns(ctx)
	if err != nil {
		return report, fmt.Errorf("scan runs: %w", err)
	}
	knownRuns := make(map[string]bool, len(runs))
	knownWorkPaths := make(map[string]bool, len(runs))
	for _, r := range runs {
		knownRuns[r.ID] = true
		if canon := canonicalExistingPath(r.WorkspacePath); canon != "" {
			knownWorkPaths[canon] = true
		}
		ev := slices.Clone(crashEvidence[r.ID])
		if r.State == string(run.StateAwaitingApproval) {
			extraEv, evErr := detectAwaitingApprovalCrashEvidence(ctx, deps.Store, r.ID)
			if evErr != nil {
				return report, evErr
			}
			ev = append(ev, extraEv...)
		}

		isStuckState := r.State == string(run.StateExecuting) || r.State == string(run.StateAwaitingApproval)
		hasCrash := len(ev) > 0
		if !isStuckState && (!hasCrash || run.IsTerminal(run.State(r.State)) || r.State == string(run.StateNeedsReview)) {
			continue
		}
		if r.State == string(run.StateExecuting) {
			ev = append(ev, "run remained in executing across daemon restart")
		}

		mustFlagNeedsReview := r.State == string(run.StateExecuting) || (hasCrash && !run.IsTerminal(run.State(r.State)))
		finding := RunFinding{
			RunID:         r.ID,
			PreviousState: r.State,
			NewState:      r.State,
			CrashEvidence: ev,
		}
		if mustFlagNeedsReview {
			finding.NewState = string(run.StateNeedsReview)
			if opts.Apply {
				now := time.Now().UTC().Format(time.RFC3339Nano)
				updated := r
				updated.State = string(run.StateNeedsReview)
				updated.UpdatedAt = now
				if err := deps.Store.SaveRun(ctx, updated); err != nil {
					return report, fmt.Errorf("flag run %s needs_review: %w", r.ID, err)
				}
				payload, _ := json.Marshal(map[string]any{
					"run_id":         r.ID,
					"from_state":     r.State,
					"to_state":       string(run.StateNeedsReview),
					"crash_evidence": ev,
				})
				reason := "flagged needs_review after crash reconciliation: " + strings.Join(ev, "; ")
				if _, lErr := deps.Ledger.AppendEvent(ctx, "recovery", "run.reconcile", string(run.StateNeedsReview), reason, string(payload)); lErr != nil {
					return report, fmt.Errorf("log needs_review for run %s: %w", r.ID, lErr)
				}
				finding.Action = "flagged_needs_review"
			} else {
				finding.Action = "would_flag_needs_review"
			}
		} else {
			finding.Action = "awaiting_human_review"
		}
		report.StuckRuns = append(report.StuckRuns, finding)
	}

	// Emit warnings for unfinished intents referencing unknown run records.
	for runID, ev := range crashEvidence {
		if runID != "" && !knownRuns[runID] {
			report.Warnings = append(report.Warnings, fmt.Sprintf("crash evidence references missing run record %s (%s)", runID, strings.Join(ev, "; ")))
		}
	}

	// 5. Scan worktrees without a run record (deleted ONLY with --apply and --prune).
	orphanWorktrees, err := scanOrphanWorktrees(ctx, deps, opts, knownRuns, knownWorkPaths, gitBin)
	if err != nil {
		return report, err
	}
	report.OrphanWorktrees = orphanWorktrees

	return report, nil
}

func detectAwaitingApprovalCrashEvidence(ctx context.Context, st store.Store, runID string) ([]string, error) {
	var ev []string
	items, err := st.ListOutboxItems(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("inspect outbox for run %s: %w", runID, err)
	}
	for _, it := range items {
		switch outbox.Status(it.Status) {
		case outbox.StatusExecuting, outbox.StatusNeedsHuman, outbox.StatusFailed, outbox.StatusDropped, outbox.StatusDone:
			ev = append(ev, fmt.Sprintf("awaiting_approval run has outbox item %s in status %s", it.ID, it.Status))
		}
	}
	comps, err := st.ListCompensations(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("inspect compensations for run %s: %w", runID, err)
	}
	for _, c := range comps {
		if c.Status == "compensated" || c.Status == "failed" {
			ev = append(ev, fmt.Sprintf("awaiting_approval run has compensation %s in status %s", c.ID, c.Status))
		}
	}
	return ev, nil
}

func scanOrphanWorktrees(ctx context.Context, deps ReconcileDeps, opts ReconcileOptions, knownRuns, knownWorkPaths map[string]bool, gitBin string) ([]OrphanWorktreeFinding, error) {
	var findings []OrphanWorktreeFinding
	seenRunIDs := make(map[string]bool)
	seenPaths := make(map[string]bool)
	discoveredRepoRoots := append([]string(nil), deps.ScanRepoDirs...)
	repoSeen := make(map[string]bool, len(discoveredRepoRoots))
	for _, r := range discoveredRepoRoots {
		if clean := strings.TrimSpace(r); clean != "" {
			repoSeen[filepath.Clean(clean)] = true
		}
	}

	runsDir := filepath.Join(filepath.Clean(deps.StateDir), "runs")
	if strings.TrimSpace(deps.StateDir) != "" {
		entries, err := os.ReadDir(runsDir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("read runs directory %s: %w", runsDir, err)
		}
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			runID := ent.Name()
			runPath := filepath.Join(runsDir, runID)
			meta, hasMeta := loadDiskRunMeta(runPath)
			if hasMeta && strings.TrimSpace(meta.RepoRoot) != "" {
				cleanRepo := filepath.Clean(meta.RepoRoot)
				if !repoSeen[cleanRepo] {
					repoSeen[cleanRepo] = true
					discoveredRepoRoots = append(discoveredRepoRoots, cleanRepo)
				}
			}
			if knownRuns[runID] {
				continue
			}

			seenRunIDs[runID] = true
			workPath := filepath.Join(runPath, "work")
			if hasMeta && strings.TrimSpace(meta.WorkDir) != "" {
				workPath = meta.WorkDir
			}
			if canon := canonicalExistingPath(workPath); canon != "" {
				seenPaths[canon] = true
			}
			mode := "copy"
			if hasMeta && meta.Mode != "" {
				mode = meta.Mode
			} else if isGitWorktree(ctx, gitBin, workPath) {
				mode = "git_worktree"
			}

			f := OrphanWorktreeFinding{
				RunID:    runID,
				Path:     workPath,
				RepoRoot: meta.RepoRoot,
				Branch:   meta.Branch,
				Mode:     mode,
				Action:   worktreeAction(opts),
			}
			if opts.Apply && opts.Prune {
				if err := pruneWorktree(ctx, gitBin, f, runPath); err != nil {
					return findings, err
				}
				payload, _ := json.Marshal(f)
				if _, lErr := deps.Ledger.AppendEvent(ctx, "recovery", "worktree.reconcile", "pruned", "pruned orphan worktree for missing run "+runID, string(payload)); lErr != nil {
					return findings, fmt.Errorf("log pruned worktree %s: %w", runID, lErr)
				}
			}
			findings = append(findings, f)
		}
	}

	for _, repoRoot := range discoveredRepoRoots {
		if strings.TrimSpace(repoRoot) == "" {
			continue
		}
		wtList, err := listGitWorktrees(ctx, gitBin, repoRoot)
		if err != nil {
			continue
		}
		for _, wt := range wtList {
			if !strings.HasPrefix(wt.Branch, "revertly/run-") {
				continue
			}
			wtCanon := canonicalExistingPath(wt.Path)
			if wtCanon != "" && (knownWorkPaths[wtCanon] || seenPaths[wtCanon]) {
				continue
			}
			runID := strings.TrimPrefix(wt.Branch, "revertly/run-")
			if knownRuns[runID] || seenRunIDs[runID] {
				continue
			}
			seenRunIDs[runID] = true
			if wtCanon != "" {
				seenPaths[wtCanon] = true
			}
			f := OrphanWorktreeFinding{
				RunID:    runID,
				Path:     wt.Path,
				RepoRoot: repoRoot,
				Branch:   wt.Branch,
				Mode:     "git_worktree",
				Action:   worktreeAction(opts),
			}
			if opts.Apply && opts.Prune {
				if err := pruneWorktree(ctx, gitBin, f, ""); err != nil {
					return findings, err
				}
				payload, _ := json.Marshal(f)
				if _, lErr := deps.Ledger.AppendEvent(ctx, "recovery", "worktree.reconcile", "pruned", "pruned orphan git worktree "+wt.Path, string(payload)); lErr != nil {
					return findings, fmt.Errorf("log pruned git worktree %s: %w", runID, lErr)
				}
			}
			findings = append(findings, f)
		}
	}

	return findings, nil
}

func canonicalExistingPath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return filepath.Clean(trimmed)
	}
	if resolved, rErr := filepath.EvalSymlinks(abs); rErr == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(abs)
}

func worktreeAction(opts ReconcileOptions) string {
	if opts.Apply && opts.Prune {
		return "pruned"
	}
	if !opts.Apply && opts.Prune {
		return "would_prune"
	}
	return "listed"
}

func pruneWorktree(ctx context.Context, gitBin string, f OrphanWorktreeFinding, runDir string) error {
	if f.Mode == "git_worktree" && strings.TrimSpace(f.RepoRoot) != "" && strings.TrimSpace(f.Path) != "" {
		// #nosec G204 -- removes orphaned git worktree via fixed arguments
		out, err := exec.CommandContext(ctx, gitBin, "-C", f.RepoRoot, "worktree", "remove", "--force", f.Path).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "is not a working tree") {
			return fmt.Errorf("git worktree remove %s: %w (%s)", f.Path, err, strings.TrimSpace(string(out)))
		}
		if strings.TrimSpace(f.Branch) != "" {
			// #nosec G204 -- deletes orphaned run branch
			_ = exec.CommandContext(ctx, gitBin, "-C", f.RepoRoot, "branch", "-D", f.Branch).Run()
		}
	}
	if strings.TrimSpace(runDir) != "" {
		if err := os.RemoveAll(runDir); err != nil {
			return fmt.Errorf("remove orphan run dir %s: %w", runDir, err)
		}
	}
	return nil
}

type gitWorktreeEntry struct {
	Path   string
	Branch string
}

func listGitWorktrees(ctx context.Context, gitBin, repoRoot string) ([]gitWorktreeEntry, error) {
	// #nosec G204 -- lists worktrees with fixed porcelain flags
	out, err := exec.CommandContext(ctx, gitBin, "-C", repoRoot, "worktree", "list", "--porcelain").Output()
	if err != nil {
		return nil, err
	}
	var res []gitWorktreeEntry
	var cur gitWorktreeEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			if cur.Path != "" {
				res = append(res, cur)
				cur = gitWorktreeEntry{}
			}
		case strings.HasPrefix(line, "worktree "):
			cur.Path = strings.TrimSpace(strings.TrimPrefix(line, "worktree "))
		case strings.HasPrefix(line, "branch refs/heads/"):
			cur.Branch = strings.TrimSpace(strings.TrimPrefix(line, "branch refs/heads/"))
		}
	}
	if cur.Path != "" {
		res = append(res, cur)
	}
	return res, nil
}

func loadDiskRunMeta(runDir string) (diskRunMeta, bool) {
	raw, err := fs.ReadFile(os.DirFS(runDir), "meta.json")
	if err != nil {
		return diskRunMeta{}, false
	}
	var m diskRunMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return diskRunMeta{}, false
	}
	return m, true
}

func extractRunIDFromJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return ""
	}
	if v, ok := m["run_id"].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func nonEmptyStr(val, fallback string) string {
	if trimmed := strings.TrimSpace(val); trimmed != "" {
		return trimmed
	}
	return fallback
}
