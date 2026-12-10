package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/your-org/revertly/internal/executor"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/recovery"
	"github.com/your-org/revertly/internal/store"
)

func newReconcileCmd() *cobra.Command {
	var stateDir string
	var repoDirs []string
	var dryRun, apply, prune, jsonOut bool

	cmd := &cobra.Command{
		Use:   "reconcile",
		Short: "Scan and reconcile interrupted runs, intents, containers, outbox rows, and worktrees",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dryRun && apply {
				return errors.New("cannot specify both --dry-run and --apply")
			}
			if prune && !apply {
				return errors.New("--prune requires --apply")
			}

			resolvedState := resolveStateDir(stateDir)
			st, err := store.OpenSQLite(filepath.Join(resolvedState, "ledger.db"))
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer func() { _ = st.Close() }()

			priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(resolvedState, "keys", "ed25519.key"))
			if err != nil {
				return fmt.Errorf("load signing key: %w", err)
			}
			lg, err := ledger.New(st, ledger.WithSigningKey(priv))
			if err != nil {
				return fmt.Errorf("open ledger: %w", err)
			}

			runner := executor.NewDefaultRunner(executor.NewFakeForgeProvider(st), executor.NewLogMessagingProvider(), nil)
			ob, err := outbox.New(st, lg, runner)
			if err != nil {
				return fmt.Errorf("init outbox store: %w", err)
			}

			rep, err := recovery.Reconcile(cmd.Context(), recovery.ReconcileDeps{
				Store:        st,
				Ledger:       lg,
				Outbox:       ob,
				StateDir:     resolvedState,
				ScanRepoDirs: repoDirs,
			}, recovery.ReconcileOptions{
				Apply: apply,
				Prune: prune,
			})
			if err != nil {
				return err
			}

			if jsonOut {
				return writeRunJSON(cmd, rep)
			}
			return printReconcileSummary(cmd, rep)
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Scan and report findings without mutating state (default)")
	cmd.Flags().BoolVar(&apply, "apply", false, "Apply recovery updates (flag crashed runs needs_review, resolve outbox, remove orphan containers)")
	cmd.Flags().BoolVar(&prune, "prune", false, "Delete orphan worktrees without a run record (requires --apply)")
	cmd.Flags().StringSliceVar(&repoDirs, "repo-dir", nil, "Additional repository root(s) to scan for orphaned git worktrees")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func runStartupReconcile(ctx context.Context, cmd *cobra.Command, stateDir, configPath string, st *store.SQLiteStore, lg *ledger.Store, ob *outbox.Store) error {
	devMode, err := isDevModeEnabled(stateDir, configPath)
	if err != nil {
		return err
	}

	rep, err := recovery.Reconcile(ctx, recovery.ReconcileDeps{
		Store:    st,
		Ledger:   lg,
		Outbox:   ob,
		StateDir: stateDir,
	}, recovery.ReconcileOptions{
		Apply: devMode,
		Prune: false,
	})
	if err != nil {
		return fmt.Errorf("startup reconcile: %w", err)
	}

	if devMode {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"startup reconcile (mode=apply): unfinished=%d stuck_runs=%d orphan_containers=%d stuck_outbox=%d orphan_worktrees=%d\n",
			len(rep.UnfinishedIntents), len(rep.StuckRuns), len(rep.OrphanContainers), len(rep.StuckOutbox), len(rep.OrphanWorktrees))
		return nil
	}

	if rep.HasFindings() {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(),
			"WARNING: startup reconcile ran in dry-run mode (prod config); found unfinished=%d stuck_runs=%d orphan_containers=%d stuck_outbox=%d orphan_worktrees=%d — inspect and run 'revertly reconcile --apply'\n",
			len(rep.UnfinishedIntents), len(rep.StuckRuns), len(rep.OrphanContainers), len(rep.StuckOutbox), len(rep.OrphanWorktrees))
		return nil
	}

	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "startup reconcile (mode=dry-run, prod config): clean (0 findings)\n")
	return nil
}

func printReconcileSummary(cmd *cobra.Command, rep recovery.ReconcileReport) error {
	out := cmd.OutOrStdout()
	if _, err := fmt.Fprintf(out,
		"reconcile mode=%s prune=%v unfinished_intents=%d stuck_runs=%d orphan_containers=%d stuck_outbox=%d orphan_worktrees=%d\n",
		rep.Mode, rep.Prune, len(rep.UnfinishedIntents), len(rep.StuckRuns), len(rep.OrphanContainers), len(rep.StuckOutbox), len(rep.OrphanWorktrees)); err != nil {
		return err
	}
	for _, it := range rep.UnfinishedIntents {
		_, _ = fmt.Fprintf(out, "  intent seq=%d tool=%s run_id=%s action=%s\n", it.Seq, it.ToolName, it.RunID, it.Action)
	}
	for _, r := range rep.StuckRuns {
		_, _ = fmt.Fprintf(out, "  run id=%s prev=%s new=%s action=%s\n", r.RunID, r.PreviousState, r.NewState, r.Action)
	}
	for _, c := range rep.OrphanContainers {
		_, _ = fmt.Fprintf(out, "  container id=%s run_id=%s action=%s\n", c.ID, c.RunID, c.Action)
	}
	for _, o := range rep.StuckOutbox {
		_, _ = fmt.Fprintf(out, "  outbox id=%s run_id=%s contract=%s status=%s action=%s\n", o.ID, o.RunID, o.ContractName, o.ResolvedStatus, o.Action)
	}
	for _, w := range rep.OrphanWorktrees {
		_, _ = fmt.Fprintf(out, "  worktree run_id=%s path=%s mode=%s action=%s\n", w.RunID, w.Path, w.Mode, w.Action)
	}
	for _, warn := range rep.Warnings {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", warn)
	}
	return nil
}

func extractRunIDRaw(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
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
