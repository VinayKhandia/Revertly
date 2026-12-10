package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/your-org/revertly/internal/compensation"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/egress"
	"github.com/your-org/revertly/internal/executor"
	"github.com/your-org/revertly/internal/executor/docker"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

type runConfig struct {
	DevMode bool `yaml:"dev_mode"`
}

func newRunCmd() *cobra.Command {
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Manage transactional agent runs",
	}
	runCmd.AddCommand(
		newRunBeginCmd(),
		newRunExecCmd(),
		newRunStageCmd(),
		newRunAwaitApprovalCmd(),
		newRunStatusCmd(),
		newRunPRsCmd(),
		newRunCommitCmd(),
		newRunRollbackCmd(),
	)
	return runCmd
}

func newRunBeginCmd() *cobra.Command {
	var stateDir, repoDir, runID, reason string
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "begin",
		Short: "Begin a new transactional run and record its pre-run state hash",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			mgr, cleanup, err := openRunManager(resolveStateDir(stateDir))
			if err != nil {
				return err
			}
			defer cleanup()

			r, err := mgr.Begin(cmd.Context(), run.BeginOptions{
				ID:            runID,
				WorkspacePath: repoDir,
				Reason:        reason,
			})
			if err != nil {
				return err
			}
			if jsonOut {
				return writeRunJSON(cmd, r)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "run_id=%s state=%s snapshot=%s pre_run_state_hash=%s\n",
				r.ID, r.State, r.SnapshotID, r.PreRunStateHash)
			return err
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&repoDir, "repo-dir", ".", "Target workspace/repository path")
	cmd.Flags().StringVar(&runID, "id", "", "Optional explicit run ID")
	cmd.Flags().StringVar(&reason, "reason", "", "Reason recorded in ledger")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func newRunStatusCmd() *cobra.Command {
	var stateDir, runID string
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show status for a single run or list all recorded runs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			stk, err := openRunStack(resolveStateDir(stateDir), docker.Config{StateDir: resolveStateDir(stateDir)})
			if err != nil {
				return err
			}
			defer stk.Close()

			ctx := cmd.Context()
			if strings.TrimSpace(runID) != "" {
				r, err := stk.mgr.Get(ctx, runID)
				if err != nil {
					return err
				}
				if jsonOut {
					return writeRunJSON(cmd, r)
				}
				obItems, _ := stk.store.ListOutboxItems(ctx, runID)
				prs, _ := stk.store.ListPullRequests(ctx, runID)
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "run_id=%s state=%s snapshot=%s pre_hash=%s post_hash=%s outbox_items=%d fake_forge_prs=%d\n",
					r.ID, r.State, r.SnapshotID, r.PreRunStateHash, r.PostRollbackStateHash, len(obItems), len(prs))
				return err
			}

			runs, err := stk.mgr.List(ctx)
			if err != nil {
				return err
			}
			if jsonOut {
				return writeRunJSON(cmd, runs)
			}
			for _, r := range runs {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\tsnapshot=%s\n", r.ID, r.State, r.SnapshotID); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&runID, "id", "", "Run ID to inspect")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func newRunCommitCmd() *cobra.Command {
	var stateDir, configPath, runID, reason string
	var localApprove, jsonOut bool

	cmd := &cobra.Command{
		Use:   "commit",
		Short: "Commit an awaiting_approval run (requires approval; --local-approve is dev-only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(runID) == "" {
				return errors.New("--id is required")
			}
			resolvedStateDir := resolveStateDir(stateDir)

			if !localApprove {
				return errors.New("commit requires an approval token from the Phase 3 approval plane (not yet implemented); for local dev only set dev_mode: true in config.yaml and pass --local-approve")
			}

			devMode, err := isDevModeEnabled(resolvedStateDir, configPath)
			if err != nil {
				return err
			}
			if !devMode {
				return errors.New("--local-approve is disabled unless config dev_mode=true")
			}

			if _, err := fmt.Fprintln(cmd.ErrOrStderr(),
				"WARNING: --local-approve bypasses Phase 3 approval verification! FOR LOCAL DEVELOPMENT ONLY — NEVER ENABLE dev_mode OR USE --local-approve IN PRODUCTION."); err != nil {
				return err
			}

			mgr, cleanup, err := openRunManager(resolvedStateDir)
			if err != nil {
				return err
			}
			defer cleanup()

			r, receipts, err := mgr.Commit(cmd.Context(), runID, run.CommitApproval{
				ApprovalDigest: "dev-local-approve",
				ApprovedBy:     "local-dev",
				Reason:         reason,
			})
			if err != nil {
				return err
			}
			if jsonOut {
				return writeRunJSON(cmd, r)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "run_id=%s state=%s outbox_flushed=%d\n", r.ID, r.State, len(receipts))
			return err
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&configPath, "config", "", "Optional Revertly config.yaml path")
	cmd.Flags().StringVar(&runID, "id", "", "Run ID to commit")
	cmd.Flags().BoolVar(&localApprove, "local-approve", false, "Dev-only approval bypass (requires config dev_mode=true)")
	cmd.Flags().StringVar(&reason, "reason", "", "Reason recorded in ledger")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func newRunRollbackCmd() *cobra.Command {
	var stateDir, runID, reason string
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "rollback [run-id]",
		Short: "Roll back a run, execute compensations, restore snapshot, and verify state hash",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				posID := strings.TrimSpace(args[0])
				if runID != "" && runID != posID {
					return fmt.Errorf("conflicting run IDs: arg=%q flag=%q", posID, runID)
				}
				runID = posID
			}
			if strings.TrimSpace(runID) == "" {
				return errors.New("run ID is required (pass <id> or --id <id>)")
			}

			mgr, cleanup, err := openRunManager(resolveStateDir(stateDir))
			if err != nil {
				return err
			}
			defer cleanup()

			r, err := mgr.Rollback(cmd.Context(), runID, reason)
			if err != nil {
				var rbErr *run.RollbackError
				if errors.As(err, &rbErr) {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "rollback unverified (rolled_back_unverified): pre=%s post=%s\n", rbErr.PreHash, rbErr.PostHash)
					for _, d := range rbErr.Diffs {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "  - %s: %s (pre=%q post=%q)\n", d.Reason, d.Path, d.Pre, d.Post)
					}
					if jsonOut {
						_ = writeRunJSON(cmd, map[string]any{
							"run":       r,
							"verified":  false,
							"pre_hash":  rbErr.PreHash,
							"post_hash": rbErr.PostHash,
							"diffs":     rbErr.Diffs,
						})
					}
				}
				return err
			}
			if jsonOut {
				return writeRunJSON(cmd, r)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "verified: state hash matches %s\n", r.PostRollbackStateHash)
			return err
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&runID, "id", "", "Run ID to roll back")
	cmd.Flags().StringVar(&reason, "reason", "", "Reason recorded in ledger")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func resolveStateDir(stateDir string) string {
	if trimmed := strings.TrimSpace(stateDir); trimmed != "" {
		return trimmed
	}
	return defaultStateDir()
}

type runStack struct {
	store  *store.SQLiteStore
	ledger *ledger.Store
	outbox *outbox.Store
	comp   *compensation.Manager
	runner *executor.DefaultRunner
	mgr    *run.Manager
	exec   *docker.Executor
}

func (s *runStack) Close() {
	if s.store != nil {
		_ = s.store.Close()
	}
}

func openRunManager(stateDir string) (*run.Manager, func(), error) {
	stk, err := openRunStack(stateDir, docker.Config{StateDir: stateDir})
	if err != nil {
		return nil, nil, err
	}
	return stk.mgr, stk.Close, nil
}

func openRunStack(stateDir string, dockerCfg docker.Config) (*runStack, error) {
	cleanDir := filepath.Clean(stateDir)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	dbPath := filepath.Join(cleanDir, "ledger.db")
	keyPath := filepath.Join(cleanDir, "keys", "ed25519.key")

	priv, err := ledger.LoadOrCreateKeyPair(keyPath)
	if err != nil {
		return nil, fmt.Errorf("load signing key: %w", err)
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite store: %w", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("open ledger: %w", err)
	}
	dockerCfg.StateDir = cleanDir
	execImpl, err := docker.New(dockerCfg)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("init workspace executor: %w", err)
	}
	runner := executor.NewDefaultRunner(executor.NewFakeForgeProvider(st), executor.NewLogMessagingProvider(), nil)
	ob, err := outbox.New(st, lg, runner)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("init outbox store: %w", err)
	}
	comp, err := compensation.New(st, lg, runner)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("init compensation manager: %w", err)
	}
	mgr, err := run.NewManager(st, lg, execImpl, ob, comp)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return &runStack{
		store:  st,
		ledger: lg,
		outbox: ob,
		comp:   comp,
		runner: runner,
		mgr:    mgr,
		exec:   execImpl,
	}, nil
}

func newRunExecCmd() *cobra.Command {
	var stateDir, runID string
	var egressAllow []string
	var timeout time.Duration

	cmd := &cobra.Command{
		Use:   "exec --id <run-id> [-- cmd...]",
		Short: "Execute a command inside the isolated run container",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(runID) == "" {
				return errors.New("--id is required")
			}
			resolvedState := resolveStateDir(stateDir)
			stk, err := openRunStack(resolvedState, docker.Config{StateDir: resolvedState})
			if err != nil {
				return err
			}
			defer stk.Close()

			ctx := cmd.Context()
			r, err := stk.mgr.Get(ctx, runID)
			if err != nil {
				return err
			}
			if r.State == run.StateBegun {
				if r, err = stk.mgr.StartExecuting(ctx, runID, "cli exec started"); err != nil {
					return err
				}
			}
			if r.State != run.StateExecuting {
				return fmt.Errorf("%w: cannot exec in state %s", run.ErrIllegalTransition, r.State)
			}

			persistedRules, err := stk.store.ListEgressRules(ctx, runID)
			if err != nil {
				return fmt.Errorf("list egress rules: %w", err)
			}
			allowlist := make([]string, 0, len(persistedRules)+len(egressAllow))
			for _, er := range persistedRules {
				allowlist = append(allowlist, er.Pattern)
			}
			allowlist = append(allowlist, egressAllow...)

			dockerCfg := docker.Config{StateDir: resolvedState}
			if len(allowlist) > 0 {
				px, pxErr := egress.NewProxy(egress.Config{
					RunID:     runID,
					Allowlist: allowlist,
					Ledger:    stk.ledger,
				})
				if pxErr != nil {
					return pxErr
				}
				listenAddr, shutdown, sErr := px.Start("0.0.0.0:0")
				if sErr != nil {
					return sErr
				}
				defer func() { _ = shutdown(context.Background()) }()
				_, port, _ := net.SplitHostPort(listenAddr)
				dockerCfg.EgressAllowlist = allowlist
				dockerCfg.EgressProxyURL = "http://host.docker.internal:" + port
			}

			execImpl, err := docker.New(dockerCfg)
			if err != nil {
				return err
			}
			execMgr, err := run.NewManager(stk.store, stk.ledger, execImpl, stk.outbox, stk.comp)
			if err != nil {
				return err
			}

			intentPayload, _ := json.Marshal(map[string]any{"run_id": runID, "argv": args})
			intentEntry, iErr := stk.ledger.AppendIntent(ctx, "run.exec", "allow", "container command execution", string(intentPayload))
			if iErr != nil {
				return iErr
			}

			res, execErr := execMgr.Exec(ctx, runID, run.Command{Argv: args}, run.Limits{Timeout: timeout})
			if res.Stdout != "" {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), res.Stdout)
			}
			if res.Stderr != "" {
				_, _ = fmt.Fprint(cmd.ErrOrStderr(), res.Stderr)
			}

			outcome := "ok"
			if execErr != nil || res.ExitCode != 0 {
				outcome = fmt.Sprintf("exit_%d", res.ExitCode)
			}
			resPayload, _ := json.Marshal(map[string]any{"run_id": runID, "exit_code": res.ExitCode})
			_, _ = stk.ledger.AppendResult(ctx, intentEntry.Seq, outcome, string(resPayload))

			if execErr != nil {
				return execErr
			}
			if res.ExitCode != 0 {
				return fmt.Errorf("container command exited with status %d", res.ExitCode)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&runID, "id", "", "Run ID")
	cmd.Flags().StringSliceVar(&egressAllow, "egress-allow", nil, "Additional domain allowlist patterns for container HTTP/CONNECT proxy")
	cmd.Flags().DurationVar(&timeout, "timeout", 60*time.Second, "Execution wall-clock timeout")
	return cmd
}

func newRunStageCmd() *cobra.Command {
	var stateDir, contractsDir, runID, toolName, paramsJSON, idempKey, actionDigest string
	var awaitApproval, jsonOut bool

	cmd := &cobra.Command{
		Use:   "stage",
		Short: "Stage a deferrable external effect (such as open_pr) in the outbox without executing it",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(runID) == "" || strings.TrimSpace(toolName) == "" {
				return errors.New("--id and --tool are required")
			}
			var params map[string]any
			if strings.TrimSpace(paramsJSON) != "" {
				if err := json.Unmarshal([]byte(paramsJSON), &params); err != nil {
					return fmt.Errorf("invalid --params-json: %w", err)
				}
			}

			reg, err := contracts.LoadDir(contractsDir)
			if err != nil {
				return fmt.Errorf("load contracts: %w", err)
			}
			stk, err := openRunStack(resolveStateDir(stateDir), docker.Config{StateDir: resolveStateDir(stateDir)})
			if err != nil {
				return err
			}
			defer stk.Close()

			ctx := cmd.Context()
			r, err := stk.mgr.Get(ctx, runID)
			if err != nil {
				return err
			}
			if r.State == run.StateBegun {
				if _, err := stk.mgr.StartExecuting(ctx, runID, "staging external effect"); err != nil {
					return err
				}
			}

			broker, err := executor.NewBroker(reg, stk.outbox, stk.comp, stk.ledger, stk.runner)
			if err != nil {
				return err
			}
			res, err := broker.Dispatch(ctx, executor.ActionRequest{
				RunID:          runID,
				ActionDigest:   actionDigest,
				ToolName:       toolName,
				Params:         params,
				IdempotencyKey: idempKey,
			})
			if err != nil {
				return err
			}

			if awaitApproval {
				if _, err := stk.mgr.AwaitApproval(ctx, runID, "staged effects awaiting approval"); err != nil {
					return err
				}
			}
			if jsonOut {
				return writeRunJSON(cmd, res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "staged run=%s tool=%s status=%s item_id=%s\n",
				runID, toolName, res.Status, res.Receipt.ItemID)
			return err
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&contractsDir, "contracts", "contracts", "Action contracts directory")
	cmd.Flags().StringVar(&runID, "id", "", "Run ID")
	cmd.Flags().StringVar(&toolName, "tool", "", "Contract tool name (e.g. open_pr)")
	cmd.Flags().StringVar(&paramsJSON, "params-json", "{}", "JSON object of action parameters")
	cmd.Flags().StringVar(&idempKey, "idempotency-key", "", "Optional explicit idempotency key")
	cmd.Flags().StringVar(&actionDigest, "action-digest", "", "Optional canonical action digest")
	cmd.Flags().BoolVar(&awaitApproval, "await-approval", false, "Transition run to awaiting_approval after staging")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func newRunAwaitApprovalCmd() *cobra.Command {
	var stateDir, runID, reason string
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "await-approval",
		Short: "Transition an executing run to awaiting_approval",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(runID) == "" {
				return errors.New("--id is required")
			}
			mgr, cleanup, err := openRunManager(resolveStateDir(stateDir))
			if err != nil {
				return err
			}
			defer cleanup()

			r, err := mgr.AwaitApproval(cmd.Context(), runID, reason)
			if err != nil {
				return err
			}
			if jsonOut {
				return writeRunJSON(cmd, r)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "run_id=%s state=%s\n", r.ID, r.State)
			return err
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&runID, "id", "", "Run ID")
	cmd.Flags().StringVar(&reason, "reason", "", "Reason recorded in ledger")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func newRunPRsCmd() *cobra.Command {
	var stateDir, runID string
	var jsonOut bool

	cmd := &cobra.Command{
		Use:   "prs",
		Short: "List pull requests created in the local Fake Forge store",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			stk, err := openRunStack(resolveStateDir(stateDir), docker.Config{StateDir: resolveStateDir(stateDir)})
			if err != nil {
				return err
			}
			defer stk.Close()

			prs, err := stk.store.ListPullRequests(cmd.Context(), runID)
			if err != nil {
				return err
			}
			if prs == nil {
				prs = []store.PullRequestRecord{}
			}
			if jsonOut {
				return writeRunJSON(cmd, prs)
			}
			if len(prs) == 0 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "no pull requests in fake forge")
				return err
			}
			for _, pr := range prs {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\trun=%s\trepo=%s\tstate=%s\ttitle=%q\turl=%s\n",
					pr.ID, pr.RunID, pr.Repo, pr.State, pr.Title, pr.URL)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&runID, "id", "", "Optional Run ID filter")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Emit JSON output")
	return cmd
}

func isDevModeEnabled(stateDir, explicitConfig string) (bool, error) {
	cfgPath := strings.TrimSpace(explicitConfig)
	isExplicit := cfgPath != ""
	if !isExplicit {
		cfgPath = filepath.Join(stateDir, "config.yaml")
	}
	cleanPath := filepath.Clean(cfgPath)
	data, err := fs.ReadFile(os.DirFS(filepath.Dir(cleanPath)), filepath.Base(cleanPath))
	if err != nil {
		if !isExplicit && errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read config %s: %w", cleanPath, err)
	}

	var cfg runConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return false, fmt.Errorf("parse config %s: %w", cleanPath, err)
	}
	return cfg.DevMode, nil
}

func writeRunJSON(cmd *cobra.Command, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), string(raw)); err != nil {
		return err
	}
	return nil
}
