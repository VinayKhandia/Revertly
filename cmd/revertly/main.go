// Package main provides the entrypoint for the revertly CLI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/api"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/auth"
	"github.com/your-org/revertly/internal/cmdparse"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/executor"
	"github.com/your-org/revertly/internal/executor/docker"
	"github.com/your-org/revertly/internal/hook"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/policy"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

// Build metadata populated at link time via -ldflags.
var (
	version = "0.1.0-dev"
	commit  = "none"
	date    = "unknown"
)

type buildInfo struct {
	version string
	commit  string
	date    string
}

func (b buildInfo) normalized() buildInfo {
	out := b
	if out.version == "" {
		out.version = "dev"
	}
	if out.commit == "" {
		out.commit = "none"
	}
	if out.date == "" {
		out.date = "unknown"
	}
	return out
}

func (b buildInfo) String() string {
	n := b.normalized()
	return fmt.Sprintf("revertly version %s (commit: %s, built: %s)", n.version, n.commit, n.date)
}

func defaultStateDir() string {
	if env := strings.TrimSpace(os.Getenv("REVERTLY_STATE_DIR")); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".revertly"
	}
	return filepath.Join(home, ".revertly")
}

func newRootCmd(info buildInfo) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "revertly",
		Short: "Transactional runtime kernel for AI agents",
		Long:  "Revertly makes AI agent runs transactional with isolated workspaces, fail-closed policy checks, staged outbox effects, and verified rollback.",
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(
		newVersionCmd(info),
		newInitCmd(),
		newTokenCmd(),
		newDaemonCmd(),
		newHookCmd(),
		newDecideCmd(),
		newEgressCmd(),
		newLogCmd(),
		newVerifyCmd(),
		newPolicyCmd(),
		newPreviewCmd(),
		newReconcileCmd(),
		newRunCmd(),
	)
	return rootCmd
}

func newVersionCmd(info buildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the revertly version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), info.String())
			return err
		},
	}
}

func newInitCmd() *cobra.Command {
	var stateDir, repoDir string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize Revertly state directory, signing key, and repo shadow policy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(stateDir) == "" {
				stateDir = defaultStateDir()
			}
			if strings.TrimSpace(repoDir) == "" {
				repoDir = "."
			}
			if err := os.MkdirAll(stateDir, 0o700); err != nil {
				return fmt.Errorf("create state dir: %w", err)
			}
			keyPath := filepath.Join(stateDir, "keys", "ed25519.key")
			if _, err := ledger.LoadOrCreateKeyPair(keyPath); err != nil {
				return fmt.Errorf("init signing key: %w", err)
			}
			if _, _, err := auth.LoadOrCreateApprovalToken(stateDir); err != nil {
				return fmt.Errorf("init approval token: %w", err)
			}
			tokenPath := auth.ApprovalTokenPath(stateDir)
			repoPolicyDir := filepath.Join(repoDir, ".revertly")
			if err := os.MkdirAll(repoPolicyDir, 0o750); err != nil {
				return fmt.Errorf("create .revertly dir: %w", err)
			}
			policyPath := filepath.Join(repoPolicyDir, "policy.yaml")
			if _, err := os.Stat(policyPath); errors.Is(err, os.ErrNotExist) {
				shadowYAML := `version: "1.0.0"
mode: shadow
layer: repo
default_decision: deny
unknown_handling: ask
rules:
  - id: shadow-deny-force-push
    description: Flag git push --force in shadow mode
    when: 'cmd.commands.exists(c, c.bin == "git" && c.subcmd == "push" && "--force" in c.flags)'
    decision: deny
    reason: "git push --force would be denied in enforce mode"
`
				if err := os.WriteFile(policyPath, []byte(shadowYAML), 0o600); err != nil {
					return fmt.Errorf("write shadow policy: %w", err)
				}
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "initialized state=%s key=%s token_file=%s policy=%s\n", stateDir, keyPath, tokenPath, policyPath)
			return err
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&repoDir, "repo-dir", ".", "Target repository directory")
	return cmd
}

func newTokenCmd() *cobra.Command {
	tokCmd := &cobra.Command{
		Use:   "token",
		Short: "Manage Revertly Approval Plane credentials stored under ~/.revertly",
	}
	var stateDir string
	rotateCmd := &cobra.Command{
		Use:   "rotate",
		Short: "Rotate the 0600 per-install Approval Plane token without logging the secret",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(stateDir) == "" {
				stateDir = defaultStateDir()
			}
			newTok, err := auth.RotateApprovalToken(stateDir)
			if err != nil {
				return fmt.Errorf("rotate approval token: %w", err)
			}
			tokPath := auth.ApprovalTokenPath(stateDir)
			fp := auth.TokenFingerprint(newTok)

			// If ledger + signing key are already initialized, record non-secret rotation metadata.
			dbPath := filepath.Join(stateDir, "ledger.db")
			keyPath := filepath.Join(stateDir, "keys", "ed25519.key")
			if _, statErr := os.Stat(dbPath); statErr == nil {
				if privKey, kErr := ledger.LoadOrCreateKeyPair(keyPath); kErr == nil {
					if st, sErr := store.OpenSQLite(dbPath); sErr == nil {
						if lg, lErr := ledger.New(st, ledger.WithSigningKey(privKey)); lErr == nil {
							_, _ = lg.AppendEvent(cmd.Context(), "approval", "token.rotate", "allow",
								"approval token rotated", fmt.Sprintf(`{"token_id":%q}`, fp))
						}
						_ = st.Close()
					}
				}
			}

			_, err = fmt.Fprintf(cmd.OutOrStdout(), "rotated approval token file=%s mode=0600 id=%s\n", tokPath, fp)
			return err
		},
	}
	rotateCmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	tokCmd.AddCommand(rotateCmd)
	return tokCmd
}

func newDaemonCmd() *cobra.Command {
	var stateDir, configPath, contractsDir, policyPath string
	var approvalAddr, agentAddr, agentSock string
	var allowedOrigins, allowedHosts []string
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the Revertly kernel daemon over Unix socket and loopback API planes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if approvalAddr != "" {
				if err := auth.CheckLoopbackAddr(approvalAddr); err != nil {
					return err
				}
			}
			if agentAddr != "" {
				if err := auth.CheckLoopbackAddr(agentAddr); err != nil {
					return err
				}
			}
			if strings.TrimSpace(stateDir) == "" {
				stateDir = defaultStateDir()
			}
			if err := os.MkdirAll(stateDir, 0o700); err != nil {
				return fmt.Errorf("create state dir: %w", err)
			}
			dbPath := filepath.Join(stateDir, "ledger.db")
			sockPath := filepath.Join(stateDir, "hook.sock")
			keyPath := filepath.Join(stateDir, "keys", "ed25519.key")

			privKey, err := ledger.LoadOrCreateKeyPair(keyPath)
			if err != nil {
				return fmt.Errorf("load signing key: %w", err)
			}
			approvalToken, _, err := auth.LoadOrCreateApprovalToken(stateDir)
			if err != nil {
				return fmt.Errorf("load approval token: %w", err)
			}
			st, err := store.OpenSQLite(dbPath)
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer func() { _ = st.Close() }()

			lg, err := ledger.New(st, ledger.WithSigningKey(privKey))
			if err != nil {
				return fmt.Errorf("open ledger: %w", err)
			}

			runner := executor.NewDefaultRunner(executor.NewFakeForgeProvider(st), executor.NewLogMessagingProvider(), nil)
			ob, err := outbox.New(st, lg, runner)
			if err != nil {
				return fmt.Errorf("init outbox: %w", err)
			}

			if err := runStartupReconcile(cmd.Context(), cmd, stateDir, configPath, st, lg, ob); err != nil {
				return err
			}

			reg, _ := contracts.LoadDir(contractsDir)
			var eng *policy.Engine
			if policyPath != "" {
				eng, err = policy.NewEngine(policyPath)
				if err != nil {
					return fmt.Errorf("load policy %s: %w", policyPath, err)
				}
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			errCh := make(chan error, 4)

			if approvalAddr != "" || agentAddr != "" || agentSock != "" {
				if eng == nil {
					eng, err = policy.NewEngine()
					if err != nil {
						return fmt.Errorf("init default fail-closed policy: %w", err)
					}
				}
				agentToken, err := auth.GenerateAgentToken()
				if err != nil {
					return err
				}
				execImpl, err := docker.New(docker.Config{
					StateDir:          stateDir,
					ApprovalToken:     approvalToken,
					ExposeAgentSocket: agentSock != "",
					AgentSocketPath:   agentSock,
				})
				if err != nil {
					return fmt.Errorf("init docker executor: %w", err)
				}
				mgr, err := run.NewManager(st, lg, execImpl, ob, nil)
				if err != nil {
					return fmt.Errorf("init run manager: %w", err)
				}
				aprSvc, err := approval.NewService(st, lg)
				if err != nil {
					return fmt.Errorf("init approval service: %w", err)
				}
				apiSrv, err := api.NewServer(api.Config{
					Version:       version,
					Commit:        commit,
					Date:          date,
					AgentToken:    agentToken,
					ApprovalToken: approvalToken,
					ApprovalCredentials: map[string]approval.Approver{
						approvalToken: {ID: "operator", Role: approval.RoleOwner},
					},
					AllowedHosts:   allowedHosts,
					AllowedOrigins: allowedOrigins,
				}, api.Dependencies{
					Store:     st,
					Ledger:    lg,
					Runs:      mgr,
					Executor:  execImpl,
					Outbox:    ob,
					Contracts: reg,
					Policy:    eng,
					Approvals: aprSvc,
				})
				if err != nil {
					return fmt.Errorf("init api server: %w", err)
				}

				if approvalAddr != "" {
					ln, lErr := api.ListenApprovalLoopback(approvalAddr)
					if lErr != nil {
						return lErr
					}
					apprReady := make(chan struct{})
					go func() {
						errCh <- apiSrv.ServeApprovalListener(ctx, ln, apprReady)
					}()
					<-apprReady
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "approval plane listening on %s\n", ln.Addr().String())
				}
				if agentAddr != "" {
					agReady := make(chan struct{})
					go func() {
						errCh <- apiSrv.ServeAgentLoopback(ctx, agentAddr, agReady)
					}()
					<-agReady
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "agent plane listening on %s\n", agentAddr)
				}
				if agentSock != "" {
					agSockReady := make(chan struct{})
					go func() {
						errCh <- apiSrv.ServeAgentUnix(ctx, agentSock, agSockReady)
					}()
					<-agSockReady
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "agent plane listening on %s\n", agentSock)
				}
			}

			ready := make(chan struct{})
			go func() {
				<-ready
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "revertly daemon listening on %s (ledger: %s)\n", sockPath, dbPath)
			}()

			go func() {
				errCh <- hook.ServeUnix(ctx, sockPath, func(callCtx context.Context, req hook.EvaluateRequest) (hook.EvaluateResponse, error) {
					res := evaluatePipeline(reg, eng, req.ToolName, req.ToolInput)
					entry, appendErr := lg.AppendIntent(callCtx, req.ToolName, string(res.Decision), res.Reason, string(req.ToolInput))
					if appendErr != nil {
						return hook.EvaluateResponse{Decision: "deny", Reason: "ledger write failed (fail closed)"}, nil
					}
					run.InjectTestFault(callCtx, run.FaultAfterIntent, extractRunIDRaw(req.ToolInput))
					_, _ = lg.AppendResult(callCtx, entry.Seq, string(res.Decision), res.Reason)
					return hook.EvaluateResponse{
						Decision:  string(res.Decision),
						Reason:    res.Reason,
						EntrySeq:  entry.Seq,
						EntryHash: entry.EntryHash,
					}, nil
				}, ready)
			}()

			select {
			case err := <-errCh:
				stop()
				return err
			case <-ctx.Done():
				return <-errCh
			}
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&configPath, "config", "", "Optional Revertly config.yaml path")
	cmd.Flags().StringVar(&contractsDir, "contracts", "contracts", "Action contracts directory")
	cmd.Flags().StringVar(&policyPath, "policy", "", "Optional YAML policy file (falls back to Phase 0 rule if unset)")
	cmd.Flags().StringVar(&approvalAddr, "approval-addr", "", "Loopback host:port for Approval Plane listener (e.g. 127.0.0.1:7777)")
	cmd.Flags().StringVar(&agentAddr, "agent-addr", "", "Optional loopback host:port for Agent Plane listener")
	cmd.Flags().StringVar(&agentSock, "agent-sock", "", "Optional Unix domain socket path for Agent Plane listener")
	cmd.Flags().StringSliceVar(&allowedOrigins, "allowed-origin", nil, "Explicit browser Origin allowlist for Approval Plane")
	cmd.Flags().StringSliceVar(&allowedHosts, "allowed-host", nil, "Additional trusted Host header names for Approval Plane")
	return cmd
}

func evaluatePipeline(reg *contracts.Registry, eng *policy.Engine, toolName string, rawInput json.RawMessage) policy.Result {
	if eng == nil {
		return policy.EvaluateCommand(toolName, rawInput)
	}
	var params map[string]any
	_ = json.Unmarshal(rawInput, &params)
	act := action.Action{
		Tool:       toolName,
		Params:     params,
		Principal:  action.Principal{ID: "hook-agent", Kind: "agent"},
		Provenance: action.ProvenanceUserInstruction,
	}
	_, _ = action.Digest(act, "live", eng.PolicyVersion())
	effClass := contracts.EffectUnknown
	if reg != nil {
		c, _ := reg.Latest(toolName)
		effClass = contracts.EffectiveClass(c.EffectClass)
	}
	var tree cmdparse.Tree
	if cmdStr, ok := params["command"].(string); ok {
		tree, _ = cmdparse.Analyze(cmdStr)
	}
	return eng.Decide(act, effClass, tree, policy.RunContext{ID: "daemon"})
}

func newHookCmd() *cobra.Command {
	hookCmd := &cobra.Command{
		Use:   "hook",
		Short: "Hook adapters that forward tool calls to the Revertly daemon",
	}
	hookCmd.AddCommand(newClaudeCodeHookCmd())
	return hookCmd
}

func newClaudeCodeHookCmd() *cobra.Command {
	var stateDir string
	cmd := &cobra.Command{
		Use:   "claude-code",
		Short: "Evaluate a Claude Code PreToolUse JSON payload on stdin",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(stateDir) == "" {
				stateDir = defaultStateDir()
			}
			sockPath := filepath.Join(stateDir, "hook.sock")

			stdinBytes, readErr := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 1<<20))
			if readErr != nil {
				out, _ := hook.FormatClaudeCodePreToolUse("deny", "failed to read hook stdin (fail closed)")
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", out)
				return readErr
			}

			out, err := hook.EvaluateClaudeCode(cmd.Context(), sockPath, stdinBytes)
			if err != nil {
				fallback, _ := hook.FormatClaudeCodePreToolUse("deny", "hook evaluation error (fail closed)")
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", fallback)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", out)
			return err
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory containing hook.sock")
	return cmd
}

func newDecideCmd() *cobra.Command {
	var stateDir, contractsDir, policyPath string
	var record bool
	cmd := &cobra.Command{
		Use:   "decide",
		Short: "Evaluate an action JSON payload on stdin against contracts and policy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 1<<20))
			if err != nil {
				return err
			}
			var act action.Action
			if err := json.Unmarshal(raw, &act); err != nil {
				return fmt.Errorf("invalid action JSON: %w", err)
			}
			reg, _ := contracts.LoadDir(contractsDir)
			var eng *policy.Engine
			if policyPath != "" {
				eng, err = policy.NewEngine(policyPath)
				if err != nil {
					return err
				}
			}
			rawParams, _ := json.Marshal(act.Params)
			res := evaluatePipeline(reg, eng, act.Tool, rawParams)
			if record {
				if strings.TrimSpace(stateDir) == "" {
					stateDir = defaultStateDir()
				}
				priv, kErr := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
				if kErr != nil {
					return kErr
				}
				store, sErr := ledger.Open(filepath.Join(stateDir, "ledger.db"), ledger.WithSigningKey(priv))
				if sErr != nil {
					return sErr
				}
				defer func() { _ = store.Close() }()
				entry, aErr := store.AppendIntent(cmd.Context(), act.Tool, string(res.Decision), res.Reason, string(raw))
				if aErr != nil {
					return aErr
				}
				_, _ = store.AppendResult(cmd.Context(), entry.Seq, string(res.Decision), res.Reason)
			}
			out, _ := json.Marshal(res)
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", out)
			return err
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&contractsDir, "contracts", "contracts", "Action contracts directory")
	cmd.Flags().StringVar(&policyPath, "policy", "policies/default.yaml", "Policy YAML file")
	cmd.Flags().BoolVar(&record, "record", false, "Record decision into the ledger")
	return cmd
}

func newLogCmd() *cobra.Command {
	var stateDir string
	var tail int
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "log",
		Short: "Print entries from the Revertly ledger",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(stateDir) == "" {
				stateDir = defaultStateDir()
			}
			store, err := ledger.Open(filepath.Join(stateDir, "ledger.db"))
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			entries, err := store.List(cmd.Context())
			if err != nil {
				return err
			}
			if tail > 0 && len(entries) > tail {
				entries = entries[len(entries)-tail:]
			}
			if asJSON {
				b, _ := json.MarshalIndent(entries, "", "  ")
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", b)
				return err
			}
			for _, e := range entries {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "seq=%d kind=%s tool=%s decision=%s hash=%s reason=%s\n",
					e.Seq, e.Kind, e.ToolName, e.Decision, e.EntryHash, e.Reason)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().IntVar(&tail, "tail", 0, "Show last N entries")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output JSON")
	return cmd
}

func newVerifyCmd() *cobra.Command {
	var stateDir string
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify ledger hash chain and ed25519 checkpoint signatures",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(stateDir) == "" {
				stateDir = defaultStateDir()
			}
			priv, err := ledger.LoadOrCreateKeyPair(filepath.Join(stateDir, "keys", "ed25519.key"))
			if err != nil {
				return err
			}
			store, err := ledger.Open(filepath.Join(stateDir, "ledger.db"), ledger.WithSigningKey(priv))
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()
			if badSeq, vErr := store.Verify(cmd.Context()); vErr != nil {
				return fmt.Errorf("tampering detected at seq %d: %w", badSeq, vErr)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "ledger verified OK")
			return err
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	return cmd
}

func newPolicyCmd() *cobra.Command {
	pCmd := &cobra.Command{
		Use:   "policy",
		Short: "Lint and test Revertly policy files",
	}
	lintCmd := &cobra.Command{
		Use:   "lint <files...>",
		Short: "Validate policy schemas, compile CEL, and warn on shadowed rules",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			warnings, err := policy.LintFiles(args...)
			if err != nil {
				return err
			}
			for _, w := range warnings {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s\n", w)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "lint OK (%d files, %d warnings)\n", len(args), len(warnings))
			return err
		},
	}
	testCmd := &cobra.Command{
		Use:   "test <policy.yaml> <cases.yaml>",
		Short: "Evaluate a policy against a YAML command corpus",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			eng, err := policy.NewEngine(args[0])
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(filepath.Clean(args[1]))
			if err != nil {
				return err
			}
			var cases []struct {
				ID               string `yaml:"id"`
				Command          string `yaml:"command"`
				ExpectedDecision string `yaml:"expected_decision"`
			}
			if err := yaml.Unmarshal(raw, &cases); err != nil {
				return err
			}
			failures := 0
			for _, tc := range cases {
				tree, _ := cmdparse.Analyze(tc.Command)
				act := action.Action{Tool: "Bash", Params: map[string]any{"command": tc.Command}, Principal: action.Principal{ID: "test", Kind: "agent"}, Provenance: action.ProvenanceUserInstruction}
				res := eng.Decide(act, contracts.EffectReversible, tree, policy.RunContext{ID: "policy-test"})
				if string(res.Decision) != tc.ExpectedDecision {
					failures++
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "FAIL %s: got=%s want=%s (%s)\n", tc.ID, res.Decision, tc.ExpectedDecision, tc.Command)
				}
			}
			if failures > 0 {
				return fmt.Errorf("%d/%d cases failed", failures, len(cases))
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "PASS %d/%d cases\n", len(cases), len(cases))
			return err
		},
	}
	pCmd.AddCommand(lintCmd, testCmd)
	return pCmd
}

func main() {
	cmd := newRootCmd(buildInfo{
		version: version,
		commit:  commit,
		date:    date,
	})
	if err := cmd.Execute(); err != nil && !errors.Is(err, context.Canceled) {
		_, _ = fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
