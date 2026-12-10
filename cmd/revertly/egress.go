package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/your-org/revertly/internal/egress"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/store"
)

func newEgressCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "egress",
		Short: "Manage domain-allowlisted outbound egress rules",
	}
	cmd.AddCommand(newEgressAllowCmd())
	return cmd
}

func newEgressAllowCmd() *cobra.Command {
	var stateDir, runID string

	cmd := &cobra.Command{
		Use:   "allow <domain>",
		Short: "Allowlist an exact or *.suffix domain for a run and log the decision",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(runID) == "" {
				return errors.New("--run is required")
			}
			pattern, err := egress.ValidateDomainPattern(args[0])
			if err != nil {
				return err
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

			var idBuf [4]byte
			if _, rErr := rand.Read(idBuf[:]); rErr != nil {
				return fmt.Errorf("generate rule id: %w", rErr)
			}
			now := time.Now().UTC().Format(time.RFC3339Nano)
			rec := store.EgressRuleRecord{
				ID:        fmt.Sprintf("eg-%d-%s", time.Now().UTC().UnixNano(), hex.EncodeToString(idBuf[:])),
				RunID:     runID,
				Pattern:   pattern,
				GrantedBy: "cli",
				CreatedAt: now,
			}
			if err := st.SaveEgressRule(cmd.Context(), rec); err != nil {
				return fmt.Errorf("save egress rule: %w", err)
			}

			payloadBytes, _ := json.Marshal(map[string]any{
				"run_id":     runID,
				"domain":     pattern,
				"granted_by": "cli",
				"decision":   "allow",
			})
			if _, err := lg.AppendEvent(cmd.Context(), "egress", "egress.allow", "allow", "explicit egress allowlist grant", string(payloadBytes)); err != nil {
				return fmt.Errorf("log egress decision: %w", err)
			}

			_, err = fmt.Fprintf(cmd.OutOrStdout(), "allowed egress domain=%s run=%s\n", pattern, runID)
			return err
		},
	}

	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&runID, "run", "", "Run ID receiving the allowlist entry")
	return cmd
}
