package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/preview"
	"github.com/your-org/revertly/internal/store"
)

func newPreviewCmd() *cobra.Command {
	var stateDir, contractsDir string
	var actionSeq int64
	var maxDiffBytes int
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "preview <run>",
		Short: "Render a deterministic secret-redacted preview for a run or specific ledger action",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			runID := strings.TrimSpace(args[0])
			if runID == "" {
				return errors.New("run ID is required")
			}

			resolvedState := resolveStateDir(stateDir)
			dbPath := filepath.Join(resolvedState, "ledger.db")
			if _, statErr := os.Stat(dbPath); statErr != nil {
				return fmt.Errorf("ledger database not found at %s: %w", dbPath, statErr)
			}
			st, err := store.OpenSQLite(dbPath)
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer func() { _ = st.Close() }()

			ctx := cmd.Context()
			rRec, ok, err := st.GetRun(ctx, runID)
			if err != nil {
				return fmt.Errorf("lookup run %s: %w", runID, err)
			}
			if !ok {
				return fmt.Errorf("run %q not found", runID)
			}

			var reg *contracts.Registry
			if trimmedContracts := strings.TrimSpace(contractsDir); trimmedContracts != "" {
				if info, sErr := os.Stat(trimmedContracts); sErr == nil && info.IsDir() {
					reg, err = contracts.LoadDir(trimmedContracts)
					if err != nil {
						return fmt.Errorf("load contracts %s: %w", trimmedContracts, err)
					}
				}
			}

			act, polVer, err := resolvePreviewAction(ctx, st, rRec, actionSeq)
			if err != nil {
				return err
			}

			snapDir := ""
			if strings.TrimSpace(rRec.SnapshotID) != "" {
				candSnapDir := filepath.Join(resolvedState, "runs", runID, "snapshots", rRec.SnapshotID)
				if info, sErr := os.Stat(candSnapDir); sErr == nil && info.IsDir() {
					snapDir = candSnapDir
				}
			}

			ws := preview.Workspace{
				RunID:         runID,
				Path:          rRec.WorkspacePath,
				SnapshotID:    rRec.SnapshotID,
				SnapshotDir:   snapDir,
				PolicyVersion: polVer,
			}

			gen := preview.NewGenerator(preview.GeneratorConfig{
				Store:        st,
				Contracts:    reg,
				MaxDiffBytes: maxDiffBytes,
			})
			prev, err := gen.Preview(ctx, act, ws)
			if err != nil {
				return err
			}

			if asJSON {
				encoded, jErr := json.MarshalIndent(prev, "", "  ")
				if jErr != nil {
					return jErr
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n", encoded)
				return err
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), preview.RenderText(prev))
			return err
		},
	}

	cmd.Flags().Int64Var(&actionSeq, "action", 0, "Ledger sequence number of the specific action to preview")
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "Revertly state directory")
	cmd.Flags().StringVar(&contractsDir, "contracts", "contracts", "Action contracts directory")
	cmd.Flags().IntVar(&maxDiffBytes, "max-diff-bytes", preview.DefaultMaxDiffBytes, "Maximum unified diff bytes before truncation")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output preview JSON")
	return cmd
}

func resolvePreviewAction(ctx context.Context, st store.Store, rRec store.RunRecord, actionSeq int64) (action.Action, string, error) {
	defaultPrincipal := action.Principal{
		ID:   strings.TrimSpace(rRec.PrincipalID),
		Kind: "agent",
	}
	if defaultPrincipal.ID == "" {
		defaultPrincipal.ID = "agent"
	}

	if actionSeq > 0 {
		entries, err := st.GetEntries(ctx, actionSeq, actionSeq)
		if err != nil {
			return action.Action{}, "", fmt.Errorf("read ledger seq %d: %w", actionSeq, err)
		}
		if len(entries) == 0 {
			return action.Action{}, "", fmt.Errorf("ledger action seq %d not found", actionSeq)
		}
		return actionFromLedgerEntry(entries[0], rRec.ID, defaultPrincipal)
	}

	// Run-level preview: prefer pending approval record, then latest run intent, else commit summary action.
	if aprs, err := st.ListApprovals(ctx, "pending", rRec.ID); err == nil && len(aprs) > 0 {
		latest := aprs[len(aprs)-1]
		var params map[string]any
		_ = json.Unmarshal([]byte(latest.ParamsRedactedJSON), &params)
		if params == nil {
			params = map[string]any{}
		}
		return action.Action{
			Tool:                  latest.Tool,
			Params:                params,
			Principal:             action.Principal{ID: latest.PrincipalID, Kind: latest.PrincipalKind},
			RunID:                 rRec.ID,
			Provenance:            action.Provenance(latest.Provenance),
			CapabilitiesRequested: []string{},
			Timestamp:             latest.CreatedAt,
		}, latest.PolicyVersion, nil
	}

	if entries, err := st.GetEntries(ctx, 1, 0); err == nil {
		for i := len(entries) - 1; i >= 0; i-- {
			e := entries[i]
			if e.Kind != "intent" {
				continue
			}
			act, polVer, matchErr := actionFromLedgerEntry(e, rRec.ID, defaultPrincipal)
			if matchErr == nil {
				return act, polVer, nil
			}
		}
	}

	// Default commit-preview fallback action for the run.
	params := map[string]any{"run_id": rRec.ID}
	tool := "git_commit"
	if staged, err := st.ListOutboxItems(ctx, rRec.ID); err == nil && len(staged) > 0 {
		tool = staged[0].ContractName
		_ = json.Unmarshal([]byte(staged[0].ParamsJSON), &params)
	}
	ts := rRec.UpdatedAt
	if ts == "" {
		ts = "1970-01-01T00:00:00Z"
	}
	return action.Action{
		Tool:                  tool,
		Params:                params,
		Principal:             defaultPrincipal,
		RunID:                 rRec.ID,
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{},
		Timestamp:             ts,
	}, "default", nil
}

func actionFromLedgerEntry(entry store.EntryRecord, runID string, fallbackPrincipal action.Principal) (action.Action, string, error) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(entry.PayloadRedacted), &raw); err != nil {
		return action.Action{}, "", fmt.Errorf("decode ledger payload at seq %d: %w", entry.Seq, err)
	}
	if pRun, _ := raw["run_id"].(string); pRun != "" && pRun != runID {
		return action.Action{}, "", fmt.Errorf("ledger seq %d belongs to run %q, not %q", entry.Seq, pRun, runID)
	}

	toolName, _ := raw["tool"].(string)
	if strings.TrimSpace(toolName) == "" {
		toolName = entry.ToolName
	}

	polVer, _ := raw["policy_ver"].(string)
	if polVer == "" {
		polVer, _ = raw["policy_version"].(string)
	}
	if polVer == "" {
		polVer = "default"
	}

	provStr, _ := raw["provenance"].(string)
	prov := action.Provenance(provStr)
	if prov == "" {
		prov = action.ProvenanceUserInstruction
	}

	ts, _ := raw["timestamp"].(string)
	if ts == "" {
		ts = entry.Timestamp
	}

	principal := fallbackPrincipal
	if pObj, ok := raw["principal"].(map[string]any); ok {
		if id, _ := pObj["id"].(string); id != "" {
			principal.ID = id
		}
		if kind, _ := pObj["kind"].(string); kind != "" {
			principal.Kind = kind
		}
		if role, _ := pObj["role"].(string); role != "" {
			principal.Role = role
		}
	}

	caps := []string{}
	if rawCaps, ok := raw["capabilities_requested"].([]any); ok {
		for _, c := range rawCaps {
			if s, ok := c.(string); ok {
				caps = append(caps, s)
			}
		}
	}

	var params map[string]any
	if nested, ok := raw["params"].(map[string]any); ok {
		params = nested
	} else {
		params = make(map[string]any)
		metadataKeys := map[string]bool{
			"run_id": true, "tool": true, "digest": true, "effect_class": true,
			"decision": true, "would_have": true, "shadow": true, "policy_ver": true,
			"policy_version": true, "reason": true, "matched_rules": true, "provenance": true,
			"timestamp": true, "principal": true, "capabilities_requested": true,
		}
		for k, v := range raw {
			if !metadataKeys[k] {
				params[k] = v
			}
		}
	}

	return action.Action{
		Tool:                  toolName,
		Params:                params,
		Principal:             principal,
		RunID:                 runID,
		Provenance:            prov,
		CapabilitiesRequested: caps,
		Timestamp:             ts,
	}, polVer, nil
}
