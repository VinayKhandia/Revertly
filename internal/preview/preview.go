// Package preview computes human-reviewable previews combining secret-redacted action inputs,
// staged outbox effects, and local workspace diffs prior to approval.
package preview

import (
	"context"
	"fmt"

	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/recovery"
	"github.com/your-org/revertly/internal/store"
)

// Bundle captures a deterministic operator review payload bound to an approval request.
type Bundle struct {
	Approval      approval.Record      `json:"approval"`
	WorkspaceDiff string               `json:"workspace_diff"`
	ChangedFiles  []string             `json:"changed_files"`
	StagedEffects []store.OutboxRecord `json:"staged_effects"`
	Summary       string               `json:"summary"`
}

// Build constructs an operator preview for apr, combining staged outbox items and redacted workspace diffs.
func Build(ctx context.Context, st store.Store, apr approval.Record, workspacePath string) (Bundle, error) {
	var staged []store.OutboxRecord
	if st != nil && apr.RunID != "" {
		items, err := st.ListOutboxItems(ctx, apr.RunID)
		if err != nil {
			return Bundle{}, fmt.Errorf("list outbox items for preview: %w", err)
		}
		staged = make([]store.OutboxRecord, 0, len(items))
		redactor := ledger.DefaultRedactor{}
		for _, it := range items {
			it.ParamsJSON = redactor.Redact(it.ParamsJSON)
			staged = append(staged, it)
		}
	} else {
		staged = []store.OutboxRecord{}
	}

	diffText, changedFiles, err := recovery.WorkspaceDiff(ctx, workspacePath)
	if err != nil {
		return Bundle{}, err
	}
	diffText = ledger.DefaultRedactor{}.Redact(diffText)
	if changedFiles == nil {
		changedFiles = []string{}
	}

	summary := fmt.Sprintf("tool=%s class=%s provenance=%s changed_files=%d staged_effects=%d digest=%s",
		apr.Tool, apr.EffectClass, apr.Provenance, len(changedFiles), len(staged), apr.ActionDigest)

	return Bundle{
		Approval:      apr,
		WorkspaceDiff: diffText,
		ChangedFiles:  changedFiles,
		StagedEffects: staged,
		Summary:       summary,
	}, nil
}
