package executor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/your-org/revertly/internal/compensation"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/run"
)

// Ledger records execution broker staging, immediate compensatable execution, and fail-closed blocks.
type Ledger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
}

// ActionRequest represents an approved-to-dispatch external or side-effecting tool call routed through the broker.
type ActionRequest struct {
	RunID          string
	ActionDigest   string
	ToolName       string
	Params         map[string]any
	IdempotencyKey string
}

// DispatchResult reports whether the action was staged in outbox or executed immediately with compensation.
type DispatchResult struct {
	Status         string
	EffectClass    contracts.EffectClass
	Receipt        run.OutboxReceipt
	StagedItem     *outbox.Entry
	CompensationID string
}

// Broker is the sole execution path performing real external effects for agent runs.
type Broker struct {
	registry *contracts.Registry
	outbox   *outbox.Store
	comp     *compensation.Manager
	ledger   Ledger
	runner   *DefaultRunner
}

// NewBroker constructs an execution Broker backed by contract registry, outbox, compensator, ledger, and runners.
func NewBroker(reg *contracts.Registry, ob *outbox.Store, comp *compensation.Manager, lg Ledger, runner *DefaultRunner) (*Broker, error) {
	if reg == nil {
		return nil, errors.New("contract registry is required")
	}
	if ob == nil {
		return nil, errors.New("outbox store is required")
	}
	if comp == nil {
		return nil, errors.New("compensation manager is required")
	}
	if lg == nil {
		return nil, errors.New("ledger is required")
	}
	if runner == nil {
		return nil, errors.New("effect runner is required")
	}
	return &Broker{
		registry: reg,
		outbox:   ob,
		comp:     comp,
		ledger:   lg,
		runner:   runner,
	}, nil
}

// Dispatch routes req strictly according to the tool contract's EffectiveClass:
//   - deferrable: NEVER executed now; staged into outbox returning a staged-effect receipt
//   - compensatable: executes now and persists inverse compensation parameters in internal/compensation
//   - irreversible / unknown: fails closed
func (b *Broker) Dispatch(ctx context.Context, req ActionRequest) (DispatchResult, error) {
	if strings.TrimSpace(req.RunID) == "" || strings.TrimSpace(req.ToolName) == "" {
		return DispatchResult{}, errors.New("run_id and tool_name are required")
	}

	contract, _ := b.registry.Latest(req.ToolName)
	effClass := contracts.EffectiveClass(contract.EffectClass)

	switch effClass {
	case contracts.EffectDeferrable:
		entry, err := b.outbox.StageEntry(ctx, outbox.Entry{
			RunID:           req.RunID,
			ActionDigest:    req.ActionDigest,
			ContractName:    contract.Name,
			ContractVersion: contract.Version,
			Params:          req.Params,
			EffectClass:     string(effClass),
			IdempotencyKey:  req.IdempotencyKey,
		})
		if err != nil {
			return DispatchResult{}, err
		}
		return DispatchResult{
			Status:      "staged",
			EffectClass: effClass,
			Receipt: run.OutboxReceipt{
				ItemID: entry.ID,
				Status: "staged",
				Detail: "staged in outbox pending commit approval",
			},
			StagedItem: &entry,
		}, nil

	case contracts.EffectCompensatable:
		if strings.TrimSpace(contract.Undo.CompensationAction) == "" {
			return DispatchResult{}, fmt.Errorf("compensatable contract %q missing compensation_action", contract.Name)
		}
		compID, err := randomBrokerID("comp")
		if err != nil {
			return DispatchResult{}, err
		}
		invParams, detail, err := b.executeCompensatableNow(ctx, req)
		if err != nil {
			return DispatchResult{}, err
		}
		if recErr := b.comp.RecordEntry(ctx, compensation.Entry{
			ID:                 compID,
			RunID:              req.RunID,
			ActionName:         contract.Name,
			CompensationAction: contract.Undo.CompensationAction,
			ForwardParams:      req.Params,
			InverseParams:      invParams,
		}); recErr != nil {
			return DispatchResult{}, fmt.Errorf("effect executed (%s) but compensation registration failed: %w", detail, recErr)
		}
		return DispatchResult{
			Status:      "executed",
			EffectClass: effClass,
			Receipt: run.OutboxReceipt{
				ItemID: compID,
				Status: "executed",
				Detail: detail,
			},
			CompensationID: compID,
		}, nil

	case contracts.EffectReversible:
		return DispatchResult{}, fmt.Errorf("reversible workspace tool %q must execute inside sandbox Executor, not external broker", contract.Name)

	default:
		// EffectIrreversible and EffectUnknown (mapped to EffectIrreversible by EffectiveClass) fail closed here.
		_, _ = b.ledger.AppendEvent(ctx, "alert", "broker.dispatch", "denied", "blocked irreversible or uncontracted external effect "+req.ToolName, req.ToolName)
		return DispatchResult{}, fmt.Errorf("external effect %q blocked: effect class %s fails closed", req.ToolName, effClass)
	}
}

func (b *Broker) executeCompensatableNow(ctx context.Context, req ActionRequest) (inverseParams map[string]any, detail string, err error) {
	switch req.ToolName {
	case "post_comment":
		cmt, err := b.runner.execPostComment(ctx, req.RunID, req.IdempotencyKey, req.Params)
		if err != nil {
			return nil, "", err
		}
		return map[string]any{
			"comment_id": cmt.ID,
			"target_id":  cmt.TargetID,
		}, cmt.ID, nil
	default:
		return nil, "", fmt.Errorf("no immediate compensatable handler registered for %q", req.ToolName)
	}
}

func randomBrokerID(prefix string) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%d-%s", prefix, time.Now().UTC().UnixNano(), hex.EncodeToString(b[:])), nil
}
