package compensation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

const (
	// StatusRecorded indicates an inverse compensation step is registered and pending rollback.
	StatusRecorded = "recorded"
	// StatusCompensated indicates the inverse compensation step executed cleanly on rollback.
	StatusCompensated = "compensated"
	// StatusFailed indicates compensation execution returned an error (never swallowed).
	StatusFailed = "failed"
	// StatusCleared indicates the run committed cleanly and compensations are no longer needed.
	StatusCleared = "cleared"
)

var _ run.Compensator = (*Manager)(nil)

// Entry captures the persistent forward/inverse metadata for one compensatable action.
type Entry struct {
	ID                 string         `json:"id"`
	RunID              string         `json:"run_id"`
	Seq                int64          `json:"seq"`
	ActionName         string         `json:"action_name"`
	CompensationAction string         `json:"compensation_action"`
	ForwardParams      map[string]any `json:"forward_params,omitempty"`
	InverseParams      map[string]any `json:"inverse_params,omitempty"`
	Status             string         `json:"status"`
	LastError          string         `json:"last_error,omitempty"`
	CreatedAt          string         `json:"created_at"`
	UpdatedAt          string         `json:"updated_at"`
}

// Runner executes one inverse step during rollback.
type Runner interface {
	CompensateStep(ctx context.Context, entry Entry) error
}

// Ledger records tamper-evident compensation registrations, outcomes, and failures.
type Ledger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
}

// Manager coordinates persistent LIFO compensation tracking over store.Store.
type Manager struct {
	mu     sync.Mutex
	store  store.Store
	ledger Ledger
	runner Runner
}

// New constructs a persistent compensation Manager.
func New(st store.Store, lg Ledger, runner Runner) (*Manager, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if lg == nil {
		return nil, errors.New("ledger is required")
	}
	return &Manager{
		store:  st,
		ledger: lg,
		runner: runner,
	}, nil
}

// Record implements run.Compensator.Record by persisting a compensation step for run.Rollback.
func (m *Manager) Record(ctx context.Context, step run.CompensationStep) error {
	compAction := "undo_" + step.ActionName
	if raw, ok := step.Params["compensation_action"].(string); ok && strings.TrimSpace(raw) != "" {
		compAction = strings.TrimSpace(raw)
	}
	return m.RecordEntry(ctx, Entry{
		ID:                 step.ID,
		RunID:              step.RunID,
		ActionName:         step.ActionName,
		CompensationAction: compAction,
		InverseParams:      step.Params,
	})
}

// RecordEntry persists an explicit compensatable forward/inverse action record.
func (m *Manager) RecordEntry(ctx context.Context, entry Entry) error {
	if strings.TrimSpace(entry.RunID) == "" || strings.TrimSpace(entry.ActionName) == "" {
		return errors.New("compensation run_id and action_name are required")
	}
	if strings.TrimSpace(entry.CompensationAction) == "" {
		return errors.New("compensation_action is required")
	}
	if strings.TrimSpace(entry.ID) == "" {
		genID, err := randomCompID()
		if err != nil {
			return err
		}
		entry.ID = genID
	}

	fwdBytes, err := json.Marshal(nonNilMap(entry.ForwardParams))
	if err != nil {
		return fmt.Errorf("marshal forward params: %w", err)
	}
	invBytes, err := json.Marshal(nonNilMap(entry.InverseParams))
	if err != nil {
		return fmt.Errorf("marshal inverse params: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	rec := store.CompensationRecord{
		ID:                 entry.ID,
		RunID:              entry.RunID,
		Seq:                entry.Seq,
		ActionName:         entry.ActionName,
		CompensationAction: entry.CompensationAction,
		ForwardParamsJSON:  string(fwdBytes),
		InverseParamsJSON:  string(invBytes),
		Status:             StatusRecorded,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := m.store.SaveCompensation(ctx, rec); err != nil {
		return fmt.Errorf("save compensation: %w", err)
	}
	entry.Status = StatusRecorded
	raw, _ := json.Marshal(entry)
	_, err = m.ledger.AppendEvent(ctx, "result", "compensation.record", StatusRecorded, "registered inverse "+entry.CompensationAction, string(raw))
	return err
}

// List implements run.Compensator.List by returning pending recorded steps in registration order.
func (m *Manager) List(ctx context.Context, runID string) ([]run.CompensationStep, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	recs, err := m.store.ListCompensations(ctx, runID)
	if err != nil {
		return nil, err
	}
	var out []run.CompensationStep
	for _, rec := range recs {
		if rec.Status != StatusRecorded {
			continue
		}
		entry, convErr := fromRecord(rec)
		if convErr != nil {
			return nil, convErr
		}
		out = append(out, run.CompensationStep{
			ID:         entry.ID,
			RunID:      entry.RunID,
			ActionName: entry.ActionName,
			Params:     entry.InverseParams,
		})
	}
	return out, nil
}

// Compensate executes all pending recorded steps for runID in strict reverse (LIFO) order.
// Failures are persisted in SQLite, appended to the ledger, and returned cleanly without swallowing.
func (m *Manager) Compensate(ctx context.Context, runID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	recs, err := m.store.ListCompensations(ctx, runID)
	if err != nil {
		return fmt.Errorf("list compensations: %w", err)
	}

	var pending []Entry
	for _, rec := range recs {
		if rec.Status != StatusRecorded {
			continue
		}
		entry, convErr := fromRecord(rec)
		if convErr != nil {
			return convErr
		}
		pending = append(pending, entry)
	}
	if len(pending) == 0 {
		return nil
	}

	var errs []error
	for i := len(pending) - 1; i >= 0; i-- {
		step := pending[i]
		now := time.Now().UTC().Format(time.RFC3339Nano)
		var stepErr error
		if m.runner == nil {
			stepErr = errors.New("compensation runner is nil")
		} else {
			stepErr = m.runner.CompensateStep(ctx, step)
		}

		if stepErr != nil {
			_ = m.store.UpdateCompensationStatus(ctx, step.ID, StatusFailed, stepErr.Error(), now)
			step.Status = StatusFailed
			step.LastError = stepErr.Error()
			raw, _ := json.Marshal(step)
			_, _ = m.ledger.AppendEvent(ctx, "alert", "compensation.step", StatusFailed, fmt.Sprintf("step %s (%s) failed: %v", step.ID, step.CompensationAction, stepErr), string(raw))
			errs = append(errs, fmt.Errorf("compensation step %s (%s): %w", step.ID, step.CompensationAction, stepErr))
			continue
		}

		if err := m.store.UpdateCompensationStatus(ctx, step.ID, StatusCompensated, "", now); err != nil {
			errs = append(errs, fmt.Errorf("persist compensated status for %s: %w", step.ID, err))
			continue
		}
		step.Status = StatusCompensated
		raw, _ := json.Marshal(step)
		if _, err := m.ledger.AppendEvent(ctx, "recovery", "compensation.step", StatusCompensated, "compensated via "+step.CompensationAction, string(raw)); err != nil {
			errs = append(errs, fmt.Errorf("append compensation ledger event for %s: %w", step.ID, err))
		}
	}

	return errors.Join(errs...)
}

// Clear implements run.Compensator.Clear by marking recorded steps as cleared upon Commit.
func (m *Manager) Clear(ctx context.Context, runID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	return m.store.ClearCompensationsRun(ctx, runID, now)
}

func fromRecord(rec store.CompensationRecord) (Entry, error) {
	fwd := make(map[string]any)
	if strings.TrimSpace(rec.ForwardParamsJSON) != "" {
		if err := json.Unmarshal([]byte(rec.ForwardParamsJSON), &fwd); err != nil {
			return Entry{}, fmt.Errorf("decode forward params %s: %w", rec.ID, err)
		}
	}
	inv := make(map[string]any)
	if strings.TrimSpace(rec.InverseParamsJSON) != "" {
		if err := json.Unmarshal([]byte(rec.InverseParamsJSON), &inv); err != nil {
			return Entry{}, fmt.Errorf("decode inverse params %s: %w", rec.ID, err)
		}
	}
	return Entry{
		ID:                 rec.ID,
		RunID:              rec.RunID,
		Seq:                rec.Seq,
		ActionName:         rec.ActionName,
		CompensationAction: rec.CompensationAction,
		ForwardParams:      fwd,
		InverseParams:      inv,
		Status:             rec.Status,
		LastError:          rec.LastError,
		CreatedAt:          rec.CreatedAt,
		UpdatedAt:          rec.UpdatedAt,
	}, nil
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func randomCompID() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("comp-%d-%s", time.Now().UTC().UnixNano(), hex.EncodeToString(b[:])), nil
}
