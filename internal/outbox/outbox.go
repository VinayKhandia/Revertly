package outbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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

// Status represents the persistent execution state of an outbox entry.
type Status string

const (
	// StatusStaged indicates a deferrable action was queued without executing externally.
	StatusStaged Status = "staged"
	// StatusApproved indicates an approval binding authorized this entry to execute at Commit.
	StatusApproved Status = "approved"
	// StatusExecuting indicates execution was claimed in SQLite right before running externally.
	StatusExecuting Status = "executing"
	// StatusDone indicates execution completed (or was reconciled via Check) and must not re-run.
	StatusDone Status = "done"
	// StatusFailed indicates synchronous execution failed cleanly before completion.
	StatusFailed Status = "failed"
	// StatusDropped indicates the run rolled back and dropped the pending outbox entry.
	StatusDropped Status = "dropped"
	// StatusNeedsHuman indicates a crash left the entry in executing and Check could not confirm completion.
	StatusNeedsHuman Status = "needs_human"
)

var (
	// ErrNeedsHuman is returned when a stuck executing entry cannot be safely auto-reconciled.
	ErrNeedsHuman = errors.New("outbox entry stuck in executing requires human verification")
	// ErrDuplicateKey is returned when staging conflicts with an already completed or executing entry.
	ErrDuplicateKey = errors.New("duplicate outbox idempotency key")
	// ErrApprovalRequired is returned when Flush is attempted without an approval digest.
	ErrApprovalRequired = errors.New("approval digest is required to flush outbox")
)

var _ run.Outbox = (*Store)(nil)

// Entry captures the domain fields of a staged external effect.
type Entry struct {
	ID              string         `json:"id"`
	RunID           string         `json:"run_id"`
	Seq             int64          `json:"seq"`
	ActionDigest    string         `json:"action_digest"`
	ContractName    string         `json:"contract"`
	ContractVersion string         `json:"contract_version,omitempty"`
	Params          map[string]any `json:"params,omitempty"`
	EffectClass     string         `json:"effect_class"`
	Status          Status         `json:"status"`
	IdempotencyKey  string         `json:"idempotency_key"`
	Attempts        int64          `json:"attempts"`
	LastError       string         `json:"last_error,omitempty"`
	Result          string         `json:"result,omitempty"`
	CreatedAt       string         `json:"created_at"`
	UpdatedAt       string         `json:"updated_at"`
}

// CheckResult indicates whether an idempotency key completed externally, failed permanently, or remains unknown.
type CheckResult struct {
	Executed bool
	Failed   bool
	Reason   string
	Receipt  run.OutboxReceipt
}

// EffectRunner executes an approved deferrable effect and probes idempotency state on crash recovery.
type EffectRunner interface {
	Execute(ctx context.Context, item Entry) (run.OutboxReceipt, error)
	Check(ctx context.Context, item Entry) (CheckResult, error)
}

// Ledger records tamper-evident outbox staging, execution, reconciliation, and drop events.
type Ledger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
}

// Store implements persistent, crash-safe outbox staging and idempotent replay over store.Store.
type Store struct {
	mu     sync.Mutex
	store  store.Store
	ledger Ledger
	runner EffectRunner
}

// New constructs a persistent outbox Store backed by store.Store, Ledger, and an EffectRunner.
func New(st store.Store, lg Ledger, runner EffectRunner) (*Store, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if lg == nil {
		return nil, errors.New("ledger is required")
	}
	return &Store{
		store:  st,
		ledger: lg,
		runner: runner,
	}, nil
}

// Stage implements run.Outbox.Stage by persisting item in status=staged without executing it.
func (s *Store) Stage(ctx context.Context, item run.OutboxItem) error {
	_, err := s.StageEntry(ctx, Entry{
		ID:             item.ID,
		RunID:          item.RunID,
		ContractName:   item.ActionName,
		Params:         item.Params,
		EffectClass:    "deferrable",
		IdempotencyKey: item.IdempotencyKey,
	})
	return err
}

// StageEntry validates and stores a deferrable effect in status=staged, returning the persisted entry.
func (s *Store) StageEntry(ctx context.Context, entry Entry) (Entry, error) {
	if strings.TrimSpace(entry.RunID) == "" || strings.TrimSpace(entry.ContractName) == "" {
		return Entry{}, errors.New("outbox entry requires run_id and contract name")
	}

	paramsBytes, err := json.Marshal(nonNilMap(entry.Params))
	if err != nil {
		return Entry{}, fmt.Errorf("marshal outbox params: %w", err)
	}
	if strings.TrimSpace(entry.EffectClass) == "" {
		entry.EffectClass = "deferrable"
	}
	if strings.TrimSpace(entry.ActionDigest) == "" {
		entry.ActionDigest = hashKey(entry.RunID + ":" + entry.ContractName + ":" + string(paramsBytes))
	}
	if strings.TrimSpace(entry.IdempotencyKey) == "" {
		entry.IdempotencyKey = hashKey(entry.RunID + ":" + entry.ContractName + ":" + entry.ActionDigest)
	}
	if strings.TrimSpace(entry.ID) == "" {
		genID, genErr := randomID("out")
		if genErr != nil {
			return Entry{}, genErr
		}
		entry.ID = genID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, exists, gErr := s.store.GetOutboxItemByKey(ctx, entry.RunID, entry.IdempotencyKey); gErr != nil {
		return Entry{}, fmt.Errorf("check idempotency key: %w", gErr)
	} else if exists {
		return Entry{}, fmt.Errorf("%w: key %q already staged with status %s", ErrDuplicateKey, entry.IdempotencyKey, existing.Status)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	rec := store.OutboxRecord{
		ID:              entry.ID,
		RunID:           entry.RunID,
		ActionDigest:    entry.ActionDigest,
		ContractName:    entry.ContractName,
		ContractVersion: entry.ContractVersion,
		ParamsJSON:      string(paramsBytes),
		EffectClass:     entry.EffectClass,
		Status:          string(StatusStaged),
		IdempotencyKey:  entry.IdempotencyKey,
		Attempts:        0,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.store.SaveOutboxItem(ctx, rec); err != nil {
		return Entry{}, fmt.Errorf("persist outbox item: %w", err)
	}
	saved, ok, err := s.store.GetOutboxItem(ctx, rec.ID)
	if err != nil {
		return Entry{}, fmt.Errorf("reload persisted outbox item %s: %w", rec.ID, err)
	}
	if !ok {
		return Entry{}, fmt.Errorf("reloaded persisted outbox item %s not found", rec.ID)
	}
	out, convErr := fromRecord(saved)
	if convErr != nil {
		return Entry{}, convErr
	}
	if err := s.logEvent(ctx, "result", "outbox.stage", string(StatusStaged), "staged deferrable effect "+out.ContractName, out); err != nil {
		return Entry{}, err
	}
	return out, nil
}

// Approve transitions staged entries for runID to approved under approvalDigest.
func (s *Store) Approve(ctx context.Context, runID, approvalDigest string) error {
	if strings.TrimSpace(approvalDigest) == "" {
		return ErrApprovalRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	recs, err := s.store.ListOutboxItems(ctx, runID)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, rec := range recs {
		if rec.Status == string(StatusStaged) {
			if err := s.store.UpdateOutboxStatus(ctx, rec.ID, string(StatusApproved), "", rec.ResultJSON, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// List implements run.Outbox.List by returning non-dropped outbox items for runID in FIFO order.
func (s *Store) List(ctx context.Context, runID string) ([]run.OutboxItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	recs, err := s.store.ListOutboxItems(ctx, runID)
	if err != nil {
		return nil, err
	}
	var items []run.OutboxItem
	for _, rec := range recs {
		if rec.Status == string(StatusDropped) {
			continue
		}
		entry, err := fromRecord(rec)
		if err != nil {
			return nil, err
		}
		items = append(items, run.OutboxItem{
			ID:             entry.ID,
			RunID:          entry.RunID,
			ActionName:     entry.ContractName,
			Params:         entry.Params,
			IdempotencyKey: entry.IdempotencyKey,
			Status:         string(entry.Status),
		})
	}
	return items, nil
}

// Entries returns all persisted outbox entries (including dropped/done/failed/needs_human) for runID.
func (s *Store) Entries(ctx context.Context, runID string) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	recs, err := s.store.ListOutboxItems(ctx, runID)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(recs))
	for _, rec := range recs {
		e, err := fromRecord(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// Flush replays approved/staged items for runID in FIFO seq order using EffectRunner with crash-safe idempotency.
func (s *Store) Flush(ctx context.Context, runID, approvalDigest string) ([]run.OutboxReceipt, error) {
	if strings.TrimSpace(approvalDigest) == "" {
		return nil, ErrApprovalRequired
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	recs, err := s.store.ListOutboxItems(ctx, runID)
	if err != nil {
		return nil, err
	}

	var receipts []run.OutboxReceipt
	for _, rec := range recs {
		entry, convErr := fromRecord(rec)
		if convErr != nil {
			return receipts, convErr
		}

		switch Status(rec.Status) {
		case StatusDropped:
			continue
		case StatusDone:
			receipts = append(receipts, decodeReceiptOrDefault(rec))
			continue
		case StatusNeedsHuman:
			return receipts, fmt.Errorf("%w: entry %s (%s)", ErrNeedsHuman, rec.ID, rec.IdempotencyKey)
		case StatusExecuting:
			receipt, recErr := s.reconcileExecutingForFlushLocked(ctx, entry)
			if recErr != nil {
				return receipts, recErr
			}
			receipts = append(receipts, receipt)
			continue
		case StatusFailed:
			return receipts, fmt.Errorf("outbox entry %s previously failed: %s", rec.ID, rec.LastError)
		}

		if s.runner == nil {
			return receipts, errors.New("effect runner is required to execute approved outbox items")
		}

		if rec.Status == string(StatusStaged) {
			now := time.Now().UTC().Format(time.RFC3339Nano)
			if err := s.store.UpdateOutboxStatus(ctx, rec.ID, string(StatusApproved), "", rec.ResultJSON, now); err != nil {
				return receipts, err
			}
		}

		// Record executing BEFORE running external effect (compare-and-swap prevents double-execution).
		execTS := time.Now().UTC().Format(time.RFC3339Nano)
		claimed, err := s.store.MarkOutboxExecuting(ctx, rec.ID, string(StatusApproved), execTS)
		if err != nil {
			return receipts, fmt.Errorf("claim executing for %s: %w", rec.ID, err)
		}
		if !claimed {
			reloaded, ok, gErr := s.store.GetOutboxItem(ctx, rec.ID)
			if gErr != nil {
				return receipts, fmt.Errorf("reload outbox %s after CAS miss: %w", rec.ID, gErr)
			}
			if !ok {
				return receipts, fmt.Errorf("outbox %s missing after CAS miss", rec.ID)
			}
			if reloaded.Status == string(StatusDone) {
				receipts = append(receipts, decodeReceiptOrDefault(reloaded))
				continue
			}
			if reloaded.Status == string(StatusExecuting) {
				reloadedEntry, _ := fromRecord(reloaded)
				receipt, recErr := s.reconcileExecutingForFlushLocked(ctx, reloadedEntry)
				if recErr != nil {
					return receipts, recErr
				}
				receipts = append(receipts, receipt)
				continue
			}
			return receipts, fmt.Errorf("unexpected outbox state %q for %s", reloaded.Status, rec.ID)
		}

		entry.Status = StatusExecuting
		entry.Attempts++
		intentEntry, err := s.logIntent(ctx, "outbox.execute", string(StatusExecuting), "executing approved "+entry.ContractName, entry)
		if err != nil {
			return receipts, err
		}

		receipt, execErr := s.runner.Execute(ctx, entry)
		run.InjectTestFault(ctx, run.FaultMidCommit, rec.RunID)

		doneTS := time.Now().UTC().Format(time.RFC3339Nano)
		if execErr != nil {
			_ = s.store.UpdateOutboxStatus(ctx, rec.ID, string(StatusFailed), execErr.Error(), "", doneTS)
			entry.Status = StatusFailed
			entry.LastError = execErr.Error()
			_ = s.logResult(ctx, intentEntry.Seq, string(StatusFailed), execErr.Error(), entry)
			return receipts, fmt.Errorf("execute outbox %s (%s): %w", rec.ID, rec.ContractName, execErr)
		}
		if strings.TrimSpace(receipt.ItemID) == "" {
			receipt.ItemID = rec.ID
		}
		if strings.TrimSpace(receipt.Status) == "" {
			receipt.Status = "executed"
		}
		receiptBytes, err := json.Marshal(receipt)
		if err != nil {
			return receipts, fmt.Errorf("marshal outbox receipt: %w", err)
		}
		if err := s.store.UpdateOutboxStatus(ctx, rec.ID, string(StatusDone), "", string(receiptBytes), doneTS); err != nil {
			return receipts, fmt.Errorf("mark outbox %s done: %w", rec.ID, err)
		}
		entry.Status = StatusDone
		entry.Result = string(receiptBytes)
		if err := s.logResult(ctx, intentEntry.Seq, string(StatusDone), "executed "+entry.ContractName, entry); err != nil {
			return receipts, err
		}
		receipts = append(receipts, receipt)
	}
	return receipts, nil
}

// ReconcileEntry probes runner.Check(key) for an outbox record stuck in executing and transitions it
// to done, failed, or needs_human without ever blindly re-executing it.
func (s *Store) ReconcileEntry(ctx context.Context, rec store.OutboxRecord) (Status, string, error) {
	entry, err := fromRecord(rec)
	if err != nil {
		return StatusNeedsHuman, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	status, _, reason, rErr := s.reconcileExecutingLocked(ctx, entry)
	return status, reason, rErr
}

func (s *Store) reconcileExecutingForFlushLocked(ctx context.Context, entry Entry) (run.OutboxReceipt, error) {
	status, receipt, reason, err := s.reconcileExecutingLocked(ctx, entry)
	if err != nil {
		return run.OutboxReceipt{}, err
	}
	if status == StatusFailed {
		return run.OutboxReceipt{}, fmt.Errorf("outbox entry %s resolved failed during Check(key): %s", entry.ID, reason)
	}
	return receipt, nil
}

func (s *Store) reconcileExecutingLocked(ctx context.Context, entry Entry) (Status, run.OutboxReceipt, string, error) {
	if s.runner == nil {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		msg := "stuck in executing without EffectRunner to check idempotency key"
		_ = s.store.UpdateOutboxStatus(ctx, entry.ID, string(StatusNeedsHuman), msg, "", now)
		_ = s.logEvent(ctx, "alert", "outbox.reconcile", string(StatusNeedsHuman), msg, entry)
		return StatusNeedsHuman, run.OutboxReceipt{}, msg, fmt.Errorf("%w: %s", ErrNeedsHuman, entry.ID)
	}

	chk, err := s.runner.Check(ctx, entry)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err == nil && chk.Executed {
		receipt := chk.Receipt
		if strings.TrimSpace(receipt.ItemID) == "" {
			receipt.ItemID = entry.ID
		}
		if strings.TrimSpace(receipt.Status) == "" {
			receipt.Status = "executed"
		}
		raw, mErr := json.Marshal(receipt)
		if mErr != nil {
			return StatusNeedsHuman, run.OutboxReceipt{}, mErr.Error(), mErr
		}
		if uErr := s.store.UpdateOutboxStatus(ctx, entry.ID, string(StatusDone), "", string(raw), now); uErr != nil {
			return StatusNeedsHuman, run.OutboxReceipt{}, uErr.Error(), uErr
		}
		entry.Status = StatusDone
		msg := "resolved executing entry via Check(key)"
		_ = s.logEvent(ctx, "recovery", "outbox.reconcile", string(StatusDone), msg, entry)
		return StatusDone, receipt, msg, nil
	}
	if err == nil && chk.Failed {
		reason := strings.TrimSpace(chk.Reason)
		if reason == "" {
			reason = "Check(key) confirmed external effect failed"
		}
		if uErr := s.store.UpdateOutboxStatus(ctx, entry.ID, string(StatusFailed), reason, "", now); uErr != nil {
			return StatusNeedsHuman, run.OutboxReceipt{}, uErr.Error(), uErr
		}
		entry.Status = StatusFailed
		entry.LastError = reason
		_ = s.logEvent(ctx, "recovery", "outbox.reconcile", string(StatusFailed), reason, entry)
		return StatusFailed, run.OutboxReceipt{}, reason, nil
	}

	reason := strings.TrimSpace(chk.Reason)
	if reason == "" {
		reason = "Check(key) did not confirm external completion"
	}
	if err != nil {
		reason = fmt.Sprintf("Check(key) error: %v", err)
	}
	_ = s.store.UpdateOutboxStatus(ctx, entry.ID, string(StatusNeedsHuman), reason, "", now)
	entry.Status = StatusNeedsHuman
	entry.LastError = reason
	_ = s.logEvent(ctx, "alert", "outbox.reconcile", string(StatusNeedsHuman), reason, entry)
	return StatusNeedsHuman, run.OutboxReceipt{}, reason, fmt.Errorf("%w: entry %s (%s): %s", ErrNeedsHuman, entry.ID, entry.IdempotencyKey, reason)
}

// Drop implements run.Outbox.Drop by transitioning staged and approved entries to dropped.
func (s *Store) Drop(ctx context.Context, runID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.store.DropOutboxRun(ctx, runID, now); err != nil {
		return fmt.Errorf("drop outbox for %s: %w", runID, err)
	}
	_, err := s.ledger.AppendEvent(ctx, "recovery", "outbox.drop", string(StatusDropped), "dropped staged outbox items on rollback", fmt.Sprintf(`{"run_id":%q}`, runID))
	return err
}

func (s *Store) logEvent(ctx context.Context, kind, toolName, decision, reason string, entry Entry) error {
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	_, err = s.ledger.AppendEvent(ctx, kind, toolName, decision, reason, string(raw))
	return err
}

type intentResultLedger interface {
	AppendIntent(ctx context.Context, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
	AppendResult(ctx context.Context, intentSeq int64, outcome, rawPayload string) (ledger.Entry, error)
}

func (s *Store) logIntent(ctx context.Context, toolName, decision, reason string, entry Entry) (ledger.Entry, error) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return ledger.Entry{}, err
	}
	if il, ok := s.ledger.(intentResultLedger); ok {
		return il.AppendIntent(ctx, toolName, decision, reason, string(raw))
	}
	return s.ledger.AppendEvent(ctx, "intent", toolName, decision, reason, string(raw))
}

func (s *Store) logResult(ctx context.Context, intentSeq int64, outcome, reason string, entry Entry) error {
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if il, ok := s.ledger.(intentResultLedger); ok && intentSeq > 0 {
		_, err = il.AppendResult(ctx, intentSeq, outcome, string(raw))
		return err
	}
	_, err = s.ledger.AppendEvent(ctx, "result", "result", outcome, reason, string(raw))
	return err
}

func decodeReceiptOrDefault(rec store.OutboxRecord) run.OutboxReceipt {
	var r run.OutboxReceipt
	if rec.ResultJSON != "" && json.Unmarshal([]byte(rec.ResultJSON), &r) == nil && r.ItemID != "" {
		return r
	}
	return run.OutboxReceipt{ItemID: rec.ID, Status: "executed", Detail: "already completed"}
}

func fromRecord(rec store.OutboxRecord) (Entry, error) {
	params := make(map[string]any)
	if strings.TrimSpace(rec.ParamsJSON) != "" {
		if err := json.Unmarshal([]byte(rec.ParamsJSON), &params); err != nil {
			return Entry{}, fmt.Errorf("decode outbox params for %s: %w", rec.ID, err)
		}
	}
	return Entry{
		ID:              rec.ID,
		RunID:           rec.RunID,
		Seq:             rec.Seq,
		ActionDigest:    rec.ActionDigest,
		ContractName:    rec.ContractName,
		ContractVersion: rec.ContractVersion,
		Params:          params,
		EffectClass:     rec.EffectClass,
		Status:          Status(rec.Status),
		IdempotencyKey:  rec.IdempotencyKey,
		Attempts:        rec.Attempts,
		LastError:       rec.LastError,
		Result:          rec.ResultJSON,
		CreatedAt:       rec.CreatedAt,
		UpdatedAt:       rec.UpdatedAt,
	}, nil
}

func nonNilMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

func hashKey(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func randomID(prefix string) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%d-%s", prefix, time.Now().UTC().UnixNano(), hex.EncodeToString(b[:])), nil
}
