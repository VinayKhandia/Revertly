package run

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
	"github.com/your-org/revertly/internal/store"
)

// State represents the lifecycle stage of a transactional Revertly run.
type State string

const (
	// StateBegun indicates workspace setup, snapshot capture, and pre-run hash verification succeeded.
	StateBegun State = "begun"
	// StateExecuting indicates the agent run is executing actions inside the workspace.
	StateExecuting State = "executing"
	// StateAwaitingApproval indicates execution paused or finished with staged effects pending human decision.
	StateAwaitingApproval State = "awaiting_approval"
	// StateNeedsReview indicates crash reconciliation flagged an interrupted run requiring human inspection.
	StateNeedsReview State = "needs_review"
	// StateCommitted indicates an approved run flushed its outbox and terminated cleanly.
	StateCommitted State = "committed"
	// StateRolledBack indicates compensations, outbox drop, snapshot restore, and post-rollback hash check passed.
	StateRolledBack State = "rolled_back"
	// StateRolledBackUnverified indicates rollback completed restore steps, but post-rollback hash != pre-run hash.
	StateRolledBackUnverified State = "rolled_back_unverified"
	// StateFailed indicates an execution error, compensation failure, or restore crash preventing rollback completion.
	StateFailed State = "failed"
)

var (
	// ErrRunNotFound is returned when a requested run identifier does not exist in persistence.
	ErrRunNotFound = errors.New("run not found")
	// ErrRunExists is returned when beginning a run with an identifier that already exists.
	ErrRunExists = errors.New("run already exists")
	// ErrInvalidRunID is returned when a run identifier violates safe naming constraints.
	ErrInvalidRunID = errors.New("invalid run id")
	// ErrIllegalTransition is returned when a run state transition is disallowed by the state machine.
	ErrIllegalTransition = errors.New("illegal run state transition")
	// ErrApprovalRequired is returned when Commit is attempted without a verified approval binding.
	ErrApprovalRequired = errors.New("approval is required to commit run")
	// ErrStateHashMismatch is returned when post-rollback workspace state hash differs from pre-run hash.
	ErrStateHashMismatch = errors.New("post-rollback state hash mismatch")
)

var allowedTransitions = map[State]map[State]bool{
	StateBegun: {
		StateExecuting:            true,
		StateNeedsReview:          true,
		StateRolledBack:           true,
		StateRolledBackUnverified: true,
		StateFailed:               true,
	},
	StateExecuting: {
		StateAwaitingApproval:     true,
		StateNeedsReview:          true,
		StateRolledBack:           true,
		StateRolledBackUnverified: true,
		StateFailed:               true,
	},
	StateAwaitingApproval: {
		StateCommitted:            true,
		StateNeedsReview:          true,
		StateRolledBack:           true,
		StateRolledBackUnverified: true,
		StateFailed:               true,
	},
	StateNeedsReview: {
		StateRolledBack:           true,
		StateRolledBackUnverified: true,
		StateFailed:               true,
	},
	StateCommitted:            {},
	StateRolledBack:           {},
	StateRolledBackUnverified: {},
	StateFailed:               {},
}

// ValidState reports whether s is a recognized run lifecycle state.
func ValidState(s State) bool {
	_, ok := allowedTransitions[s]
	return ok
}

// IsTerminal reports whether s is a terminal run state with no outgoing transitions.
func IsTerminal(s State) bool {
	return s == StateCommitted || s == StateRolledBack || s == StateRolledBackUnverified || s == StateFailed
}

// CanTransition reports whether transitioning from fromState to toState is permitted.
func CanTransition(fromState, toState State) bool {
	nextMap, ok := allowedTransitions[fromState]
	if !ok || !ValidState(toState) {
		return false
	}
	return nextMap[toState]
}

// Budget tracks resource consumption within a transactional run.
type Budget struct {
	Actions         int64   `json:"actions"`
	ExternalEffects int64   `json:"external_effects"`
	CostUSD         float64 `json:"cost_usd,omitempty"`
	DurationMS      int64   `json:"duration_ms,omitempty"`
}

// Run captures the persistent transactional state of an agent run.
type Run struct {
	ID                    string `json:"id"`
	State                 State  `json:"state"`
	SnapshotID            string `json:"snapshot_id"`
	WorkspacePath         string `json:"workspace_path"`
	PreRunStateHash       string `json:"pre_run_state_hash"`
	PostRollbackStateHash string `json:"post_rollback_state_hash,omitempty"`
	BudgetUsed            Budget `json:"budget_used"`
	CreatedAt             string `json:"-"`
	UpdatedAt             string `json:"-"`
}

// Workspace identifies an isolated execution environment created by an Executor.
type Workspace struct {
	RunID string
	Path  string
	ID    string
}

// SnapshotID uniquely identifies a workspace checkpoint created prior to run mutations.
type SnapshotID string

// Command describes an executable command request inside an isolated workspace.
type Command struct {
	Argv []string
	Dir  string
	Env  []string
}

// Limits defines runtime resource constraints enforced by an Executor.
type Limits struct {
	Timeout       time.Duration
	MemoryBytes   int64
	CPUMillicores int64
	AllowNetwork  bool
}

// Result contains the outcome of executing a command inside an Executor workspace.
type Result struct {
	ExitCode int
	Stdout   string
	Stderr   string
	Duration time.Duration
}

// Executor isolates workspace execution, snapshots, deterministic state hashing, and restoration.
type Executor interface {
	Prepare(ctx context.Context, r Run) (Workspace, error)
	Exec(ctx context.Context, ws Workspace, cmd Command, limits Limits) (Result, error)
	Snapshot(ctx context.Context, ws Workspace) (SnapshotID, error)
	Restore(ctx context.Context, ws Workspace, id SnapshotID) error
	StateHash(ctx context.Context, ws Workspace) (string, error)
	Destroy(ctx context.Context, ws Workspace) error
}

// OutboxItem represents a staged deferrable external effect waiting for commit approval.
type OutboxItem struct {
	ID             string         `json:"id"`
	RunID          string         `json:"run_id"`
	ActionName     string         `json:"action_name"`
	Params         map[string]any `json:"params,omitempty"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
	Status         string         `json:"status"`
}

// OutboxReceipt records execution of a staged external effect during Commit.
type OutboxReceipt struct {
	ItemID string `json:"item_id"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Outbox stages deferrable external effects until run commit or discards them on rollback.
type Outbox interface {
	Stage(ctx context.Context, item OutboxItem) error
	List(ctx context.Context, runID string) ([]OutboxItem, error)
	Flush(ctx context.Context, runID string, approvalDigest string) ([]OutboxReceipt, error)
	Drop(ctx context.Context, runID string) error
}

// CompensationStep captures an inverse action needed if a run rolls back.
type CompensationStep struct {
	ID         string         `json:"id"`
	RunID      string         `json:"run_id"`
	ActionName string         `json:"action_name"`
	Params     map[string]any `json:"params,omitempty"`
}

// Compensator records and executes LIFO compensation handlers for compensatable effects.
type Compensator interface {
	Record(ctx context.Context, step CompensationStep) error
	List(ctx context.Context, runID string) ([]CompensationStep, error)
	Compensate(ctx context.Context, runID string) error
	Clear(ctx context.Context, runID string) error
}

// Ledger records run lifecycle transitions into the tamper-evident hash chain.
type Ledger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
}

// BeginOptions configures initialization of a new transactional run.
type BeginOptions struct {
	ID            string
	WorkspacePath string
	Reason        string
}

// CommitApproval binds a commit decision to a verified approval digest and approver identity.
type CommitApproval struct {
	ApprovalDigest string
	ApprovedBy     string
	Reason         string
}

// Manager coordinates run state transitions, store persistence, ledger entries, outbox, compensations, and workspaces.
type Manager struct {
	mu     sync.Mutex
	store  store.Store
	ledger Ledger
	exec   Executor
	outbox Outbox
	comp   Compensator
}

// NewManager constructs a run Manager backed by store, ledger, executor, outbox, and compensator.
func NewManager(st store.Store, lg Ledger, exec Executor, outbox Outbox, comp Compensator) (*Manager, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if lg == nil {
		return nil, errors.New("ledger is required")
	}
	if exec == nil {
		return nil, errors.New("executor is required")
	}
	if outbox == nil {
		outbox = NewMemoryOutbox()
	}
	if comp == nil {
		comp = NewMemoryCompensator()
	}
	return &Manager{
		store:  st,
		ledger: lg,
		exec:   exec,
		outbox: outbox,
		comp:   comp,
	}, nil
}

// Begin creates a new run, prepares its isolated workspace, captures its snapshot and pre-run state hash,
// and records both the run record and a hash-chained ledger entry.
func (m *Manager) Begin(ctx context.Context, opts BeginOptions) (Run, error) {
	id := strings.TrimSpace(opts.ID)
	if id == "" {
		var err error
		id, err = generateRunID()
		if err != nil {
			return Run{}, err
		}
	} else if !isValidRunID(id) {
		return Run{}, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists, err := m.store.GetRun(ctx, id); err != nil {
		return Run{}, fmt.Errorf("check existing run: %w", err)
	} else if exists {
		return Run{}, fmt.Errorf("%w: %s", ErrRunExists, id)
	}

	r := Run{
		ID:            id,
		State:         StateBegun,
		WorkspacePath: strings.TrimSpace(opts.WorkspacePath),
	}
	ws, err := m.exec.Prepare(ctx, r)
	if err != nil {
		return Run{}, fmt.Errorf("prepare workspace: %w", err)
	}
	if ws.Path != "" {
		r.WorkspacePath = ws.Path
	}

	cleanupOnErr := func() {
		_ = m.exec.Destroy(ctx, ws)
	}

	snapID, err := m.exec.Snapshot(ctx, ws)
	if err != nil {
		cleanupOnErr()
		return Run{}, fmt.Errorf("snapshot workspace: %w", err)
	}
	if strings.TrimSpace(string(snapID)) == "" {
		cleanupOnErr()
		return Run{}, errors.New("executor returned empty snapshot id")
	}
	r.SnapshotID = string(snapID)

	preHash, err := m.exec.StateHash(ctx, ws)
	if err != nil {
		cleanupOnErr()
		return Run{}, fmt.Errorf("compute pre-run state hash: %w", err)
	}
	if strings.TrimSpace(preHash) == "" {
		cleanupOnErr()
		return Run{}, errors.New("executor returned empty pre-run state hash")
	}
	r.PreRunStateHash = preHash

	now := time.Now().UTC().Format(time.RFC3339Nano)
	r.CreatedAt = now
	r.UpdatedAt = now

	reason := strings.TrimSpace(opts.Reason)
	if reason == "" {
		reason = "run begun"
	}
	if err := m.persistAndLogLocked(ctx, r, "result", "run.begin", reason, "", nil); err != nil {
		cleanupOnErr()
		return Run{}, err
	}
	return r, nil
}

// Get loads a persisted run by id.
func (m *Manager) Get(ctx context.Context, id string) (Run, error) {
	if !isValidRunID(id) {
		return Run{}, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getLocked(ctx, id)
}

// List returns all persisted runs ordered chronologically.
func (m *Manager) List(ctx context.Context) ([]Run, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	recs, err := m.store.ListRuns(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Run, 0, len(recs))
	for _, rec := range recs {
		out = append(out, fromRecord(rec))
	}
	return out, nil
}

// StartExecuting transitions a run from begun to executing.
func (m *Manager) StartExecuting(ctx context.Context, id, reason string) (Run, error) {
	return m.transitionSimple(ctx, id, StateExecuting, "result", "run.executing", defaultReason(reason, "run executing"))
}

// Exec runs cmd inside the workspace for an executing run, updates action budget, and checks fault injection.
func (m *Manager) Exec(ctx context.Context, id string, cmd Command, limits Limits) (Result, error) {
	if !isValidRunID(id) {
		return Result{ExitCode: 1}, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
	}

	m.mu.Lock()
	cur, err := m.getLocked(ctx, id)
	if err != nil {
		m.mu.Unlock()
		return Result{ExitCode: 1}, err
	}
	if cur.State != StateExecuting {
		m.mu.Unlock()
		return Result{ExitCode: 1}, fmt.Errorf("%w: cannot exec in state %s", ErrIllegalTransition, cur.State)
	}
	ws := Workspace{RunID: cur.ID, Path: cur.WorkspacePath}
	m.mu.Unlock()

	res, execErr := m.exec.Exec(ctx, ws, cmd, limits)

	m.mu.Lock()
	latest, gErr := m.getLocked(ctx, id)
	if gErr == nil {
		latest.BudgetUsed.Actions++
		latest.BudgetUsed.DurationMS += res.Duration.Milliseconds()
		latest.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		_ = m.store.SaveRun(ctx, toRecord(latest))
	}
	m.mu.Unlock()

	InjectTestFault(ctx, FaultAfterExec, id)
	return res, execErr
}

// AwaitApproval transitions a run from executing to awaiting_approval.
func (m *Manager) AwaitApproval(ctx context.Context, id, reason string) (Run, error) {
	return m.transitionSimple(ctx, id, StateAwaitingApproval, "result", "run.awaiting_approval", defaultReason(reason, "awaiting approval"))
}

// FlagNeedsReview transitions an interrupted non-terminal run to needs_review without continuing execution.
func (m *Manager) FlagNeedsReview(ctx context.Context, id, reason string) (Run, error) {
	return m.transitionSimple(ctx, id, StateNeedsReview, "recovery", "run.reconcile", defaultReason(reason, "crash detected during reconciliation; needs human review"))
}

// Fail transitions any non-terminal run to failed and destroys its ephemeral workspace.
func (m *Manager) Fail(ctx context.Context, id, reason string) (Run, error) {
	if !isValidRunID(id) {
		return Run{}, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	cur, err := m.getLocked(ctx, id)
	if err != nil {
		return Run{}, err
	}
	if !CanTransition(cur.State, StateFailed) {
		return Run{}, fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, cur.State, StateFailed)
	}
	next, failErr := m.failTransitionLocked(ctx, cur, defaultReason(reason, "run failed"), nil)
	if failErr != nil {
		return Run{}, failErr
	}
	return next, nil
}

// Transition validates and applies non-terminal/failure transitions, enforcing dedicated Commit/Rollback protocols.
func (m *Manager) Transition(ctx context.Context, id string, to State, reason string) (Run, error) {
	switch to {
	case StateExecuting:
		return m.StartExecuting(ctx, id, reason)
	case StateAwaitingApproval:
		return m.AwaitApproval(ctx, id, reason)
	case StateNeedsReview:
		return m.FlagNeedsReview(ctx, id, reason)
	case StateFailed:
		return m.Fail(ctx, id, reason)
	case StateRolledBack:
		return m.Rollback(ctx, id, reason)
	case StateRolledBackUnverified:
		return m.transitionSimple(ctx, id, StateRolledBackUnverified, "recovery", "run.rollback", defaultReason(reason, "rollback hash mismatch"))
	case StateCommitted:
		if !isValidRunID(id) {
			return Run{}, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
		}
		m.mu.Lock()
		cur, err := m.getLocked(ctx, id)
		m.mu.Unlock()
		if err != nil {
			return Run{}, err
		}
		if !CanTransition(cur.State, StateCommitted) {
			return Run{}, fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, cur.State, StateCommitted)
		}
		return Run{}, fmt.Errorf("%w: use Commit with explicit approval", ErrApprovalRequired)
	default:
		if !isValidRunID(id) {
			return Run{}, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
		}
		m.mu.Lock()
		cur, err := m.getLocked(ctx, id)
		m.mu.Unlock()
		if err != nil {
			return Run{}, err
		}
		return Run{}, fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, cur.State, to)
	}
}

// Commit transitions an awaiting_approval run to committed after verifying approval and flushing staged outbox effects.
func (m *Manager) Commit(ctx context.Context, id string, approval CommitApproval) (Run, []OutboxReceipt, error) {
	if !isValidRunID(id) {
		return Run{}, nil, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	cur, err := m.getLocked(ctx, id)
	if err != nil {
		return Run{}, nil, err
	}
	if !CanTransition(cur.State, StateCommitted) {
		return Run{}, nil, fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, cur.State, StateCommitted)
	}
	if strings.TrimSpace(approval.ApprovalDigest) == "" {
		return Run{}, nil, fmt.Errorf("%w: approval digest must not be empty", ErrApprovalRequired)
	}

	receipts, err := m.outbox.Flush(ctx, id, approval.ApprovalDigest)
	if err != nil {
		_, logErr := m.failTransitionLocked(ctx, cur, fmt.Sprintf("outbox flush failed: %v", err), err)
		return Run{}, nil, logErr
	}
	if err := m.comp.Clear(ctx, id); err != nil {
		_, logErr := m.failTransitionLocked(ctx, cur, fmt.Sprintf("clear compensations failed: %v", err), err)
		return Run{}, nil, logErr
	}

	prev := cur.State
	cur.State = StateCommitted
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	reason := defaultReason(approval.Reason, "run committed with approval by "+defaultReason(approval.ApprovedBy, "reviewer"))
	if err := m.persistAndLogLocked(ctx, cur, "result", "run.commit", reason, prev, nil); err != nil {
		return Run{}, nil, err
	}
	_ = m.exec.Destroy(ctx, Workspace{RunID: cur.ID, Path: cur.WorkspacePath})
	return cur, receipts, nil
}

// Rollback transitions a non-terminal run to rolled_back after executing compensations, dropping outbox items,
// restoring the pre-run snapshot, and proving post_rollback_state_hash == pre_run_state_hash.
func (m *Manager) Rollback(ctx context.Context, id, reason string) (Run, error) {
	if !isValidRunID(id) {
		return Run{}, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	cur, err := m.getLocked(ctx, id)
	if err != nil {
		return Run{}, err
	}
	if !CanTransition(cur.State, StateRolledBack) {
		return Run{}, fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, cur.State, StateRolledBack)
	}

	ws := Workspace{RunID: cur.ID, Path: cur.WorkspacePath}
	if err := m.comp.Compensate(ctx, id); err != nil {
		return m.failTransitionLocked(ctx, cur, fmt.Sprintf("compensation failed: %v", err), err)
	}
	if err := m.outbox.Drop(ctx, id); err != nil {
		return m.failTransitionLocked(ctx, cur, fmt.Sprintf("outbox drop failed: %v", err), err)
	}
	InjectTestFault(ctx, FaultMidRollback, id)
	if err := m.exec.Restore(ctx, ws, SnapshotID(cur.SnapshotID)); err != nil {
		return m.failTransitionLocked(ctx, cur, fmt.Sprintf("snapshot restore failed: %v", err), err)
	}

	postHash, err := m.exec.StateHash(ctx, ws)
	if err != nil {
		return m.failTransitionLocked(ctx, cur, fmt.Sprintf("post-rollback hash failed: %v", err), err)
	}
	cur.PostRollbackStateHash = postHash
	if postHash != cur.PreRunStateHash {
		var diffs []PathDiff
		if de, ok := m.exec.(DiffExecutor); ok {
			if computed, diffErr := de.DiffSnapshot(ctx, ws, SnapshotID(cur.SnapshotID)); diffErr == nil {
				diffs = computed
			}
		}
		mismatchErr := &RollbackError{
			PreHash:  cur.PreRunStateHash,
			PostHash: postHash,
			Diffs:    diffs,
			Err:      fmt.Errorf("%w: pre=%s post=%s", ErrStateHashMismatch, cur.PreRunStateHash, postHash),
		}
		return m.unverifiedRollbackLocked(ctx, cur, mismatchErr.Error(), diffs, mismatchErr)
	}

	prev := cur.State
	cur.State = StateRolledBack
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := m.persistAndLogLocked(ctx, cur, "recovery", "run.rollback", defaultReason(reason, "run rolled back"), prev, nil); err != nil {
		return Run{}, err
	}
	_ = m.exec.Destroy(ctx, ws)
	return cur, nil
}

func (m *Manager) transitionSimple(ctx context.Context, id string, to State, kind, toolName, reason string) (Run, error) {
	if !isValidRunID(id) {
		return Run{}, fmt.Errorf("%w: %q", ErrInvalidRunID, id)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	cur, err := m.getLocked(ctx, id)
	if err != nil {
		return Run{}, err
	}
	if !CanTransition(cur.State, to) {
		return Run{}, fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, cur.State, to)
	}

	prev := cur.State
	cur.State = to
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := m.persistAndLogLocked(ctx, cur, kind, toolName, reason, prev, nil); err != nil {
		return Run{}, err
	}
	return cur, nil
}

func (m *Manager) failTransitionLocked(ctx context.Context, cur Run, reason string, cause error) (Run, error) {
	prev := cur.State
	cur.State = StateFailed
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := m.persistAndLogLocked(ctx, cur, "alert", "run.fail", reason, prev, nil); err != nil {
		if cause != nil {
			return Run{}, fmt.Errorf("%w (also failed to persist failure: %w)", cause, err)
		}
		return Run{}, err
	}
	_ = m.exec.Destroy(ctx, Workspace{RunID: cur.ID, Path: cur.WorkspacePath})
	if cause != nil {
		return cur, cause
	}
	return cur, nil
}

func (m *Manager) unverifiedRollbackLocked(ctx context.Context, cur Run, reason string, diffs []PathDiff, cause error) (Run, error) {
	prev := cur.State
	cur.State = StateRolledBackUnverified
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := m.persistAndLogLocked(ctx, cur, "recovery", "run.rollback", reason, prev, diffs); err != nil {
		return Run{}, fmt.Errorf("%w (also failed to persist unverified rollback: %w)", cause, err)
	}
	_ = m.exec.Destroy(ctx, Workspace{RunID: cur.ID, Path: cur.WorkspacePath})
	return cur, cause
}

func (m *Manager) getLocked(ctx context.Context, id string) (Run, error) {
	rec, ok, err := m.store.GetRun(ctx, id)
	if err != nil {
		return Run{}, fmt.Errorf("load run %s: %w", id, err)
	}
	if !ok {
		return Run{}, fmt.Errorf("%w: %s", ErrRunNotFound, id)
	}
	return fromRecord(rec), nil
}

// PathDiff describes a single file, directory, symlink, or git-ref difference detected during verification.
type PathDiff struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Pre    string `json:"pre,omitempty"`
	Post   string `json:"post,omitempty"`
}

// DiffExecutor is optionally implemented by Executors that can compute structured path diffs between
// the baseline snapshot and current workspace when post-rollback hash verification fails.
type DiffExecutor interface {
	DiffSnapshot(ctx context.Context, ws Workspace, id SnapshotID) ([]PathDiff, error)
}

// RollbackError reports an unverified rollback along with pre/post hashes and detected path differences.
type RollbackError struct {
	PreHash  string
	PostHash string
	Diffs    []PathDiff
	Err      error
}

// Error implements the error interface.
func (e *RollbackError) Error() string {
	return e.Err.Error()
}

// Unwrap returns the underlying error cause for errors.Is / errors.As matching.
func (e *RollbackError) Unwrap() error {
	return e.Err
}

type transitionLedgerPayload struct {
	RunID                 string     `json:"run_id"`
	FromState             State      `json:"from_state,omitempty"`
	ToState               State      `json:"to_state"`
	SnapshotID            string     `json:"snapshot_id"`
	WorkspacePath         string     `json:"workspace_path"`
	PreRunStateHash       string     `json:"pre_run_state_hash"`
	PostRollbackStateHash string     `json:"post_rollback_state_hash,omitempty"`
	Diffs                 []PathDiff `json:"diffs,omitempty"`
	Reason                string     `json:"reason"`
}

func (m *Manager) persistAndLogLocked(ctx context.Context, r Run, kind, toolName, reason string, prev State, diffs []PathDiff) error {
	if err := m.store.SaveRun(ctx, toRecord(r)); err != nil {
		return fmt.Errorf("persist run %s: %w", r.ID, err)
	}
	payloadBytes, err := json.Marshal(transitionLedgerPayload{
		RunID:                 r.ID,
		FromState:             prev,
		ToState:               r.State,
		SnapshotID:            r.SnapshotID,
		WorkspacePath:         r.WorkspacePath,
		PreRunStateHash:       r.PreRunStateHash,
		PostRollbackStateHash: r.PostRollbackStateHash,
		Diffs:                 diffs,
		Reason:                reason,
	})
	if err != nil {
		return fmt.Errorf("marshal run transition payload: %w", err)
	}
	if _, err := m.ledger.AppendEvent(ctx, kind, toolName, string(r.State), reason, string(payloadBytes)); err != nil {
		return fmt.Errorf("append ledger transition event: %w", err)
	}
	return nil
}

func toRecord(r Run) store.RunRecord {
	return store.RunRecord{
		ID:                    r.ID,
		State:                 string(r.State),
		SnapshotID:            r.SnapshotID,
		WorkspacePath:         r.WorkspacePath,
		PreRunStateHash:       r.PreRunStateHash,
		PostRollbackStateHash: r.PostRollbackStateHash,
		BudgetUsed: store.RunBudget{
			Actions:         r.BudgetUsed.Actions,
			ExternalEffects: r.BudgetUsed.ExternalEffects,
			CostUSD:         r.BudgetUsed.CostUSD,
			DurationMS:      r.BudgetUsed.DurationMS,
		},
		CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt,
	}
}

func fromRecord(rec store.RunRecord) Run {
	return Run{
		ID:                    rec.ID,
		State:                 State(rec.State),
		SnapshotID:            rec.SnapshotID,
		WorkspacePath:         rec.WorkspacePath,
		PreRunStateHash:       rec.PreRunStateHash,
		PostRollbackStateHash: rec.PostRollbackStateHash,
		BudgetUsed: Budget{
			Actions:         rec.BudgetUsed.Actions,
			ExternalEffects: rec.BudgetUsed.ExternalEffects,
			CostUSD:         rec.BudgetUsed.CostUSD,
			DurationMS:      rec.BudgetUsed.DurationMS,
		},
		CreatedAt: rec.CreatedAt,
		UpdatedAt: rec.UpdatedAt,
	}
}

func defaultReason(val, fallback string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}

func generateRunID() (string, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate run id: %w", err)
	}
	return fmt.Sprintf("run-%d-%s", time.Now().UTC().UnixNano(), hex.EncodeToString(buf[:])), nil
}

func isValidRunID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	if strings.Contains(id, "..") {
		return false
	}
	for _, ch := range id {
		isLower := ch >= 'a' && ch <= 'z'
		isUpper := ch >= 'A' && ch <= 'Z'
		isDigit := ch >= '0' && ch <= '9'
		isPunct := ch == '-' || ch == '_' || ch == '.'
		if !isLower && !isUpper && !isDigit && !isPunct {
			return false
		}
	}
	return true
}
