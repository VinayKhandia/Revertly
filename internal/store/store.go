package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver
)

// EntryRecord is the persistence representation of a hash-chained ledger entry.
type EntryRecord struct {
	Seq             int64
	Timestamp       string
	Kind            string
	IntentSeq       int64
	ToolName        string
	Decision        string
	Reason          string
	PayloadRedacted string
	PrevHash        string
	EntryHash       string
}

// CheckpointRecord is a signed ed25519 checkpoint over a ledger sequence and hash.
type CheckpointRecord struct {
	Seq       int64
	EntryHash string
	Signature string
	KeyID     string
	CreatedAt string
}

// RunBudget tracks cumulative resource usage for a transactional run.
type RunBudget struct {
	Actions         int64   `json:"actions"`
	ExternalEffects int64   `json:"external_effects"`
	CostUSD         float64 `json:"cost_usd,omitempty"`
	DurationMS      int64   `json:"duration_ms,omitempty"`
}

// RunRecord stores persistent state for a single transactional agent run.
type RunRecord struct {
	ID                    string    `json:"id"`
	State                 string    `json:"state"`
	SnapshotID            string    `json:"snapshot_id"`
	WorkspacePath         string    `json:"workspace_path"`
	PreRunStateHash       string    `json:"pre_run_state_hash"`
	PostRollbackStateHash string    `json:"post_rollback_state_hash,omitempty"`
	BudgetUsed            RunBudget `json:"budget_used"`
	CreatedAt             string    `json:"-"`
	UpdatedAt             string    `json:"-"`
}

// OutboxRecord stores persistent state for a deferrable outbox effect awaiting approval/execution.
type OutboxRecord struct {
	ID              string `json:"id"`
	RunID           string `json:"run_id"`
	Seq             int64  `json:"seq"`
	ActionDigest    string `json:"action_digest"`
	ContractName    string `json:"contract"`
	ContractVersion string `json:"contract_version,omitempty"`
	ParamsJSON      string `json:"params_json"`
	EffectClass     string `json:"effect_class"`
	Status          string `json:"status"`
	IdempotencyKey  string `json:"idempotency_key"`
	Attempts        int64  `json:"attempts"`
	LastError       string `json:"last_error,omitempty"`
	ResultJSON      string `json:"result_json,omitempty"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

// CompensationRecord stores persistent inverse action metadata for a compensatable action.
type CompensationRecord struct {
	ID                 string `json:"id"`
	RunID              string `json:"run_id"`
	Seq                int64  `json:"seq"`
	ActionName         string `json:"action_name"`
	CompensationAction string `json:"compensation_action"`
	ForwardParamsJSON  string `json:"forward_params_json"`
	InverseParamsJSON  string `json:"inverse_params_json"`
	Status             string `json:"status"`
	LastError          string `json:"last_error,omitempty"`
	CreatedAt          string `json:"created_at"`
	UpdatedAt          string `json:"updated_at"`
}

// PullRequestRecord stores simulated pull requests recorded by the local Fake Forge provider.
type PullRequestRecord struct {
	ID             string `json:"id"`
	RunID          string `json:"run_id"`
	IdempotencyKey string `json:"idempotency_key"`
	Repo           string `json:"repo"`
	Title          string `json:"title"`
	Body           string `json:"body"`
	HeadBranch     string `json:"head_branch"`
	BaseBranch     string `json:"base_branch"`
	URL            string `json:"url"`
	State          string `json:"state"`
	CreatedAt      string `json:"created_at"`
}

// EgressRuleRecord persists an explicit run-scoped outbound HTTP domain allowlist rule.
type EgressRuleRecord struct {
	ID        string `json:"id"`
	RunID     string `json:"run_id"`
	Pattern   string `json:"pattern"`
	GrantedBy string `json:"granted_by"`
	CreatedAt string `json:"created_at"`
}

// Store abstracts append-only ledger, run, outbox, compensation, egress, and fake-forge persistence so SQLite can be swapped for Postgres.
type Store interface {
	AppendEntry(ctx context.Context, rec EntryRecord) (EntryRecord, error)
	GetEntries(ctx context.Context, fromSeq, toSeq int64) ([]EntryRecord, error)
	LastEntry(ctx context.Context) (EntryRecord, bool, error)
	AppendCheckpoint(ctx context.Context, cp CheckpointRecord) error
	GetCheckpoints(ctx context.Context) ([]CheckpointRecord, error)
	SaveRun(ctx context.Context, rec RunRecord) error
	GetRun(ctx context.Context, id string) (RunRecord, bool, error)
	ListRuns(ctx context.Context) ([]RunRecord, error)
	SaveOutboxItem(ctx context.Context, rec OutboxRecord) error
	GetOutboxItem(ctx context.Context, id string) (OutboxRecord, bool, error)
	GetOutboxItemByKey(ctx context.Context, runID, idempotencyKey string) (OutboxRecord, bool, error)
	ListOutboxItems(ctx context.Context, runID string) ([]OutboxRecord, error)
	ListOutboxByStatus(ctx context.Context, status string) ([]OutboxRecord, error)
	MarkOutboxExecuting(ctx context.Context, id, expectedStatus, updatedAt string) (bool, error)
	UpdateOutboxStatus(ctx context.Context, id, status, lastErr, resultJSON, updatedAt string) error
	DropOutboxRun(ctx context.Context, runID, updatedAt string) error
	SaveCompensation(ctx context.Context, rec CompensationRecord) error
	ListCompensations(ctx context.Context, runID string) ([]CompensationRecord, error)
	UpdateCompensationStatus(ctx context.Context, id, status, lastErr, updatedAt string) error
	ClearCompensationsRun(ctx context.Context, runID, updatedAt string) error
	SavePullRequest(ctx context.Context, rec PullRequestRecord) error
	GetPullRequestByKey(ctx context.Context, idempotencyKey string) (PullRequestRecord, bool, error)
	ListPullRequests(ctx context.Context, runID string) ([]PullRequestRecord, error)
	SaveEgressRule(ctx context.Context, rec EgressRuleRecord) error
	ListEgressRules(ctx context.Context, runID string) ([]EgressRuleRecord, error)
	Close() error
}

// SQLiteStore implements Store using SQLite in WAL mode with a single serialized writer.
type SQLiteStore struct {
	mu sync.Mutex
	db *sql.DB
}

// OpenSQLite opens or initializes a SQLite WAL ledger database at dbPath.
func OpenSQLite(dbPath string) (*SQLiteStore, error) {
	cleanPath := filepath.Clean(dbPath)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", cleanPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	const schema = `
CREATE TABLE IF NOT EXISTS ledger_entries (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	ts_utc TEXT NOT NULL,
	kind TEXT NOT NULL DEFAULT 'intent',
	intent_seq INTEGER NOT NULL DEFAULT 0,
	tool_name TEXT NOT NULL,
	decision TEXT NOT NULL,
	reason TEXT NOT NULL,
	payload_redacted TEXT NOT NULL,
	prev_hash TEXT NOT NULL,
	entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger_checkpoints (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	seq INTEGER NOT NULL,
	entry_hash TEXT NOT NULL,
	signature TEXT NOT NULL,
	key_id TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
	id TEXT PRIMARY KEY,
	state TEXT NOT NULL,
	snapshot_id TEXT NOT NULL,
	workspace_path TEXT NOT NULL,
	pre_run_state_hash TEXT NOT NULL,
	post_rollback_state_hash TEXT NOT NULL DEFAULT '',
	budget_actions INTEGER NOT NULL DEFAULT 0,
	budget_external_effects INTEGER NOT NULL DEFAULT 0,
	budget_cost_usd REAL NOT NULL DEFAULT 0,
	budget_duration_ms INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	action_digest TEXT NOT NULL,
	contract_name TEXT NOT NULL,
	contract_version TEXT NOT NULL DEFAULT '',
	params_json TEXT NOT NULL DEFAULT '{}',
	effect_class TEXT NOT NULL,
	status TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	result_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(run_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS compensations (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	action_name TEXT NOT NULL,
	compensation_action TEXT NOT NULL,
	forward_params_json TEXT NOT NULL DEFAULT '{}',
	inverse_params_json TEXT NOT NULL DEFAULT '{}',
	status TEXT NOT NULL,
	last_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS forge_prs (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL,
	idempotency_key TEXT NOT NULL UNIQUE,
	repo TEXT NOT NULL,
	title TEXT NOT NULL,
	body TEXT NOT NULL,
	head_branch TEXT NOT NULL,
	base_branch TEXT NOT NULL,
	url TEXT NOT NULL,
	state TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS egress_allowlist (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL,
	pattern TEXT NOT NULL,
	granted_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE(run_id, pattern)
);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}
	return &SQLiteStore{db: db}, nil
}

// Close closes the SQLite connection.
func (s *SQLiteStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// AppendEntry inserts rec into ledger_entries and returns it with assigned Seq.
func (s *SQLiteStore) AppendEntry(ctx context.Context, rec EntryRecord) (EntryRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return EntryRecord{}, errors.New("store is closed")
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO ledger_entries (ts_utc, kind, intent_seq, tool_name, decision, reason, payload_redacted, prev_hash, entry_hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.Timestamp, rec.Kind, rec.IntentSeq, rec.ToolName, rec.Decision, rec.Reason, rec.PayloadRedacted, rec.PrevHash, rec.EntryHash,
	)
	if err != nil {
		return EntryRecord{}, fmt.Errorf("insert ledger_entries: %w", err)
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return EntryRecord{}, fmt.Errorf("last insert id: %w", err)
	}
	rec.Seq = seq
	return rec, nil
}

// GetEntries returns entries with seq in [fromSeq, toSeq] (if toSeq <= 0, returns all >= fromSeq).
func (s *SQLiteStore) GetEntries(ctx context.Context, fromSeq, toSeq int64) ([]EntryRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}

	var rows *sql.Rows
	var err error
	if toSeq > 0 {
		rows, err = s.db.QueryContext(ctx,
			`SELECT seq, ts_utc, kind, intent_seq, tool_name, decision, reason, payload_redacted, prev_hash, entry_hash
			 FROM ledger_entries WHERE seq >= ? AND seq <= ? ORDER BY seq ASC`, fromSeq, toSeq)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT seq, ts_utc, kind, intent_seq, tool_name, decision, reason, payload_redacted, prev_hash, entry_hash
			 FROM ledger_entries WHERE seq >= ? ORDER BY seq ASC`, fromSeq)
	}
	if err != nil {
		return nil, fmt.Errorf("query ledger_entries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []EntryRecord
	for rows.Next() {
		var e EntryRecord
		if err := rows.Scan(&e.Seq, &e.Timestamp, &e.Kind, &e.IntentSeq, &e.ToolName, &e.Decision, &e.Reason, &e.PayloadRedacted, &e.PrevHash, &e.EntryHash); err != nil {
			return nil, fmt.Errorf("scan ledger_entries: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// LastEntry returns the highest-sequence entry in the ledger.
func (s *SQLiteStore) LastEntry(ctx context.Context) (EntryRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return EntryRecord{}, false, errors.New("store is closed")
	}
	var e EntryRecord
	err := s.db.QueryRowContext(ctx,
		`SELECT seq, ts_utc, kind, intent_seq, tool_name, decision, reason, payload_redacted, prev_hash, entry_hash
		 FROM ledger_entries ORDER BY seq DESC LIMIT 1`).
		Scan(&e.Seq, &e.Timestamp, &e.Kind, &e.IntentSeq, &e.ToolName, &e.Decision, &e.Reason, &e.PayloadRedacted, &e.PrevHash, &e.EntryHash)
	if errors.Is(err, sql.ErrNoRows) {
		return EntryRecord{}, false, nil
	}
	if err != nil {
		return EntryRecord{}, false, fmt.Errorf("query last entry: %w", err)
	}
	return e, true, nil
}

// AppendCheckpoint persists a signed checkpoint record.
func (s *SQLiteStore) AppendCheckpoint(ctx context.Context, cp CheckpointRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO ledger_checkpoints (seq, entry_hash, signature, key_id, created_at) VALUES (?, ?, ?, ?, ?)`,
		cp.Seq, cp.EntryHash, cp.Signature, cp.KeyID, cp.CreatedAt)
	return err
}

// GetCheckpoints returns all recorded checkpoints ordered by sequence.
func (s *SQLiteStore) GetCheckpoints(ctx context.Context) ([]CheckpointRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT seq, entry_hash, signature, key_id, created_at FROM ledger_checkpoints ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CheckpointRecord
	for rows.Next() {
		var cp CheckpointRecord
		if err := rows.Scan(&cp.Seq, &cp.EntryHash, &cp.Signature, &cp.KeyID, &cp.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, rows.Err()
}

// SaveRun creates or updates a transactional run record in SQLite.
func (s *SQLiteStore) SaveRun(ctx context.Context, rec RunRecord) error {
	if strings.TrimSpace(rec.ID) == "" {
		return errors.New("run id is required")
	}
	if strings.TrimSpace(rec.State) == "" {
		return errors.New("run state is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO runs (
	id, state, snapshot_id, workspace_path,
	pre_run_state_hash, post_rollback_state_hash,
	budget_actions, budget_external_effects, budget_cost_usd, budget_duration_ms,
	created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	state = excluded.state,
	snapshot_id = excluded.snapshot_id,
	workspace_path = excluded.workspace_path,
	pre_run_state_hash = excluded.pre_run_state_hash,
	post_rollback_state_hash = excluded.post_rollback_state_hash,
	budget_actions = excluded.budget_actions,
	budget_external_effects = excluded.budget_external_effects,
	budget_cost_usd = excluded.budget_cost_usd,
	budget_duration_ms = excluded.budget_duration_ms,
	updated_at = excluded.updated_at`,
		rec.ID, rec.State, rec.SnapshotID, rec.WorkspacePath,
		rec.PreRunStateHash, rec.PostRollbackStateHash,
		rec.BudgetUsed.Actions, rec.BudgetUsed.ExternalEffects, rec.BudgetUsed.CostUSD, rec.BudgetUsed.DurationMS,
		rec.CreatedAt, rec.UpdatedAt,
	)
	return err
}

// GetRun returns the persisted run record matching id, or false when absent.
func (s *SQLiteStore) GetRun(ctx context.Context, id string) (RunRecord, bool, error) {
	if strings.TrimSpace(id) == "" {
		return RunRecord{}, false, errors.New("run id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return RunRecord{}, false, errors.New("store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, state, snapshot_id, workspace_path,
       pre_run_state_hash, post_rollback_state_hash,
       budget_actions, budget_external_effects, budget_cost_usd, budget_duration_ms,
       created_at, updated_at
FROM runs WHERE id = ?`, id)
	var rec RunRecord
	err := row.Scan(
		&rec.ID, &rec.State, &rec.SnapshotID, &rec.WorkspacePath,
		&rec.PreRunStateHash, &rec.PostRollbackStateHash,
		&rec.BudgetUsed.Actions, &rec.BudgetUsed.ExternalEffects, &rec.BudgetUsed.CostUSD, &rec.BudgetUsed.DurationMS,
		&rec.CreatedAt, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return RunRecord{}, false, nil
	}
	if err != nil {
		return RunRecord{}, false, err
	}
	return rec, true, nil
}

// ListRuns returns all persisted runs ordered chronologically by creation time and id.
func (s *SQLiteStore) ListRuns(ctx context.Context) ([]RunRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, state, snapshot_id, workspace_path,
       pre_run_state_hash, post_rollback_state_hash,
       budget_actions, budget_external_effects, budget_cost_usd, budget_duration_ms,
       created_at, updated_at
FROM runs ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []RunRecord
	for rows.Next() {
		var rec RunRecord
		if err := rows.Scan(
			&rec.ID, &rec.State, &rec.SnapshotID, &rec.WorkspacePath,
			&rec.PreRunStateHash, &rec.PostRollbackStateHash,
			&rec.BudgetUsed.Actions, &rec.BudgetUsed.ExternalEffects, &rec.BudgetUsed.CostUSD, &rec.BudgetUsed.DurationMS,
			&rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SaveOutboxItem inserts or updates an outbox entry, assigning a monotonic per-run sequence when Seq <= 0.
func (s *SQLiteStore) SaveOutboxItem(ctx context.Context, rec OutboxRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.RunID) == "" || strings.TrimSpace(rec.ContractName) == "" {
		return errors.New("outbox id, run_id, and contract are required")
	}
	if strings.TrimSpace(rec.IdempotencyKey) == "" {
		return errors.New("outbox idempotency_key is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	if rec.Seq <= 0 {
		var nextSeq int64
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM outbox WHERE run_id = ?`, rec.RunID).Scan(&nextSeq); err != nil {
			return fmt.Errorf("compute next outbox seq: %w", err)
		}
		rec.Seq = nextSeq
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO outbox (
	id, run_id, seq, action_digest, contract_name, contract_version, params_json,
	effect_class, status, idempotency_key, attempts, last_error, result_json, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	action_digest = excluded.action_digest,
	params_json = excluded.params_json,
	effect_class = excluded.effect_class,
	status = excluded.status,
	attempts = excluded.attempts,
	last_error = excluded.last_error,
	result_json = excluded.result_json,
	updated_at = excluded.updated_at`,
		rec.ID, rec.RunID, rec.Seq, rec.ActionDigest, rec.ContractName, rec.ContractVersion,
		rec.ParamsJSON, rec.EffectClass, rec.Status, rec.IdempotencyKey, rec.Attempts,
		rec.LastError, rec.ResultJSON, rec.CreatedAt, rec.UpdatedAt,
	)
	return err
}

// GetOutboxItem retrieves a single outbox entry by id.
func (s *SQLiteStore) GetOutboxItem(ctx context.Context, id string) (OutboxRecord, bool, error) {
	if strings.TrimSpace(id) == "" {
		return OutboxRecord{}, false, errors.New("outbox id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return OutboxRecord{}, false, errors.New("store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, run_id, seq, action_digest, contract_name, contract_version, params_json,
       effect_class, status, idempotency_key, attempts, last_error, result_json, created_at, updated_at
FROM outbox WHERE id = ?`, id)
	return scanOutboxRow(row)
}

// GetOutboxItemByKey retrieves a single outbox entry by (run_id, idempotency_key).
func (s *SQLiteStore) GetOutboxItemByKey(ctx context.Context, runID, idempotencyKey string) (OutboxRecord, bool, error) {
	if strings.TrimSpace(runID) == "" || strings.TrimSpace(idempotencyKey) == "" {
		return OutboxRecord{}, false, errors.New("run_id and idempotency_key are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return OutboxRecord{}, false, errors.New("store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, run_id, seq, action_digest, contract_name, contract_version, params_json,
       effect_class, status, idempotency_key, attempts, last_error, result_json, created_at, updated_at
FROM outbox WHERE run_id = ? AND idempotency_key = ?`, runID, idempotencyKey)
	return scanOutboxRow(row)
}

func scanOutboxRow(row *sql.Row) (OutboxRecord, bool, error) {
	var rec OutboxRecord
	err := row.Scan(
		&rec.ID, &rec.RunID, &rec.Seq, &rec.ActionDigest, &rec.ContractName, &rec.ContractVersion,
		&rec.ParamsJSON, &rec.EffectClass, &rec.Status, &rec.IdempotencyKey, &rec.Attempts,
		&rec.LastError, &rec.ResultJSON, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxRecord{}, false, nil
	}
	if err != nil {
		return OutboxRecord{}, false, err
	}
	return rec, true, nil
}

// ListOutboxItems lists all outbox entries for runID in monotonic FIFO order.
func (s *SQLiteStore) ListOutboxItems(ctx context.Context, runID string) ([]OutboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, run_id, seq, action_digest, contract_name, contract_version, params_json,
       effect_class, status, idempotency_key, attempts, last_error, result_json, created_at, updated_at
FROM outbox WHERE run_id = ? ORDER BY seq ASC, created_at ASC, id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanOutboxRows(rows)
}

// ListOutboxByStatus lists all outbox entries across runs matching status in FIFO order.
func (s *SQLiteStore) ListOutboxByStatus(ctx context.Context, status string) ([]OutboxRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, run_id, seq, action_digest, contract_name, contract_version, params_json,
       effect_class, status, idempotency_key, attempts, last_error, result_json, created_at, updated_at
FROM outbox WHERE status = ? ORDER BY seq ASC, created_at ASC, id ASC`, status)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanOutboxRows(rows)
}

func scanOutboxRows(rows *sql.Rows) ([]OutboxRecord, error) {
	var out []OutboxRecord
	for rows.Next() {
		var rec OutboxRecord
		if err := rows.Scan(
			&rec.ID, &rec.RunID, &rec.Seq, &rec.ActionDigest, &rec.ContractName, &rec.ContractVersion,
			&rec.ParamsJSON, &rec.EffectClass, &rec.Status, &rec.IdempotencyKey, &rec.Attempts,
			&rec.LastError, &rec.ResultJSON, &rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// MarkOutboxExecuting atomically transitions an entry from expectedStatus to executing and increments attempts.
func (s *SQLiteStore) MarkOutboxExecuting(ctx context.Context, id, expectedStatus, updatedAt string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, errors.New("store is closed")
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE outbox SET status = 'executing', attempts = attempts + 1, updated_at = ?
WHERE id = ? AND status = ?`, updatedAt, id, expectedStatus)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

// UpdateOutboxStatus updates an outbox row's status, last_error, result_json, and timestamp.
func (s *SQLiteStore) UpdateOutboxStatus(ctx context.Context, id, status, lastErr, resultJSON, updatedAt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE outbox SET status = ?, last_error = ?, result_json = ?, updated_at = ? WHERE id = ?`,
		status, lastErr, resultJSON, updatedAt, id)
	return err
}

// DropOutboxRun marks all staged or approved entries for runID as dropped.
func (s *SQLiteStore) DropOutboxRun(ctx context.Context, runID, updatedAt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE outbox SET status = 'dropped', updated_at = ?
WHERE run_id = ? AND status IN ('staged', 'approved')`, updatedAt, runID)
	return err
}

// SaveCompensation persists a compensation step, assigning a monotonic per-run sequence when Seq <= 0.
func (s *SQLiteStore) SaveCompensation(ctx context.Context, rec CompensationRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.RunID) == "" || strings.TrimSpace(rec.ActionName) == "" {
		return errors.New("compensation id, run_id, and action_name are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	if rec.Seq <= 0 {
		var nextSeq int64
		if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM compensations WHERE run_id = ?`, rec.RunID).Scan(&nextSeq); err != nil {
			return fmt.Errorf("compute next compensation seq: %w", err)
		}
		rec.Seq = nextSeq
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO compensations (
	id, run_id, seq, action_name, compensation_action, forward_params_json,
	inverse_params_json, status, last_error, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	status = excluded.status,
	last_error = excluded.last_error,
	inverse_params_json = excluded.inverse_params_json,
	updated_at = excluded.updated_at`,
		rec.ID, rec.RunID, rec.Seq, rec.ActionName, rec.CompensationAction,
		rec.ForwardParamsJSON, rec.InverseParamsJSON, rec.Status, rec.LastError,
		rec.CreatedAt, rec.UpdatedAt,
	)
	return err
}

// ListCompensations returns all compensation records for runID in registration order (seq ASC).
func (s *SQLiteStore) ListCompensations(ctx context.Context, runID string) ([]CompensationRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, run_id, seq, action_name, compensation_action, forward_params_json,
       inverse_params_json, status, last_error, created_at, updated_at
FROM compensations WHERE run_id = ? ORDER BY seq ASC, created_at ASC, id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CompensationRecord
	for rows.Next() {
		var rec CompensationRecord
		if err := rows.Scan(
			&rec.ID, &rec.RunID, &rec.Seq, &rec.ActionName, &rec.CompensationAction,
			&rec.ForwardParamsJSON, &rec.InverseParamsJSON, &rec.Status, &rec.LastError,
			&rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// UpdateCompensationStatus updates a compensation row's status and last_error.
func (s *SQLiteStore) UpdateCompensationStatus(ctx context.Context, id, status, lastErr, updatedAt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE compensations SET status = ?, last_error = ?, updated_at = ? WHERE id = ?`,
		status, lastErr, updatedAt, id)
	return err
}

// ClearCompensationsRun marks pending recorded compensations for runID as cleared on Commit.
func (s *SQLiteStore) ClearCompensationsRun(ctx context.Context, runID, updatedAt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE compensations SET status = 'cleared', updated_at = ?
WHERE run_id = ? AND status = 'recorded'`, updatedAt, runID)
	return err
}

// SavePullRequest records a Fake Forge pull request in SQLite.
func (s *SQLiteStore) SavePullRequest(ctx context.Context, rec PullRequestRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.RunID) == "" || strings.TrimSpace(rec.IdempotencyKey) == "" {
		return errors.New("pr id, run_id, and idempotency_key are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO forge_prs (id, run_id, idempotency_key, repo, title, body, head_branch, base_branch, url, state, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.RunID, rec.IdempotencyKey, rec.Repo, rec.Title, rec.Body,
		rec.HeadBranch, rec.BaseBranch, rec.URL, rec.State, rec.CreatedAt,
	)
	return err
}

// GetPullRequestByKey retrieves a Fake Forge pull request by idempotency_key.
func (s *SQLiteStore) GetPullRequestByKey(ctx context.Context, idempotencyKey string) (PullRequestRecord, bool, error) {
	if strings.TrimSpace(idempotencyKey) == "" {
		return PullRequestRecord{}, false, errors.New("idempotency_key is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return PullRequestRecord{}, false, errors.New("store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, run_id, idempotency_key, repo, title, body, head_branch, base_branch, url, state, created_at
FROM forge_prs WHERE idempotency_key = ?`, idempotencyKey)
	var rec PullRequestRecord
	err := row.Scan(
		&rec.ID, &rec.RunID, &rec.IdempotencyKey, &rec.Repo, &rec.Title, &rec.Body,
		&rec.HeadBranch, &rec.BaseBranch, &rec.URL, &rec.State, &rec.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return PullRequestRecord{}, false, nil
	}
	if err != nil {
		return PullRequestRecord{}, false, err
	}
	return rec, true, nil
}

// ListPullRequests lists all Fake Forge pull requests for runID (or all PRs when runID is empty).
func (s *SQLiteStore) ListPullRequests(ctx context.Context, runID string) ([]PullRequestRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(runID) == "" {
		rows, err = s.db.QueryContext(ctx, `
SELECT id, run_id, idempotency_key, repo, title, body, head_branch, base_branch, url, state, created_at
FROM forge_prs ORDER BY created_at ASC, id ASC`)
	} else {
		rows, err = s.db.QueryContext(ctx, `
SELECT id, run_id, idempotency_key, repo, title, body, head_branch, base_branch, url, state, created_at
FROM forge_prs WHERE run_id = ? ORDER BY created_at ASC, id ASC`, runID)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []PullRequestRecord
	for rows.Next() {
		var rec PullRequestRecord
		if err := rows.Scan(
			&rec.ID, &rec.RunID, &rec.IdempotencyKey, &rec.Repo, &rec.Title, &rec.Body,
			&rec.HeadBranch, &rec.BaseBranch, &rec.URL, &rec.State, &rec.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// SaveEgressRule records an explicit domain allowlist entry for runID (idempotent on run_id+pattern).
func (s *SQLiteStore) SaveEgressRule(ctx context.Context, rec EgressRuleRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.RunID) == "" || strings.TrimSpace(rec.Pattern) == "" {
		return errors.New("egress rule id, run_id, and pattern are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO egress_allowlist (id, run_id, pattern, granted_by, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(run_id, pattern) DO UPDATE SET
	granted_by = excluded.granted_by`,
		rec.ID, rec.RunID, rec.Pattern, rec.GrantedBy, rec.CreatedAt,
	)
	return err
}

// ListEgressRules returns all explicit allowlist entries persisted for runID.
func (s *SQLiteStore) ListEgressRules(ctx context.Context, runID string) ([]EgressRuleRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, run_id, pattern, granted_by, created_at
FROM egress_allowlist WHERE run_id = ? ORDER BY created_at ASC, id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []EgressRuleRecord
	for rows.Next() {
		var rec EgressRuleRecord
		if err := rows.Scan(&rec.ID, &rec.RunID, &rec.Pattern, &rec.GrantedBy, &rec.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
