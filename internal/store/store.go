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
	PrincipalID           string    `json:"-"`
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

// ApprovalRecord persists a human approval request and its digest binding.
type ApprovalRecord struct {
	ID                 string `json:"id"`
	RunID              string `json:"run_id"`
	Kind               string `json:"kind"`
	ActionDigest       string `json:"action_digest"`
	PreviewRef         string `json:"preview_ref"`
	Tool               string `json:"tool"`
	EffectClass        string `json:"effect_class"`
	Provenance         string `json:"provenance"`
	PrincipalID        string `json:"principal_id"`
	PrincipalKind      string `json:"principal_kind"`
	ParamsRedactedJSON string `json:"params_redacted_json"`
	PathsJSON          string `json:"paths_json"`
	SnapshotID         string `json:"snapshot_id"`
	PolicyVersion      string `json:"policy_version"`
	OutboxID           string `json:"outbox_id,omitempty"`
	Status             string `json:"status"`
	ApprovedBy         string `json:"approved_by,omitempty"`
	ApprovedRole       string `json:"approved_role,omitempty"`
	Reason             string `json:"reason,omitempty"`
	ExpiresAt          string `json:"expires_at"`
	CreatedAt          string `json:"created_at"`
	UpdatedAt          string `json:"updated_at"`
}

// GrantRecord persists a human-issued scoped capability and budget grant.
type GrantRecord struct {
	ID                  string `json:"id"`
	RunID               string `json:"run_id,omitempty"`
	ScopePathsJSON      string `json:"scope_paths_json"`
	PlanID              string `json:"plan_id"`
	BudgetJSON          string `json:"budget_json"`
	UsedActions         int64  `json:"used_actions"`
	UsedExternalEffects int64  `json:"used_external_effects"`
	Expiry              string `json:"expiry"`
	PrincipalJSON       string `json:"principal_json"`
	IssuedByJSON        string `json:"issued_by_json"`
	Active              bool   `json:"active"`
	RevokedBy           string `json:"revoked_by,omitempty"`
	RevokeReason        string `json:"revoke_reason,omitempty"`
	RevokedAt           string `json:"revoked_at,omitempty"`
	CreatedAt           string `json:"created_at"`
}

// AgentEventRecord persists a validated, secret-redacted multi-agent crew telemetry event.
type AgentEventRecord struct {
	Seq           int64  `json:"seq"`
	Kind          string `json:"kind"`
	RunID         string `json:"run_id"`
	TraceID       string `json:"trace_id"`
	FromAgentJSON string `json:"from_agent_json"`
	ToAgentJSON   string `json:"to_agent_json,omitempty"`
	PayloadJSON   string `json:"payload_json"`
	Timestamp     string `json:"timestamp"`
}

// Store abstracts append-only ledger, run, outbox, compensation, egress, approval, grant,
// agent-event, and fake-forge persistence so SQLite can be swapped for Postgres.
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
	SaveApproval(ctx context.Context, rec ApprovalRecord) error
	CompareAndUpdateApproval(ctx context.Context, id, expectedStatus string, updated ApprovalRecord) (bool, error)
	GetApproval(ctx context.Context, id string) (ApprovalRecord, bool, error)
	ListApprovals(ctx context.Context, status, runID string) ([]ApprovalRecord, error)
	SaveGrant(ctx context.Context, rec GrantRecord) error
	IncrementGrantUsage(ctx context.Context, id string, actionsDelta, externalDelta int64) (bool, error)
	GetGrant(ctx context.Context, id string) (GrantRecord, bool, error)
	ListGrants(ctx context.Context, runID string, activeOnly bool) ([]GrantRecord, error)
	SaveAgentEvent(ctx context.Context, rec AgentEventRecord) (AgentEventRecord, error)
	ListAgentEvents(ctx context.Context, runID string, afterSeq int64, kind string, limit int) ([]AgentEventRecord, error)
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
);
CREATE TABLE IF NOT EXISTS approvals (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL,
	kind TEXT NOT NULL DEFAULT 'action',
	action_digest TEXT NOT NULL,
	preview_ref TEXT NOT NULL DEFAULT '',
	tool TEXT NOT NULL,
	effect_class TEXT NOT NULL,
	provenance TEXT NOT NULL,
	principal_id TEXT NOT NULL,
	principal_kind TEXT NOT NULL,
	params_redacted_json TEXT NOT NULL DEFAULT '{}',
	paths_json TEXT NOT NULL DEFAULT '[]',
	snapshot_id TEXT NOT NULL,
	policy_version TEXT NOT NULL,
	outbox_id TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	approved_by TEXT NOT NULL DEFAULT '',
	approved_role TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_run_status ON approvals(run_id, status);
CREATE TABLE IF NOT EXISTS grants (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL DEFAULT '',
	scope_paths_json TEXT NOT NULL,
	plan_id TEXT NOT NULL,
	budget_json TEXT NOT NULL,
	used_actions INTEGER NOT NULL DEFAULT 0,
	used_external_effects INTEGER NOT NULL DEFAULT 0,
	expiry TEXT NOT NULL,
	principal_json TEXT NOT NULL,
	issued_by_json TEXT NOT NULL,
	active INTEGER NOT NULL DEFAULT 1,
	revoked_by TEXT NOT NULL DEFAULT '',
	revoke_reason TEXT NOT NULL DEFAULT '',
	revoked_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_grants_run_active ON grants(run_id, active);
CREATE TABLE IF NOT EXISTS agent_events (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL,
	run_id TEXT NOT NULL,
	trace_id TEXT NOT NULL,
	from_agent_json TEXT NOT NULL,
	to_agent_json TEXT NOT NULL DEFAULT '',
	payload_json TEXT NOT NULL DEFAULT '{}',
	ts_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_events_run_seq ON agent_events(run_id, seq);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}
	if err := ensureSchemaMigrations(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite schema: %w", err)
	}
	return &SQLiteStore{db: db}, nil
}

func ensureSchemaMigrations(db *sql.DB) error {
	migrations := []struct {
		tableQuery string
		col        string
		alterStmt  string
	}{
		{`PRAGMA table_info(runs)`, "principal_id", `ALTER TABLE runs ADD COLUMN principal_id TEXT NOT NULL DEFAULT ''`},
		{`PRAGMA table_info(approvals)`, "kind", `ALTER TABLE approvals ADD COLUMN kind TEXT NOT NULL DEFAULT 'action'`},
		{`PRAGMA table_info(approvals)`, "preview_ref", `ALTER TABLE approvals ADD COLUMN preview_ref TEXT NOT NULL DEFAULT ''`},
		{`PRAGMA table_info(approvals)`, "approved_role", `ALTER TABLE approvals ADD COLUMN approved_role TEXT NOT NULL DEFAULT ''`},
		{`PRAGMA table_info(approvals)`, "paths_json", `ALTER TABLE approvals ADD COLUMN paths_json TEXT NOT NULL DEFAULT '[]'`},
		{`PRAGMA table_info(grants)`, "used_actions", `ALTER TABLE grants ADD COLUMN used_actions INTEGER NOT NULL DEFAULT 0`},
		{`PRAGMA table_info(grants)`, "used_external_effects", `ALTER TABLE grants ADD COLUMN used_external_effects INTEGER NOT NULL DEFAULT 0`},
	}
	for _, m := range migrations {
		has, err := tableHasColumn(db, m.tableQuery, m.col)
		if err != nil {
			return err
		}
		if !has {
			if _, err := db.Exec(m.alterStmt); err != nil {
				return err
			}
		}
	}
	return nil
}

func tableHasColumn(db *sql.DB, pragmaQuery, colName string) (bool, error) {
	rows, err := db.Query(pragmaQuery)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			cid         int
			name, ctype string
			notnull     int
			dflt        sql.NullString
			pk          int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == colName {
			return true, nil
		}
	}
	return false, rows.Err()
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
	principal_id, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
	principal_id = CASE WHEN excluded.principal_id <> '' THEN excluded.principal_id ELSE runs.principal_id END,
	updated_at = excluded.updated_at`,
		rec.ID, rec.State, rec.SnapshotID, rec.WorkspacePath,
		rec.PreRunStateHash, rec.PostRollbackStateHash,
		rec.BudgetUsed.Actions, rec.BudgetUsed.ExternalEffects, rec.BudgetUsed.CostUSD, rec.BudgetUsed.DurationMS,
		rec.PrincipalID, rec.CreatedAt, rec.UpdatedAt,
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
       principal_id, created_at, updated_at
FROM runs WHERE id = ?`, id)
	var rec RunRecord
	err := row.Scan(
		&rec.ID, &rec.State, &rec.SnapshotID, &rec.WorkspacePath,
		&rec.PreRunStateHash, &rec.PostRollbackStateHash,
		&rec.BudgetUsed.Actions, &rec.BudgetUsed.ExternalEffects, &rec.BudgetUsed.CostUSD, &rec.BudgetUsed.DurationMS,
		&rec.PrincipalID, &rec.CreatedAt, &rec.UpdatedAt,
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
       principal_id, created_at, updated_at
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
			&rec.PrincipalID, &rec.CreatedAt, &rec.UpdatedAt,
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

// SaveApproval inserts or updates a persistent approval binding record in SQLite.
func (s *SQLiteStore) SaveApproval(ctx context.Context, rec ApprovalRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.RunID) == "" || strings.TrimSpace(rec.ActionDigest) == "" {
		return errors.New("approval id, run_id, and action_digest are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	if rec.ParamsRedactedJSON == "" {
		rec.ParamsRedactedJSON = "{}"
	}
	if rec.PathsJSON == "" {
		rec.PathsJSON = "[]"
	}
	if rec.Kind == "" {
		rec.Kind = "action"
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO approvals (
	id, run_id, kind, action_digest, preview_ref, tool, effect_class, provenance,
	principal_id, principal_kind, params_redacted_json, paths_json, snapshot_id, policy_version,
	outbox_id, status, approved_by, approved_role, reason, expires_at, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	status = excluded.status,
	approved_by = excluded.approved_by,
	approved_role = excluded.approved_role,
	reason = excluded.reason,
	updated_at = excluded.updated_at`,
		rec.ID, rec.RunID, rec.Kind, rec.ActionDigest, rec.PreviewRef, rec.Tool, rec.EffectClass, rec.Provenance,
		rec.PrincipalID, rec.PrincipalKind, rec.ParamsRedactedJSON, rec.PathsJSON, rec.SnapshotID, rec.PolicyVersion,
		rec.OutboxID, rec.Status, rec.ApprovedBy, rec.ApprovedRole, rec.Reason, rec.ExpiresAt, rec.CreatedAt, rec.UpdatedAt,
	)
	return err
}

// CompareAndUpdateApproval atomically transitions approval id when its persisted status matches expectedStatus.
func (s *SQLiteStore) CompareAndUpdateApproval(ctx context.Context, id, expectedStatus string, updated ApprovalRecord) (bool, error) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(expectedStatus) == "" {
		return false, errors.New("approval id and expectedStatus are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, errors.New("store is closed")
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE approvals
SET status = ?, approved_by = ?, approved_role = ?, reason = ?, updated_at = ?
WHERE id = ? AND status = ?`,
		updated.Status, updated.ApprovedBy, updated.ApprovedRole, updated.Reason, updated.UpdatedAt,
		id, expectedStatus,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// GetApproval returns a persisted approval record by id, or false if absent.
func (s *SQLiteStore) GetApproval(ctx context.Context, id string) (ApprovalRecord, bool, error) {
	if strings.TrimSpace(id) == "" {
		return ApprovalRecord{}, false, errors.New("approval id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ApprovalRecord{}, false, errors.New("store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, run_id, kind, action_digest, preview_ref, tool, effect_class, provenance,
       principal_id, principal_kind, params_redacted_json, paths_json, snapshot_id, policy_version,
       outbox_id, status, approved_by, approved_role, reason, expires_at, created_at, updated_at
FROM approvals WHERE id = ?`, id)
	rec, err := scanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ApprovalRecord{}, false, nil
	}
	if err != nil {
		return ApprovalRecord{}, false, err
	}
	return rec, true, nil
}

// ListApprovals returns approvals matching optional status and runID filters.
func (s *SQLiteStore) ListApprovals(ctx context.Context, status, runID string) ([]ApprovalRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	status = strings.TrimSpace(status)
	runID = strings.TrimSpace(runID)
	rows, err := s.db.QueryContext(ctx, `
SELECT id, run_id, kind, action_digest, preview_ref, tool, effect_class, provenance,
       principal_id, principal_kind, params_redacted_json, paths_json, snapshot_id, policy_version,
       outbox_id, status, approved_by, approved_role, reason, expires_at, created_at, updated_at
FROM approvals
WHERE (? = '' OR status = ?) AND (? = '' OR run_id = ?)
ORDER BY created_at ASC, id ASC`, status, status, runID, runID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ApprovalRecord
	for rows.Next() {
		rec, sErr := scanApproval(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanApproval(sc interface{ Scan(dest ...any) error }) (ApprovalRecord, error) {
	var rec ApprovalRecord
	err := sc.Scan(
		&rec.ID, &rec.RunID, &rec.Kind, &rec.ActionDigest, &rec.PreviewRef, &rec.Tool, &rec.EffectClass, &rec.Provenance,
		&rec.PrincipalID, &rec.PrincipalKind, &rec.ParamsRedactedJSON, &rec.PathsJSON, &rec.SnapshotID, &rec.PolicyVersion,
		&rec.OutboxID, &rec.Status, &rec.ApprovedBy, &rec.ApprovedRole, &rec.Reason, &rec.ExpiresAt, &rec.CreatedAt, &rec.UpdatedAt,
	)
	return rec, err
}

// SaveGrant inserts or updates a persistent scoped grant record in SQLite.
func (s *SQLiteStore) SaveGrant(ctx context.Context, rec GrantRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.PlanID) == "" {
		return errors.New("grant id and plan_id are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return errors.New("store is closed")
	}
	activeInt := 0
	if rec.Active {
		activeInt = 1
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO grants (
	id, run_id, scope_paths_json, plan_id, budget_json, used_actions, used_external_effects, expiry,
	principal_json, issued_by_json, active, revoked_by, revoke_reason, revoked_at, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET
	used_actions = excluded.used_actions,
	used_external_effects = excluded.used_external_effects,
	active = excluded.active,
	revoked_by = excluded.revoked_by,
	revoke_reason = excluded.revoke_reason,
	revoked_at = excluded.revoked_at`,
		rec.ID, rec.RunID, rec.ScopePathsJSON, rec.PlanID, rec.BudgetJSON, rec.UsedActions, rec.UsedExternalEffects, rec.Expiry,
		rec.PrincipalJSON, rec.IssuedByJSON, activeInt, rec.RevokedBy, rec.RevokeReason, rec.RevokedAt, rec.CreatedAt,
	)
	return err
}

// IncrementGrantUsage atomically increments action and external effect usage on an active grant.
func (s *SQLiteStore) IncrementGrantUsage(ctx context.Context, id string, actionsDelta, externalDelta int64) (bool, error) {
	if strings.TrimSpace(id) == "" {
		return false, errors.New("grant id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return false, errors.New("store is closed")
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE grants
SET used_actions = used_actions + ?, used_external_effects = used_external_effects + ?
WHERE id = ? AND active = 1`,
		actionsDelta, externalDelta, id,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// GetGrant returns a grant record by id, or false when absent.
func (s *SQLiteStore) GetGrant(ctx context.Context, id string) (GrantRecord, bool, error) {
	if strings.TrimSpace(id) == "" {
		return GrantRecord{}, false, errors.New("grant id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return GrantRecord{}, false, errors.New("store is closed")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT id, run_id, scope_paths_json, plan_id, budget_json, used_actions, used_external_effects, expiry,
       principal_json, issued_by_json, active, revoked_by, revoke_reason, revoked_at, created_at
FROM grants WHERE id = ?`, id)
	rec, err := scanGrant(row)
	if errors.Is(err, sql.ErrNoRows) {
		return GrantRecord{}, false, nil
	}
	if err != nil {
		return GrantRecord{}, false, err
	}
	return rec, true, nil
}

// ListGrants lists grants matching optional runID and activeOnly filters.
func (s *SQLiteStore) ListGrants(ctx context.Context, runID string, activeOnly bool) ([]GrantRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	runID = strings.TrimSpace(runID)
	activeInt := 0
	if activeOnly {
		activeInt = 1
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, run_id, scope_paths_json, plan_id, budget_json, used_actions, used_external_effects, expiry,
       principal_json, issued_by_json, active, revoked_by, revoke_reason, revoked_at, created_at
FROM grants
WHERE (? = '' OR run_id = ? OR run_id = '') AND (? = 0 OR active = 1)
ORDER BY created_at ASC, id ASC`, runID, runID, activeInt)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []GrantRecord
	for rows.Next() {
		rec, sErr := scanGrant(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanGrant(sc interface{ Scan(dest ...any) error }) (GrantRecord, error) {
	var (
		rec       GrantRecord
		activeInt int
	)
	err := sc.Scan(
		&rec.ID, &rec.RunID, &rec.ScopePathsJSON, &rec.PlanID, &rec.BudgetJSON, &rec.UsedActions, &rec.UsedExternalEffects, &rec.Expiry,
		&rec.PrincipalJSON, &rec.IssuedByJSON, &activeInt, &rec.RevokedBy, &rec.RevokeReason, &rec.RevokedAt, &rec.CreatedAt,
	)
	rec.Active = activeInt != 0
	return rec, err
}

// SaveAgentEvent persists a validated crew agent telemetry event and returns it with its assigned monotonic seq.
func (s *SQLiteStore) SaveAgentEvent(ctx context.Context, rec AgentEventRecord) (AgentEventRecord, error) {
	if strings.TrimSpace(rec.Kind) == "" || strings.TrimSpace(rec.RunID) == "" || strings.TrimSpace(rec.TraceID) == "" {
		return AgentEventRecord{}, errors.New("agent event kind, run_id, and trace_id are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return AgentEventRecord{}, errors.New("store is closed")
	}
	if rec.PayloadJSON == "" {
		rec.PayloadJSON = "{}"
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO agent_events (kind, run_id, trace_id, from_agent_json, to_agent_json, payload_json, ts_utc)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rec.Kind, rec.RunID, rec.TraceID, rec.FromAgentJSON, rec.ToAgentJSON, rec.PayloadJSON, rec.Timestamp,
	)
	if err != nil {
		return AgentEventRecord{}, err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return AgentEventRecord{}, err
	}
	rec.Seq = seq
	return rec, nil
}

// ListAgentEvents returns persisted agent events for runID strictly after afterSeq in ascending seq order.
func (s *SQLiteStore) ListAgentEvents(ctx context.Context, runID string, afterSeq int64, kind string, limit int) ([]AgentEventRecord, error) {
	if strings.TrimSpace(runID) == "" {
		return nil, errors.New("run_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, errors.New("store is closed")
	}
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	kind = strings.TrimSpace(kind)
	rows, err := s.db.QueryContext(ctx, `
SELECT seq, kind, run_id, trace_id, from_agent_json, to_agent_json, payload_json, ts_utc
FROM agent_events
WHERE run_id = ? AND seq > ? AND (? = '' OR kind = ?)
ORDER BY seq ASC
LIMIT ?`, runID, afterSeq, kind, kind, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AgentEventRecord
	for rows.Next() {
		var rec AgentEventRecord
		if err := rows.Scan(&rec.Seq, &rec.Kind, &rec.RunID, &rec.TraceID, &rec.FromAgentJSON, &rec.ToAgentJSON, &rec.PayloadJSON, &rec.Timestamp); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}
