package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// Store abstracts append-only ledger persistence so SQLite can be swapped for Postgres.
type Store interface {
	AppendEntry(ctx context.Context, rec EntryRecord) (EntryRecord, error)
	GetEntries(ctx context.Context, fromSeq, toSeq int64) ([]EntryRecord, error)
	LastEntry(ctx context.Context) (EntryRecord, bool, error)
	AppendCheckpoint(ctx context.Context, cp CheckpointRecord) error
	GetCheckpoints(ctx context.Context) ([]CheckpointRecord, error)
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
