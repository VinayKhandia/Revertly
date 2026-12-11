package ledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/your-org/revertly/internal/store"
)

// Redactor masks sensitive values before they are hashed or written to the ledger.
type Redactor interface {
	Redact(input string) string
}

// DefaultRedactor masks AWS keys, GitHub tokens, private key blocks, bearer tokens, and password= patterns.
type DefaultRedactor struct{}

var defaultSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}\b`),
	regexp.MustCompile(`\b(sk-[a-zA-Z0-9_\-]{8,})\b`),
	regexp.MustCompile(`\brvt_(?:appr|agent)_[A-Za-z0-9_\-]{16,}\b`),
	regexp.MustCompile(`(?i)\b(bearer\s+)[a-z0-9._\-]+`),
	regexp.MustCompile(`(?i)\b(token|password|secret|api_key)\s*[:=]\s*["']?[^\s"',}]+`),
}

// Redact replaces recognized secret patterns with [REDACTED].
func (DefaultRedactor) Redact(input string) string {
	out := input
	for _, re := range defaultSecretPatterns {
		out = re.ReplaceAllStringFunc(out, func(match string) string {
			if idx := strings.IndexAny(match, ":="); idx != -1 && !strings.Contains(match, "BEGIN") {
				return match[:idx+1] + "[REDACTED]"
			}
			return "[REDACTED]"
		})
	}
	return out
}

// Entry is a single hash-chained ledger record.
type Entry = store.EntryRecord

// Checkpoint is a signed ed25519 checkpoint over a ledger sequence.
type Checkpoint = store.CheckpointRecord

// Store manages the append-only hash-chained ledger and ed25519 checkpoints.
type Store struct {
	mu                 sync.Mutex
	backend            store.Store
	redactor           Redactor
	privKey            ed25519.PrivateKey
	pubKey             ed25519.PublicKey
	keyID              string
	checkpointInterval int64
}

// Option configures a ledger Store.
type Option func(*Store)

// WithRedactor overrides the default secret redactor.
func WithRedactor(r Redactor) Option {
	return func(s *Store) {
		if r != nil {
			s.redactor = r
		}
	}
}

// WithSigningKey sets the ed25519 private key used for checkpoints.
func WithSigningKey(priv ed25519.PrivateKey) Option {
	return func(s *Store) {
		if len(priv) == ed25519.PrivateKeySize {
			if pub, ok := priv.Public().(ed25519.PublicKey); ok {
				s.privKey = priv
				s.pubKey = pub
				h := sha256.Sum256(s.pubKey)
				s.keyID = "ed25519:" + hex.EncodeToString(h[:8])
			}
		}
	}
}

// WithCheckpointInterval sets automatic checkpointing every n entries (0 disables auto-checkpoints).
func WithCheckpointInterval(n int64) Option {
	return func(s *Store) {
		s.checkpointInterval = n
	}
}

// Open opens a SQLite-backed ledger at dbPath.
func Open(dbPath string, opts ...Option) (*Store, error) {
	sq, err := store.OpenSQLite(dbPath)
	if err != nil {
		return nil, err
	}
	return New(sq, opts...)
}

// New wraps any store.Store backend with hashing, redaction, and ed25519 checkpointing.
func New(backend store.Store, opts ...Option) (*Store, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral ed25519 key: %w", err)
	}
	h := sha256.Sum256(pub)
	s := &Store{
		backend:            backend,
		redactor:           DefaultRedactor{},
		privKey:            priv,
		pubKey:             pub,
		keyID:              "ed25519:" + hex.EncodeToString(h[:8]),
		checkpointInterval: 10,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// LoadOrCreateKeyPair loads an ed25519 private key from keyPath or generates one with 0600 permissions.
func LoadOrCreateKeyPair(keyPath string) (ed25519.PrivateKey, error) {
	clean := filepath.Clean(keyPath)
	if err := os.MkdirAll(filepath.Dir(clean), 0o700); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}
	if raw, err := os.ReadFile(clean); err == nil {
		decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if decErr == nil && len(decoded) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(decoded), nil
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(priv) + "\n"
	if err := os.WriteFile(clean, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("write ed25519 key: %w", err)
	}
	return priv, nil
}

// Close closes the underlying store backend.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backend == nil {
		return nil
	}
	return s.backend.Close()
}

// PublicKey returns the ed25519 public key used to verify checkpoints.
func (s *Store) PublicKey() ed25519.PublicKey {
	return s.pubKey
}

// Checkpoints returns all recorded checkpoints.
func (s *Store) Checkpoints(ctx context.Context) ([]Checkpoint, error) {
	return s.backend.GetCheckpoints(ctx)
}

// Append appends a general ledger entry (Phase 0 compatibility wrapper for AppendIntent).
func (s *Store) Append(ctx context.Context, toolName, decision, reason, rawPayload string) (Entry, error) {
	return s.AppendIntent(ctx, toolName, decision, reason, rawPayload)
}

// AppendIntent writes a pre-execution intent row to the hash-chained ledger.
func (s *Store) AppendIntent(ctx context.Context, toolName, decision, reason, rawPayload string) (Entry, error) {
	return s.appendKind(ctx, "intent", 0, toolName, decision, reason, rawPayload)
}

// AppendResult writes a post-execution result row linked to intentSeq.
func (s *Store) AppendResult(ctx context.Context, intentSeq int64, outcome, rawPayload string) (Entry, error) {
	return s.appendKind(ctx, "result", intentSeq, "result", outcome, outcome, rawPayload)
}

// AppendEvent appends a typed lifecycle, recovery, approval, or alert entry into the hash chain.
func (s *Store) AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (Entry, error) {
	if strings.TrimSpace(kind) == "" {
		return Entry{}, errors.New("ledger entry kind is required")
	}
	return s.appendKind(ctx, kind, 0, toolName, decision, reason, rawPayload)
}

// AppendRecovery writes a crash-recovery entry linked to intentSeq into the hash-chained ledger.
func (s *Store) AppendRecovery(ctx context.Context, intentSeq int64, toolName, decision, reason, rawPayload string) (Entry, error) {
	return s.appendKind(ctx, "recovery", intentSeq, toolName, decision, reason, rawPayload)
}

func (s *Store) appendKind(ctx context.Context, kind string, intentSeq int64, toolName, decision, reason, rawPayload string) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	prevHash := "genesis"
	if last, ok, err := s.backend.LastEntry(ctx); err != nil {
		return Entry{}, err
	} else if ok && last.EntryHash != "" {
		prevHash = last.EntryHash
	}

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	redactedPayload := s.redactor.Redact(rawPayload)
	redactedReason := s.redactor.Redact(reason)
	entryHash := computeEntryHash(ts, kind, intentSeq, toolName, decision, redactedReason, redactedPayload, prevHash)

	rec, err := s.backend.AppendEntry(ctx, Entry{
		Timestamp:       ts,
		Kind:            kind,
		IntentSeq:       intentSeq,
		ToolName:        toolName,
		Decision:        decision,
		Reason:          redactedReason,
		PayloadRedacted: redactedPayload,
		PrevHash:        prevHash,
		EntryHash:       entryHash,
	})
	if err != nil {
		return Entry{}, err
	}

	if s.checkpointInterval > 0 && rec.Seq%s.checkpointInterval == 0 {
		if cpErr := s.writeCheckpointLocked(ctx, rec); cpErr != nil {
			return Entry{}, cpErr
		}
	}
	return rec, nil
}

// Checkpoint signs and persists an ed25519 checkpoint for the latest ledger entry.
func (s *Store) Checkpoint(ctx context.Context) (Checkpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	last, ok, err := s.backend.LastEntry(ctx)
	if err != nil {
		return Checkpoint{}, err
	}
	if !ok {
		return Checkpoint{}, errors.New("cannot checkpoint empty ledger")
	}
	if err := s.writeCheckpointLocked(ctx, last); err != nil {
		return Checkpoint{}, err
	}
	cps, err := s.backend.GetCheckpoints(ctx)
	if err != nil || len(cps) == 0 {
		return Checkpoint{}, err
	}
	return cps[len(cps)-1], nil
}

func (s *Store) writeCheckpointLocked(ctx context.Context, e Entry) error {
	msg := checkpointMessage(e.Seq, e.EntryHash)
	sig := ed25519.Sign(s.privKey, msg)
	return s.backend.AppendCheckpoint(ctx, Checkpoint{
		Seq:       e.Seq,
		EntryHash: e.EntryHash,
		Signature: base64.StdEncoding.EncodeToString(sig),
		KeyID:     s.keyID,
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// List returns all ledger entries in ascending sequence order.
func (s *Store) List(ctx context.Context) ([]Entry, error) {
	return s.backend.GetEntries(ctx, 1, 0)
}

// Unfinished returns intent entries that do not have a corresponding result or recovery entry.
func (s *Store) Unfinished(ctx context.Context) ([]Entry, error) {
	entries, err := s.backend.GetEntries(ctx, 1, 0)
	if err != nil {
		return nil, err
	}
	finished := make(map[int64]bool)
	for _, e := range entries {
		if (e.Kind == "result" || e.Kind == "recovery") && e.IntentSeq > 0 {
			finished[e.IntentSeq] = true
		}
	}
	var out []Entry
	for _, e := range entries {
		if e.Kind == "intent" && !finished[e.Seq] {
			out = append(out, e)
		}
	}
	return out, nil
}

// Verify walks the hash chain and all ed25519 checkpoint signatures, returning the first broken seq + reason.
func (s *Store) Verify(ctx context.Context) (int64, error) {
	entries, err := s.backend.GetEntries(ctx, 1, 0)
	if err != nil {
		return 0, fmt.Errorf("read entries: %w", err)
	}
	cps, err := s.backend.GetCheckpoints(ctx)
	if err != nil {
		return 0, fmt.Errorf("read checkpoints: %w", err)
	}

	expectedPrev := "genesis"
	var expectedSeq int64 = 1
	bySeq := make(map[int64]Entry, len(entries))

	for _, e := range entries {
		if e.Seq != expectedSeq {
			return expectedSeq, fmt.Errorf("missing or reordered seq: expected %d, got %d", expectedSeq, e.Seq)
		}
		if e.PrevHash != expectedPrev {
			return e.Seq, fmt.Errorf("broken prev_hash at seq %d", e.Seq)
		}
		recomputed := computeEntryHash(e.Timestamp, e.Kind, e.IntentSeq, e.ToolName, e.Decision, e.Reason, e.PayloadRedacted, e.PrevHash)
		if e.EntryHash != recomputed {
			return e.Seq, fmt.Errorf("entry_hash mismatch at seq %d", e.Seq)
		}
		expectedPrev = e.EntryHash
		expectedSeq++
		bySeq[e.Seq] = e
	}

	for _, cp := range cps {
		e, ok := bySeq[cp.Seq]
		if !ok {
			return cp.Seq, fmt.Errorf("tail truncation: checkpoint seq %d missing from ledger", cp.Seq)
		}
		if e.EntryHash != cp.EntryHash {
			return cp.Seq, fmt.Errorf("checkpoint hash mismatch at seq %d", cp.Seq)
		}
		sig, decErr := base64.StdEncoding.DecodeString(cp.Signature)
		if decErr != nil || !ed25519.Verify(s.pubKey, checkpointMessage(cp.Seq, cp.EntryHash), sig) {
			return cp.Seq, fmt.Errorf("invalid checkpoint signature at seq %d", cp.Seq)
		}
	}

	return 0, nil
}

func computeEntryHash(ts, kind string, intentSeq int64, toolName, decision, reason, payloadRedacted, prevHash string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s",
		ts, kind, intentSeq, toolName, decision, reason, payloadRedacted, prevHash)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func checkpointMessage(seq int64, entryHash string) []byte {
	return []byte(fmt.Sprintf("revertly-checkpoint\x00%d\x00%s", seq, entryHash))
}
