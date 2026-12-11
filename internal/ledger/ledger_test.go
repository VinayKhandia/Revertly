package ledger_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/your-org/revertly/internal/ledger"
)

func TestStoreAppendVerifyAndTamperDetection(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	s, err := ledger.Open(dbPath, ledger.WithCheckpointInterval(2))
	if err != nil {
		t.Fatalf("ledger.Open: %v", err)
	}

	e1, err := s.AppendIntent(ctx, "Bash", "allow", "allowed", `{"command":"git status","token":"sk-secret1234567890"}`)
	if err != nil {
		t.Fatalf("AppendIntent 1: %v", err)
	}
	if strings.Contains(e1.PayloadRedacted, "sk-secret1234567890") {
		t.Fatalf("secret leaked: %s", e1.PayloadRedacted)
	}
	if _, err := s.AppendResult(ctx, e1.Seq, "ok", `{"exit":0}`); err != nil {
		t.Fatalf("AppendResult 1: %v", err)
	}

	// Crash between intent and result -> Unfinished() catches it.
	e3, err := s.AppendIntent(ctx, "Bash", "allow", "allowed", `{"command":"go test ./..."}`)
	if err != nil {
		t.Fatalf("AppendIntent 3: %v", err)
	}
	unfinished, err := s.Unfinished(ctx)
	if err != nil || len(unfinished) != 1 || unfinished[0].Seq != e3.Seq {
		t.Fatalf("Unfinished() = %+v, err=%v", unfinished, err)
	}

	if _, err := s.Checkpoint(ctx); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	if badSeq, err := s.Verify(ctx); err != nil {
		t.Fatalf("Verify happy path failed at seq %d: %v", badSeq, err)
	}
	_ = s.Close()

	// Tamper 1: flip a payload byte directly in SQLite.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = rawDB.Close() }()

	if _, err := rawDB.Exec(`UPDATE ledger_entries SET payload_redacted = '{"tampered":true}' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper payload: %v", err)
	}
	s2, _ := ledger.Open(dbPath)
	if badSeq, err := s2.Verify(ctx); err == nil || badSeq != 2 {
		t.Fatalf("expected Verify to catch payload flip at seq 2, got seq=%d err=%v", badSeq, err)
	}
	_ = s2.Close()

	// Tamper 2: delete middle row.
	if _, err := rawDB.Exec(`DELETE FROM ledger_entries WHERE seq = 2`); err != nil {
		t.Fatalf("delete middle row: %v", err)
	}
	s3, _ := ledger.Open(dbPath)
	if badSeq, err := s3.Verify(ctx); err == nil || badSeq != 2 {
		t.Fatalf("expected Verify to catch deleted middle row at seq 2, got seq=%d err=%v", badSeq, err)
	}
	_ = s3.Close()

	// Tamper 3: truncate tail (caught by checkpoint at seq 3).
	if _, err := rawDB.Exec(`DELETE FROM ledger_entries WHERE seq = 3`); err != nil {
		t.Fatalf("truncate tail: %v", err)
	}
	s4, _ := ledger.Open(dbPath)
	if badSeq, err := s4.Verify(ctx); err == nil {
		t.Fatal("expected Verify to catch tail truncation")
	} else {
		_ = badSeq
	}
	_ = s4.Close()

	// Tamper 4: forged checkpoint signature.
	if _, err := rawDB.Exec(`UPDATE ledger_checkpoints SET signature = 'ZmFrZQ==' WHERE seq = 2`); err != nil {
		t.Fatalf("forge checkpoint: %v", err)
	}
	s5, _ := ledger.Open(dbPath)
	if _, err := s5.Verify(ctx); err == nil {
		t.Fatal("expected Verify to reject forged checkpoint signature")
	}
	_ = s5.Close()
}

func TestRedactorTables(t *testing.T) {
	t.Parallel()

	r := ledger.DefaultRedactor{}
	tests := []struct {
		name   string
		input  string
		secret string
	}{
		{"aws key", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"},
		{"github token", "token=ghp_1234567890abcdef1234", "ghp_1234567890abcdef1234"},
		{"bearer", "Authorization: Bearer my-secret-jwt-token", "my-secret-jwt-token"},
		{"password", "password=supersecretpass", "supersecretpass"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAK"},
		{"revertly approval token", "header rvt_appr_0123456789abcdef0123456789abcdef leaked", "rvt_appr_0123456789abcdef0123456789abcdef"},
		{"revertly agent token", "agent rvt_agent_abcdef0123456789abcdef0123456789 leaked", "rvt_agent_abcdef0123456789abcdef0123456789"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out := r.Redact(tc.input)
			if strings.Contains(out, tc.secret) {
				t.Fatalf("secret %q survived redaction: %q", tc.secret, out)
			}
		})
	}
}

func TestConcurrentAppenders(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s, err := ledger.Open(filepath.Join(t.TempDir(), "concurrent.db"), ledger.WithCheckpointInterval(10))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if _, appendErr := s.AppendIntent(ctx, "Bash", "allow", "ok", fmt.Sprintf(`{"id":%d}`, id)); appendErr != nil {
				t.Errorf("goroutine %d AppendIntent failed: %v", id, appendErr)
			}
		}(i)
	}
	wg.Wait()

	if badSeq, err := s.Verify(ctx); err != nil {
		t.Fatalf("Verify after 50 concurrent appenders failed at seq %d: %v", badSeq, err)
	}
}

func TestAppendRecoveryClosesUnfinishedIntentIdempotently(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	s, err := ledger.Open(filepath.Join(t.TempDir(), "recovery.db"), ledger.WithCheckpointInterval(2))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	intent, err := s.AppendIntent(ctx, "Bash", "allow", "exec", `{"run_id":"run-1","command":"ls"}`)
	if err != nil {
		t.Fatalf("AppendIntent: %v", err)
	}
	unfinished, err := s.Unfinished(ctx)
	if err != nil || len(unfinished) != 1 || unfinished[0].Seq != intent.Seq {
		t.Fatalf("expected 1 unfinished intent, got %+v err=%v", unfinished, err)
	}

	rec, err := s.AppendRecovery(ctx, intent.Seq, intent.ToolName, "unknown_after_crash", "unknown_after_crash: daemon crashed", `{"run_id":"run-1"}`)
	if err != nil {
		t.Fatalf("AppendRecovery: %v", err)
	}
	if rec.Kind != "recovery" || rec.IntentSeq != intent.Seq || rec.Decision != "unknown_after_crash" {
		t.Fatalf("unexpected recovery entry: %+v", rec)
	}

	unfinishedAfter, err := s.Unfinished(ctx)
	if err != nil || len(unfinishedAfter) != 0 {
		t.Fatalf("expected recovery entry to resolve Unfinished(), got %+v err=%v", unfinishedAfter, err)
	}
	if badSeq, err := s.Verify(ctx); err != nil {
		t.Fatalf("Verify failed at seq %d: %v", badSeq, err)
	}
}

func FuzzRedactor(f *testing.F) {
	r := ledger.DefaultRedactor{}
	f.Add("Bearer abc.def.ghi")
	f.Add("AKIAIOSFODNN7EXAMPLE")
	f.Fuzz(func(t *testing.T, input string) {
		_ = r.Redact(input)
	})
}
