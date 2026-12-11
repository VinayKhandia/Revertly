package approval_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/store"
)

func setupApprovalTestDeps(t *testing.T) (*store.SQLiteStore, *ledger.Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "approval.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	lg, err := ledger.New(st, ledger.WithSigningKey(priv))
	if err != nil {
		t.Fatalf("ledger.New: %v", err)
	}
	return st, lg, ctx
}

func TestApprovalLifecycleDigestSingleUseExpiryAndSeparation(t *testing.T) {
	t.Parallel()

	st, lg, ctx := setupApprovalTestDeps(t)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc, err := approval.NewService(st, lg,
		approval.WithNow(func() time.Time { return now }),
		approval.WithTTL(10*time.Minute),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	act := action.Action{
		Tool:                  "open_pr",
		Params:                map[string]any{"title": "Fix race", "token": "ghp_secret123456789012"},
		Principal:             action.Principal{ID: "agent-dev-1", Kind: "agent", Role: "developer"},
		RunID:                 "run-apr-1",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"git:write"},
		Timestamp:             now.Format(time.RFC3339),
	}
	digest, err := action.Digest(act, "snap-1", "sha256:policyv1")
	if err != nil {
		t.Fatalf("action.Digest: %v", err)
	}

	if err := st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID:             "ob-apr-1",
		RunID:          "run-apr-1",
		Seq:            1,
		ActionDigest:   digest,
		ContractName:   "open_pr",
		ParamsJSON:     `{"title":"Fix race"}`,
		EffectClass:    "deferrable",
		Status:         "staged",
		IdempotencyKey: "pr-run-apr-1",
		CreatedAt:      now.Format(time.RFC3339),
		UpdatedAt:      now.Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("SaveOutboxItem: %v", err)
	}

	created, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
		RunID:         "run-apr-1",
		Action:        act,
		EffectClass:   contracts.EffectDeferrable,
		ActionDigest:  digest,
		SnapshotID:    "snap-1",
		PolicyVersion: "sha256:policyv1",
		OutboxID:      "ob-apr-1",
	})
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}
	if created.Status != approval.StatusPending {
		t.Fatalf("expected status pending, got %s", created.Status)
	}
	if tok, ok := created.ParamsRedacted["token"].(string); !ok || strings.Contains(tok, "ghp_") {
		t.Fatalf("expected secret token redacted in stored approval, got %+v", created.ParamsRedacted)
	}

	// Separation of duties: same principal or agent identity cannot self-approve.
	if _, err := svc.Approve(ctx, created.ID, "agent-dev-1", "self"); !errors.Is(err, approval.ErrSelfApproval) {
		t.Fatalf("expected ErrSelfApproval for same principal, got %v", err)
	}
	if _, err := svc.Approve(ctx, created.ID, "agent:reviewer", "agent self"); !errors.Is(err, approval.ErrSelfApproval) {
		t.Fatalf("expected ErrSelfApproval for agent prefix, got %v", err)
	}

	// Human approval succeeds and moves linked outbox item to approved.
	approved, err := svc.Approve(ctx, created.ID, "human-operator", "looks clean")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if approved.Status != approval.StatusApproved || approved.ApprovedBy != "human-operator" {
		t.Fatalf("unexpected approved record: %+v", approved)
	}
	obItem, ok, err := st.GetOutboxItem(ctx, "ob-apr-1")
	if err != nil || !ok || obItem.Status != "approved" {
		t.Fatalf("expected outbox item status=approved, got %+v ok=%v err=%v", obItem, ok, err)
	}

	// Digest mismatch fails closed without consuming the approval.
	if _, err := svc.ConsumeForCommit(ctx, "run-apr-1", created.ID, "sha256:deadbeef"); !errors.Is(err, approval.ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}

	// Wrong run fails closed.
	if _, err := svc.ConsumeForCommit(ctx, "other-run", created.ID, digest); !errors.Is(err, approval.ErrRunMismatch) {
		t.Fatalf("expected ErrRunMismatch, got %v", err)
	}

	// Valid consume succeeds once, then single-use blocks replay.
	consumed, err := svc.ConsumeForCommit(ctx, "run-apr-1", created.ID, digest)
	if err != nil || consumed.Status != approval.StatusConsumed {
		t.Fatalf("ConsumeForCommit: got=%+v err=%v", consumed, err)
	}
	if _, err := svc.ConsumeForCommit(ctx, "run-apr-1", created.ID, digest); !errors.Is(err, approval.ErrAlreadyResolved) {
		t.Fatalf("expected ErrAlreadyResolved on second consume, got %v", err)
	}

	// Expiry check on second approval.
	created2, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
		RunID:         "run-apr-1",
		Action:        act,
		EffectClass:   contracts.EffectIrreversible,
		ActionDigest:  digest,
		SnapshotID:    "snap-1",
		PolicyVersion: "sha256:policyv1",
	})
	if err != nil {
		t.Fatalf("CreatePending 2: %v", err)
	}
	now = now.Add(15 * time.Minute)
	if _, err := svc.Approve(ctx, created2.ID, "human-operator", "late"); !errors.Is(err, approval.ErrExpired) {
		t.Fatalf("expected ErrExpired after TTL, got %v", err)
	}
}

func TestRejectDropsLinkedOutboxAndGrantLifecycle(t *testing.T) {
	t.Parallel()

	st, lg, ctx := setupApprovalTestDeps(t)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	svc, err := approval.NewService(st, lg, approval.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	act := action.Action{
		Tool:                  "send_message",
		Params:                map[string]any{"channel": "#ops", "body": "deploy"},
		Principal:             action.Principal{ID: "agent-rel", Kind: "agent"},
		RunID:                 "run-apr-2",
		Provenance:            action.ProvenanceUserInstruction,
		CapabilitiesRequested: []string{"comms:send"},
		Timestamp:             now.Format(time.RFC3339),
	}
	digest, _ := action.Digest(act, "snap-2", "sha256:pv1")
	_ = st.SaveOutboxItem(ctx, store.OutboxRecord{
		ID: "ob-rej-1", RunID: "run-apr-2", Seq: 1, ActionDigest: digest,
		ContractName: "send_message", EffectClass: "deferrable", Status: "staged",
		IdempotencyKey: "msg-1", CreatedAt: now.Format(time.RFC3339), UpdatedAt: now.Format(time.RFC3339),
	})

	pending, err := svc.CreatePending(ctx, approval.CreatePendingRequest{
		RunID:         "run-apr-2",
		Action:        act,
		EffectClass:   contracts.EffectDeferrable,
		ActionDigest:  digest,
		SnapshotID:    "snap-2",
		PolicyVersion: "sha256:pv1",
		OutboxID:      "ob-rej-1",
	})
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}
	rej, err := svc.Reject(ctx, pending.ID, "alice", "not authorized")
	if err != nil || rej.Status != approval.StatusRejected {
		t.Fatalf("Reject: got=%+v err=%v", rej, err)
	}
	obItem, _, _ := st.GetOutboxItem(ctx, "ob-rej-1")
	if obItem.Status != "dropped" {
		t.Fatalf("expected outbox status=dropped on reject, got %s", obItem.Status)
	}

	// Grant issuance rejects invalid schema (e.g., issued_by kind=agent) and supports revoke.
	badGrant := []byte(`{"scope_paths":[".env"],"plan_id":"p1","budget":{"max_actions":5,"max_external_effects":0},"expiry":"2099-01-01T00:00:00Z","principal":{"id":"agent-rel","kind":"agent"},"issued_by":{"id":"agent-rel","kind":"agent"}}`)
	if _, err := svc.IssueGrant(ctx, badGrant, "run-apr-2"); err == nil {
		t.Fatal("expected schema validation failure when issued_by.kind=agent")
	}

	validGrant := []byte(`{"scope_paths":["/repo/.env.dev"],"plan_id":"p1","budget":{"max_actions":5,"max_external_effects":0},"expiry":"2099-01-01T00:00:00Z","principal":{"id":"agent-rel","kind":"agent"},"issued_by":{"id":"alice","kind":"human"}}`)
	gr, err := svc.IssueGrant(ctx, validGrant, "run-apr-2")
	if err != nil || !gr.Active {
		t.Fatalf("IssueGrant: got=%+v err=%v", gr, err)
	}
	granted, err := svc.GrantedSecretPaths(ctx, "run-apr-2", "agent-rel")
	if err != nil || len(granted) != 1 || granted[0] != "/repo/.env.dev" {
		t.Fatalf("GrantedSecretPaths: got=%+v err=%v", granted, err)
	}

	revoked, err := svc.RevokeGrant(ctx, gr.ID, "alice", "done")
	if err != nil || revoked.Active {
		t.Fatalf("RevokeGrant: got=%+v err=%v", revoked, err)
	}
	grantedAfter, err := svc.GrantedSecretPaths(ctx, "run-apr-2", "agent-rel")
	if err != nil || len(grantedAfter) != 0 {
		t.Fatalf("expected 0 granted paths after revoke, got %+v err=%v", grantedAfter, err)
	}
}
