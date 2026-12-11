// Package approval implements digest-bound single-use approvals with separation of duties
// and schema-validated scoped capability/budget grants.
package approval

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/your-org/revertly/internal/action"
	"github.com/your-org/revertly/internal/contracts"
	"github.com/your-org/revertly/internal/ledger"
	"github.com/your-org/revertly/internal/schemas"
	"github.com/your-org/revertly/internal/store"
)

// Status represents the lifecycle state of an approval binding.
type Status string

const (
	// StatusPending indicates the approval request awaits human decision on the Approval Plane.
	StatusPending Status = "pending"
	// StatusApproved indicates a separate human reviewer authorized execution bound to ActionDigest.
	StatusApproved Status = "approved"
	// StatusRejected indicates a reviewer explicitly denied the pending request.
	StatusRejected Status = "rejected"
	// StatusExpired indicates the approval TTL elapsed before approval/use.
	StatusExpired Status = "expired"
	// StatusConsumed indicates the single-use approval was consumed by run commit/execution.
	StatusConsumed Status = "consumed"
)

const defaultApprovalTTL = 15 * time.Minute

var (
	// ErrNotFound is returned when an approval or grant identifier does not exist.
	ErrNotFound = errors.New("approval or grant not found")
	// ErrSelfApproval is returned when an agent or the requesting principal attempts to approve its own action.
	ErrSelfApproval = errors.New("separation of duties violation: self-approval is forbidden")
	// ErrExpired is returned when an approval or grant has passed its expiration timestamp.
	ErrExpired = errors.New("approval or grant expired")
	// ErrAlreadyResolved is returned when mutating or consuming an already resolved approval or grant.
	ErrAlreadyResolved = errors.New("approval or grant already resolved")
	// ErrDigestMismatch is returned when commit approval digest does not match the approved action digest.
	ErrDigestMismatch = errors.New("approval digest mismatch")
	// ErrRunMismatch is returned when an approval binding is used against a different run_id.
	ErrRunMismatch = errors.New("approval belongs to a different run")
	// ErrInvalidInput is returned for schema or validation errors on approval/grant operations.
	ErrInvalidInput = errors.New("invalid approval or grant request")
)

// Ledger records tamper-evident approval and grant audit events.
type Ledger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
}

// Record represents a digest-bound, expiring, single-use approval record.
type Record struct {
	ID             string         `json:"id"`
	RunID          string         `json:"run_id"`
	ActionDigest   string         `json:"action_digest"`
	Tool           string         `json:"tool"`
	EffectClass    string         `json:"effect_class"`
	Provenance     string         `json:"provenance"`
	PrincipalID    string         `json:"principal_id"`
	PrincipalKind  string         `json:"principal_kind"`
	ParamsRedacted map[string]any `json:"params_redacted,omitempty"`
	SnapshotID     string         `json:"snapshot_id"`
	PolicyVersion  string         `json:"policy_version"`
	OutboxID       string         `json:"outbox_id,omitempty"`
	Status         Status         `json:"status"`
	ApprovedBy     string         `json:"approved_by,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	ExpiresAt      string         `json:"expires_at"`
	CreatedAt      string         `json:"created_at"`
	UpdatedAt      string         `json:"updated_at"`
}

// GrantBudget mirrors the validated budget fields of schemas/grant.schema.json.
type GrantBudget struct {
	MaxActions         int64   `json:"max_actions"`
	MaxExternalEffects int64   `json:"max_external_effects"`
	MaxCostUSD         float64 `json:"max_cost_usd,omitempty"`
	MaxDurationSeconds int64   `json:"max_duration_seconds,omitempty"`
}

// GrantIssuer identifies the human or org_admin issuing a grant.
type GrantIssuer struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

// Grant represents a schema-validated scoped capability and budget grant.
type Grant struct {
	ID           string           `json:"id"`
	RunID        string           `json:"run_id,omitempty"`
	ScopePaths   []string         `json:"scope_paths"`
	PlanID       string           `json:"plan_id"`
	Budget       GrantBudget      `json:"budget"`
	Expiry       string           `json:"expiry"`
	Principal    action.Principal `json:"principal"`
	IssuedBy     GrantIssuer      `json:"issued_by"`
	Active       bool             `json:"active"`
	RevokedBy    string           `json:"revoked_by,omitempty"`
	RevokeReason string           `json:"revoke_reason,omitempty"`
	RevokedAt    string           `json:"revoked_at,omitempty"`
	CreatedAt    string           `json:"created_at"`
}

// CreatePendingRequest captures parameters to create a pending approval request.
type CreatePendingRequest struct {
	RunID         string
	Action        action.Action
	EffectClass   contracts.EffectClass
	ActionDigest  string
	SnapshotID    string
	PolicyVersion string
	OutboxID      string
	Reason        string
}

// Option customizes Service configuration.
type Option func(*Service)

// WithNow overrides the clock function for deterministic expiry testing.
func WithNow(nowFn func() time.Time) Option {
	return func(s *Service) {
		if nowFn != nil {
			s.now = nowFn
		}
	}
}

// WithTTL overrides the default pending approval lifetime.
func WithTTL(ttl time.Duration) Option {
	return func(s *Service) {
		if ttl > 0 {
			s.ttl = ttl
		}
	}
}

// WithRedactor overrides the secret redactor applied to stored approval parameters.
func WithRedactor(r ledger.Redactor) Option {
	return func(s *Service) {
		if r != nil {
			s.redactor = r
		}
	}
}

// Service manages approvals and scoped grants with separation of duties and secret redaction.
type Service struct {
	mu       sync.Mutex
	store    store.Store
	ledger   Ledger
	redactor ledger.Redactor
	now      func() time.Time
	ttl      time.Duration
}

// NewService creates an approval/grant Service backed by store.Store and Ledger.
func NewService(st store.Store, lg Ledger, opts ...Option) (*Service, error) {
	if st == nil {
		return nil, errors.New("store is required")
	}
	if lg == nil {
		return nil, errors.New("ledger is required")
	}
	svc := &Service{
		store:    st,
		ledger:   lg,
		redactor: ledger.DefaultRedactor{},
		now:      func() time.Time { return time.Now().UTC() },
		ttl:      defaultApprovalTTL,
	}
	for _, opt := range opts {
		opt(svc)
	}
	return svc, nil
}

// CreatePending creates and persists a digest-bound pending approval request.
func (s *Service) CreatePending(ctx context.Context, req CreatePendingRequest) (Record, error) {
	if strings.TrimSpace(req.RunID) == "" || strings.TrimSpace(req.ActionDigest) == "" || strings.TrimSpace(req.Action.Tool) == "" {
		return Record{}, fmt.Errorf("%w: run_id, tool, and action_digest are required", ErrInvalidInput)
	}
	nowTime := s.now().UTC()
	ts := nowTime.Format(time.RFC3339Nano)
	exp := nowTime.Add(s.ttl).Format(time.RFC3339Nano)

	redactedJSON := s.redactMapJSON(req.Action.Params)
	var redactedMap map[string]any
	_ = json.Unmarshal([]byte(redactedJSON), &redactedMap)

	rec := store.ApprovalRecord{
		ID:                 randomID("apr"),
		RunID:              req.RunID,
		ActionDigest:       req.ActionDigest,
		Tool:               req.Action.Tool,
		EffectClass:        string(req.EffectClass),
		Provenance:         string(req.Action.Provenance),
		PrincipalID:        req.Action.Principal.ID,
		PrincipalKind:      req.Action.Principal.Kind,
		ParamsRedactedJSON: redactedJSON,
		SnapshotID:         req.SnapshotID,
		PolicyVersion:      req.PolicyVersion,
		OutboxID:           req.OutboxID,
		Status:             string(StatusPending),
		Reason:             req.Reason,
		ExpiresAt:          exp,
		CreatedAt:          ts,
		UpdatedAt:          ts,
	}
	if err := s.store.SaveApproval(ctx, rec); err != nil {
		return Record{}, err
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", req.Action.Tool, "ask", "approval requested", fmt.Sprintf(`{"approval_id":%q,"run_id":%q,"digest":%q}`, rec.ID, rec.RunID, rec.ActionDigest))
	return toApprovalRecord(rec, redactedMap), nil
}

// Get retrieves an approval record, transitioning expired pending records cleanly.
func (s *Service) Get(ctx context.Context, id string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok, err := s.store.GetApproval(ctx, id)
	if err != nil {
		return Record{}, err
	}
	if !ok {
		return Record{}, ErrNotFound
	}
	rec, err = s.refreshExpiryLocked(ctx, rec)
	if err != nil {
		return Record{}, err
	}
	return decodeApprovalRecord(rec), nil
}

// List returns approvals filtered by optional status and runID.
func (s *Service) List(ctx context.Context, status, runID string) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.store.ListApprovals(ctx, "", runID)
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(rows))
	for _, r := range rows {
		r, err = s.refreshExpiryLocked(ctx, r)
		if err != nil {
			return nil, err
		}
		if status != "" && r.Status != status {
			continue
		}
		out = append(out, decodeApprovalRecord(r))
	}
	return out, nil
}

// Approve validates separation of duties, expiry, and pending state, marking the approval granted.
func (s *Service) Approve(ctx context.Context, id, approvedBy, reason string) (Record, error) {
	reviewer := strings.TrimSpace(approvedBy)
	if reviewer == "" {
		return Record{}, fmt.Errorf("%w: approved_by is required", ErrSelfApproval)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok, err := s.store.GetApproval(ctx, id)
	if err != nil {
		return Record{}, err
	}
	if !ok {
		return Record{}, ErrNotFound
	}

	rec, err = s.refreshExpiryLocked(ctx, rec)
	if err != nil {
		return Record{}, err
	}
	if rec.Status == string(StatusExpired) {
		return Record{}, ErrExpired
	}
	if rec.Status != string(StatusPending) {
		return Record{}, fmt.Errorf("%w: status=%s", ErrAlreadyResolved, rec.Status)
	}

	if strings.EqualFold(reviewer, rec.PrincipalID) || strings.HasPrefix(strings.ToLower(reviewer), "agent:") {
		return Record{}, fmt.Errorf("%w: reviewer %q cannot approve action by %q", ErrSelfApproval, reviewer, rec.PrincipalID)
	}

	nowStr := s.now().UTC().Format(time.RFC3339Nano)
	rec.Status = string(StatusApproved)
	rec.ApprovedBy = reviewer
	if strings.TrimSpace(reason) != "" {
		rec.Reason = reason
	}
	rec.UpdatedAt = nowStr

	if err := s.store.SaveApproval(ctx, rec); err != nil {
		return Record{}, err
	}
	if rec.OutboxID != "" {
		if obItem, obOK, obErr := s.store.GetOutboxItem(ctx, rec.OutboxID); obErr == nil && obOK && obItem.Status == "staged" {
			_ = s.store.UpdateOutboxStatus(ctx, obItem.ID, "approved", "", obItem.ResultJSON, nowStr)
		}
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, "allow", "approved by "+reviewer, fmt.Sprintf(`{"approval_id":%q,"run_id":%q,"digest":%q,"approved_by":%q}`, rec.ID, rec.RunID, rec.ActionDigest, reviewer))
	return decodeApprovalRecord(rec), nil
}

// Reject marks a pending approval rejected and drops any linked staged outbox entry.
func (s *Service) Reject(ctx context.Context, id, rejectedBy, reason string) (Record, error) {
	reviewer := strings.TrimSpace(rejectedBy)
	if reviewer == "" {
		return Record{}, fmt.Errorf("%w: rejected_by is required", ErrInvalidInput)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok, err := s.store.GetApproval(ctx, id)
	if err != nil {
		return Record{}, err
	}
	if !ok {
		return Record{}, ErrNotFound
	}
	rec, err = s.refreshExpiryLocked(ctx, rec)
	if err != nil {
		return Record{}, err
	}
	if rec.Status != string(StatusPending) {
		return Record{}, fmt.Errorf("%w: status=%s", ErrAlreadyResolved, rec.Status)
	}

	nowStr := s.now().UTC().Format(time.RFC3339Nano)
	rec.Status = string(StatusRejected)
	rec.ApprovedBy = reviewer
	if strings.TrimSpace(reason) != "" {
		rec.Reason = reason
	}
	rec.UpdatedAt = nowStr

	if err := s.store.SaveApproval(ctx, rec); err != nil {
		return Record{}, err
	}
	if rec.OutboxID != "" {
		_ = s.store.UpdateOutboxStatus(ctx, rec.OutboxID, "dropped", "approval rejected: "+reason, "", nowStr)
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, "deny", "rejected by "+reviewer, fmt.Sprintf(`{"approval_id":%q,"run_id":%q,"rejected_by":%q}`, rec.ID, rec.RunID, reviewer))
	return decodeApprovalRecord(rec), nil
}

// ConsumeForCommit verifies an approved, unexpired, digest-bound single-use approval and consumes it atomically.
func (s *Service) ConsumeForCommit(ctx context.Context, runID, approvalID, digest string) (Record, error) {
	if strings.TrimSpace(approvalID) == "" || strings.TrimSpace(digest) == "" {
		return Record{}, fmt.Errorf("%w: approval_id and approval_digest are required", ErrInvalidInput)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok, err := s.store.GetApproval(ctx, approvalID)
	if err != nil {
		return Record{}, err
	}
	if !ok {
		return Record{}, ErrNotFound
	}
	if rec.RunID != runID {
		return Record{}, fmt.Errorf("%w: expected %q got %q", ErrRunMismatch, rec.RunID, runID)
	}
	if subtle.ConstantTimeCompare([]byte(rec.ActionDigest), []byte(digest)) != 1 {
		return Record{}, ErrDigestMismatch
	}
	if s.isExpired(rec.ExpiresAt) {
		rec.Status = string(StatusExpired)
		rec.UpdatedAt = s.now().UTC().Format(time.RFC3339Nano)
		_ = s.store.SaveApproval(ctx, rec)
		return Record{}, ErrExpired
	}
	if rec.Status != string(StatusApproved) {
		return Record{}, fmt.Errorf("%w: status=%s", ErrAlreadyResolved, rec.Status)
	}

	rec.Status = string(StatusConsumed)
	rec.UpdatedAt = s.now().UTC().Format(time.RFC3339Nano)
	if err := s.store.SaveApproval(ctx, rec); err != nil {
		return Record{}, err
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, "allow", "approval consumed for commit", fmt.Sprintf(`{"approval_id":%q,"run_id":%q,"digest":%q}`, rec.ID, rec.RunID, rec.ActionDigest))
	return decodeApprovalRecord(rec), nil
}

// IssueGrant validates rawJSON against schemas/grant.schema.json and persists an active grant.
func (s *Service) IssueGrant(ctx context.Context, rawJSON []byte, runID string) (Grant, error) {
	if err := schemas.Validate("grant", rawJSON); err != nil {
		return Grant{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	var input struct {
		ScopePaths []string         `json:"scope_paths"`
		PlanID     string           `json:"plan_id"`
		Budget     GrantBudget      `json:"budget"`
		Expiry     string           `json:"expiry"`
		Principal  action.Principal `json:"principal"`
		IssuedBy   GrantIssuer      `json:"issued_by"`
	}
	if err := json.Unmarshal(rawJSON, &input); err != nil {
		return Grant{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	expTime, err := time.Parse(time.RFC3339Nano, input.Expiry)
	if err != nil || !expTime.After(s.now().UTC()) {
		return Grant{}, fmt.Errorf("%w: grant expiry must be in the future", ErrExpired)
	}

	scopeJSON, _ := json.Marshal(input.ScopePaths)
	budgetJSON, _ := json.Marshal(input.Budget)
	principalJSON, _ := json.Marshal(input.Principal)
	issuedByJSON, _ := json.Marshal(input.IssuedBy)
	nowStr := s.now().UTC().Format(time.RFC3339Nano)

	rec := store.GrantRecord{
		ID:             randomID("gr"),
		RunID:          strings.TrimSpace(runID),
		ScopePathsJSON: string(scopeJSON),
		PlanID:         input.PlanID,
		BudgetJSON:     string(budgetJSON),
		Expiry:         input.Expiry,
		PrincipalJSON:  string(principalJSON),
		IssuedByJSON:   string(issuedByJSON),
		Active:         true,
		CreatedAt:      nowStr,
	}
	if err := s.store.SaveGrant(ctx, rec); err != nil {
		return Grant{}, err
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", "grant.issue", "allow", "grant issued by "+input.IssuedBy.ID, fmt.Sprintf(`{"grant_id":%q,"plan_id":%q,"run_id":%q}`, rec.ID, rec.PlanID, rec.RunID))
	return decodeGrantRecord(rec), nil
}

// RevokeGrant deactivates an existing grant and records the revocation in the ledger.
func (s *Service) RevokeGrant(ctx context.Context, id, revokedBy, reason string) (Grant, error) {
	actor := strings.TrimSpace(revokedBy)
	if actor == "" {
		return Grant{}, fmt.Errorf("%w: revoked_by is required", ErrInvalidInput)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok, err := s.store.GetGrant(ctx, id)
	if err != nil {
		return Grant{}, err
	}
	if !ok {
		return Grant{}, ErrNotFound
	}
	if !rec.Active {
		return Grant{}, fmt.Errorf("%w: grant already revoked", ErrAlreadyResolved)
	}
	rec.Active = false
	rec.RevokedBy = actor
	rec.RevokeReason = reason
	rec.RevokedAt = s.now().UTC().Format(time.RFC3339Nano)
	if err := s.store.SaveGrant(ctx, rec); err != nil {
		return Grant{}, err
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", "grant.revoke", "deny", "grant revoked by "+actor, fmt.Sprintf(`{"grant_id":%q,"revoked_by":%q}`, rec.ID, actor))
	return decodeGrantRecord(rec), nil
}

// ListGrants lists persisted grants filtered by optional runID and activeOnly.
func (s *Service) ListGrants(ctx context.Context, runID string, activeOnly bool) ([]Grant, error) {
	rows, err := s.store.ListGrants(ctx, runID, activeOnly)
	if err != nil {
		return nil, err
	}
	out := make([]Grant, 0, len(rows))
	for _, r := range rows {
		out = append(out, decodeGrantRecord(r))
	}
	return out, nil
}

// GrantedSecretPaths collects active, unexpired grant scope_paths applicable to principalID and runID.
func (s *Service) GrantedSecretPaths(ctx context.Context, runID, principalID string) ([]string, error) {
	grants, err := s.ListGrants(ctx, runID, true)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	var paths []string
	for _, g := range grants {
		exp, parseErr := time.Parse(time.RFC3339Nano, g.Expiry)
		if parseErr != nil || !exp.After(now) {
			continue
		}
		if g.Principal.ID == "" || g.Principal.ID == principalID {
			paths = append(paths, g.ScopePaths...)
		}
	}
	return paths, nil
}

func (s *Service) refreshExpiryLocked(ctx context.Context, rec store.ApprovalRecord) (store.ApprovalRecord, error) {
	if rec.Status == string(StatusPending) && s.isExpired(rec.ExpiresAt) {
		rec.Status = string(StatusExpired)
		rec.UpdatedAt = s.now().UTC().Format(time.RFC3339Nano)
		if err := s.store.SaveApproval(ctx, rec); err != nil {
			return rec, err
		}
	}
	return rec, nil
}

func (s *Service) isExpired(expiresAt string) bool {
	t, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return true
	}
	return s.now().UTC().After(t)
}

func (s *Service) redactMapJSON(m map[string]any) string {
	if m == nil {
		return "{}"
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return s.redactor.Redact(string(raw))
}

func decodeApprovalRecord(rec store.ApprovalRecord) Record {
	var params map[string]any
	if strings.TrimSpace(rec.ParamsRedactedJSON) != "" {
		_ = json.Unmarshal([]byte(rec.ParamsRedactedJSON), &params)
	}
	return toApprovalRecord(rec, params)
}

func toApprovalRecord(rec store.ApprovalRecord, params map[string]any) Record {
	return Record{
		ID:             rec.ID,
		RunID:          rec.RunID,
		ActionDigest:   rec.ActionDigest,
		Tool:           rec.Tool,
		EffectClass:    rec.EffectClass,
		Provenance:     rec.Provenance,
		PrincipalID:    rec.PrincipalID,
		PrincipalKind:  rec.PrincipalKind,
		ParamsRedacted: params,
		SnapshotID:     rec.SnapshotID,
		PolicyVersion:  rec.PolicyVersion,
		OutboxID:       rec.OutboxID,
		Status:         Status(rec.Status),
		ApprovedBy:     rec.ApprovedBy,
		Reason:         rec.Reason,
		ExpiresAt:      rec.ExpiresAt,
		CreatedAt:      rec.CreatedAt,
		UpdatedAt:      rec.UpdatedAt,
	}
}

func decodeGrantRecord(rec store.GrantRecord) Grant {
	var scopes []string
	var budget GrantBudget
	var principal action.Principal
	var issuedBy GrantIssuer
	_ = json.Unmarshal([]byte(rec.ScopePathsJSON), &scopes)
	_ = json.Unmarshal([]byte(rec.BudgetJSON), &budget)
	_ = json.Unmarshal([]byte(rec.PrincipalJSON), &principal)
	_ = json.Unmarshal([]byte(rec.IssuedByJSON), &issuedBy)
	if scopes == nil {
		scopes = []string{}
	}
	return Grant{
		ID:           rec.ID,
		RunID:        rec.RunID,
		ScopePaths:   scopes,
		PlanID:       rec.PlanID,
		Budget:       budget,
		Expiry:       rec.Expiry,
		Principal:    principal,
		IssuedBy:     issuedBy,
		Active:       rec.Active,
		RevokedBy:    rec.RevokedBy,
		RevokeReason: rec.RevokeReason,
		RevokedAt:    rec.RevokedAt,
		CreatedAt:    rec.CreatedAt,
	}
}

func randomID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}
