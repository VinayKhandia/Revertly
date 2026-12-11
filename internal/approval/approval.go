// Package approval implements digest-bound single-use approvals with separation of duties,
// credential role enforcement (owner vs reviewer), and schema-validated scoped grants.
package approval

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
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
	// StatusPending indicates the approval request awaits decision on the Approval Plane.
	StatusPending Status = "pending"
	// StatusApproved indicates an authenticated reviewer/owner authorized execution bound to ActionDigest.
	StatusApproved Status = "approved"
	// StatusRejected indicates a reviewer explicitly denied the pending request.
	StatusRejected Status = "rejected"
	// StatusExpired indicates the approval TTL elapsed before approval/use.
	StatusExpired Status = "expired"
	// StatusConsumed indicates the single-use approval was consumed by run commit/execution.
	StatusConsumed Status = "consumed"
)

// Kind identifies the category of request submitted to the approval queue.
type Kind string

const (
	// KindAction approves a specific tool invocation triggered by policy=ask or deferrable outbox staging.
	KindAction Kind = "action"
	// KindCommit approves flushing staged run effects and committing a run.
	KindCommit Kind = "commit"
	// KindToolDefinitionChanged flags an MCP tool definition rug-pull / schema change.
	KindToolDefinitionChanged Kind = "tool_definition_changed"
	// KindCrewEscalation escalates a multi-agent disagreement or impasse to a human operator.
	KindCrewEscalation Kind = "crew_escalation"
	// KindLesson approves promoting a proposed post-run lesson/playbook rule.
	KindLesson Kind = "lesson"
)

// Role encodes operator authorization level on the Approval Plane.
type Role string

const (
	// RoleOwner authorizes all approvals (including irreversible and unknown actions) and grant issuance.
	RoleOwner Role = "owner"
	// RoleReviewer authorizes non-irreversible actions only (reversible, deferrable, compensatable).
	RoleReviewer Role = "reviewer"
)

const defaultApprovalTTL = 15 * time.Minute

var (
	// ErrNotFound is returned when an approval or grant identifier does not exist.
	ErrNotFound = errors.New("approval or grant not found")
	// ErrSelfApproval is returned when an agent or the originating principal attempts to approve its own request.
	ErrSelfApproval = errors.New("separation of duties violation: self-approval is forbidden")
	// ErrInsufficientRole is returned when the approver role cannot authorize the target effect class.
	ErrInsufficientRole = errors.New("approver role insufficient for effect class")
	// ErrGrantRequired is returned when an irreversible or unknown effect lacks an explicit matching grant.
	ErrGrantRequired = errors.New("explicit active grant required for irreversible or unknown action")
	// ErrExpired is returned when an approval or grant has passed its expiration timestamp.
	ErrExpired = errors.New("approval or grant expired")
	// ErrAlreadyResolved is returned when mutating or consuming an already resolved approval or grant.
	ErrAlreadyResolved = errors.New("approval or grant already resolved")
	// ErrDigestMismatch is returned when provided digest does not equal the stored binding digest.
	ErrDigestMismatch = errors.New("approval digest mismatch")
	// ErrNewRequestRequired indicates action params, snapshot_id, or policy_version changed since preview.
	ErrNewRequestRequired = fmt.Errorf("%w: new approval request required because action/snapshot/policy changed", ErrDigestMismatch)
	// ErrRunMismatch is returned when an approval binding is used against a different run_id.
	ErrRunMismatch = errors.New("approval belongs to a different run")
	// ErrInvalidInput is returned for schema or validation errors on approval/grant operations.
	ErrInvalidInput = errors.New("invalid approval or grant request")
)

// Approver identifies an authenticated operator resolved strictly from the Approval Plane credential.
type Approver struct {
	ID   string
	Role Role
}

// ValidKind reports whether k is one of the documented approval request kinds.
func ValidKind(k Kind) bool {
	switch k {
	case KindAction, KindCommit, KindToolDefinitionChanged, KindCrewEscalation, KindLesson:
		return true
	default:
		return false
	}
}

// ValidRole reports whether r is a recognized Approval Plane operator role.
func ValidRole(r Role) bool {
	return r == RoleOwner || r == RoleReviewer
}

// Ledger records tamper-evident approval and grant audit events.
type Ledger interface {
	AppendEvent(ctx context.Context, kind, toolName, decision, reason, rawPayload string) (ledger.Entry, error)
}

// Record represents a digest-bound, expiring, single-use approval record.
type Record struct {
	ID             string         `json:"id"`
	RunID          string         `json:"run_id"`
	Kind           Kind           `json:"kind"`
	ActionDigest   string         `json:"action_digest"`
	PreviewRef     string         `json:"preview_ref"`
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
	ApprovedRole   Role           `json:"approved_role,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	ExpiresAt      string         `json:"expires_at"`
	CreatedAt      string         `json:"created_at"`
	UpdatedAt      string         `json:"updated_at"`
	Paths          []string       `json:"-"`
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
	ID                  string           `json:"id"`
	RunID               string           `json:"run_id,omitempty"`
	ScopePaths          []string         `json:"scope_paths"`
	PlanID              string           `json:"plan_id"`
	Budget              GrantBudget      `json:"budget"`
	UsedActions         int64            `json:"used_actions"`
	UsedExternalEffects int64            `json:"used_external_effects"`
	Expiry              string           `json:"expiry"`
	Principal           action.Principal `json:"principal"`
	IssuedBy            GrantIssuer      `json:"issued_by"`
	Active              bool             `json:"active"`
	RevokedBy           string           `json:"revoked_by,omitempty"`
	RevokeReason        string           `json:"revoke_reason,omitempty"`
	RevokedAt           string           `json:"revoked_at,omitempty"`
	CreatedAt           string           `json:"created_at"`
}

// CreatePendingRequest captures parameters to create a pending approval request.
type CreatePendingRequest struct {
	RunID         string
	Kind          Kind
	Action        action.Action
	EffectClass   contracts.EffectClass
	ActionDigest  string
	PreviewRef    string
	SnapshotID    string
	PolicyVersion string
	OutboxID      string
	Reason        string
	Paths         []string
}

// ScopeCheckRequest describes an action evaluated against active scope grants.
type ScopeCheckRequest struct {
	RunID       string
	PlanID      string
	PrincipalID string
	EffectClass contracts.EffectClass
	Paths       []string
	IsExternal  bool
}

// ScopeCheckResult reports whether a scope grant authorizes an action without prompt or denies/reprompts.
type ScopeCheckResult struct {
	WithinScope bool
	GrantID     string
	Reason      string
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

// WithTTL overrides the default pending approval lifetime (15m).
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

// Service manages approvals and scoped grants with separation of duties, role checks, and ledger auditing.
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

// ComputeDigest returns sha256(canonical action + params + snapshot_id + policy_version) prefixed with "sha256:".
func ComputeDigest(act action.Action, snapshotID, policyVersion string) (string, error) {
	rawHex, err := action.Digest(act, snapshotID, policyVersion)
	if err != nil {
		return "", err
	}
	return normalizeDigestPrefix(rawHex), nil
}

// VerifyBinding verifies that current (act, snapshotID, policyVersion) produces the exact digest stored in rec.
// If any parameter, snapshot_id, or policy_version changed since preview, it returns ErrNewRequestRequired.
func VerifyBinding(rec Record, act action.Action, snapshotID, policyVersion string) error {
	if rec.SnapshotID != snapshotID || rec.PolicyVersion != policyVersion {
		return ErrNewRequestRequired
	}
	curDigest, err := ComputeDigest(act, snapshotID, policyVersion)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNewRequestRequired, err)
	}
	if subtle.ConstantTimeCompare([]byte(normalizeDigestPrefix(rec.ActionDigest)), []byte(curDigest)) != 1 {
		return ErrNewRequestRequired
	}
	return nil
}

// CreatePending creates and persists a digest-bound pending approval request with a 15-minute default expiry.
func (s *Service) CreatePending(ctx context.Context, req CreatePendingRequest) (Record, error) {
	kind := req.Kind
	if kind == "" {
		kind = KindAction
	}
	if !ValidKind(kind) {
		return Record{}, fmt.Errorf("%w: invalid approval kind %q", ErrInvalidInput, kind)
	}
	if strings.TrimSpace(req.RunID) == "" || strings.TrimSpace(req.Action.Tool) == "" {
		return Record{}, fmt.Errorf("%w: run_id and tool are required", ErrInvalidInput)
	}

	digest := normalizeDigestPrefix(req.ActionDigest)
	if digest == "" {
		computed, err := ComputeDigest(req.Action, req.SnapshotID, req.PolicyVersion)
		if err != nil {
			return Record{}, fmt.Errorf("%w: compute digest: %w", ErrInvalidInput, err)
		}
		digest = computed
	}

	id := randomID("apr")
	previewRef := strings.TrimSpace(req.PreviewRef)
	if previewRef == "" {
		previewRef = "/v1/approvals/" + id + "/preview"
	}

	nowTime := s.now().UTC()
	ts := nowTime.Format(time.RFC3339Nano)
	exp := nowTime.Add(s.ttl).Format(time.RFC3339Nano)

	redactedJSON := s.redactMapJSON(req.Action.Params)
	var redactedMap map[string]any
	_ = json.Unmarshal([]byte(redactedJSON), &redactedMap)

	paths := ExtractActionPaths(req.Action.Params, req.Paths...)
	pathsJSON, _ := json.Marshal(paths)

	rec := store.ApprovalRecord{
		ID:                 id,
		RunID:              req.RunID,
		Kind:               string(kind),
		ActionDigest:       digest,
		PreviewRef:         previewRef,
		Tool:               req.Action.Tool,
		EffectClass:        string(req.EffectClass),
		Provenance:         string(req.Action.Provenance),
		PrincipalID:        req.Action.Principal.ID,
		PrincipalKind:      req.Action.Principal.Kind,
		ParamsRedactedJSON: redactedJSON,
		PathsJSON:          string(pathsJSON),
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
	_, _ = s.ledger.AppendEvent(ctx, "approval", req.Action.Tool, "ask", "approval requested",
		fmt.Sprintf(`{"approval_id":%q,"kind":%q,"run_id":%q,"digest":%q,"preview_ref":%q}`, rec.ID, rec.Kind, rec.RunID, rec.ActionDigest, rec.PreviewRef))
	return toApprovalRecord(rec, redactedMap, paths), nil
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

// Approve validates expiry, single-use status, digest equality, separation of duties, approver role,
// and grant prerequisites for irreversible/unknown actions, recording every outcome in the ledger.
func (s *Service) Approve(ctx context.Context, requestID string, approver Approver, digest, reason string) (Record, error) {
	reviewerID := strings.TrimSpace(approver.ID)
	normDigest := normalizeDigestPrefix(digest)

	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok, err := s.store.GetApproval(ctx, requestID)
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

	// 1. Digest check (fail closed + ledger entry on mismatch).
	if normDigest == "" || subtle.ConstantTimeCompare([]byte(rec.ActionDigest), []byte(normDigest)) != 1 {
		s.logDecision(ctx, rec, "deny", "digest mismatch", approver)
		return Record{}, ErrDigestMismatch
	}

	// 2. Separation of duties: approver comes from Approval Plane credential and cannot equal originating principal.
	if reviewerID == "" || strings.EqualFold(reviewerID, rec.PrincipalID) || strings.HasPrefix(strings.ToLower(reviewerID), "agent:") {
		s.logDecision(ctx, rec, "deny", "separation of duties: self-approval forbidden", approver)
		return Record{}, fmt.Errorf("%w: reviewer %q cannot approve request by %q", ErrSelfApproval, reviewerID, rec.PrincipalID)
	}

	// 3. Role validation: owner can approve everything; reviewer non-irreversible only.
	if !ValidRole(approver.Role) {
		s.logDecision(ctx, rec, "deny", "invalid approver role", approver)
		return Record{}, fmt.Errorf("%w: unrecognized role %q", ErrInsufficientRole, approver.Role)
	}
	eff := contracts.EffectiveClass(contracts.EffectClass(rec.EffectClass))
	if eff == contracts.EffectIrreversible && approver.Role != RoleOwner {
		s.logDecision(ctx, rec, "deny", "role reviewer cannot approve irreversible/unknown effect", approver)
		return Record{}, fmt.Errorf("%w: role %s cannot approve %s effect", ErrInsufficientRole, approver.Role, rec.EffectClass)
	}

	// 4. Irreversible and Unknown require BOTH an explicit active matching grant AND owner approval.
	if eff == contracts.EffectIrreversible {
		paths := decodePaths(rec.PathsJSON)
		matchedGrant, gErr := s.findMatchingGrantLocked(ctx, ScopeCheckRequest{
			RunID:       rec.RunID,
			PrincipalID: rec.PrincipalID,
			EffectClass: contracts.EffectClass(rec.EffectClass),
			Paths:       paths,
		})
		if gErr != nil {
			return Record{}, gErr
		}
		if matchedGrant == nil {
			s.logDecision(ctx, rec, "deny", "explicit grant required for irreversible/unknown effect", approver)
			return Record{}, ErrGrantRequired
		}
	}

	nowStr := s.now().UTC().Format(time.RFC3339Nano)
	updated := rec
	updated.Status = string(StatusApproved)
	updated.ApprovedBy = reviewerID
	updated.ApprovedRole = string(approver.Role)
	if strings.TrimSpace(reason) != "" {
		updated.Reason = reason
	}
	updated.UpdatedAt = nowStr

	won, err := s.store.CompareAndUpdateApproval(ctx, rec.ID, string(StatusPending), updated)
	if err != nil {
		return Record{}, err
	}
	if !won {
		return Record{}, fmt.Errorf("%w: concurrent approval lost race", ErrAlreadyResolved)
	}

	if rec.OutboxID != "" {
		if obItem, obOK, obErr := s.store.GetOutboxItem(ctx, rec.OutboxID); obErr == nil && obOK && obItem.Status == "staged" {
			_ = s.store.UpdateOutboxStatus(ctx, obItem.ID, "approved", "", obItem.ResultJSON, nowStr)
		}
	}
	s.logDecision(ctx, updated, "allow", "approved by "+reviewerID, approver)
	return decodeApprovalRecord(updated), nil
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
	if rec.Status == string(StatusExpired) {
		return Record{}, ErrExpired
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

	won, err := s.store.CompareAndUpdateApproval(ctx, rec.ID, string(StatusPending), rec)
	if err != nil {
		return Record{}, err
	}
	if !won {
		return Record{}, ErrAlreadyResolved
	}
	if rec.OutboxID != "" {
		_ = s.store.UpdateOutboxStatus(ctx, rec.OutboxID, "dropped", "approval rejected: "+reason, "", nowStr)
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, "deny", "rejected by "+reviewer,
		fmt.Sprintf(`{"approval_id":%q,"run_id":%q,"rejected_by":%q}`, rec.ID, rec.RunID, reviewer))
	return decodeApprovalRecord(rec), nil
}

// ConsumeForCommit verifies an approved, unexpired, digest-bound single-use approval and consumes it atomically.
func (s *Service) ConsumeForCommit(ctx context.Context, runID, approvalID, digest string) (Record, error) {
	normDigest := normalizeDigestPrefix(digest)
	if strings.TrimSpace(approvalID) == "" || normDigest == "" {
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
	if subtle.ConstantTimeCompare([]byte(rec.ActionDigest), []byte(normDigest)) != 1 {
		_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, "deny", "commit approval digest mismatch",
			fmt.Sprintf(`{"approval_id":%q,"run_id":%q}`, rec.ID, rec.RunID))
		return Record{}, ErrDigestMismatch
	}
	if s.isExpired(rec.ExpiresAt) {
		rec.Status = string(StatusExpired)
		rec.UpdatedAt = s.now().UTC().Format(time.RFC3339Nano)
		_ = s.store.SaveApproval(ctx, rec)
		_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, "deny", "approval expired before commit",
			fmt.Sprintf(`{"approval_id":%q,"run_id":%q}`, rec.ID, rec.RunID))
		return Record{}, ErrExpired
	}
	if rec.Status != string(StatusApproved) {
		return Record{}, fmt.Errorf("%w: status=%s", ErrAlreadyResolved, rec.Status)
	}

	rec.Status = string(StatusConsumed)
	rec.UpdatedAt = s.now().UTC().Format(time.RFC3339Nano)
	won, err := s.store.CompareAndUpdateApproval(ctx, rec.ID, string(StatusApproved), rec)
	if err != nil {
		return Record{}, err
	}
	if !won {
		return Record{}, ErrAlreadyResolved
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, "allow", "approval consumed for commit",
		fmt.Sprintf(`{"approval_id":%q,"run_id":%q,"digest":%q}`, rec.ID, rec.RunID, rec.ActionDigest))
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
	_, _ = s.ledger.AppendEvent(ctx, "approval", "grant.issue", "allow", "grant issued by "+input.IssuedBy.ID,
		fmt.Sprintf(`{"grant_id":%q,"plan_id":%q,"run_id":%q,"scope_paths":%s}`, rec.ID, rec.PlanID, rec.RunID, string(scopeJSON)))
	return decodeGrantRecord(rec), nil
}

// RevokeGrant deactivates an existing grant immediately and records the revocation in the ledger.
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
	_, _ = s.ledger.AppendEvent(ctx, "approval", "grant.revoke", "deny", "grant revoked by "+actor,
		fmt.Sprintf(`{"grant_id":%q,"revoked_by":%q}`, rec.ID, actor))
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

// CheckAndConsumeScope checks whether an active grant covers a non-irreversible action's paths,
// principal, plan_id, and remaining budget; in-scope actions pass without prompting while
// out-of-scope, exhausted-budget, or irreversible/unknown actions fail closed / reprompt.
func (s *Service) CheckAndConsumeScope(ctx context.Context, req ScopeCheckRequest) (ScopeCheckResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if contracts.EffectiveClass(req.EffectClass) == contracts.EffectIrreversible {
		_, _ = s.ledger.AppendEvent(ctx, "approval", "grant.check", "ask", "irreversible/unknown requires explicit grant and owner approval",
			fmt.Sprintf(`{"run_id":%q,"effect_class":%q}`, req.RunID, req.EffectClass))
		return ScopeCheckResult{WithinScope: false, Reason: "irreversible/unknown requires explicit approval"}, nil
	}

	grant, err := s.findMatchingGrantLocked(ctx, req)
	if err != nil {
		return ScopeCheckResult{}, err
	}
	if grant == nil {
		_, _ = s.ledger.AppendEvent(ctx, "approval", "grant.miss", "ask", "action outside active grant scope or budget",
			fmt.Sprintf(`{"run_id":%q,"principal":%q,"paths":%q}`, req.RunID, req.PrincipalID, strings.Join(req.Paths, ",")))
		return ScopeCheckResult{WithinScope: false, Reason: "out of grant scope or budget"}, nil
	}

	extDelta := int64(0)
	if req.IsExternal {
		extDelta = 1
	}
	ok, err := s.store.IncrementGrantUsage(ctx, grant.ID, 1, extDelta)
	if err != nil {
		return ScopeCheckResult{}, err
	}
	if !ok {
		return ScopeCheckResult{WithinScope: false, Reason: "grant deactivated during consumption"}, nil
	}
	_, _ = s.ledger.AppendEvent(ctx, "approval", "grant.use", "allow", "in-scope grant allowed action without prompt",
		fmt.Sprintf(`{"grant_id":%q,"run_id":%q,"principal":%q}`, grant.ID, req.RunID, req.PrincipalID))
	return ScopeCheckResult{
		WithinScope: true,
		GrantID:     grant.ID,
		Reason:      "covered by active grant " + grant.ID,
	}, nil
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

func (s *Service) findMatchingGrantLocked(ctx context.Context, req ScopeCheckRequest) (*Grant, error) {
	rows, err := s.store.ListGrants(ctx, req.RunID, true)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	for _, r := range rows {
		g := decodeGrantRecord(r)
		if !g.Active {
			continue
		}
		exp, parseErr := time.Parse(time.RFC3339Nano, g.Expiry)
		if parseErr != nil || !exp.After(now) {
			continue
		}
		if req.PlanID != "" && g.PlanID != req.PlanID {
			continue
		}
		if g.Principal.ID != "" && g.Principal.ID != req.PrincipalID {
			continue
		}
		if g.UsedActions >= g.Budget.MaxActions {
			continue
		}
		if req.IsExternal && g.UsedExternalEffects >= g.Budget.MaxExternalEffects {
			continue
		}
		if pathsCoveredByGrant(g.ScopePaths, req.Paths) {
			return &g, nil
		}
	}
	return nil, nil
}

func pathsCoveredByGrant(globs, targets []string) bool {
	if len(targets) == 0 {
		for _, g := range globs {
			if g == "*" || g == "**" || g == "./**" {
				return true
			}
		}
		return false
	}
	for _, t := range targets {
		normTarget := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(t)), "./")
		matched := false
		for _, g := range globs {
			if matchScopeGlob(g, normTarget) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func matchScopeGlob(glob, target string) bool {
	normGlob := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(glob)), "./")
	if normGlob == "" {
		return false
	}
	if normGlob == "*" || normGlob == "**" {
		return true
	}
	if prefix, ok := strings.CutSuffix(normGlob, "/**"); ok {
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	if ok, _ := path.Match(normGlob, target); ok {
		return true
	}
	return normGlob == target
}

func (s *Service) logDecision(ctx context.Context, rec store.ApprovalRecord, decision, reason string, approver Approver) {
	_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, decision, reason,
		fmt.Sprintf(`{"approval_id":%q,"run_id":%q,"digest":%q,"approver":%q,"role":%q}`,
			rec.ID, rec.RunID, rec.ActionDigest, approver.ID, approver.Role))
}

func (s *Service) refreshExpiryLocked(ctx context.Context, rec store.ApprovalRecord) (store.ApprovalRecord, error) {
	if rec.Status == string(StatusPending) && s.isExpired(rec.ExpiresAt) {
		rec.Status = string(StatusExpired)
		rec.UpdatedAt = s.now().UTC().Format(time.RFC3339Nano)
		if won, err := s.store.CompareAndUpdateApproval(ctx, rec.ID, string(StatusPending), rec); err != nil {
			return rec, err
		} else if won {
			_, _ = s.ledger.AppendEvent(ctx, "approval", rec.Tool, "deny", "approval expired",
				fmt.Sprintf(`{"approval_id":%q,"run_id":%q}`, rec.ID, rec.RunID))
		}
	}
	return rec, nil
}

func (s *Service) isExpired(expiresAt string) bool {
	t, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil {
		return true
	}
	return !t.After(s.now().UTC())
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

// ExtractActionPaths extracts normalized workspace-relative path parameters from an action payload.
func ExtractActionPaths(params map[string]any, explicit ...string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		norm := filepath.ToSlash(filepath.Clean(p))
		if _, exists := seen[norm]; !exists {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	for _, p := range explicit {
		add(p)
	}
	for _, k := range []string{"path", "file_path", "target_path", "target"} {
		if v, ok := params[k].(string); ok {
			add(v)
		}
	}
	return out
}

func decodePaths(raw string) []string {
	var paths []string
	_ = json.Unmarshal([]byte(raw), &paths)
	return paths
}

func decodeApprovalRecord(rec store.ApprovalRecord) Record {
	var params map[string]any
	if strings.TrimSpace(rec.ParamsRedactedJSON) != "" {
		_ = json.Unmarshal([]byte(rec.ParamsRedactedJSON), &params)
	}
	return toApprovalRecord(rec, params, decodePaths(rec.PathsJSON))
}

func toApprovalRecord(rec store.ApprovalRecord, params map[string]any, paths []string) Record {
	kind := Kind(rec.Kind)
	if kind == "" {
		kind = KindAction
	}
	previewRef := rec.PreviewRef
	if previewRef == "" {
		previewRef = "/v1/approvals/" + rec.ID + "/preview"
	}
	return Record{
		ID:             rec.ID,
		RunID:          rec.RunID,
		Kind:           kind,
		ActionDigest:   normalizeDigestPrefix(rec.ActionDigest),
		PreviewRef:     previewRef,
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
		ApprovedRole:   Role(rec.ApprovedRole),
		Reason:         rec.Reason,
		ExpiresAt:      rec.ExpiresAt,
		CreatedAt:      rec.CreatedAt,
		UpdatedAt:      rec.UpdatedAt,
		Paths:          paths,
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
		ID:                  rec.ID,
		RunID:               rec.RunID,
		ScopePaths:          scopes,
		PlanID:              rec.PlanID,
		Budget:              budget,
		UsedActions:         rec.UsedActions,
		UsedExternalEffects: rec.UsedExternalEffects,
		Expiry:              rec.Expiry,
		Principal:           principal,
		IssuedBy:            issuedBy,
		Active:              rec.Active,
		RevokedBy:           rec.RevokedBy,
		RevokeReason:        rec.RevokeReason,
		RevokedAt:           rec.RevokedAt,
		CreatedAt:           rec.CreatedAt,
	}
}

func normalizeDigestPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "sha256:") {
		return s
	}
	return "sha256:" + s
}

func randomID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:]))
}
