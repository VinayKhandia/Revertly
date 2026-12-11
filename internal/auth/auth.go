package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Plane identifies which trust-boundary listener received a request.
type Plane string

const (
	// PlaneAgent handles sandboxed runtime / hook requests from agent processes.
	PlaneAgent Plane = "agent"
	// PlaneApproval handles human / console approval, grant, preview, and audit operations.
	PlaneApproval Plane = "approval"
)

var (
	// ErrUnauthorized indicates missing or invalid bearer credentials.
	ErrUnauthorized = errors.New("unauthorized credential")
	// ErrCrossPlaneToken indicates a valid credential from one plane was presented to the other plane.
	ErrCrossPlaneToken = errors.New("cross-plane token rejected")
	// ErrRateLimited indicates too many requests arrived within the short rate window.
	ErrRateLimited = errors.New("rate limit exceeded")
	// ErrLockedOut indicates repeated authentication failures triggered a temporary lockout.
	ErrLockedOut = errors.New("client temporarily locked out due to repeated auth failures")
	// ErrNonLoopbackAddress indicates a listener address violates loopback-only binding requirements.
	ErrNonLoopbackAddress = errors.New("address must bind to loopback only")
	// ErrForbiddenHost indicates an untrusted HTTP Host header (DNS rebinding or external host).
	ErrForbiddenHost = errors.New("untrusted Host header")
	// ErrForbiddenOrigin indicates a disallowed or null browser Origin header.
	ErrForbiddenOrigin = errors.New("disallowed Origin header")
	// ErrCSRFRejected indicates a request failed cross-site CSRF protections.
	ErrCSRFRejected = errors.New("cross-site request rejected")
)

// RateLimitError attaches a retry backoff duration to ErrRateLimited or ErrLockedOut.
type RateLimitError struct {
	Err        error
	RetryAfter time.Duration
}

// Error implements error.
func (e *RateLimitError) Error() string {
	return fmt.Sprintf("%s (retry after %s)", e.Err, e.RetryAfter.Round(time.Second))
}

// Unwrap returns the underlying rate limit or lockout error sentinel.
func (e *RateLimitError) Unwrap() error {
	return e.Err
}

// Identity represents a verified caller identity resolved by an Authenticator.
type Identity struct {
	ID    string
	Kind  string
	Role  string
	RunID string
	Plane Plane
}

// Request captures credential and transport metadata inspected by an Authenticator.
type Request struct {
	Plane      Plane
	Token      string
	RemoteAddr string
	Host       string
	Origin     string
}

// Authenticator validates caller credentials without coupling HTTP handlers to a specific mechanism,
// allowing WebAuthn or SSO authenticators to replace or augment bearer tokens later.
type Authenticator interface {
	Authenticate(ctx context.Context, req Request) (Identity, error)
}

// LockoutConfig configures per-client brute-force lockout and request rate limiting.
type LockoutConfig struct {
	MaxFailures     int
	Window          time.Duration
	LockoutDuration time.Duration
	RateLimitPerMin int
	Now             func() time.Time
}

type clientRecord struct {
	windowStart   time.Time
	requestCount  int
	failWindowAt  time.Time
	failures      int
	lockedUntil   time.Time
	lastTouchedAt time.Time
}

// LockoutLimiter tracks per-plane, per-client request rates and failed authentication lockouts.
type LockoutLimiter struct {
	mu      sync.Mutex
	cfg     LockoutConfig
	clients map[string]*clientRecord
}

// NewLockoutLimiter returns a bounded rate limiter and brute-force lockout tracker.
func NewLockoutLimiter(cfg LockoutConfig) *LockoutLimiter {
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = 5
	}
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.LockoutDuration <= 0 {
		cfg.LockoutDuration = 5 * time.Minute
	}
	if cfg.RateLimitPerMin <= 0 {
		cfg.RateLimitPerMin = 120
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &LockoutLimiter{
		cfg:     cfg,
		clients: make(map[string]*clientRecord),
	}
}

// Check verifies whether a client on plane is currently allowed to attempt authentication.
func (l *LockoutLimiter) Check(plane Plane, remoteAddr string) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.cfg.Now().UTC()
	rec := l.getOrCreateLocked(plane, remoteAddr, now)
	if !rec.lockedUntil.IsZero() && now.Before(rec.lockedUntil) {
		return rec.lockedUntil.Sub(now), ErrLockedOut
	}
	if !rec.lockedUntil.IsZero() && !now.Before(rec.lockedUntil) {
		rec.lockedUntil = time.Time{}
		rec.failures = 0
		rec.failWindowAt = now
	}
	if rec.windowStart.IsZero() || now.Sub(rec.windowStart) >= time.Minute {
		rec.windowStart = now
		rec.requestCount = 0
	}
	rec.requestCount++
	if rec.requestCount > l.cfg.RateLimitPerMin {
		retryAfter := time.Minute - now.Sub(rec.windowStart)
		if retryAfter < time.Second {
			retryAfter = time.Second
		}
		return retryAfter, ErrRateLimited
	}
	return 0, nil
}

// RecordFailure records a failed authentication attempt and engages lockout when MaxFailures is reached.
func (l *LockoutLimiter) RecordFailure(plane Plane, remoteAddr string) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.cfg.Now().UTC()
	rec := l.getOrCreateLocked(plane, remoteAddr, now)
	if rec.failWindowAt.IsZero() || now.Sub(rec.failWindowAt) >= l.cfg.Window {
		rec.failWindowAt = now
		rec.failures = 0
	}
	rec.failures++
	if rec.failures >= l.cfg.MaxFailures {
		rec.lockedUntil = now.Add(l.cfg.LockoutDuration)
		return l.cfg.LockoutDuration, nil
	}
	return 0, nil
}

// RecordSuccess clears consecutive authentication failure state for a client upon valid authentication.
func (l *LockoutLimiter) RecordSuccess(plane Plane, remoteAddr string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.cfg.Now().UTC()
	rec := l.getOrCreateLocked(plane, remoteAddr, now)
	rec.failures = 0
	rec.failWindowAt = now
	rec.lockedUntil = time.Time{}
}

func (l *LockoutLimiter) getOrCreateLocked(plane Plane, remoteAddr string, now time.Time) *clientRecord {
	if len(l.clients) > 4096 {
		cutoff := now.Add(-15 * time.Minute)
		for k, v := range l.clients {
			if v.lastTouchedAt.Before(cutoff) && (v.lockedUntil.IsZero() || now.After(v.lockedUntil)) {
				delete(l.clients, k)
			}
		}
	}
	key := string(plane) + "|" + clientHostKey(remoteAddr)
	rec, ok := l.clients[key]
	if !ok {
		rec = &clientRecord{windowStart: now, failWindowAt: now, lastTouchedAt: now}
		l.clients[key] = rec
	} else {
		rec.lastTouchedAt = now
	}
	return rec
}

func clientHostKey(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" || trimmed == "@" || strings.HasPrefix(trimmed, "unix:") {
		return "unix-local"
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err == nil && host != "" {
		return host
	}
	return trimmed
}

// TokenAuthenticatorConfig configures the default constant-time bearer TokenAuthenticator.
type TokenAuthenticatorConfig struct {
	AgentTokens    map[string]Identity
	ApprovalTokens map[string]Identity
	Lockout        LockoutConfig
}

// TokenAuthenticator validates per-run/static agent tokens and per-install approval credentials
// in constant time with explicit cross-plane token rejection and brute-force lockout.
type TokenAuthenticator struct {
	mu             sync.RWMutex
	agentTokens    map[string]Identity
	approvalTokens map[string]Identity
	limiter        *LockoutLimiter
}

// NewTokenAuthenticator validates disjoint agent/approval token sets and constructs a TokenAuthenticator.
func NewTokenAuthenticator(cfg TokenAuthenticatorConfig) (*TokenAuthenticator, error) {
	agentMap := make(map[string]Identity, len(cfg.AgentTokens))
	for tok, id := range cfg.AgentTokens {
		if strings.TrimSpace(tok) == "" {
			return nil, errors.New("agent token must be non-empty")
		}
		id.Plane = PlaneAgent
		if id.Kind == "" {
			id.Kind = "agent"
		}
		agentMap[tok] = id
	}

	apprMap := make(map[string]Identity, len(cfg.ApprovalTokens))
	for tok, id := range cfg.ApprovalTokens {
		if strings.TrimSpace(tok) == "" {
			return nil, errors.New("approval token must be non-empty")
		}
		if _, dup := agentMap[tok]; dup {
			return nil, errors.New("separation of duties: agent and approval tokens must be distinct")
		}
		id.Plane = PlaneApproval
		if id.Kind == "" {
			id.Kind = "human"
		}
		apprMap[tok] = id
	}

	return &TokenAuthenticator{
		agentTokens:    agentMap,
		approvalTokens: apprMap,
		limiter:        NewLockoutLimiter(cfg.Lockout),
	}, nil
}

// Authenticate verifies req.Token against the requested plane, failing closed on rate limit/lockout
// or tokens presented across planes.
func (a *TokenAuthenticator) Authenticate(_ context.Context, req Request) (Identity, error) {
	if retryAfter, err := a.limiter.Check(req.Plane, req.RemoteAddr); err != nil {
		return Identity{}, &RateLimitError{Err: err, RetryAfter: retryAfter}
	}

	got := strings.TrimSpace(req.Token)
	if got == "" {
		_, _ = a.limiter.RecordFailure(req.Plane, req.RemoteAddr)
		return Identity{}, ErrUnauthorized
	}

	a.mu.RLock()
	var targetMap, otherMap map[string]Identity
	switch req.Plane {
	case PlaneAgent:
		targetMap = a.agentTokens
		otherMap = a.approvalTokens
	case PlaneApproval:
		targetMap = a.approvalTokens
		otherMap = a.agentTokens
	default:
		a.mu.RUnlock()
		return Identity{}, ErrUnauthorized
	}

	var matchedTarget bool
	var targetID Identity
	for tok, id := range targetMap {
		if subtle.ConstantTimeCompare([]byte(got), []byte(tok)) == 1 {
			matchedTarget = true
			targetID = id
		}
	}

	var matchedOther bool
	for tok := range otherMap {
		if subtle.ConstantTimeCompare([]byte(got), []byte(tok)) == 1 {
			matchedOther = true
		}
	}
	a.mu.RUnlock()

	if matchedOther {
		_, _ = a.limiter.RecordFailure(req.Plane, req.RemoteAddr)
		return Identity{}, ErrCrossPlaneToken
	}
	if !matchedTarget {
		_, _ = a.limiter.RecordFailure(req.Plane, req.RemoteAddr)
		return Identity{}, ErrUnauthorized
	}

	a.limiter.RecordSuccess(req.Plane, req.RemoteAddr)
	return targetID, nil
}

// SetRunToken registers or rotates an ephemeral per-run Agent Plane credential bound to runID.
func (a *TokenAuthenticator) SetRunToken(runID, token, principalID string) error {
	trimmedRun := strings.TrimSpace(runID)
	trimmedTok := strings.TrimSpace(token)
	if trimmedRun == "" || trimmedTok == "" {
		return errors.New("run id and token are required")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	for apprTok := range a.approvalTokens {
		if subtle.ConstantTimeCompare([]byte(trimmedTok), []byte(apprTok)) == 1 {
			return errors.New("separation of duties: agent run token cannot equal approval token")
		}
	}
	for k, existing := range a.agentTokens {
		if existing.RunID == trimmedRun {
			delete(a.agentTokens, k)
		}
	}
	if strings.TrimSpace(principalID) == "" {
		principalID = "agent-" + trimmedRun
	}
	a.agentTokens[trimmedTok] = Identity{
		ID:    principalID,
		Kind:  "agent",
		RunID: trimmedRun,
		Plane: PlaneAgent,
	}
	return nil
}

// RevokeRunToken immediately invalidates any per-run Agent Plane credential bound to runID.
func (a *TokenAuthenticator) RevokeRunToken(runID string) {
	trimmedRun := strings.TrimSpace(runID)
	if trimmedRun == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for tok, id := range a.agentTokens {
		if id.RunID == trimmedRun {
			delete(a.agentTokens, tok)
		}
	}
}

// RotateApprovalToken atomically replaces oldToken with newToken on the Approval Plane.
func (a *TokenAuthenticator) RotateApprovalToken(oldToken, newToken string) error {
	trimmedNew := strings.TrimSpace(newToken)
	if trimmedNew == "" {
		return errors.New("new approval token must be non-empty")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	for agTok := range a.agentTokens {
		if subtle.ConstantTimeCompare([]byte(trimmedNew), []byte(agTok)) == 1 {
			return errors.New("separation of duties: approval token cannot match an agent token")
		}
	}
	identity := Identity{ID: "operator", Kind: "human", Role: "owner", Plane: PlaneApproval}
	if oldToken != "" {
		if prev, ok := a.approvalTokens[oldToken]; ok {
			identity = prev
			delete(a.approvalTokens, oldToken)
		}
	}
	a.approvalTokens[trimmedNew] = identity
	return nil
}

// CheckLoopbackAddr validates that addr explicitly binds to a loopback interface (127.0.0.1, ::1, or localhost).
func CheckLoopbackAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return fmt.Errorf("%w: empty address", ErrNonLoopbackAddress)
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid host:port %q: %w", ErrNonLoopbackAddress, addr, err)
	}
	if !isLoopbackHostname(host) {
		return fmt.Errorf("%w: host %q in %q is not loopback", ErrNonLoopbackAddress, host, addr)
	}
	return nil
}

// ValidateLoopbackHost rejects untrusted HTTP Host headers to defend the Approval Plane against DNS rebinding.
func ValidateLoopbackHost(host string, extraAllowedHosts []string) error {
	clean := strings.TrimSpace(host)
	if clean == "" || strings.ContainsAny(clean, "/\\ \t\r\n") {
		return fmt.Errorf("%w: invalid Host header", ErrForbiddenHost)
	}

	hostname := clean
	if strings.HasPrefix(clean, "[") {
		if h, _, err := net.SplitHostPort(clean); err == nil {
			hostname = h
		} else if strings.HasSuffix(clean, "]") {
			hostname = strings.TrimSuffix(strings.TrimPrefix(clean, "["), "]")
		} else {
			return fmt.Errorf("%w: malformed bracketed host %q", ErrForbiddenHost, host)
		}
	} else if strings.Count(clean, ":") == 1 {
		if h, _, err := net.SplitHostPort(clean); err == nil {
			hostname = h
		}
	}

	if isLoopbackHostname(hostname) {
		return nil
	}
	for _, allowed := range extraAllowedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), hostname) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q is not an allowed loopback host", ErrForbiddenHost, host)
}

// ValidateBrowserOrigin enforces strict loopback/allowlist Origin validation and rejects "null" origins.
func ValidateBrowserOrigin(origin string, allowedOrigins []string) (canonical string, hasOrigin bool, err error) {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return "", false, nil
	}
	if strings.EqualFold(trimmed, "null") {
		return "", false, fmt.Errorf("%w: null origin rejected", ErrForbiddenOrigin)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", false, fmt.Errorf("%w: malformed origin %q", ErrForbiddenOrigin, origin)
	}
	canon := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)

	if len(allowedOrigins) > 0 {
		for _, allowed := range allowedOrigins {
			au, aErr := url.Parse(strings.TrimSpace(allowed))
			if aErr != nil {
				continue
			}
			canonAllowed := strings.ToLower(au.Scheme) + "://" + strings.ToLower(au.Host)
			if canon == canonAllowed {
				return canon, true, nil
			}
		}
		return "", false, fmt.Errorf("%w: origin %q not in allowlist", ErrForbiddenOrigin, origin)
	}

	if !isLoopbackHostname(u.Hostname()) {
		return "", false, fmt.Errorf("%w: origin %q is not loopback", ErrForbiddenOrigin, origin)
	}
	return canon, true, nil
}

func isLoopbackHostname(host string) bool {
	h := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
