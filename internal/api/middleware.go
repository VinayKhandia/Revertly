package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/your-org/revertly/internal/approval"
	"github.com/your-org/revertly/internal/auth"
)

type ctxKey string

const (
	requestIDCtxKey ctxKey = "revertly_request_id"
	approverCtxKey  ctxKey = "revertly_approver"
	identityCtxKey  ctxKey = "revertly_identity"
)

// ErrorDetail provides structured error details in API error responses.
type ErrorDetail struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	RequestID string   `json:"request_id"`
	Details   []string `json:"details,omitempty"`
}

// ErrorResponse wraps ErrorDetail in the standard JSON envelope required by OpenAPI 3.1.
type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

var errBodyTooLarge = errors.New("request body exceeds maximum size")

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := sanitizeRequestID(r.Header.Get("X-Request-Id"))
		if reqID == "" {
			reqID = newRequestID()
		}
		w.Header().Set("X-Request-Id", reqID)
		ctx := context.WithValue(r.Context(), requestIDCtxKey, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(requestIDCtxKey).(string); ok && v != "" {
		return v
	}
	return "req-unknown"
}

func sanitizeRequestID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 64 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isNum := c >= '0' && c <= '9'
		if !isAlpha && !isNum && c != '.' && c != '_' && c != '-' {
			return ""
		}
	}
	return s
}

func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req-" + hex.EncodeToString(b[:])
}

func approverFromContext(ctx context.Context) approval.Approver {
	ap, _ := ctx.Value(approverCtxKey).(approval.Approver)
	return ap
}

func identityFromContext(ctx context.Context) auth.Identity {
	id, _ := ctx.Value(identityCtxKey).(auth.Identity)
	return id
}

func requirePlaneAuth(plane auth.Plane, authenticator auth.Authenticator, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		const prefix = "Bearer "
		var token string
		if strings.HasPrefix(authHdr, prefix) {
			token = strings.TrimPrefix(authHdr, prefix)
		}

		// Intentionally pass credentials via Authenticator; cookies and URL query tokens are ignored.
		identity, err := authenticator.Authenticate(r.Context(), auth.Request{
			Plane:      plane,
			Token:      token,
			RemoteAddr: r.RemoteAddr,
			Host:       r.Host,
			Origin:     r.Header.Get("Origin"),
		})
		if err != nil {
			var rle *auth.RateLimitError
			if errors.As(err, &rle) {
				secs := max(1, int(math.Ceil(rle.RetryAfter.Seconds())))
				w.Header().Set("Retry-After", strconv.Itoa(secs))
				writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many failed or rapid requests; retry later", nil)
				return
			}
			if errors.Is(err, auth.ErrRateLimited) || errors.Is(err, auth.ErrLockedOut) {
				w.Header().Set("Retry-After", "60")
				writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many failed or rapid requests; retry later", nil)
				return
			}
			if errors.Is(err, auth.ErrCrossPlaneToken) {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "cross-plane token rejected", nil)
				return
			}
			writeError(w, r, http.StatusUnauthorized, "unauthorized", "missing or invalid bearer token", nil)
			return
		}

		ctx := context.WithValue(r.Context(), identityCtxKey, identity)
		if plane == auth.PlaneApproval {
			ap := approval.Approver{
				ID:   identity.ID,
				Role: approval.Role(identity.Role),
			}
			if !approval.ValidRole(ap.Role) {
				writeError(w, r, http.StatusForbidden, "forbidden", "invalid operator role on approval plane", nil)
				return
			}
			ctx = context.WithValue(ctx, approverCtxKey, ap)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requireApprovalBrowserSecurity(allowedHosts, allowedOrigins []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")

		if err := auth.ValidateLoopbackHost(r.Host, allowedHosts); err != nil {
			writeError(w, r, http.StatusForbidden, "forbidden", "untrusted Host header rejected", nil)
			return
		}

		if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
			writeError(w, r, http.StatusForbidden, "forbidden", "cross-site request rejected", nil)
			return
		}

		canonOrigin, hasOrigin, err := auth.ValidateBrowserOrigin(r.Header.Get("Origin"), allowedOrigins)
		if err != nil {
			writeError(w, r, http.StatusForbidden, "forbidden", "disallowed Origin header", nil)
			return
		}
		if hasOrigin {
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Origin", canonOrigin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Last-Event-ID, X-Request-Id, X-Revertly-CSRF")
		}

		if r.Method == http.MethodOptions {
			if !hasOrigin {
				writeError(w, r, http.StatusForbidden, "forbidden", "Origin header required for preflight", nil)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
				mediaType, _, parseErr := mime.ParseMediaType(ct)
				if parseErr != nil || mediaType != "application/json" {
					writeError(w, r, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json", nil)
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

type memResponseWriter struct {
	mu      sync.Mutex
	header  http.Header
	status  int
	buf     bytes.Buffer
	written bool
}

func newMemResponseWriter(initial http.Header) *memResponseWriter {
	return &memResponseWriter{
		header: initial.Clone(),
		status: http.StatusOK,
	}
}

// Header implements http.ResponseWriter cleanly under buffered timeout execution.
func (m *memResponseWriter) Header() http.Header {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.header
}

// WriteHeader implements http.ResponseWriter.
func (m *memResponseWriter) WriteHeader(code int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.written {
		m.status = code
		m.written = true
	}
}

// Write implements http.ResponseWriter.
func (m *memResponseWriter) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.written {
		m.status = http.StatusOK
		m.written = true
	}
	return m.buf.Write(p)
}

func withRequestTimeout(timeout time.Duration, next http.Handler) http.Handler {
	if timeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		mw := newMemResponseWriter(w.Header())
		done := make(chan struct{})
		go func() {
			defer close(done)
			next.ServeHTTP(mw, r.WithContext(ctx))
		}()

		select {
		case <-done:
			mw.mu.Lock()
			for k, vals := range mw.header {
				w.Header()[k] = vals
			}
			status := mw.status
			body := mw.buf.Bytes()
			mw.mu.Unlock()
			w.WriteHeader(status)
			if len(body) > 0 {
				_, _ = w.Write(body)
			}
		case <-ctx.Done():
			writeError(w, r, http.StatusGatewayTimeout, "request_timeout", "request exceeded configured timeout", nil)
			<-done
		}
	})
}

func readBoundedBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxBodyBytes
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, fmt.Errorf("%w: limit %d bytes", errBodyTooLarge, maxBytes)
		}
		return nil, err
	}
	return raw, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"internal_error","message":"failed to encode response","request_id":"req-encode"}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string, details []string) {
	writeJSON(w, status, ErrorResponse{
		Error: ErrorDetail{
			Code:      code,
			Message:   msg,
			RequestID: requestIDFromContext(r.Context()),
			Details:   details,
		},
	})
}
