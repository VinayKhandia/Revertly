package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/your-org/revertly/internal/approval"
)

type ctxKey string

const (
	requestIDCtxKey ctxKey = "revertly_request_id"
	approverCtxKey  ctxKey = "revertly_approver"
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

func requireApprovalCredential(creds map[string]approval.Approver, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			writeError(w, r, http.StatusUnauthorized, "unauthorized", "missing bearer token", nil)
			return
		}
		got := strings.TrimPrefix(auth, prefix)
		var (
			matched         bool
			matchedApprover approval.Approver
		)
		for tok, ap := range creds {
			if subtle.ConstantTimeCompare([]byte(got), []byte(tok)) == 1 {
				matched = true
				matchedApprover = ap
			}
		}
		if !matched {
			writeError(w, r, http.StatusUnauthorized, "unauthorized", "invalid bearer token", nil)
			return
		}
		ctx := context.WithValue(r.Context(), approverCtxKey, matchedApprover)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requireBearerToken(expected string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			writeError(w, r, http.StatusUnauthorized, "unauthorized", "missing bearer token", nil)
			return
		}
		got := strings.TrimPrefix(auth, prefix)
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			writeError(w, r, http.StatusUnauthorized, "unauthorized", "invalid bearer token", nil)
			return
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
