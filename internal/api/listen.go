package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/your-org/revertly/internal/auth"
)

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 15 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	defaultShutdownTimeout   = 5 * time.Second
)

// ServeAgentUnix serves the Agent Plane over a 0600 Unix domain socket at socketPath until ctx is canceled.
func (s *Server) ServeAgentUnix(ctx context.Context, socketPath string, ready chan<- struct{}) error {
	cleanPath := filepath.Clean(socketPath)
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return fmt.Errorf("create agent socket dir: %w", err)
	}
	if err := os.RemoveAll(cleanPath); err != nil {
		return fmt.Errorf("remove stale agent socket: %w", err)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "unix", cleanPath)
	if err != nil {
		return fmt.Errorf("listen agent unix %s: %w", cleanPath, err)
	}
	if err := os.Chmod(cleanPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod agent unix socket %s: %w", cleanPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(cleanPath)
	}()

	srv := &http.Server{
		Handler:           s.AgentHandler(),
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}
	return serveHTTPUntilCancel(ctx, ln, srv, ready)
}

// ServeAgentLoopback serves the Agent Plane on a verified loopback TCP address until ctx is canceled.
func (s *Server) ServeAgentLoopback(ctx context.Context, addr string, ready chan<- struct{}) error {
	if err := auth.CheckLoopbackAddr(addr); err != nil {
		return err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen agent tcp %s: %w", addr, err)
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		Handler:           s.AgentHandler(),
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}
	return serveHTTPUntilCancel(ctx, ln, srv, ready)
}

// ListenApprovalLoopback validates that addr binds to loopback only and opens a TCP listener.
func ListenApprovalLoopback(addr string) (net.Listener, error) {
	if err := auth.CheckLoopbackAddr(addr); err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen approval tcp %s: %w", addr, err)
	}
	return ln, nil
}

// ServeApprovalListener serves the Approval Plane over a pre-bound loopback listener until ctx is canceled.
func (s *Server) ServeApprovalListener(ctx context.Context, ln net.Listener, ready chan<- struct{}) error {
	if ln == nil {
		return errors.New("listener is required")
	}
	if err := auth.CheckLoopbackAddr(ln.Addr().String()); err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		Handler:           s.ApprovalHandler(),
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}
	return serveHTTPUntilCancel(ctx, ln, srv, ready)
}

// ServeApprovalLoopback serves the Approval Plane strictly on a verified loopback TCP address until ctx is canceled.
// It fails closed if addr binds to non-loopback interfaces (such as 0.0.0.0 or ::).
func (s *Server) ServeApprovalLoopback(ctx context.Context, addr string, ready chan<- struct{}) error {
	ln, err := ListenApprovalLoopback(addr)
	if err != nil {
		return err
	}
	return s.ServeApprovalListener(ctx, ln, ready)
}

func serveHTTPUntilCancel(ctx context.Context, ln net.Listener, srv *http.Server, ready chan<- struct{}) error {
	if ready != nil {
		close(ready)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
