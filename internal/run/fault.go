package run

import (
	"context"
	"testing"
)

// FaultPoint identifies deterministic test-only crash injection points across the run lifecycle.
type FaultPoint string

const (
	// FaultAfterIntent triggers immediately after writing a ledger intent before recording a result.
	FaultAfterIntent FaultPoint = "after_intent"
	// FaultAfterExec triggers immediately after sandbox command execution while a run remains executing.
	FaultAfterExec FaultPoint = "after_exec"
	// FaultMidCommit triggers during outbox commit execution before finalizing done/committed state.
	FaultMidCommit FaultPoint = "mid_commit"
	// FaultMidRollback triggers during rollback after compensation/outbox drop before snapshot restore completes.
	FaultMidRollback FaultPoint = "mid_rollback"
)

// FaultFunc handles a test-only fault injection point for runID.
type FaultFunc func(ctx context.Context, point FaultPoint, runID string)

type faultInjectorKey struct{}

// WithFaultInjector binds a test-only fault injection callback to ctx.
// Outside `go test` (`testing.Testing() == false`), it returns ctx unchanged.
func WithFaultInjector(ctx context.Context, fn FaultFunc) context.Context {
	if !testing.Testing() || fn == nil {
		return ctx
	}
	return context.WithValue(ctx, faultInjectorKey{}, fn)
}

// InjectTestFault invokes any fault injector registered on ctx when running under `go test`.
// Production binaries compiled with `go build` have `testing.Testing() == false` so this is a strict no-op.
func InjectTestFault(ctx context.Context, point FaultPoint, runID string) {
	if !testing.Testing() || ctx == nil {
		return
	}
	if fn, ok := ctx.Value(faultInjectorKey{}).(FaultFunc); ok && fn != nil {
		fn(ctx, point, runID)
	}
}
