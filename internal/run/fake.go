package run

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sync"
)

type fakeWorkspace struct {
	ws        Workspace
	files     map[string]string
	snapshots map[SnapshotID]map[string]string
	destroyed bool
}

// FakeExecutor is a deterministic in-memory Executor for tests above the kernel without Docker.
type FakeExecutor struct {
	mu                sync.Mutex
	nextSnapSeq       int64
	workspaces        map[string]*fakeWorkspace
	initialFiles      map[string]string
	postRestoreTamper map[string]struct {
		path    string
		content string
	}
}

// NewFakeExecutor creates a FakeExecutor with deterministic default workspace files.
func NewFakeExecutor() *FakeExecutor {
	return &FakeExecutor{
		workspaces: make(map[string]*fakeWorkspace),
		initialFiles: map[string]string{
			"README.md": "# revertly workspace\n",
		},
		postRestoreTamper: make(map[string]struct {
			path    string
			content string
		}),
	}
}

// SetInitialFiles replaces the baseline file map copied into newly prepared workspaces.
func (f *FakeExecutor) SetInitialFiles(files map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.initialFiles = maps.Clone(files)
}

// SetPostRestoreTamper injects a simulated corruption after Restore for testing state-hash mismatch detection.
func (f *FakeExecutor) SetPostRestoreTamper(runID, path, content string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.postRestoreTamper[runID] = struct {
		path    string
		content string
	}{path: path, content: content}
}

// Prepare initializes an in-memory workspace for run r.
func (f *FakeExecutor) Prepare(ctx context.Context, r Run) (Workspace, error) {
	if err := ctx.Err(); err != nil {
		return Workspace{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	wsPath := r.WorkspacePath
	if wsPath == "" {
		wsPath = filepath.Join("/mem/workspaces", r.ID)
	}
	ws := Workspace{
		RunID: r.ID,
		Path:  wsPath,
		ID:    "fake-ws-" + r.ID,
	}
	f.workspaces[r.ID] = &fakeWorkspace{
		ws:        ws,
		files:     maps.Clone(f.initialFiles),
		snapshots: make(map[SnapshotID]map[string]string),
	}
	return ws, nil
}

// Exec executes deterministic in-memory workspace operations (`write`, `delete`, `noop`).
func (f *FakeExecutor) Exec(ctx context.Context, ws Workspace, cmd Command, _ Limits) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{ExitCode: 1}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	state, ok := f.workspaces[ws.RunID]
	if !ok {
		return Result{ExitCode: 1}, fmt.Errorf("workspace for run %s not found", ws.RunID)
	}
	if state.destroyed {
		return Result{ExitCode: 1}, fmt.Errorf("workspace for run %s already destroyed", ws.RunID)
	}
	if len(cmd.Argv) == 0 {
		return Result{ExitCode: 1, Stderr: "empty command"}, errors.New("empty command")
	}

	switch cmd.Argv[0] {
	case "write":
		if len(cmd.Argv) < 3 {
			return Result{ExitCode: 1}, errors.New("write requires <path> <content>")
		}
		state.files[cmd.Argv[1]] = cmd.Argv[2]
		return Result{ExitCode: 0, Stdout: "wrote " + cmd.Argv[1]}, nil
	case "delete":
		if len(cmd.Argv) < 2 {
			return Result{ExitCode: 1}, errors.New("delete requires <path>")
		}
		delete(state.files, cmd.Argv[1])
		return Result{ExitCode: 0, Stdout: "deleted " + cmd.Argv[1]}, nil
	default:
		return Result{ExitCode: 0, Stdout: "ok"}, nil
	}
}

// Snapshot records an immutable copy of the workspace files.
func (f *FakeExecutor) Snapshot(ctx context.Context, ws Workspace) (SnapshotID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	state, ok := f.workspaces[ws.RunID]
	if !ok {
		return "", fmt.Errorf("workspace for run %s not found", ws.RunID)
	}
	f.nextSnapSeq++
	snapID := SnapshotID(fmt.Sprintf("snap-%s-%d", ws.RunID, f.nextSnapSeq))
	state.snapshots[snapID] = maps.Clone(state.files)
	return snapID, nil
}

// Restore reverts the workspace back to snapshot id (or recreates baseline in-memory state if matching snapID).
func (f *FakeExecutor) Restore(ctx context.Context, ws Workspace, id SnapshotID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if id == "" {
		return errors.New("snapshot id is required")
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	state, ok := f.workspaces[ws.RunID]
	if !ok {
		state = &fakeWorkspace{
			ws:        ws,
			files:     maps.Clone(f.initialFiles),
			snapshots: make(map[SnapshotID]map[string]string),
		}
		f.workspaces[ws.RunID] = state
	} else if snap, exists := state.snapshots[id]; exists {
		state.files = maps.Clone(snap)
	} else {
		return fmt.Errorf("snapshot %s not found for run %s", id, ws.RunID)
	}

	if tamper, hasTamper := f.postRestoreTamper[ws.RunID]; hasTamper {
		state.files[tamper.path] = tamper.content
	}
	return nil
}

// StateHash computes a canonical sha256 digest of the in-memory workspace state.
func (f *FakeExecutor) StateHash(ctx context.Context, ws Workspace) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	state, ok := f.workspaces[ws.RunID]
	if !ok {
		return "", fmt.Errorf("workspace for run %s not found", ws.RunID)
	}
	return hashFileMap(state.files), nil
}

// Destroy marks a fake workspace as torn down.
func (f *FakeExecutor) Destroy(ctx context.Context, ws Workspace) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if state, ok := f.workspaces[ws.RunID]; ok {
		state.destroyed = true
	}
	return nil
}

// IsDestroyed reports whether the fake workspace for runID was destroyed.
func (f *FakeExecutor) IsDestroyed(runID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	state, ok := f.workspaces[runID]
	if !ok {
		return false
	}
	return state.destroyed
}

func hashFileMap(files map[string]string) string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	h := sha256.New()
	for _, k := range keys {
		val := files[k]
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00%s\x00", k, len(val), val)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// MemoryOutbox is an in-memory Outbox implementation for tests and dev mode.
type MemoryOutbox struct {
	mu    sync.Mutex
	items map[string][]OutboxItem
}

// NewMemoryOutbox constructs an empty MemoryOutbox.
func NewMemoryOutbox() *MemoryOutbox {
	return &MemoryOutbox{
		items: make(map[string][]OutboxItem),
	}
}

// Stage appends item to runID's staged outbox queue.
func (o *MemoryOutbox) Stage(ctx context.Context, item OutboxItem) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.items[item.RunID] = append(o.items[item.RunID], item)
	return nil
}

// List returns staged outbox items for runID.
func (o *MemoryOutbox) List(ctx context.Context, runID string) ([]OutboxItem, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.items[runID]), nil
}

// Flush marks staged items for runID as executed under approvalDigest and clears the pending queue.
func (o *MemoryOutbox) Flush(ctx context.Context, runID string, approvalDigest string) ([]OutboxReceipt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if approvalDigest == "" {
		return nil, errors.New("approval digest is required to flush outbox")
	}
	o.mu.Lock()
	defer o.mu.Unlock()

	staged := o.items[runID]
	receipts := make([]OutboxReceipt, 0, len(staged))
	for _, item := range staged {
		receipts = append(receipts, OutboxReceipt{
			ItemID: item.ID,
			Status: "executed",
			Detail: "flushed under " + approvalDigest,
		})
	}
	delete(o.items, runID)
	return receipts, nil
}

// Drop discards all staged outbox items for runID.
func (o *MemoryOutbox) Drop(ctx context.Context, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.items, runID)
	return nil
}

// MemoryCompensator is an in-memory LIFO Compensator implementation for tests and dev mode.
type MemoryCompensator struct {
	mu       sync.Mutex
	steps    map[string][]CompensationStep
	executed map[string][]string
}

// NewMemoryCompensator constructs an empty MemoryCompensator.
func NewMemoryCompensator() *MemoryCompensator {
	return &MemoryCompensator{
		steps:    make(map[string][]CompensationStep),
		executed: make(map[string][]string),
	}
}

// Record registers a compensation step for runID.
func (c *MemoryCompensator) Record(ctx context.Context, step CompensationStep) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.steps[step.RunID] = append(c.steps[step.RunID], step)
	return nil
}

// List returns registered compensation steps for runID in registration order.
func (c *MemoryCompensator) List(ctx context.Context, runID string) ([]CompensationStep, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.steps[runID]), nil
}

// Compensate runs recorded steps for runID in reverse (LIFO) order and clears them.
func (c *MemoryCompensator) Compensate(ctx context.Context, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	list := c.steps[runID]
	for i := len(list) - 1; i >= 0; i-- {
		c.executed[runID] = append(c.executed[runID], list[i].ID)
	}
	delete(c.steps, runID)
	return nil
}

// Clear drops recorded compensations for runID without running them (used on Commit).
func (c *MemoryCompensator) Clear(ctx context.Context, runID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.steps, runID)
	return nil
}

// ExecutedOrder returns the compensation step IDs executed for runID during rollback.
func (c *MemoryCompensator) ExecutedOrder(runID string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.executed[runID])
}

// CompensatedCount returns how many compensation steps ran for runID.
func (c *MemoryCompensator) CompensatedCount(runID string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.executed[runID])
}
