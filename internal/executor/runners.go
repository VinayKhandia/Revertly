package executor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/your-org/revertly/internal/compensation"
	"github.com/your-org/revertly/internal/outbox"
	"github.com/your-org/revertly/internal/run"
	"github.com/your-org/revertly/internal/store"
)

// PullRequestInput carries arguments to create a pull request through a ForgeProvider.
type PullRequestInput struct {
	RunID          string
	IdempotencyKey string
	Repo           string
	Title          string
	Body           string
	HeadBranch     string
	BaseBranch     string
}

// CommentInput carries arguments to post an external comment through a ForgeProvider.
type CommentInput struct {
	RunID          string
	IdempotencyKey string
	TargetID       string
	Body           string
}

// CommentResult captures a created comment identifier and body.
type CommentResult struct {
	ID             string `json:"id"`
	IdempotencyKey string `json:"idempotency_key"`
	TargetID       string `json:"target_id"`
	Body           string `json:"body"`
	Deleted        bool   `json:"deleted"`
}

// ForgeProvider abstracts code-hosting PR and comment APIs (GitHub/GitLab/FakeForge).
type ForgeProvider interface {
	CreatePR(ctx context.Context, in PullRequestInput) (store.PullRequestRecord, error)
	GetPRByKey(ctx context.Context, idempotencyKey string) (store.PullRequestRecord, bool, error)
	PostComment(ctx context.Context, in CommentInput) (CommentResult, error)
	DeleteComment(ctx context.Context, commentID string) error
	GetComment(ctx context.Context, commentID string) (CommentResult, bool, error)
}

// MessageInput carries arguments to send a message via a MessagingProvider.
type MessageInput struct {
	RunID          string
	IdempotencyKey string
	Recipient      string
	Text           string
}

// MessageResult captures a sent message receipt.
type MessageResult struct {
	ID             string `json:"id"`
	IdempotencyKey string `json:"idempotency_key"`
	Recipient      string `json:"recipient"`
	Text           string `json:"text"`
	SentAt         string `json:"sent_at"`
}

// MessagingProvider abstracts notification APIs (Slack/Teams/LogMessaging).
type MessagingProvider interface {
	SendMessage(ctx context.Context, in MessageInput) (MessageResult, error)
	FindMessageByKey(ctx context.Context, idempotencyKey string) (MessageResult, bool, error)
}

// FakeForgeProvider records opened pull requests in store.Store so demos display PRs appearing at Commit,
// and tracks comments in memory with inverse DeleteComment compensation support.
type FakeForgeProvider struct {
	store    store.Store
	mu       sync.Mutex
	comments map[string]CommentResult
	byKey    map[string]string
}

// NewFakeForgeProvider constructs a local FakeForgeProvider backed by st for persistent PR storage.
func NewFakeForgeProvider(st store.Store) *FakeForgeProvider {
	return &FakeForgeProvider{
		store:    st,
		comments: make(map[string]CommentResult),
		byKey:    make(map[string]string),
	}
}

// CreatePR records a pull request in store.Store idempotently by idempotency_key.
func (f *FakeForgeProvider) CreatePR(ctx context.Context, in PullRequestInput) (store.PullRequestRecord, error) {
	if existing, ok, err := f.store.GetPullRequestByKey(ctx, in.IdempotencyKey); err != nil {
		return store.PullRequestRecord{}, err
	} else if ok {
		return existing, nil
	}

	id, err := randomHexID("pr")
	if err != nil {
		return store.PullRequestRecord{}, err
	}
	repo := nonEmpty(in.Repo, "local/repo")
	baseBranch := nonEmpty(in.BaseBranch, "main")
	rec := store.PullRequestRecord{
		ID:             id,
		RunID:          in.RunID,
		IdempotencyKey: in.IdempotencyKey,
		Repo:           repo,
		Title:          nonEmpty(in.Title, "Revertly run "+in.RunID),
		Body:           in.Body,
		HeadBranch:     in.HeadBranch,
		BaseBranch:     baseBranch,
		URL:            fmt.Sprintf("https://fake-forge.local/%s/pull/%s", repo, id),
		State:          "open",
		CreatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := f.store.SavePullRequest(ctx, rec); err != nil {
		return store.PullRequestRecord{}, err
	}
	return rec, nil
}

// GetPRByKey retrieves a previously opened Fake Forge pull request by idempotency key.
func (f *FakeForgeProvider) GetPRByKey(ctx context.Context, idempotencyKey string) (store.PullRequestRecord, bool, error) {
	return f.store.GetPullRequestByKey(ctx, idempotencyKey)
}

// PostComment records a simulated comment idempotently in memory.
func (f *FakeForgeProvider) PostComment(_ context.Context, in CommentInput) (CommentResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if cid, ok := f.byKey[in.IdempotencyKey]; ok {
		return f.comments[cid], nil
	}
	cid, err := randomHexID("cmt")
	if err != nil {
		return CommentResult{}, err
	}
	res := CommentResult{
		ID:             cid,
		IdempotencyKey: in.IdempotencyKey,
		TargetID:       in.TargetID,
		Body:           in.Body,
	}
	f.comments[cid] = res
	if in.IdempotencyKey != "" {
		f.byKey[in.IdempotencyKey] = cid
	}
	return res, nil
}

// DeleteComment deletes a previously posted comment (inverse compensation for post_comment).
func (f *FakeForgeProvider) DeleteComment(_ context.Context, commentID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	c, ok := f.comments[commentID]
	if !ok {
		return fmt.Errorf("comment %q not found", commentID)
	}
	c.Deleted = true
	f.comments[commentID] = c
	return nil
}

// GetComment returns a stored comment by ID for inspection in tests.
func (f *FakeForgeProvider) GetComment(_ context.Context, commentID string) (CommentResult, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.comments[commentID]
	return c, ok, nil
}

// LogMessagingProvider is a fake/log-only MessagingProvider with idempotency tracking.
type LogMessagingProvider struct {
	mu       sync.Mutex
	messages []MessageResult
	byKey    map[string]MessageResult
}

// NewLogMessagingProvider constructs a LogMessagingProvider.
func NewLogMessagingProvider() *LogMessagingProvider {
	return &LogMessagingProvider{
		byKey: make(map[string]MessageResult),
	}
}

// SendMessage records a message delivery idempotently.
func (m *LogMessagingProvider) SendMessage(_ context.Context, in MessageInput) (MessageResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if prev, ok := m.byKey[in.IdempotencyKey]; ok {
		return prev, nil
	}
	id, err := randomHexID("msg")
	if err != nil {
		return MessageResult{}, err
	}
	res := MessageResult{
		ID:             id,
		IdempotencyKey: in.IdempotencyKey,
		Recipient:      in.Recipient,
		Text:           in.Text,
		SentAt:         time.Now().UTC().Format(time.RFC3339Nano),
	}
	m.messages = append(m.messages, res)
	if in.IdempotencyKey != "" {
		m.byKey[in.IdempotencyKey] = res
	}
	return res, nil
}

// FindMessageByKey checks whether a message with idempotencyKey was already delivered.
func (m *LogMessagingProvider) FindMessageByKey(_ context.Context, idempotencyKey string) (MessageResult, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res, ok := m.byKey[idempotencyKey]
	return res, ok, nil
}

// Messages returns a copy of all logged messages.
func (m *LogMessagingProvider) Messages() []MessageResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.messages)
}

// DefaultRunner implements outbox.EffectRunner and compensation.CompensationRunner across
// host git_push, open_pr, send_message, post_comment, and inverse delete_comment.
type DefaultRunner struct {
	forge   ForgeProvider
	msg     MessagingProvider
	gitBin  string
	mu      sync.Mutex
	callLog *[]string
}

// NewDefaultRunner constructs an execution broker EffectRunner + CompensationRunner.
func NewDefaultRunner(forge ForgeProvider, msg MessagingProvider, callLog *[]string) *DefaultRunner {
	return &DefaultRunner{
		forge:   forge,
		msg:     msg,
		gitBin:  "git",
		callLog: callLog,
	}
}

func (r *DefaultRunner) recordCall(name string) {
	if r.callLog == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	*r.callLog = append(*r.callLog, name)
}

// Execute dispatches an approved outbox entry via its corresponding host/provider runner.
func (r *DefaultRunner) Execute(ctx context.Context, item outbox.Entry) (run.OutboxReceipt, error) {
	r.recordCall(item.ContractName)

	switch item.ContractName {
	case "git_push":
		return r.execGitPush(ctx, item)
	case "open_pr":
		return r.execOpenPR(ctx, item)
	case "send_message":
		return r.execSendMessage(ctx, item)
	case "post_comment":
		cmt, err := r.execPostComment(ctx, item.RunID, item.IdempotencyKey, item.Params)
		if err != nil {
			return run.OutboxReceipt{}, err
		}
		return run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: cmt.ID}, nil
	default:
		return run.OutboxReceipt{}, fmt.Errorf("no effect runner registered for contract %q", item.ContractName)
	}
}

// Check verifies whether item.IdempotencyKey already completed externally before a crash.
func (r *DefaultRunner) Check(ctx context.Context, item outbox.Entry) (outbox.CheckResult, error) {
	switch item.ContractName {
	case "open_pr":
		if r.forge == nil {
			return outbox.CheckResult{}, errors.New("forge provider not configured")
		}
		pr, ok, err := r.forge.GetPRByKey(ctx, item.IdempotencyKey)
		if err != nil {
			return outbox.CheckResult{}, err
		}
		if !ok {
			return outbox.CheckResult{Executed: false}, nil
		}
		return outbox.CheckResult{
			Executed: true,
			Receipt:  run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: pr.URL},
		}, nil
	case "send_message":
		if r.msg == nil {
			return outbox.CheckResult{}, errors.New("messaging provider not configured")
		}
		res, ok, err := r.msg.FindMessageByKey(ctx, item.IdempotencyKey)
		if err != nil {
			return outbox.CheckResult{}, err
		}
		if !ok {
			return outbox.CheckResult{Executed: false}, nil
		}
		return outbox.CheckResult{
			Executed: true,
			Receipt:  run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: res.ID},
		}, nil
	case "git_push":
		ok, detail, err := r.checkGitPush(ctx, item)
		if err != nil || !ok {
			return outbox.CheckResult{Executed: false}, err
		}
		return outbox.CheckResult{
			Executed: true,
			Receipt:  run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: detail},
		}, nil
	default:
		return outbox.CheckResult{Executed: false}, nil
	}
}

// CompensateStep runs an inverse compensation action during Rollback.
func (r *DefaultRunner) CompensateStep(ctx context.Context, entry compensation.Entry) error {
	switch entry.CompensationAction {
	case "delete_comment":
		if r.forge == nil {
			return errors.New("forge provider not configured")
		}
		cid := strParam(entry.InverseParams, "comment_id")
		if cid == "" {
			return errors.New("delete_comment requires comment_id in inverse params")
		}
		return r.forge.DeleteComment(ctx, cid)
	default:
		return fmt.Errorf("unsupported compensation action %q", entry.CompensationAction)
	}
}

func (r *DefaultRunner) execGitPush(ctx context.Context, item outbox.Entry) (run.OutboxReceipt, error) {
	repoDir := strParam(item.Params, "repo_dir")
	remote := nonEmpty(strParam(item.Params, "remote"), "origin")
	branch := strParam(item.Params, "branch")
	if repoDir == "" || branch == "" {
		return run.OutboxReceipt{}, errors.New("git_push requires repo_dir and branch")
	}
	if !isSafeGitRef(remote) || !isSafeGitRef(branch) {
		return run.OutboxReceipt{}, fmt.Errorf("unsafe git push remote/branch (%q, %q)", remote, branch)
	}
	// Host broker executes git push using host credentials, never inside container.
	// #nosec G204 -- invokes host git push with validated ref names and "--" separator
	cmd := exec.CommandContext(ctx, r.gitBin, "-C", repoDir, "push", "--", remote, branch)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return run.OutboxReceipt{}, fmt.Errorf("git push failed: %w\n%s", err, strings.TrimSpace(string(out)))
	}
	return run.OutboxReceipt{
		ItemID: item.ID,
		Status: "executed",
		Detail: fmt.Sprintf("pushed %s to %s", branch, remote),
	}, nil
}

func (r *DefaultRunner) checkGitPush(ctx context.Context, item outbox.Entry) (bool, string, error) {
	repoDir := strParam(item.Params, "repo_dir")
	remote := nonEmpty(strParam(item.Params, "remote"), "origin")
	branch := strParam(item.Params, "branch")
	if repoDir == "" || branch == "" || !isSafeGitRef(remote) || !isSafeGitRef(branch) {
		return false, "", nil
	}
	// #nosec G204 -- resolves local branch SHA via fixed git args
	localOut, err := exec.CommandContext(ctx, r.gitBin, "-C", repoDir, "rev-parse", "--verify", "refs/heads/"+branch).Output()
	if err != nil {
		return false, "", nil
	}
	localSHA := strings.TrimSpace(string(localOut))
	// #nosec G204 -- checks remote branch SHA via fixed git ls-remote args
	remoteOut, err := exec.CommandContext(ctx, r.gitBin, "-C", repoDir, "ls-remote", "--heads", remote, branch).Output()
	if err != nil {
		return false, "", err
	}
	fields := strings.Fields(string(remoteOut))
	if len(fields) >= 1 && fields[0] == localSHA {
		return true, fmt.Sprintf("verified %s on %s (%s)", branch, remote, localSHA), nil
	}
	return false, "", nil
}

func (r *DefaultRunner) execOpenPR(ctx context.Context, item outbox.Entry) (run.OutboxReceipt, error) {
	if r.forge == nil {
		return run.OutboxReceipt{}, errors.New("forge provider not configured")
	}
	pr, err := r.forge.CreatePR(ctx, PullRequestInput{
		RunID:          item.RunID,
		IdempotencyKey: item.IdempotencyKey,
		Repo:           strParam(item.Params, "repo"),
		Title:          strParam(item.Params, "title"),
		Body:           strParam(item.Params, "body"),
		HeadBranch:     strParam(item.Params, "branch"),
		BaseBranch:     strParam(item.Params, "base_branch"),
	})
	if err != nil {
		return run.OutboxReceipt{}, err
	}
	return run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: pr.URL}, nil
}

func (r *DefaultRunner) execSendMessage(ctx context.Context, item outbox.Entry) (run.OutboxReceipt, error) {
	if r.msg == nil {
		return run.OutboxReceipt{}, errors.New("messaging provider not configured")
	}
	res, err := r.msg.SendMessage(ctx, MessageInput{
		RunID:          item.RunID,
		IdempotencyKey: item.IdempotencyKey,
		Recipient:      strParam(item.Params, "recipient"),
		Text:           strParam(item.Params, "text"),
	})
	if err != nil {
		return run.OutboxReceipt{}, err
	}
	return run.OutboxReceipt{ItemID: item.ID, Status: "executed", Detail: res.ID}, nil
}

func (r *DefaultRunner) execPostComment(ctx context.Context, runID, idempKey string, params map[string]any) (CommentResult, error) {
	if r.forge == nil {
		return CommentResult{}, errors.New("forge provider not configured")
	}
	return r.forge.PostComment(ctx, CommentInput{
		RunID:          runID,
		IdempotencyKey: idempKey,
		TargetID:       strParam(params, "target_id"),
		Body:           strParam(params, "body"),
	})
}

func strParam(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func isSafeGitRef(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\r\n\x00") || strings.Contains(s, "..") {
		return false
	}
	return true
}

func randomHexID(prefix string) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b[:])), nil
}
