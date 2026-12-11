package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/your-org/revertly/internal/ledger"
)

const (
	defaultListenerBufferSize = 64
	defaultSSEHistorySize     = 1024
)

// StreamEvent represents one frame delivered over GET /events SSE.
type StreamEvent struct {
	ID        int64          `json:"id"`
	Type      string         `json:"type"`
	RunID     string         `json:"run_id,omitempty"`
	Timestamp string         `json:"timestamp"`
	Payload   map[string]any `json:"payload"`
}

// GapInfo is emitted when a Last-Event-ID cursor predates the retained in-memory replay buffer.
type GapInfo struct {
	RequestedLastEventID int64  `json:"requested_last_event_id"`
	EarliestRetainedID   int64  `json:"earliest_retained_id"`
	Reason               string `json:"reason"`
}

// SSESubscription represents a registered client listener attached to SSEHub.
type SSESubscription struct {
	id      uint64
	runID   string
	ch      chan StreamEvent
	dropped atomic.Int64
	mu      sync.Mutex
	closed  bool
}

// Events returns the read-only bounded event channel for this subscriber.
func (s *SSESubscription) Events() <-chan StreamEvent {
	return s.ch
}

// Dropped returns the count of events evicted from this subscriber's buffer under drop-oldest.
func (s *SSESubscription) Dropped() int64 {
	return s.dropped.Load()
}

// SSEHub manages live SSE fan-out with bounded per-listener queues, Last-Event-ID resume,
// and a non-blocking drop-oldest slow-consumer policy.
type SSEHub struct {
	mu              sync.Mutex
	nextEventID     int64
	nextSubID       uint64
	listenerBufSize int
	historySize     int
	history         []StreamEvent
	subs            map[uint64]*SSESubscription
	dropped         atomic.Int64
	redactor        ledger.Redactor
}

// NewSSEHub creates an SSEHub with listenerBufSize capacity per subscriber and historySize retained events.
func NewSSEHub(listenerBufSize, historySize int) *SSEHub {
	if listenerBufSize <= 0 {
		listenerBufSize = defaultListenerBufferSize
	}
	if historySize <= 0 {
		historySize = defaultSSEHistorySize
	}
	return &SSEHub{
		listenerBufSize: listenerBufSize,
		historySize:     historySize,
		history:         make([]StreamEvent, 0, historySize),
		subs:            make(map[uint64]*SSESubscription),
		redactor:        ledger.DefaultRedactor{},
	}
}

// DroppedCount returns the cumulative number of per-listener buffered events dropped across all subscribers.
func (h *SSEHub) DroppedCount() int64 {
	return h.dropped.Load()
}

// Publish records evType into the replay history ring and broadcasts non-blockingly to subscribers.
// When a slow subscriber's bounded queue is full, Publish drops the oldest queued event (drop-oldest)
// so kernel handlers never stall.
func (h *SSEHub) Publish(evType, runID string, payload map[string]any) StreamEvent {
	cleanPayload := redactMap(h.redactor, payload)

	h.mu.Lock()
	h.nextEventID++
	ev := StreamEvent{
		ID:        h.nextEventID,
		Type:      evType,
		RunID:     strings.TrimSpace(runID),
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Payload:   cleanPayload,
	}
	h.history = append(h.history, ev)
	if len(h.history) > h.historySize {
		copy(h.history, h.history[len(h.history)-h.historySize:])
		h.history = h.history[:h.historySize]
	}
	subs := make([]*SSESubscription, 0, len(h.subs))
	for _, sub := range h.subs {
		if sub.runID == "" || sub.runID == ev.RunID {
			subs = append(subs, sub)
		}
	}
	h.mu.Unlock()

	for _, sub := range subs {
		h.enqueueNonBlocking(sub, ev)
	}
	return ev
}

func (h *SSEHub) enqueueNonBlocking(sub *SSESubscription, ev StreamEvent) {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.closed {
		return
	}
	select {
	case sub.ch <- ev:
		return
	default:
		// Drop-oldest policy: pop one stale entry from the full per-listener buffer to admit latest state.
		select {
		case <-sub.ch:
			sub.dropped.Add(1)
			h.dropped.Add(1)
		default:
		}
		select {
		case sub.ch <- ev:
		default:
			sub.dropped.Add(1)
			h.dropped.Add(1)
		}
	}
}

// Subscribe attaches a listener with optional Last-Event-ID resume and optional run_id filter.
func (h *SSEHub) Subscribe(afterID int64, hasAfter bool, runIDFilter ...string) (*SSESubscription, []StreamEvent, *GapInfo) {
	filter := ""
	if len(runIDFilter) > 0 {
		filter = strings.TrimSpace(runIDFilter[0])
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.nextSubID++
	sub := &SSESubscription{
		id:    h.nextSubID,
		runID: filter,
		ch:    make(chan StreamEvent, h.listenerBufSize),
	}
	h.subs[sub.id] = sub

	if !hasAfter {
		return sub, nil, nil
	}

	var gap *GapInfo
	if len(h.history) > 0 && afterID+1 < h.history[0].ID {
		gap = &GapInfo{
			RequestedLastEventID: afterID,
			EarliestRetainedID:   h.history[0].ID,
			Reason:               "Last-Event-ID predates in-memory ring buffer; use GET /runs/{id}/events for durable history",
		}
	}

	replay := make([]StreamEvent, 0)
	for _, ev := range h.history {
		if ev.ID <= afterID {
			continue
		}
		if filter == "" || ev.RunID == filter {
			replay = append(replay, ev)
		}
	}
	return sub, replay, gap
}

// Unsubscribe removes sub from active subscribers and closes its buffer channel safely.
func (h *SSEHub) Unsubscribe(sub *SSESubscription) {
	if sub == nil {
		return
	}
	h.mu.Lock()
	delete(h.subs, sub.id)
	h.mu.Unlock()

	sub.mu.Lock()
	if !sub.closed {
		sub.closed = true
		close(sub.ch)
	}
	sub.mu.Unlock()
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	var (
		afterID  int64
		hasAfter bool
	)
	if rawID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawID != "" {
		parsed, err := strconv.ParseInt(rawID, 10, 64)
		if err != nil || parsed < 0 {
			writeError(w, r, http.StatusBadRequest, "invalid_request", "Last-Event-ID must be a non-negative integer", nil)
			return
		}
		afterID = parsed
		hasAfter = true
	}

	runFilter := strings.TrimSpace(r.URL.Query().Get("run_id"))

	// Exempt long-lived SSE response from server write deadlines.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flushSSE(w, rc)

	sub, replay, gap := s.hub.Subscribe(afterID, hasAfter, runFilter)
	defer s.hub.Unsubscribe(sub)

	if gap != nil {
		gapPayload := StreamEvent{
			ID:        gap.EarliestRetainedID,
			Type:      "gap",
			RunID:     runFilter,
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			Payload: map[string]any{
				"requested_last_event_id": gap.RequestedLastEventID,
				"earliest_retained_id":    gap.EarliestRetainedID,
				"reason":                  gap.Reason,
			},
		}
		if err := writeSSEFrame(w, rc, gapPayload); err != nil {
			return
		}
	}

	lastSentID := afterID
	for _, ev := range replay {
		if err := writeSSEFrame(w, rc, ev); err != nil {
			return
		}
		if ev.ID > lastSentID {
			lastSentID = ev.ID
		}
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-sub.Events():
			if !ok {
				return
			}
			if ev.ID <= lastSentID {
				continue
			}
			if err := writeSSEFrame(w, rc, ev); err != nil {
				return
			}
			lastSentID = ev.ID
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flushSSE(w, rc)
		}
	}
}

func writeSSEFrame(w http.ResponseWriter, rc *http.ResponseController, ev StreamEvent) error {
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, raw); err != nil {
		return err
	}
	flushSSE(w, rc)
	return nil
}

func flushSSE(w http.ResponseWriter, rc *http.ResponseController) {
	if err := rc.Flush(); err != nil {
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}
}

func redactMap(r ledger.Redactor, in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return map[string]any{}
	}
	redacted := r.Redact(string(raw))
	var out map[string]any
	if err := json.Unmarshal([]byte(redacted), &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}
