// Package demo provides shared runtime helpers (event streaming, Gemini/mock
// ADK model wiring, CORS/HTTP utilities, and SD-JWT chain inspection) for the
// interactive ucp-ap2-go samples.
package demo

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const defaultRingSize = 256

// ProtocolEvent represents a single observable hop or verification event
// emitted by a sample role or telemetry hook for live SSE streaming.
type ProtocolEvent struct {
	ID        int64     `json:"id"`
	Seq       int64     `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	Protocol  string    `json:"protocol"`
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary"`
	Status    string    `json:"status"`
	Detail    any       `json:"detail,omitempty"`
}

// EventBus maintains a bounded ring buffer of recent protocol events and fans
// out live updates to SSE subscribers.
type EventBus struct {
	mu        sync.RWMutex
	maxSize   int
	events    []ProtocolEvent
	nextSeq   atomic.Int64
	subs      map[chan ProtocolEvent]struct{}
	listeners map[int64]func(ProtocolEvent)
	nextLisID int64
	keepIntv  time.Duration
}

// NewEventBus creates an EventBus retaining at most maxSize recent events.
func NewEventBus(maxSize int) *EventBus {
	if maxSize <= 0 {
		maxSize = defaultRingSize
	}
	return &EventBus{
		maxSize:   maxSize,
		events:    make([]ProtocolEvent, 0, maxSize),
		subs:      make(map[chan ProtocolEvent]struct{}),
		listeners: make(map[int64]func(ProtocolEvent)),
		keepIntv:  15 * time.Second,
	}
}

// AddListener registers a callback invoked synchronously whenever an event is
// published or the bus is reset (useful for browser WASM bridges).
func (b *EventBus) AddListener(fn func(ProtocolEvent)) func() {
	if fn == nil {
		return func() {}
	}
	b.mu.Lock()
	id := b.nextLisID
	b.nextLisID++
	b.listeners[id] = fn
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		delete(b.listeners, id)
		b.mu.Unlock()
	}
}

// Publish records ev in the ring buffer and broadcasts it non-blockingly to all
// connected SSE subscribers.
func (b *EventBus) Publish(ev ProtocolEvent) ProtocolEvent {
	seq := b.nextSeq.Add(1)
	ev.ID = seq
	ev.Seq = seq
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Status == "" {
		ev.Status = "ok"
	}

	b.mu.Lock()
	if len(b.events) >= b.maxSize {
		copy(b.events, b.events[1:])
		b.events[len(b.events)-1] = ev
	} else {
		b.events = append(b.events, ev)
	}
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
			// Drop oldest event for slow subscribers instead of blocking producers.
		}
	}
	var listeners []func(ProtocolEvent)
	if len(b.listeners) > 0 {
		listeners = make([]func(ProtocolEvent), 0, len(b.listeners))
		for _, fn := range b.listeners {
			listeners = append(listeners, fn)
		}
	}
	b.mu.Unlock()
	for _, fn := range listeners {
		fn(ev)
	}
	return ev
}

// History returns a snapshot of retained protocol events in chronological order.
func (b *EventBus) History() []ProtocolEvent {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]ProtocolEvent, len(b.events))
	copy(out, b.events)
	return out
}

// Reset clears the retained ring buffer and emits a synthetic reset control
// event so connected UIs can clear their timelines.
func (b *EventBus) Reset() {
	b.mu.Lock()
	b.events = b.events[:0]
	resetEv := ProtocolEvent{
		ID:        b.nextSeq.Add(1),
		Seq:       b.nextSeq.Load(),
		Timestamp: time.Now().UTC(),
		From:      "system",
		To:        "ui",
		Protocol:  "SYSTEM",
		Kind:      "reset",
		Summary:   "Session state and protocol timeline reset",
		Status:    "info",
	}
	for ch := range b.subs {
		select {
		case ch <- resetEv:
		default:
		}
	}
	var listeners []func(ProtocolEvent)
	if len(b.listeners) > 0 {
		listeners = make([]func(ProtocolEvent), 0, len(b.listeners))
		for _, fn := range b.listeners {
			listeners = append(listeners, fn)
		}
	}
	b.mu.Unlock()
	for _, fn := range listeners {
		fn(resetEv)
	}
}

// Subscribe registers a buffered event channel and returns an unsubscribe func.
func (b *EventBus) Subscribe() (chan ProtocolEvent, func()) {
	ch := make(chan ProtocolEvent, 64)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
}

// ServeSSE replays retained history and streams live protocol events as
// Server-Sent Events until the client disconnects.
func (b *EventBus) ServeSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsubscribe := b.Subscribe()
	defer unsubscribe()

	// Replay retained history first.
	history := b.History()
	lastSeen := int64(0)
	for _, ev := range history {
		if err := writeSSEEvent(w, ev); err != nil {
			return
		}
		if ev.ID > lastSeen {
			lastSeen = ev.ID
		}
	}
	flusher.Flush()

	ticker := time.NewTicker(b.keepIntv)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			if ev.ID <= lastSeen {
				continue
			}
			lastSeen = ev.ID
			if err := writeSSEEvent(w, ev); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeSSEEvent(w http.ResponseWriter, ev ProtocolEvent) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.ID, data)
	return err
}
