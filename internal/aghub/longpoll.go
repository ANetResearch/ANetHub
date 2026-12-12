package aghub

import (
	"sync"
)

// The long poll of POST /relay/poll (connectivity v2, 3.1.8).
//
// In wire 4 the poll takes one more member, wait_ms (0 to MaxWaitMS). When
// the page it asks for is empty, the hub holds the request until a row for
// the caller is committed, and answers that page, or until wait_ms is over,
// and answers the empty page. One request per AID waits at a time: a newer
// one ends the older with its empty page. A wire-3 request that carries
// wait_ms is refused as one with any other unknown member (400
// bad_request), so the light node's poll is decoded exactly as before.
//
// The liveness of a caller that sends wait_ms is written at most once an
// hour (SeenSubscribed); that of a short poll at every poll, as before.

// MaxWaitMS is the longest a long poll may ask to be held, in ms: below the
// reverse proxy's read timeout (proxy_read_timeout 300 s) and the node's
// own request timeout.
const MaxWaitMS = 25_000

// RelayPollRequestV4 is the wire-4 /relay/poll body: the wire-3 members and
// wait_ms.
type RelayPollRequestV4 struct {
	Limit   int     `json:"limit,omitempty"`
	AfterID int64   `json:"after_id,omitempty"`
	WaitMS  *uint64 `json:"wait_ms,omitempty"`
}

// pollWaiters holds the one waiting long poll of each AID.
type pollWaiters struct {
	mu    sync.Mutex
	byAID map[string]*pollWaiter
}

func newPollWaiters() *pollWaiters { return &pollWaiters{byAID: map[string]*pollWaiter{}} }

// pollWaiter is one waiting long poll: mail is signalled when a row for its
// AID is committed, preempted is closed when a newer long poll of the AID
// takes its place.
type pollWaiter struct {
	aid       string
	mail      chan struct{}
	preempted chan struct{}
	once      sync.Once
}

func (w *pollWaiter) busMail(string, int64) {
	select {
	case w.mail <- struct{}{}:
	default:
	}
}

func (w *pollWaiter) busNotice(string, []byte) {}

func (w *pollWaiter) preempt() { w.once.Do(func() { close(w.preempted) }) }

// enter makes a new waiter the AID's, ending the one before it.
func (p *pollWaiters) enter(aid string) *pollWaiter {
	w := &pollWaiter{aid: aid, mail: make(chan struct{}, 1), preempted: make(chan struct{})}
	p.mu.Lock()
	old := p.byAID[aid]
	p.byAID[aid] = w
	p.mu.Unlock()
	if old != nil {
		old.preempt()
	}
	return w
}

// end ends the waiting long poll of aid, if any (a key event or a
// deregistration): it answers after checking the AID again.
func (p *pollWaiters) end(aid string) {
	p.mu.Lock()
	w := p.byAID[aid]
	p.mu.Unlock()
	if w != nil {
		w.preempt()
	}
}

// leave forgets w, if it is still the AID's waiter.
func (p *pollWaiters) leave(w *pollWaiter) {
	p.mu.Lock()
	if p.byAID[w.aid] == w {
		delete(p.byAID, w.aid)
	}
	p.mu.Unlock()
}
