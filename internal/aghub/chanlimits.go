package aghub

import (
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The connection budgets of the push and watch channels (connectivity v2,
// 3.1.6 and 3.2; second review N-5).
//
// Every budget is decided when the upgrade request arrives, before the
// connection is accepted, so a refusal is an ordinary wire-3 error body
// (503 overloaded or 429 rate_limited with Retry-After) and costs the hub
// nothing it keeps. A connection holds its place until it ends.
//
// Push: at most PushMax connections; of them at most PushMaxPending without
// an accepted sub (pending), and per client address (an IPv4 address or an
// IPv6 /64, clientIP) at most PushPendingPerAddr pending and
// PushSubscribedPerAddr with an accepted sub; at most PushPer48 per IPv6
// /48 (pending and subscribed).
//
// Watch, apart from push so that one channel cannot use up the other's
// room: at most WatchMax connections, WatchMaxPending of them before their
// watch frame, WatchPerAddr per client address and WatchPer48 per IPv6
// /48; new watch connections also take a token from the address's
// /relay/status bucket (the caller does that).
//
// A connection that arrives from a loopback peer came through the reverse
// proxy on 443 (nginx), which spends two of its own connections on each:
// those count against PushMaxProxied or WatchMaxProxied as well.
//
// The budget keys addresses only in memory, by the rate key every other
// per-address limit uses, and keeps no entry once its count is zero.

// The fixed limits (code constants, 3.1.6 and 3.2).
const (
	PushMaxPending        = 2000
	PushPendingPerAddr    = 16
	PushSubscribedPerAddr = 256
	PushPer48             = 1024
	WatchMaxPending       = 2000
	WatchPerAddr          = 256
	WatchPer48            = 1024
)

// The defaults of the operator's flags (--push-max, --push-max-proxied,
// --watch-max, --watch-max-proxied).
const (
	DefaultPushMax         = 50_000
	DefaultPushMaxProxied  = 400
	DefaultWatchMax        = 100_000
	DefaultWatchMaxProxied = 100
)

// The Retry-After of the refusals at upgrade.
const (
	retryPushFull    = 30 * time.Second
	retryPendingFull = 10 * time.Second
	retryPerAddr     = 10 * time.Second
)

// ChannelLimits are the operator's limits of the push and watch channels.
type ChannelLimits struct {
	PushMax, PushMaxProxied   int
	WatchMax, WatchMaxProxied int
}

// Check reports a limit that is not a count: each is 0 or more (0 takes no
// connection of that kind).
func (l ChannelLimits) Check() error {
	for _, v := range []struct {
		flag string
		n    int
	}{{"--push-max", l.PushMax}, {"--push-max-proxied", l.PushMaxProxied},
		{"--watch-max", l.WatchMax}, {"--watch-max-proxied", l.WatchMaxProxied}} {
		if v.n < 0 {
			return fmt.Errorf("%s is %d; it must be 0 or more", v.flag, v.n)
		}
	}
	return nil
}

// DefaultChannelLimits are the defaults of the flags.
func DefaultChannelLimits() ChannelLimits {
	return ChannelLimits{PushMax: DefaultPushMax, PushMaxProxied: DefaultPushMaxProxied,
		WatchMax: DefaultWatchMax, WatchMaxProxied: DefaultWatchMaxProxied}
}

// chanKind is the channel a ticket is for.
type chanKind int

const (
	kindPush chanKind = iota + 1
	kindWatch
)

// chanBudget is the hub's count of push and watch connections.
type chanBudget struct {
	mu     sync.Mutex
	limits ChannelLimits
	// closing refuses every new connection (503 shutdown).
	closing bool

	push, pushPending, pushProxied    int
	watch, watchPending, watchProxied int

	pushPendingByAddr, pushSubByAddr, pushBy48 map[string]int
	watchByAddr, watchBy48                     map[string]int
}

func newChanBudget(l ChannelLimits) *chanBudget {
	return &chanBudget{limits: l,
		pushPendingByAddr: map[string]int{}, pushSubByAddr: map[string]int{}, pushBy48: map[string]int{},
		watchByAddr: map[string]int{}, watchBy48: map[string]int{}}
}

// chanTicket is one admitted connection's place in the budget.
type chanTicket struct {
	b        *chanBudget
	kind     chanKind
	addr     string
	net48    string
	proxied  bool
	pending  bool
	released bool
}

// clientNets is the budget's view of a request: the client's rate key
// (clientIP), its IPv6 /48 ("" for IPv4), and whether it came through the
// reverse proxy (a loopback peer).
func clientNets(r *http.Request) (addr, net48 string, proxied bool) {
	addr = clientIP(r)
	if ip := clientAddr(r); ip != nil && ip.To4() == nil {
		net48 = ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		proxied = true
	}
	return addr, net48, proxied
}

// refusal is a budget's answer at upgrade.
func overloaded(wait time.Duration) *wire3.Refusal {
	return &wire3.Refusal{Reason: wire3.ReasonOverloaded, RetryAfter: wait}
}

func chanRateLimited(wait time.Duration) *wire3.Refusal {
	return &wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait,
		Error: "Too many connections of this channel from your network; connect again after the seconds in Retry-After."}
}

func shuttingDown() *wire3.Refusal {
	return &wire3.Refusal{Reason: wire3.ReasonShutdown, RetryAfter: retryPendingFull}
}

// admitPush takes a place for a new push connection, or says why there is
// none.
func (b *chanBudget) admitPush(addr, net48 string, proxied bool) (*chanTicket, *wire3.Refusal) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.closing:
		return nil, shuttingDown()
	case b.push >= b.limits.PushMax:
		return nil, overloaded(retryPushFull)
	case b.pushPending >= PushMaxPending:
		return nil, overloaded(retryPendingFull)
	case proxied && b.pushProxied >= b.limits.PushMaxProxied:
		return nil, overloaded(retryPushFull)
	case b.pushPendingByAddr[addr] >= PushPendingPerAddr:
		return nil, chanRateLimited(retryPerAddr)
	case b.pushSubByAddr[addr] >= PushSubscribedPerAddr:
		return nil, chanRateLimited(retryPushFull)
	case net48 != "" && b.pushBy48[net48] >= PushPer48:
		return nil, chanRateLimited(retryPushFull)
	}
	b.push++
	b.pushPending++
	b.pushPendingByAddr[addr]++
	if net48 != "" {
		b.pushBy48[net48]++
	}
	if proxied {
		b.pushProxied++
	}
	return &chanTicket{b: b, kind: kindPush, addr: addr, net48: net48, proxied: proxied, pending: true}, nil
}

// admitWatch takes a place for a new watch connection, or says why there
// is none.
func (b *chanBudget) admitWatch(addr, net48 string, proxied bool) (*chanTicket, *wire3.Refusal) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.closing:
		return nil, shuttingDown()
	case b.watch >= b.limits.WatchMax:
		return nil, overloaded(retryPushFull)
	case b.watchPending >= WatchMaxPending:
		return nil, overloaded(retryPendingFull)
	case proxied && b.watchProxied >= b.limits.WatchMaxProxied:
		return nil, overloaded(retryPushFull)
	case b.watchByAddr[addr] >= WatchPerAddr:
		return nil, chanRateLimited(retryPerAddr)
	case net48 != "" && b.watchBy48[net48] >= WatchPer48:
		return nil, chanRateLimited(retryPushFull)
	}
	b.watch++
	b.watchPending++
	b.watchByAddr[addr]++
	if net48 != "" {
		b.watchBy48[net48]++
	}
	if proxied {
		b.watchProxied++
	}
	return &chanTicket{b: b, kind: kindWatch, addr: addr, net48: net48, proxied: proxied, pending: true}, nil
}

// active moves the connection out of the pending budget: a push
// connection's first accepted sub, a watch connection's watch frame. Later
// calls do nothing.
func (t *chanTicket) active() { t.activate() }

// activate is active that keeps a push connection pending, and reports
// false, when its address already holds PushSubscribedPerAddr subscribed
// connections: the budget is checked again here because connections that
// were pending at upgrade may subscribe later (review L-5).
func (t *chanTicket) activate() bool {
	b := t.b
	b.mu.Lock()
	defer b.mu.Unlock()
	if t.kind == kindPush && t.pending && !t.released && b.pushSubByAddr[t.addr] >= PushSubscribedPerAddr {
		return false
	}
	return t.activateLocked()
}

func (t *chanTicket) activateLocked() bool {
	b := t.b
	if !t.pending || t.released {
		return !t.released
	}
	t.pending = false
	switch t.kind {
	case kindPush:
		b.pushPending--
		decr(b.pushPendingByAddr, t.addr)
		b.pushSubByAddr[t.addr]++
	case kindWatch:
		b.watchPending--
	}
	return true
}

// release gives the place back. Later calls do nothing.
func (t *chanTicket) release() {
	b := t.b
	b.mu.Lock()
	defer b.mu.Unlock()
	if t.released {
		return
	}
	t.released = true
	switch t.kind {
	case kindPush:
		b.push--
		if t.pending {
			b.pushPending--
			decr(b.pushPendingByAddr, t.addr)
		} else {
			decr(b.pushSubByAddr, t.addr)
		}
		if t.net48 != "" {
			decr(b.pushBy48, t.net48)
		}
		if t.proxied {
			b.pushProxied--
		}
	case kindWatch:
		b.watch--
		if t.pending {
			b.watchPending--
		}
		decr(b.watchByAddr, t.addr)
		if t.net48 != "" {
			decr(b.watchBy48, t.net48)
		}
		if t.proxied {
			b.watchProxied--
		}
	}
}

// decr lowers m[k] and drops the entry at zero.
func decr(m map[string]int, k string) {
	if m[k] <= 1 {
		delete(m, k)
		return
	}
	m[k]--
}

// close refuses every new connection from now on.
func (b *chanBudget) close() {
	b.mu.Lock()
	b.closing = true
	b.mu.Unlock()
}

// counts is the budget's state, for the counters and tests.
func (b *chanBudget) counts() (push, pushPending, watch, watchPending int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.push, b.pushPending, b.watch, b.watchPending
}
