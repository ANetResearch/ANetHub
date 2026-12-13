package edge

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Connection bounds of the edge listener (review M-2). The listener is not
// behind nginx, so it bounds by itself what one host can hold open:
//
//   - every connection counts toward a total, sized below the process's
//     descriptor limit with a reserve for the API listener, the database,
//     federation and QAD (fdReserve), so that the edge cannot exhaust the
//     descriptors the rest of the hub needs;
//   - a connection that is not (yet) an established WebSocket (a TLS
//     handshake, a request in progress, a keep-alive connection between
//     requests) counts toward its source address and its source network
//     (IPv4 /24, IPv6 /48). Once upgraded (relay, push or watch) it leaves
//     those counts: established sessions are governed by the relay's client
//     bound and the channels' budgets (docs/PUSH.md).
//
// A connection past a bound is closed at once, before the TLS handshake.
//
// A /relay connection is upgraded before the relay authenticates it, and
// until then it holds one of the relay's 256 unauthenticated slots (re-check
// R-1). It therefore stays in its address's and network's counts after the
// upgrade, until the relay's access decision has run; it also counts toward
// a smaller share of unauthenticated relay connections per address and per
// network, and it is closed when it has not authenticated within
// relayAuthTimeout.
//
// The relay's 256 unauthenticated places are shared fairly between
// networks (final check F-2): the edge holds at most
// DefaultRelayAuthTotal unauthenticated relay connections, and when it holds
// that many, a new one from a block (IPv4 /16, IPv6 /32) with fewer of them
// takes the place of the oldest connection of the block with the most; one
// from a block already among the most represented is refused. A few
// networks can thus delay, but not shut out, the clients of other networks.
const (
	// DefaultMaxPendingPerAddr is the connections one source address may
	// hold that are not established WebSockets.
	DefaultMaxPendingPerAddr = 32
	// DefaultMaxPendingPerNet is the same for one IPv4 /24 or IPv6 /48.
	DefaultMaxPendingPerNet = 256
	// fdReserve is the descriptors the total leaves to the rest of the
	// process.
	fdReserve = 8192
	// minMaxConns is the least total the descriptor limit can lower it to.
	minMaxConns = 1024
	// DefaultRelayAuthPerAddr and DefaultRelayAuthPerNet are the
	// unauthenticated relay connections one source address and one IPv4
	// /24 or IPv6 /48 may hold: a share of the relay's 256.
	DefaultRelayAuthPerAddr = 8
	DefaultRelayAuthPerNet  = 32
	// DefaultRelayAuthTotal is the unauthenticated relay connections the
	// edge holds at once, below the relay's 256 so that the edge's sharing
	// decides, not the relay's refusal.
	DefaultRelayAuthTotal = 192
	// relayAuthTimeout is how long an upgraded relay connection may take to
	// authenticate; a client completes the handshake in one round trip.
	relayAuthTimeout = 10 * time.Second
)

// defaultMaxConns is the total of connections the edge holds: the
// process's descriptor limit less fdReserve (Go raises the soft limit to
// the hard one at start; the unit sets LimitNOFILE).
func defaultMaxConns() int {
	n, ok := fileLimit()
	if !ok {
		n = 65535
	}
	return max(int(min(n, 1<<30))-fdReserve, minMaxConns)
}

// connLimiter holds the counts of the edge's connections.
type connLimiter struct {
	maxTotal, maxAddr, maxNet int
	// maxAuthAddr and maxAuthNet bound the unauthenticated relay
	// connections per address and network, maxAuthTotal in all.
	maxAuthAddr, maxAuthNet, maxAuthTotal int

	mu      sync.Mutex
	open    int
	pending map[netip.Addr]int
	pendNet map[netip.Prefix]int
	auth    map[netip.Addr]int
	authNet map[netip.Prefix]int
	// authBlock holds the unauthenticated relay connections of each
	// block, oldest first; authTotal counts them all.
	authBlock map[netip.Prefix][]*trackedConn
	authTotal int

	refusedTotal, refusedPending, refusedRelayAuth, relayAuthTimeouts, relayAuthEvicted atomic.Int64
}

func newConnLimiter(total, perAddr, perNet, authPerAddr, authPerNet, authTotal int) *connLimiter {
	return &connLimiter{
		maxTotal: total, maxAddr: perAddr, maxNet: perNet,
		maxAuthAddr: authPerAddr, maxAuthNet: authPerNet, maxAuthTotal: authTotal,
		pending: map[netip.Addr]int{}, pendNet: map[netip.Prefix]int{},
		auth: map[netip.Addr]int{}, authNet: map[netip.Prefix]int{}, authBlock: map[netip.Prefix][]*trackedConn{},
	}
}

// enterRelayAuth counts c as an unauthenticated relay connection, or
// reports false when its address or network holds its share, or when the
// edge holds maxAuthTotal and c's block is already among the most
// represented. When the edge holds maxAuthTotal and c's block has fewer,
// c takes the place of the oldest connection of the block with the most,
// which is closed (final check F-2).
func (l *connLimiter) enterRelayAuth(c *trackedConn) bool {
	if !c.addr.IsValid() {
		return true
	}
	var victim *trackedConn
	l.mu.Lock()
	if l.auth[c.addr] >= l.maxAuthAddr || l.authNet[c.nw] >= l.maxAuthNet {
		l.mu.Unlock()
		l.refusedRelayAuth.Add(1)
		return false
	}
	if l.authTotal >= l.maxAuthTotal {
		var top netip.Prefix
		topN := 0
		for b, conns := range l.authBlock {
			if len(conns) > topN {
				top, topN = b, len(conns)
			}
		}
		// Evict only from a block that would still hold more than c's.
		if topN <= len(l.authBlock[c.block])+1 {
			l.mu.Unlock()
			l.refusedRelayAuth.Add(1)
			return false
		}
		victim = l.authBlock[top][0]
		l.removeAuthLocked(victim)
	}
	l.auth[c.addr]++
	l.authNet[c.nw]++
	l.authBlock[c.block] = append(l.authBlock[c.block], c)
	l.authTotal++
	c.inAuth = true
	l.mu.Unlock()
	if victim != nil {
		l.relayAuthEvicted.Add(1)
		_ = victim.Close() // its relay handshake fails and its handler returns
	}
	return true
}

// removeAuthLocked takes c out of the unauthenticated relay counts.
func (l *connLimiter) removeAuthLocked(c *trackedConn) {
	if !c.inAuth {
		return
	}
	c.inAuth = false
	if l.auth[c.addr]--; l.auth[c.addr] <= 0 {
		delete(l.auth, c.addr)
	}
	if l.authNet[c.nw]--; l.authNet[c.nw] <= 0 {
		delete(l.authNet, c.nw)
	}
	conns := l.authBlock[c.block]
	for i, x := range conns {
		if x == c {
			conns = append(conns[:i:i], conns[i+1:]...)
			break
		}
	}
	if len(conns) == 0 {
		delete(l.authBlock, c.block)
	} else {
		l.authBlock[c.block] = conns
	}
	l.authTotal--
}

// leaveRelayAuth takes c out of the unauthenticated relay counts (once;
// an evicted connection is out already).
func (l *connLimiter) leaveRelayAuth(c *trackedConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.removeAuthLocked(c)
}

// relayAuthCount is the unauthenticated relay connections counted.
func (l *connLimiter) relayAuthCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.authTotal
}

// sourceBlock is the block a source address counts toward in the sharing
// of unauthenticated relay places: IPv4 /16, IPv6 /32 (an allocation).
func sourceBlock(a netip.Addr) netip.Prefix {
	bits := 32
	if a.Is4() {
		bits = 16
	}
	p, _ := a.Prefix(bits)
	return p
}

// sourceNet is the network a source address counts toward.
func sourceNet(a netip.Addr) netip.Prefix {
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p
}

// admit counts c, or reports false when a bound is reached.
func (l *connLimiter) admit(c net.Conn) (*trackedConn, bool) {
	var addr netip.Addr
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		addr = ap.Addr().Unmap()
	}
	nw := sourceNet(addr)
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.open >= l.maxTotal:
		l.refusedTotal.Add(1)
		return nil, false
	case addr.IsValid() && (l.pending[addr] >= l.maxAddr || l.pendNet[nw] >= l.maxNet):
		l.refusedPending.Add(1)
		return nil, false
	}
	l.open++
	if addr.IsValid() {
		l.pending[addr]++
		l.pendNet[nw]++
	}
	return &trackedConn{Conn: c, l: l, addr: addr, nw: nw, block: sourceBlock(addr)}, true
}

// established takes c out of its address's and network's counts.
func (l *connLimiter) established(c *trackedConn) {
	if !c.addr.IsValid() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending[c.addr]--; l.pending[c.addr] <= 0 {
		delete(l.pending, c.addr)
	}
	if l.pendNet[c.nw]--; l.pendNet[c.nw] <= 0 {
		delete(l.pendNet, c.nw)
	}
}

func (l *connLimiter) closed() {
	l.mu.Lock()
	l.open--
	l.mu.Unlock()
}

// counts are the open connections and those not established.
func (l *connLimiter) counts() (open, pending int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, n := range l.pending {
		pending += n
	}
	return l.open, pending
}

// trackedConn is a counted connection.
type trackedConn struct {
	net.Conn
	l       *connLimiter
	addr    netip.Addr
	nw      netip.Prefix
	estOnce sync.Once
	clOnce  sync.Once
	// held keeps the connection in its pending counts past the upgrade, as
	// an unauthenticated relay connection (relayAuthGate); hijacked is set
	// at the upgrade.
	held, hijacked atomic.Bool
	// block is the address's sourceBlock; inAuth (guarded by the limiter's
	// mu) is whether it holds an unauthenticated relay place.
	block  netip.Prefix
	inAuth bool
}

func (c *trackedConn) markEstablished() { c.estOnce.Do(func() { c.l.established(c) }) }

func (c *trackedConn) Close() error {
	c.clOnce.Do(func() {
		c.markEstablished()
		c.l.closed()
	})
	return c.Conn.Close()
}

// limitedListener applies the bounds to every accepted connection.
type limitedListener struct {
	net.Listener
	l *connLimiter
}

func (ll *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := ll.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if tc, ok := ll.l.admit(c); ok {
			return tc, nil
		}
		_ = c.Close()
	}
}

// connState takes an upgraded (hijacked) connection out of the pending
// counts: from then on it is a relay, push or watch session.
func (l *connLimiter) connState(c net.Conn, st http.ConnState) {
	if st != http.StateHijacked {
		return
	}
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if t, ok := c.(*trackedConn); ok {
		t.hijacked.Store(true)
		if !t.held.Load() {
			t.markEstablished()
		}
	}
}

// connCtxKey carries the connection's *trackedConn in a request's context.
type connCtxKey struct{}

// connContext is the http.Server's ConnContext: it puts the counted
// connection in the context of its requests.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if t, ok := c.(*trackedConn); ok {
		return context.WithValue(ctx, connCtxKey{}, t)
	}
	return ctx
}

// relayAuth is an unauthenticated relay connection's state, in its
// request's context: done runs once, at the relay's access decision or when
// the handler returns.
type relayAuth struct {
	decided atomic.Bool
	done    func()
	timer   *time.Timer
}

type relayAuthKey struct{}

// authDecided is called from the relay's access decision with the context
// of the handshake: the connection has authenticated, and leaves the
// unauthenticated counts and its pending counts.
func authDecided(ctx context.Context) {
	if a, ok := ctx.Value(relayAuthKey{}).(*relayAuth); ok {
		a.decided.Store(true)
		a.timer.Stop()
		a.done()
	}
}

// relayAuthGate wraps the relay's handler for /relay: the connection takes
// a place among the unauthenticated relay connections of its address and
// network (503 when they hold their share), stays in its pending counts past
// the upgrade, and is closed when the relay has not decided its access
// within timeout.
func (l *connLimiter) relayAuthGate(next http.Handler, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tc, _ := r.Context().Value(connCtxKey{}).(*trackedConn)
		if tc == nil {
			next.ServeHTTP(w, r)
			return
		}
		if !l.enterRelayAuth(tc) {
			http.Error(w, "too many unauthenticated relay connections", http.StatusServiceUnavailable)
			return
		}
		tc.held.Store(true)
		done := sync.OnceFunc(func() {
			l.leaveRelayAuth(tc)
			tc.held.Store(false)
			// An upgraded connection is a relay session now (or ending);
			// one the relay answered without an upgrade stays a pending
			// HTTP connection.
			if tc.hijacked.Load() {
				tc.markEstablished()
			}
		})
		a := &relayAuth{done: done}
		a.timer = time.AfterFunc(timeout, func() {
			if a.decided.Load() {
				return
			}
			l.relayAuthTimeouts.Add(1)
			_ = tc.Close() // the relay's handshake fails and its handler returns
		})
		defer a.timer.Stop()
		defer done()
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), relayAuthKey{}, a)))
	})
}
