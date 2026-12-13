package edge

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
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

	mu      sync.Mutex
	open    int
	pending map[netip.Addr]int
	pendNet map[netip.Prefix]int

	refusedTotal, refusedPending atomic.Int64
}

func newConnLimiter(total, perAddr, perNet int) *connLimiter {
	return &connLimiter{
		maxTotal: total, maxAddr: perAddr, maxNet: perNet,
		pending: map[netip.Addr]int{}, pendNet: map[netip.Prefix]int{},
	}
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
	return &trackedConn{Conn: c, l: l, addr: addr, nw: nw}, true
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
		t.markEstablished()
	}
}
