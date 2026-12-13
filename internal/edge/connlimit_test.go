package edge_test

import (
	"bufio"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/ANetResearch/ANetHub/internal/edge"
	"github.com/ANetResearch/ANetHub/internal/edge/edgetest"
)

// closedAtOnce reports whether the edge closed c without a TLS handshake:
// a read returns EOF (or a reset) instead of waiting.
func closedAtOnce(t *testing.T, c net.Conn) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return err != nil
}

func dialFrom(t *testing.T, local, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial from %s: %v", local, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Review M-2: connections that are not established WebSockets are bounded
// per source address and per IPv4 /24; a connection past a bound is closed
// at once. Established relay sessions leave those counts.
func TestEdgeBoundsPendingConnectionsPerSource(t *testing.T) {
	te := newTestEdge(t, func(c *edge.Config) { c.MaxPendingPerAddr = 2; c.MaxPendingPerNet = 3 })
	addr := te.e.Addr().String()
	ctx := testCtx(t, 15*time.Second)

	// Relay sessions from 127.0.0.1, more than the address's bound: each
	// counts only until it is upgraded.
	for i := 0; i < 4; i++ {
		te.connected(ctx)
	}
	a1, a2 := dialFrom(t, "127.0.0.1", addr), dialFrom(t, "127.0.0.1", addr)
	a3 := dialFrom(t, "127.0.0.1", addr)
	if closedAtOnce(t, a1) || closedAtOnce(t, a2) {
		t.Fatal("a connection within the address's bound was closed")
	}
	if !closedAtOnce(t, a3) {
		t.Fatal("a third pending connection from one address was kept")
	}
	b1, b2 := dialFrom(t, "127.0.0.2", addr), dialFrom(t, "127.0.0.2", addr)
	if closedAtOnce(t, b1) {
		t.Fatal("another address's first connection was closed")
	}
	if !closedAtOnce(t, b2) {
		t.Fatal("a fourth pending connection from one /24 was kept")
	}
	if c := dialFrom(t, "127.0.1.1", addr); closedAtOnce(t, c) {
		t.Fatal("a connection from another /24 was closed")
	}
	// Closing pending connections frees their places.
	a1.Close()
	waitCounter(t, te, "edge_conns_pending", 3)
	if c := dialFrom(t, "127.0.0.1", addr); closedAtOnce(t, c) {
		t.Fatal("a freed place was not given again")
	}
	got := te.e.Counters()
	if got["edge_refused_pending"] != 2 || got["edge_refused_total"] != 0 || got["relay_clients"] != 4 {
		t.Fatalf("counters %v", got)
	}
}

// The total bounds every connection, established or not.
func TestEdgeBoundsConnectionsInTotal(t *testing.T) {
	te := newTestEdge(t, func(c *edge.Config) { c.MaxConns = 3 })
	addr := te.e.Addr().String()
	ctx := testCtx(t, 15*time.Second)
	sessions := []interface{ Close() }{te.connected(ctx), te.connected(ctx)}
	p := dialFrom(t, "127.0.0.1", addr)
	if closedAtOnce(t, p) {
		t.Fatal("the third connection was closed")
	}
	if c := dialFrom(t, "127.0.0.3", addr); !closedAtOnce(t, c) {
		t.Fatal("a connection past the total was kept")
	}
	if _, err := te.dial(ctx, newKey(t), edgetest.Options{}); err == nil {
		t.Fatal("a relay session past the total was established")
	}
	sessions[0].Close()
	waitCounter(t, te, "edge_conns", 2)
	if c := dialFrom(t, "127.0.0.3", addr); closedAtOnce(t, c) {
		t.Fatal("the place of a closed session was not given again")
	}
	if got := te.e.Counters()["edge_refused_total"]; got < 2 {
		t.Fatalf("edge_refused_total %d", got)
	}
}

// A keep-alive connection that sends no further request is closed after the
// idle timeout.
func TestEdgeClosesIdleConnections(t *testing.T) {
	te := newTestEdge(t, func(c *edge.Config) { c.IdleTimeout = 300 * time.Millisecond })
	c, err := tls.Dial("tcp", te.e.Addr().String(), te.tlsConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req, _ := http.NewRequest(http.MethodGet, te.url+"ping", nil)
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ping: %v %v", resp, err)
	}
	resp.Body.Close()
	waitCounter(t, te, "edge_conns", 1)
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("the idle connection: %v", err)
	}
	t.Logf("idle connection closed %v after its last request", time.Since(start).Round(10*time.Millisecond))
	waitCounter(t, te, "edge_conns", 0)
}

func waitCounter(t *testing.T, te *testEdge, name string, want int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		got := te.e.Counters()[name]
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s = %d, want %d", name, got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Re-check R-1: an upgraded relay connection that has not authenticated
// stays in its address's and network's counts, takes a place among the
// unauthenticated relay connections of its address and network (503 past
// their share), and is closed when it does not authenticate in time; one that
// authenticates leaves those counts. One address can no longer hold the
// relay's 256 unauthenticated places.
func TestEdgeBoundsUnauthenticatedRelayConnections(t *testing.T) {
	te := newTestEdge(t, func(c *edge.Config) {
		c.RelayAuthPerAddr, c.RelayAuthPerNet, c.RelayAuthTimeout = 2, 3, 700*time.Millisecond
		c.IdleTimeout = 700 * time.Millisecond // the keep-alive connections of the refused upgrades
	})
	ctx := testCtx(t, 20*time.Second)
	stall := func(local string) (*edgetest.Client, error) {
		return edgetest.DialUnauthenticated(ctx, te.url, edgetest.Options{TLS: te.tlsConfig(), LocalAddr: local})
	}
	var stalled []*edgetest.Client
	for _, local := range []string{"127.0.0.1", "127.0.0.1", "127.0.0.2"} {
		c, err := stall(local)
		if err != nil {
			t.Fatalf("an unauthenticated relay connection from %s within its share: %v", local, err)
		}
		defer c.Close()
		stalled = append(stalled, c)
	}
	if _, err := stall("127.0.0.1"); err == nil {
		t.Fatal("a third unauthenticated relay connection from one address was upgraded")
	}
	if _, err := stall("127.0.0.2"); err == nil {
		t.Fatal("a fourth unauthenticated relay connection from one /24 was upgraded")
	}
	got := te.e.Counters()
	// Pending: the three upgraded handshakes, still counted after the
	// upgrade, and the refused upgrades' connections if their clients kept
	// them open.
	if got["edge_relay_unauthenticated"] != 3 || got["edge_conns_pending"] < 3 || got["edge_refused_relay_auth"] != 2 {
		t.Fatalf("counters with three stalled handshakes: %v", got)
	}
	// A client of another /24 authenticates meanwhile.
	k := newKey(t)
	te.admit(k.Public().(ed25519.PublicKey), true)
	other, err := te.dial(ctx, k, edgetest.Options{LocalAddr: "127.0.1.1"})
	if err != nil {
		t.Fatalf("a client of another /24: %v", err)
	}
	defer other.Close()
	// The stalled handshakes are closed at the timeout.
	for i, c := range stalled {
		select {
		case <-c.Ended():
		case <-time.After(3 * time.Second):
			t.Fatalf("stalled handshake %d lives 3 s past the timeout", i)
		}
	}
	waitCounter(t, te, "edge_relay_unauthenticated", 0)
	waitCounter(t, te, "edge_conns_pending", 0)
	if got := te.e.Counters()["edge_relay_auth_timeouts"]; got != 3 {
		t.Fatalf("edge_relay_auth_timeouts %d, want 3", got)
	}
	// Authenticated clients leave the counts: more of them from one
	// address than its share of unauthenticated connections.
	for i := 0; i < 4; i++ {
		te.connected(ctx)
	}
	got = te.e.Counters()
	if got["edge_relay_unauthenticated"] != 0 || got["edge_conns_pending"] != 0 || got["relay_clients"] != 5 {
		t.Fatalf("counters with five sessions: %v", got)
	}
	// A refused handshake (not admitted) also leaves them.
	if _, err := te.dial(ctx, newKey(t), edgetest.Options{}); !errors.Is(err, edgetest.ErrDenied) {
		t.Fatalf("a client not admitted: %v", err)
	}
	waitCounter(t, te, "edge_relay_unauthenticated", 0)
	waitCounter(t, te, "edge_conns_pending", 0)
}

// Final check F-2: the unauthenticated relay places are shared between
// blocks (IPv4 /16, IPv6 /32). When the edge holds its total, a connection
// from a block with fewer takes the place of the oldest connection of the
// block with the most, and one from a block already among the most
// represented is refused, so a few networks cannot shut the others out.
func TestEdgeSharesUnauthenticatedRelayPlacesBetweenBlocks(t *testing.T) {
	te := newTestEdge(t, func(c *edge.Config) {
		c.RelayAuthTotal, c.RelayAuthTimeout = 4, 10*time.Second
		c.IdleTimeout = 700 * time.Millisecond // the keep-alive connections of refused upgrades
	})
	ctx := testCtx(t, 30*time.Second)
	stall := func(local string) (*edgetest.Client, error) {
		c, err := edgetest.DialUnauthenticated(ctx, te.url, edgetest.Options{TLS: te.tlsConfig(), LocalAddr: local})
		if err == nil {
			t.Cleanup(c.Close)
		}
		return c, err
	}
	mustStall := func(local string) *edgetest.Client {
		t.Helper()
		c, err := stall(local)
		if err != nil {
			t.Fatalf("an unauthenticated relay connection from %s: %v", local, err)
		}
		return c
	}
	ended := func(c *edgetest.Client) bool {
		select {
		case <-c.Ended():
			return true
		case <-time.After(2 * time.Second):
			return false
		}
	}
	// One block takes every place while no other asks.
	var first []*edgetest.Client
	for _, local := range []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"} {
		first = append(first, mustStall(local))
	}
	if _, err := stall("127.0.0.5"); err == nil {
		t.Fatal("a fifth connection of the full block was upgraded")
	}
	// Each other block takes the place of the full block's oldest.
	for i, local := range []string{"127.1.0.1", "127.2.0.1", "127.3.0.1"} {
		mustStall(local)
		if !ended(first[i]) {
			t.Fatalf("the oldest connection of the most represented block (%d) was not closed", i)
		}
	}
	// Every block now holds one place: a fifth block waits.
	if _, err := stall("127.4.0.1"); err == nil {
		t.Fatal("a connection was upgraded although every block holds one place")
	}
	got := te.e.Counters()
	if got["edge_relay_auth_evicted"] != 3 || got["edge_relay_unauthenticated"] != 4 || got["edge_refused_relay_auth"] != 2 {
		t.Fatalf("counters %v", got)
	}
	// A place given back goes to the next client, which authenticates.
	first[3].Close()
	waitCounter(t, te, "edge_relay_unauthenticated", 3)
	k := newKey(t)
	te.admit(k.Public().(ed25519.PublicKey), true)
	c, err := te.dial(ctx, k, edgetest.Options{LocalAddr: "127.5.0.1"})
	if err != nil {
		t.Fatalf("a client after a place was given back: %v", err)
	}
	c.Close()
}
