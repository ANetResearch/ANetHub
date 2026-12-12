package edge_test

// The measurement behind DefaultInboundRate (work package H3, carried from
// the G2 review): relayed throughput of one QUIC transfer between two
// go-iroh endpoints that reach each other only through the edge's relay,
// for inbound caps of 8, 16 and 32 MiB/s and none, with the client rate at
// its default and unlimited. Each endpoint's link to the relay is shaped to
// 100 Mbit/s in each direction with 10 ms of one-way delay (a relayed round
// trip of 40 ms), like the NAT lab where the G2 run measured 93 Mbit/s
// without a cap and about 51 Mbit/s with 8 MiB/s.
//
// It runs only when asked:
//
//	ANETHUB_RELAY_MEASURE=1 go test -run TestInboundCapMeasurement -v -timeout 20m ./internal/edge
//
// docs/RELAY.md records the results.

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"

	"github.com/ANetResearch/ANetHub/internal/edge"
	"github.com/ANetResearch/ANetHub/internal/edge/edgetest"
)

// shapedConn delays and paces what is written to a connection: each write
// leaves after the bytes before it have been serialised at rate and then
// after delay, as on a link of that rate and latency. Reads pass through.
type shapedConn struct {
	net.Conn
	rate  float64 // bytes per second
	delay time.Duration

	mu     sync.Mutex
	next   time.Time
	queued int
	cond   *sync.Cond
	q      chan shapedChunk
	done   chan struct{}
	once   sync.Once
}

type shapedChunk struct {
	b  []byte
	at time.Time
}

// shapedQueue bounds what a shaped connection holds unsent (a socket send
// buffer): a write waits while it is full.
const shapedQueue = 512 << 10

func newShapedConn(c net.Conn, rate float64, delay time.Duration) *shapedConn {
	s := &shapedConn{Conn: c, rate: rate, delay: delay, q: make(chan shapedChunk, 1<<16), done: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	go s.pump()
	return s
}

func (s *shapedConn) Write(p []byte) (int, error) {
	b := append([]byte(nil), p...)
	s.mu.Lock()
	for s.queued+len(b) > shapedQueue && s.queued > 0 {
		select {
		case <-s.done:
			s.mu.Unlock()
			return 0, net.ErrClosed
		default:
		}
		s.cond.Wait()
	}
	now := time.Now()
	if s.next.Before(now) {
		s.next = now
	}
	s.next = s.next.Add(time.Duration(float64(len(b)) / s.rate * float64(time.Second)))
	at := s.next.Add(s.delay)
	s.queued += len(b)
	s.mu.Unlock()
	select {
	case s.q <- shapedChunk{b, at}:
		return len(p), nil
	case <-s.done:
		return 0, net.ErrClosed
	}
}

func (s *shapedConn) pump() {
	for {
		select {
		case <-s.done:
			return
		case c := <-s.q:
			if d := time.Until(c.at); d > 0 {
				time.Sleep(d)
			}
			_, err := s.Conn.Write(c.b)
			s.mu.Lock()
			s.queued -= len(c.b)
			s.cond.Broadcast()
			s.mu.Unlock()
			if err != nil {
				s.Close()
				return
			}
		}
	}
}

func (s *shapedConn) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	return s.Conn.Close()
}

// shapedListener shapes what the edge writes to each client.
type shapedListener struct {
	net.Listener
	rate  float64
	delay time.Duration
}

func (l shapedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newShapedConn(c, l.rate, l.delay), nil
}

const (
	measureLinkRate = 100e6 / 8 // 100 Mbit/s
	measureDelay    = 10 * time.Millisecond
)

// measureEdge is an edge listener whose clients' links are shaped.
func measureEdge(t *testing.T, clientRate, inboundRate int64) *testEdge {
	t.Helper()
	te := &testEdge{t: t, dir: t.TempDir(), admitted: map[string]bool{}}
	certFile, keyFile, err := testCA.WriteLeaf(te.dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if te.certs, err = edge.LoadCerts(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	te.url = "https://" + ln.Addr().String() + "/"
	if te.e, err = edge.New(edge.Config{QADListen: "127.0.0.1:0", Certs: te.certs, RelayURL: te.url, Admitted: te.isAdmitted,
		ClientRate: clientRate, InboundRate: inboundRate}); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Serve(shapedListener{ln, measureLinkRate, measureDelay}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = te.e.Shutdown(ctx)
	})
	return te
}

// shapedDial is the relay dial of a measured endpoint: its link to the relay.
func shapedDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return newShapedConn(c, measureLinkRate, measureDelay), nil
}

// transfer sends size bytes from b to a over one QUIC stream through the
// relay and returns the throughput in Mbit/s.
func transfer(t *testing.T, ctx context.Context, a, b *iroh.Endpoint, size int) float64 {
	t.Helper()
	got := make(chan error, 1)
	go func() {
		conn, err := a.Accept(ctx)
		if err != nil {
			got <- err
			return
		}
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			got <- err
			return
		}
		n, err := io.Copy(io.Discard, s)
		if err == nil && n != int64(size) {
			err = fmt.Errorf("received %d of %d bytes", n, size)
		}
		if err == nil {
			_, err = s.Write([]byte{1})
		}
		_ = s.Close()
		got <- err
	}()
	conn, err := b.Connect(ctx, a.Addr(), testALPN)
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	start := time.Now()
	for sent := 0; sent < size; sent += len(buf) {
		if _, err := s.Write(buf[:min(len(buf), size-sent)]); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	if _, err := io.ReadFull(s, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	return float64(size) * 8 / elapsed.Seconds() / 1e6
}

func TestInboundCapMeasurement(t *testing.T) {
	if os.Getenv("ANETHUB_RELAY_MEASURE") == "" {
		t.Skip("set ANETHUB_RELAY_MEASURE=1 to measure relayed throughput per inbound cap")
	}
	size := 16 << 20
	if v, err := strconv.Atoi(os.Getenv("ANETHUB_RELAY_MEASURE_MIB")); err == nil && v > 0 {
		size = v << 20
	}
	const runs = 3
	type cfg struct {
		name        string
		client, cap int64
	}
	var cfgs []cfg
	for _, c := range []struct {
		name string
		rate int64
	}{{"client rate 4 MiB/s (default)", edge.DefaultClientRate}, {"client rate unlimited", 1 << 40}} {
		for _, cp := range []struct {
			name string
			rate int64
		}{{"cap 8 MiB/s", 8 << 20}, {"cap 16 MiB/s", 16 << 20}, {"cap 32 MiB/s", 32 << 20}, {"no cap", -1}} {
			cfgs = append(cfgs, cfg{c.name + ", " + cp.name, c.rate, cp.rate})
		}
	}
	for _, c := range cfgs {
		te := measureEdge(t, c.client, c.cap)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		var results []float64
		for i := 0; i < runs; i++ {
			a := te.irohEndpoint(t, ctx, true, iroh.WithoutIPTransports(), iroh.WithRelayDialContext(shapedDial))
			b := te.irohEndpoint(t, ctx, true, iroh.WithoutIPTransports(), iroh.WithRelayDialContext(shapedDial))
			if err := a.Online(ctx); err != nil {
				t.Fatal(err)
			}
			if err := b.Online(ctx); err != nil {
				t.Fatal(err)
			}
			results = append(results, transfer(t, ctx, a, b, size))
			sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = a.Shutdown(sctx)
			_ = b.Shutdown(sctx)
			scancel()
		}
		cancel()
		sort.Float64s(results)
		cs := te.e.Counters()
		t.Logf("%-52s median %6.1f Mbit/s (runs %.1f, %.1f, %.1f; inbound drops %d)", c.name, results[runs/2],
			results[0], results[1], results[2], cs["relay_inbound_dropped"])
	}
}

// The cap's purpose (SR-15): eight admitted sources, each sending as fast
// as its client rate lets it, toward one destination that answered each of
// them. Loopback, unshaped; the received rate is what the destination's
// downlink would carry.
func TestInboundCapFloodMeasurement(t *testing.T) {
	if os.Getenv("ANETHUB_RELAY_MEASURE") == "" {
		t.Skip("set ANETHUB_RELAY_MEASURE=1 to measure the inbound cap against a flood")
	}
	for _, c := range []struct {
		name string
		cap  int64
	}{{"cap 16 MiB/s (default)", edge.DefaultInboundRate}, {"cap 8 MiB/s", 8 << 20}, {"no cap", -1}} {
		te := newTestEdge(t, func(cfg *edge.Config) { cfg.InboundRate = c.cap })
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		dst := te.connected(ctx)
		const sources = 8
		srcs := make([]*edgetest.Client, sources)
		for i := range srcs {
			srcs[i] = te.connected(ctx)
			if err := dst.Send(ctx, srcs[i].ID(), []byte("hello")); err != nil {
				t.Fatal(err)
			}
			if _, _, err := srcs[i].Recv(ctx); err != nil {
				t.Fatal(err)
			}
		}
		const window = 5 * time.Second
		stop := time.Now().Add(window)
		payload := make([]byte, 16<<10) // large datagrams, so that the test's own reading keeps up
		for _, s := range srcs {
			go func(s *edgetest.Client) {
				for time.Now().Before(stop) {
					if s.Send(ctx, dst.ID(), payload) != nil {
						return
					}
				}
			}(s)
		}
		var received int
		start := time.Now()
		for time.Since(start) < window {
			rctx, rcancel := context.WithTimeout(ctx, 200*time.Millisecond)
			_, p, err := dst.Recv(rctx)
			rcancel()
			if err == nil {
				received += len(p)
			}
		}
		rate := float64(received) / time.Since(start).Seconds()
		t.Logf("%-24s 8 sources at 4 MiB/s each: destination receives %5.1f MiB/s (%5.1f Mbit/s); inbound drops %d",
			c.name, rate/(1<<20), rate*8/1e6, te.e.Counters()["relay_inbound_dropped"])
		cancel()
	}
}
