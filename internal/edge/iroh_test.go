package edge_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

const testALPN = "anet-hub/edge-test/1"

// relayMap is the relay map of a node whose hub is te: its relay URL and
// QAD port.
func (te *testEdge) relayMap(t testing.TB) *relay.Map {
	t.Helper()
	u, err := netaddr.ParseRelayURL(te.url)
	if err != nil {
		t.Fatal(err)
	}
	return relay.NewMap(relay.NewConfig(u, &relay.QUICConfig{Port: uint16(te.e.QADAddr().(*net.UDPAddr).Port)}))
}

// irohEndpoint binds a go-iroh endpoint whose relay is te; admit says
// whether te admits it.
func (te *testEdge) irohEndpoint(t testing.TB, ctx context.Context, admit bool, opts ...iroh.Option) *iroh.Endpoint {
	t.Helper()
	sk, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	if admit {
		id := sk.Public().EndpointID().Bytes()
		te.admit(id[:], true)
	}
	opts = append([]iroh.Option{iroh.WithSecretKey(sk), iroh.WithRelayMode(relay.ModeCustom(te.relayMap(t))), iroh.WithALPNs(testALPN)}, opts...)
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ep.Shutdown(sctx)
	})
	return ep
}

// QAD answers a go-iroh endpoint its own reflexive address (4.3.4), on the
// port the roster states beside the relay URL.
func TestEdgeQADAnswer(t *testing.T) {
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 30*time.Second)
	ep := te.irohEndpoint(t, ctx, true)
	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), ep.LocalAddr().Port())
	for {
		r, ok := ep.NetReport()
		if ok && r.UDPv4 {
			if r.GlobalV4 != want {
				t.Fatalf("QAD answered %v, want the endpoint's socket %v", r.GlobalV4, want)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no QAD answer: %+v", r)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if c := te.e.Counters(); c["qad_reports"] == 0 {
		t.Fatalf("counters %v", c)
	}
}

// Two go-iroh endpoints that the hub admits reach each other through the
// edge's relay alone; one it does not admit gets no relay session.
func TestEdgeRelaysGoIrohEndpoints(t *testing.T) {
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 60*time.Second)
	a := te.irohEndpoint(t, ctx, true)
	b := te.irohEndpoint(t, ctx, true, iroh.WithoutIPTransports())
	if err := a.Online(ctx); err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := a.Accept(ctx)
		if err != nil {
			return
		}
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		_, _ = io.Copy(s, s)
		_ = s.Close()
	}()
	conn, err := b.Connect(ctx, a.Addr(), testALPN)
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("through the hub's relay")); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	got, err := io.ReadAll(s)
	if err != nil || string(got) != "through the hub's relay" {
		t.Fatalf("echo %q %v", got, err)
	}
	if c := te.e.Counters(); c["relay_datagrams"] == 0 || c["relay_clients"] < 2 {
		t.Fatalf("counters %v", c)
	}
	// An endpoint the hub does not admit never comes online.
	denied := te.irohEndpoint(t, ctx, false, iroh.WithoutIPTransports())
	octx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := denied.Online(octx); err == nil {
		t.Fatal("a non-admitted endpoint came online at the relay")
	}
	if c := te.e.Counters(); c["relay_denied"] == 0 {
		t.Fatalf("counters %v", c)
	}
}
