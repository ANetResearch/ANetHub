package edge_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ANetResearch/ANetHub/internal/edge"
	"github.com/ANetResearch/ANetHub/internal/edge/edgetest"
)

// testCA signs every edge certificate of these tests. go-iroh endpoints
// verify a relay's and QAD's certificate against the system roots only, so
// TestMain points the system roots at it before anything loads them.
var testCA *edgetest.CA

func TestMain(m *testing.M) {
	ca, err := edgetest.NewCA()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	dir, err := os.MkdirTemp("", "edge-roots-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(dir, "roots.pem"), ca.PEM, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Setenv("SSL_CERT_FILE", filepath.Join(dir, "roots.pem"))
	os.Setenv("SSL_CERT_DIR", dir)
	testCA = ca
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// testEdge is an edge listener on loopback with QAD, the test CA's
// certificate and an admission table the test fills.
type testEdge struct {
	t        testing.TB
	e        *edge.Edge
	certs    *edge.Certs
	url      string
	dir      string
	mu       sync.Mutex
	admitted map[string]bool
}

func newTestEdge(t testing.TB, mod func(*edge.Config)) *testEdge {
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
	cfg := edge.Config{QADListen: "127.0.0.1:0", Certs: te.certs, RelayURL: te.url, Admitted: te.isAdmitted}
	if mod != nil {
		mod(&cfg)
	}
	if te.e, err = edge.New(cfg); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Serve(ln); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = te.e.Shutdown(ctx)
	})
	return te
}

func (te *testEdge) isAdmitted(ep []byte) bool {
	te.mu.Lock()
	defer te.mu.Unlock()
	return te.admitted[string(ep)]
}

func (te *testEdge) admit(ep []byte, ok bool) {
	te.mu.Lock()
	defer te.mu.Unlock()
	if ok {
		te.admitted[string(ep)] = true
	} else {
		delete(te.admitted, string(ep))
	}
}

func (te *testEdge) tlsConfig() *tls.Config { return &tls.Config{RootCAs: testCA.Pool()} }

func (te *testEdge) dial(ctx context.Context, key ed25519.PrivateKey, o edgetest.Options) (*edgetest.Client, error) {
	if o.TLS == nil {
		o.TLS = te.tlsConfig()
	}
	return edgetest.Dial(ctx, te.url, key, o)
}

// connected is an admitted client.
func (te *testEdge) connected(ctx context.Context) *edgetest.Client {
	te.t.Helper()
	key := newKey(te.t)
	te.admit(key.Public().(ed25519.PublicKey), true)
	c, err := te.dial(ctx, key, edgetest.Options{})
	if err != nil {
		te.t.Fatal(err)
	}
	te.t.Cleanup(c.Close)
	return c
}

func newKey(t testing.TB) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testCtx(t testing.TB, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// The relay admits an endpoint only when the hub's access decision does,
// after the handshake proved the endpoint key (4.3.1, D3a).
func TestEdgeAdmitsOnlyAdmittedEndpoints(t *testing.T) {
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 10*time.Second)
	key := newKey(t)
	if _, err := te.dial(ctx, key, edgetest.Options{}); !errors.Is(err, edgetest.ErrDenied) {
		t.Fatalf("a non-admitted endpoint: %v", err)
	}
	te.admit(key.Public().(ed25519.PublicKey), true)
	c, err := te.dial(ctx, key, edgetest.Options{})
	if err != nil {
		t.Fatalf("an admitted endpoint: %v", err)
	}
	defer c.Close()
	got := te.e.Counters()
	if got["relay_accepted"] != 1 || got["relay_denied"] != 1 || got["relay_clients"] != 1 {
		t.Fatalf("counters %v", got)
	}
}

// Disconnect ends the live session at once, and the access decision
// refuses the reconnection (F8).
func TestEdgeDisconnectEndsTheSession(t *testing.T) {
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 10*time.Second)
	c := te.connected(ctx)
	te.admit(c.ID(), false)
	start := time.Now()
	te.e.Disconnect(c.ID())
	select {
	case <-c.Ended():
	case <-time.After(2 * time.Second):
		t.Fatal("the session lives 2 s after Disconnect")
	}
	t.Logf("session ended %v after Disconnect", time.Since(start))
	if _, err := te.dial(ctx, c.Key, edgetest.Options{}); !errors.Is(err, edgetest.ErrDenied) {
		t.Fatalf("the reconnection: %v", err)
	}
	if got := te.e.Counters(); got["relay_disconnected"] != 1 || got["relay_clients"] != 0 {
		t.Fatalf("counters %v", got)
	}
	te.e.Disconnect([]byte("short")) // not an endpoint ID: nothing to end
}

// Protocol v3 only, with the signature bound to the hub's relay URL: a
// signature for another relay's URL is refused, as is protocol v2.
func TestEdgeBindsTheRelayURL(t *testing.T) {
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 10*time.Second)
	key := newKey(t)
	te.admit(key.Public().(ed25519.PublicKey), true)
	if _, err := te.dial(ctx, key, edgetest.Options{SignFor: "https://relay.other.example/"}); !errors.Is(err, edgetest.ErrDenied) {
		t.Fatalf("a signature for another relay: %v", err)
	}
	if _, err := te.dial(ctx, key, edgetest.Options{Subprotocol: "iroh-relay-v2"}); err == nil {
		t.Fatal("protocol v2 was accepted")
	}
	c, err := te.dial(ctx, key, edgetest.Options{})
	if err != nil {
		t.Fatalf("the bound signature: %v", err)
	}
	c.Close()
}

// Datagrams pass between admitted endpoints.
func TestEdgeRelaysBetweenAdmittedEndpoints(t *testing.T) {
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 10*time.Second)
	a, b := te.connected(ctx), te.connected(ctx)
	if err := a.Send(ctx, b.ID(), []byte("hello b")); err != nil {
		t.Fatal(err)
	}
	src, payload, err := b.Recv(ctx)
	if err != nil || !bytes.Equal(src, a.ID()) || string(payload) != "hello b" {
		t.Fatalf("b got %x %q %v", src, payload, err)
	}
	if got := te.e.Counters(); got["relay_datagrams"] != 1 {
		t.Fatalf("counters %v", got)
	}
}

// recvCount counts the bytes and datagrams c receives until quiet passes
// without one or ctx ends.
func recvCount(ctx context.Context, c *edgetest.Client, quiet time.Duration) (n, bytes int) {
	for {
		rctx, cancel := context.WithTimeout(ctx, quiet)
		_, p, err := c.Recv(rctx)
		cancel()
		if err != nil {
			return n, bytes
		}
		n++
		bytes += len(p)
	}
}

// Unsolicited traffic: at most 32 datagrams per 10 s toward an endpoint
// that has not sent to the source (F8, SR-15).
func TestEdgeUnsolicitedLimit(t *testing.T) {
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 20*time.Second)
	a, b := te.connected(ctx), te.connected(ctx)
	for i := 0; i < 50; i++ {
		if err := a.Send(ctx, b.ID(), []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	n, _ := recvCount(ctx, b, 500*time.Millisecond)
	if n != 32 {
		t.Fatalf("b received %d unsolicited datagrams, want 32", n)
	}
	if got := te.e.Counters(); got["relay_unsolicited_dropped"] != 18 {
		t.Fatalf("counters %v", got)
	}
	// Once b answers, a's datagrams are solicited.
	if err := b.Send(ctx, a.ID(), []byte("reply")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		_ = a.Send(ctx, b.ID(), []byte{byte(i)})
	}
	if n, _ := recvCount(ctx, b, 500*time.Millisecond); n != 50 {
		t.Fatalf("b received %d solicited datagrams, want 50", n)
	}
}

// solicitedPair is two admitted clients that have exchanged a datagram,
// so that the unsolicited limit is out of the way.
func solicitedPair(t *testing.T, ctx context.Context, te *testEdge) (a, b *edgetest.Client) {
	a, b = te.connected(ctx), te.connected(ctx)
	if err := b.Send(ctx, a.ID(), []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// The inbound cap per destination drops what exceeds it (a policer, burst
// one eighth of a second and at least one maximum-size frame).
func TestEdgeInboundCap(t *testing.T) {
	const rate = 256 << 10
	te := newTestEdge(t, func(c *edge.Config) { c.InboundRate = rate; c.ClientRate = 1 << 30 })
	ctx := testCtx(t, 20*time.Second)
	a, b := solicitedPair(t, ctx, te)
	payload := make([]byte, 1200)
	start := time.Now()
	const sent = 4 << 20
	for i := 0; i < sent/len(payload); i++ {
		if err := a.Send(ctx, b.ID(), payload); err != nil {
			t.Fatal(err)
		}
	}
	_, got := recvCount(ctx, b, 300*time.Millisecond)
	elapsed := time.Since(start)
	limit := float64(1<<20+64<<10) + rate*elapsed.Seconds()*1.1
	if float64(got) > limit || got == 0 {
		t.Fatalf("b received %d bytes of %d in %v, the cap allows %.0f", got, sent, elapsed, limit)
	}
	if c := te.e.Counters(); c["relay_inbound_dropped"] == 0 {
		t.Fatalf("counters %v", c)
	}
	t.Logf("received %d of %d bytes in %v", got, sent, elapsed)
}

// The client rate limits what the relay reads from one client (a shaper:
// the sender waits, nothing is dropped).
func TestEdgeClientRate(t *testing.T) {
	const rate = 512 << 10
	te := newTestEdge(t, func(c *edge.Config) { c.ClientRate = rate; c.InboundRate = -1 })
	ctx := testCtx(t, 30*time.Second)
	a, b := solicitedPair(t, ctx, te)
	payload := make([]byte, 1200)
	const total = 2 << 20
	n := total / len(payload)
	start := time.Now()
	go func() {
		for i := 0; i < n; i++ {
			if a.Send(ctx, b.ID(), payload) != nil {
				return
			}
		}
	}()
	// Datagrams may be dropped on a loaded host (the receiver's queue): the
	// test takes what arrives until 3 s pass without one, and judges the
	// pace of what arrived.
	got := 0
	var last time.Time
	for got < n {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _, err := b.Recv(rctx)
		cancel()
		if err != nil {
			break
		}
		got++
		last = time.Now()
	}
	bytes := got * len(payload)
	if bytes < 3<<19 {
		t.Fatalf("only %d of %d datagrams arrived", got, n)
	}
	elapsed := last.Sub(start)
	// The burst is one maximum-size WebSocket frame (1 MiB); the rest
	// waits for the rate.
	if min := time.Duration(float64(bytes-(1<<20)) / rate * 0.9 * float64(time.Second)); elapsed < min {
		t.Fatalf("%d bytes passed in %v at a client rate of 512 KiB/s (want at least %v)", bytes, elapsed, min)
	}
	t.Logf("%d of %d datagrams (%d bytes) in %v", got, n, bytes, elapsed)
}

// A certificate reload changes what new handshakes present and leaves the
// connections already established as they are (4.3.1); a reload that
// fails keeps the certificate in use.
func TestEdgeCertificateReload(t *testing.T) {
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 20*time.Second)
	a, b := solicitedPair(t, ctx, te)
	serial := func() int64 {
		conn, err := tls.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(te.url, "https://"), "/"), te.tlsConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	}
	if s := serial(); s != 2 {
		t.Fatalf("serial %d", s)
	}
	if _, _, err := testCA.WriteLeaf(te.dir, 3); err != nil {
		t.Fatal(err)
	}
	if err := te.certs.Reload(); err != nil {
		t.Fatal(err)
	}
	if s := serial(); s != 3 {
		t.Fatalf("after the reload the serial is %d", s)
	}
	// The sessions established before the reload carry on.
	if err := a.Send(ctx, b.ID(), []byte("after the reload")); err != nil {
		t.Fatal(err)
	}
	if _, p, err := b.Recv(ctx); err != nil || string(p) != "after the reload" {
		t.Fatalf("an established session after the reload: %q %v", p, err)
	}
	if err := os.WriteFile(filepath.Join(te.dir, "privkey.pem"), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := te.certs.Reload(); err == nil {
		t.Fatal("a broken key file reloaded")
	}
	if s := serial(); s != 3 {
		t.Fatalf("a failed reload changed the serial to %d", s)
	}
	if c := te.e.Counters(); c["edge_cert_reloads"] != 1 || c["edge_cert_reload_failures"] != 1 {
		t.Fatalf("counters %v", c)
	}
	// RunCertReload reads the files on its interval.
	if _, _, err := testCA.WriteLeaf(te.dir, 4); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go te.e.RunCertReload(rctx, 20*time.Millisecond)
	deadline := time.Now().Add(5 * time.Second)
	for serial() != 4 {
		if time.Now().After(deadline) {
			t.Fatal("the periodic reload did not pick up the new certificate")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The listener's routes: the relay and its probe, the channels, and 404
// in the wire-3 body for everything else; HTTP/1.1 only.
func TestEdgeRoutes(t *testing.T) {
	stub := func(code int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
	}
	te := newTestEdge(t, func(c *edge.Config) { c.Push = stub(299); c.Watch = stub(298) })
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: te.tlsConfig()}}
	for path, want := range map[string]int{"ping": 200, "v4/push": 299, "v4/watch": 298, "nope": 404, "v4/peer/admit": 404, "hub/identity": 404} {
		resp, err := hc.Get(te.url + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("/%s: %d, want %d", path, resp.StatusCode, want)
		}
		if want == 404 && !strings.Contains(string(body), `"reason":"not_found"`) {
			t.Fatalf("/%s: body %s", path, body)
		}
	}
	conf := te.tlsConfig()
	conf.NextProtos = []string{"h2", "http/1.1"}
	conn, err := tls.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(te.url, "https://"), "/"), conf)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if p := conn.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Fatalf("negotiated %q", p)
	}
}

// Nothing the edge logs names a client: not a TLS failure, a refused
// handshake or an ended session.
func TestEdgeLogsNoClient(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return buf.Write(p) }))
	defer log.SetOutput(os.Stderr)
	te := newTestEdge(t, nil)
	ctx := testCtx(t, 10*time.Second)
	addr := strings.TrimSuffix(strings.TrimPrefix(te.url, "https://"), "/")
	if conn, err := net.Dial("tcp", addr); err == nil {
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")) // plain HTTP on the TLS port
		_, _ = io.ReadAll(conn)
		conn.Close()
	}
	key := newKey(t)
	_, _ = te.dial(ctx, key, edgetest.Options{})
	c := te.connected(ctx)
	te.e.Disconnect(c.ID())
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	for _, s := range []string{"127.0.0.1", hex.EncodeToString(key.Public().(ed25519.PublicKey)), hex.EncodeToString(c.ID())} {
		if strings.Contains(buf.String(), s) {
			t.Fatalf("the log names a client (%s): %s", s, buf.String())
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("the edge logged: %s", buf.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestEdgeConfig(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, err := testCA.WriteLeaf(dir, 9)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := edge.LoadCerts(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if certs.NotAfter().IsZero() {
		t.Fatal("no expiry")
	}
	admitted := func([]byte) bool { return true }
	for name, cfg := range map[string]edge.Config{
		"no certificate":     {RelayURL: "https://hub.example:8443/", Admitted: admitted},
		"no access decision": {RelayURL: "https://hub.example:8443/", Certs: certs},
		"no relay URL":       {Certs: certs, Admitted: admitted},
		"a ftp relay URL":    {RelayURL: "ftp://hub.example/", Certs: certs, Admitted: admitted},
	} {
		if _, err := edge.New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := edge.LoadCerts(certFile, certFile); err == nil {
		t.Error("a certificate as its own key was loaded")
	}
	if edge.DefaultInboundRate != 4*edge.DefaultClientRate || edge.DefaultClientRate != 4<<20 {
		t.Errorf("defaults: client %d, inbound %d", edge.DefaultClientRate, edge.DefaultInboundRate)
	}
}
