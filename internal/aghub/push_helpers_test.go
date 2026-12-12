package aghub_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/relayauth"
	"github.com/ANetResearch/ANetCore/wire"
	"github.com/ANetResearch/ANetCore/wire/wsframe"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/hubid"
)

// Helpers that speak the push and watch channels the way a 0.4.0 node does
// (connectivity v2, 3.1, 3.2): X-ANet-Wire: 4 on the upgrade, the signed sub
// over the hello's nonce and the dialled authority, strict frames.

// fastChannels are timings short enough for tests that wait for a deadline.
var fastChannels = aghub.ChannelTimings{Tick: 20 * time.Millisecond, Coalesce: 20 * time.Millisecond}

// pushHub is a test hub whose push channel takes subscriptions: its public
// URL is the test server's, so the authority a node dials is one of its own.
type pushHub struct {
	// noReader: connections dialled now start without a reader, so they
	// answer no ping until a test reads them.
	noReader  bool
	srv       *httptest.Server
	store     *aghub.Store
	s         *aghub.Server
	aid       string
	authority string
}

// newPushHub is a test hub of the test hubs' identity with the push channel
// ready and the given timings.
func newPushHub(t *testing.T, timings aghub.ChannelTimings) *pushHub {
	t.Helper()
	srv, store := newHubWithStore(t)
	return readyPushHub(t, srv, store, timings)
}

// newPushHubAs is newPushHub for a hub of identity id.
func newPushHubAs(t *testing.T, id *hubid.Identity, timings aghub.ChannelTimings) *pushHub {
	t.Helper()
	srv, store := newHubSigningAs(t, id)
	return readyPushHub(t, srv, store, timings)
}

func readyPushHub(t *testing.T, srv *httptest.Server, store *aghub.Store, timings aghub.ChannelTimings) *pushHub {
	t.Helper()
	s := serverOf(t, srv)
	if err := s.SetPublicURL(srv.URL); err != nil {
		t.Fatal(err)
	}
	s.SetChannelTimingsForTest(timings)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s.ShutdownChannels(ctx)
	})
	return &pushHub{srv: srv, store: store, s: s, aid: hubAIDOf(t, srv),
		authority: strings.TrimPrefix(srv.URL, "http://")}
}

// wsURL is the WebSocket URL of path at h.
func (h *pushHub) wsURL(path string) string {
	return "ws" + strings.TrimPrefix(h.srv.URL, "http") + path
}

// agent is a new agent registered at h with a key set: a recipient the hub
// queues mail for.
func (h *pushHub) agent(t *testing.T, name string) *identity.Controller {
	t.Helper()
	c, err := aghub.NewAgentForTest()
	if err != nil {
		t.Fatal(err)
	}
	registerWithKeys(t, h.srv, c, name, nil)
	return c
}

// queue puts one envelope for to in its mailbox at h, ct making it unique,
// and returns the row.
func (h *pushHub) queue(t *testing.T, to *identity.Controller, ct []byte) aghub.Queued {
	t.Helper()
	q, err := h.store.QueueEnvelope(to.AID(), testEnvelope(t, to.AID(), ct))
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// uniqueCT is a ciphertext of n bytes no other call returns.
func uniqueCT(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// frame is one frame as the node reads it.
type frame map[string]any

func (f frame) str(k string) string {
	s, _ := f[k].(string)
	return s
}

func (f frame) num(k string) int64 {
	n, _ := f[k].(json.Number)
	v, _ := n.Int64()
	return v
}

func (f frame) items() []frame {
	raw, _ := f["items"].([]any)
	out := make([]frame, len(raw))
	for i, x := range raw {
		out[i] = frame(x.(map[string]any))
	}
	return out
}

// wsClient is one connection of a test node. A reader goroutine takes the
// frames as they arrive (a Read whose context expires would close the
// connection), so a test can wait for a frame, or for none, with a timeout.
type wsClient struct {
	t      *testing.T
	ws     *websocket.Conn
	frames chan wsRead
	// channel is the registry's definition of the channel (ws_frames):
	// every frame the hub sends must be valid by it.
	channel *wire.Channel
}

// registryChannel is the ws_frames definition of the channel name.
func registryChannel(t *testing.T, name string) *wire.Channel {
	t.Helper()
	r, err := wire.Load()
	if err != nil {
		t.Fatal(err)
	}
	ch := r.Channel(name)
	if ch == nil {
		t.Fatalf("the registry has no channel %s", name)
	}
	return ch
}

// wsRead is one result of the reader: a message or the error that ended it.
type wsRead struct {
	typ  websocket.MessageType
	data []byte
	err  error
}

// startReader starts the reader; a connection that is never read answers
// no ping.
func (c *wsClient) startReader() {
	c.frames = make(chan wsRead, 4096)
	go func() {
		for {
			typ, data, err := c.ws.Read(context.Background())
			c.frames <- wsRead{typ, data, err}
			if err != nil {
				return
			}
		}
	}()
}

// dialWS opens path at h with proto and the headers given (X-ANet-Wire: 4
// unless they set it), and returns the connection or the refusal.
func (h *pushHub) dialWS(t *testing.T, path, proto string, hdr http.Header) (*wsClient, *http.Response, error) {
	t.Helper()
	if hdr == nil {
		hdr = http.Header{}
	}
	if _, ok := hdr["X-Anet-Wire"]; !ok {
		hdr.Set("X-ANet-Wire", "4")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, resp, err := websocket.Dial(ctx, h.wsURL(path), &websocket.DialOptions{Subprotocols: []string{proto}, HTTPHeader: hdr})
	if err != nil {
		return nil, resp, err
	}
	ws.SetReadLimit(8 << 20)
	name := "push"
	if path == aghub.WatchPath {
		name = "watch"
	}
	c := &wsClient{t: t, ws: ws, channel: registryChannel(t, name)}
	t.Cleanup(func() { _ = ws.CloseNow() })
	if !h.noReader {
		c.startReader()
	}
	return c, resp, nil
}

// read is the next frame, within 5 seconds.
func (c *wsClient) read() frame {
	c.t.Helper()
	f, err := c.readWithin(5 * time.Second)
	if err != nil {
		c.t.Fatalf("reading a frame: %v", err)
	}
	return f
}

// readWithin is the next frame within d, or the error that ended the wait
// (context.DeadlineExceeded when nothing came).
func (c *wsClient) readWithin(d time.Duration) (frame, error) {
	if c.frames == nil {
		c.startReader()
	}
	var r wsRead
	select {
	case r = <-c.frames:
	case <-time.After(d):
		return nil, context.DeadlineExceeded
	}
	if r.err != nil {
		// Keep the error for the next read.
		c.frames <- r
		return nil, r.err
	}
	typ, data := r.typ, r.data
	if typ != websocket.MessageText {
		return nil, fmt.Errorf("a %v message", typ)
	}
	if _, err := wsframe.Validate(c.channel, "hub", data); err != nil {
		c.t.Errorf("the hub sent a frame the registry refuses: %v\n%s", err, data)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var f frame
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("frame %s: %v", data, err)
	}
	return f, nil
}

// expect reads the next frame and requires its type.
func (c *wsClient) expect(typ string) frame {
	c.t.Helper()
	f := c.read()
	if f.str("t") != typ {
		c.t.Fatalf("got frame %v, want a %s frame", f, typ)
	}
	return f
}

// quiet requires that no frame arrives within d.
func (c *wsClient) quiet(d time.Duration) {
	c.t.Helper()
	f, err := c.readWithin(d)
	if err == nil {
		c.t.Fatalf("got frame %v, want none", f)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		c.t.Fatalf("the connection ended: %v", err)
	}
}

// closedWith reads until the connection ends and requires the close code.
func (c *wsClient) closedWith(code websocket.StatusCode) {
	c.t.Helper()
	for {
		f, err := c.readWithin(5 * time.Second)
		if err == nil {
			_ = f
			continue
		}
		if got := websocket.CloseStatus(err); got != code {
			c.t.Fatalf("the connection ended with %v (%d), want close code %d", err, got, code)
		}
		return
	}
}

// send writes v as one text frame (raw bytes as they are).
func (c *wsClient) send(v any) {
	c.t.Helper()
	b, ok := v.([]byte)
	if !ok {
		var err error
		if b, err = json.Marshal(v); err != nil {
			c.t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageText, b); err != nil {
		c.t.Fatalf("writing a frame: %v", err)
	}
}

// pushClient is a node's push connection to h, after hello.
type pushClient struct {
	*wsClient
	h     *pushHub
	hello frame
	nonce []byte
}

// dialPush opens h's push channel and reads hello.
func (h *pushHub) dialPush(t *testing.T) *pushClient {
	t.Helper()
	c, resp, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, nil)
	if err != nil {
		t.Fatalf("push upgrade: %v (%v)", err, respStatus(resp))
	}
	p := &pushClient{wsClient: c, h: h}
	p.hello = p.expect("hello")
	nonce, err := base64.RawURLEncoding.DecodeString(p.hello.str("nonce"))
	if err != nil || len(nonce) != 32 {
		t.Fatalf("hello nonce %q", p.hello.str("nonce"))
	}
	p.nonce = nonce
	return p
}

func respStatus(resp *http.Response) string {
	if resp == nil {
		return "no answer"
	}
	return resp.Status
}

// subSpec says what a sub frame is signed for; the zero value is what an
// honest node signs.
type subSpec struct {
	hubAID    string // default: the hub's AID (as pinned)
	authority string // default: the hub's authority
	nonce     []byte // default: hello's
	ts        time.Time
	after     uint64
	sigSeq    *uint64 // the seq the frame states, default the signer's
}

// subFrame is a sub of c, signed as spec says.
func (p *pushClient) subFrame(c *identity.Controller, spec subSpec) map[string]any {
	p.t.Helper()
	if spec.hubAID == "" {
		spec.hubAID = p.h.aid
	}
	if spec.authority == "" {
		spec.authority = p.h.authority
	}
	if spec.nonce == nil {
		spec.nonce = p.nonce
	}
	if spec.ts.IsZero() {
		spec.ts = signingNow()
	}
	ts := uint64(spec.ts.UnixMilli())
	sig, seq := c.Sign(pushPreimage(p.t, c.AID(), spec.hubAID, ts, spec.nonce, spec.authority))
	if spec.sigSeq != nil {
		seq = *spec.sigSeq
	}
	return map[string]any{"t": "sub", "aid": c.AID(), "seq": seq, "ts": ts, "authority": spec.authority,
		"sig": relayauth.EncodeSig(sig), "after": spec.after}
}

// subscribe subscribes c from after and returns sub_ok.
func (p *pushClient) subscribe(c *identity.Controller, after uint64) frame {
	p.t.Helper()
	p.send(p.subFrame(c, subSpec{after: after}))
	f := p.read()
	if f.str("t") != "sub_ok" || f.str("aid") != c.AID() {
		p.t.Fatalf("sub of %s: %v", c.AID(), f)
	}
	return f
}

// subRefused sends the sub frame and requires sub_err with reason.
func (p *pushClient) subRefused(sub map[string]any, reason string) {
	p.t.Helper()
	p.send(sub)
	f := p.expect("sub_err")
	if f.str("reason") != reason {
		p.t.Fatalf("sub_err %v, want reason %s", f, reason)
	}
}

// mailIDs reads mail frames of aid until n items arrived and returns their
// ids in order.
func (p *pushClient) mailIDs(aid string, n int) []int64 {
	p.t.Helper()
	var ids []int64
	for len(ids) < n {
		f := p.expect("mail")
		if f.str("aid") != aid {
			p.t.Fatalf("mail for %s, want %s", f.str("aid"), aid)
		}
		for _, it := range f.items() {
			ids = append(ids, it.num("id"))
		}
	}
	return ids
}

// ack acks ids of aid (without confirmations) as ref and returns acked.
func (p *pushClient) ack(aid string, ref uint64, ids ...int64) frame {
	p.t.Helper()
	items := make([]map[string]any, len(ids))
	for i, id := range ids {
		items[i] = map[string]any{"id": id}
	}
	p.send(map[string]any{"t": "ack", "ref": ref, "aid": aid, "items": items})
	f := p.expect("acked")
	if f.num("ref") != int64(ref) {
		p.t.Fatalf("acked %v, want ref %d", f, ref)
	}
	return f
}

// pushPreimage is relayauth.PushPreimage for a test: what a node signs.
func pushPreimage(t testing.TB, aid, hubAID string, ts uint64, nonce []byte, authority string) []byte {
	t.Helper()
	pre, err := relayauth.PushPreimage(aid, hubAID, ts, nonce, authority)
	if err != nil {
		t.Fatal(err)
	}
	return pre
}

// u64 is a pointer to v.
func u64(v uint64) *uint64 { return &v }

// itoa is strconv.FormatInt for an id.
func itoa(v int64) string { return strconv.FormatInt(v, 10) }
