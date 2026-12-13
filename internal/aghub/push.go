package aghub

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The push channel, hub side (connectivity v2, 3.1; review SR-1, SR-19).
//
// A node opens one WebSocket per hub (GET /v4/push, subprotocol
// anet.push.v4, X-ANet-Wire: 4) and the hub sends hello with a fresh 32-byte
// nonce. Each identity the node hosts here then sends a sub signed with
// relayauth v2, action push, over nonce || 0x00 || authority: the node signs
// for the hub AID it pinned for the URL it dialled and for the authority
// (lowercase host, and :port unless 443) of that URL. This hub takes a sub
// only for one of its own authorities and only under its own AID, so a sub
// a node signed for another hub, relayed here by that hub (SR-1), is
// refused: bad_authority, or unauthorized when the relaying hub also
// rewrote the authority.
//
// An accepted sub is checked as authRegistered checks a signed request: the
// AID has a mailbox here, seq is the KEL tip, the signature verifies under
// that key, ts is within MaxSkew, and RC1 takes ts. From then on the hub
// sends the mailbox's rows (mail), the witness notice (notice) and the
// answers to the node's acks; the node acks, defers and asks again (redo)
// on the same connection, without another signature. A newer sub of the AID
// on another connection takes it over (moved), and a key event or a
// deregistration of the AID ends it (sub_err unauthorized or unknown_aid):
// a subscription speaks for its AID only while the key that signed it is
// the AID's current one.
//
// The channel never deletes a row on its own: a row leaves the mailbox by an
// ack (here or POST /relay/ack) or by expiry, as before. Nothing of a frame
// is logged; the operator sees counters only (ChannelCounters).

// The constants of the push channel (3.1.4 to 3.1.7). None is a flag.
const (
	// PushSubprotocol and WatchSubprotocol are the WebSocket subprotocols.
	PushSubprotocol  = "anet.push.v4"
	WatchSubprotocol = "anet.watch.v4"
	// PushInlineMax is the largest envelope a mail frame carries inline;
	// a larger one is announced and fetched with /relay/poll.
	PushInlineMax = 262144
	// PushHeartbeat is the hub's ping interval (hb).
	PushHeartbeat = 25 * time.Second
	// PushSilence is how long a connection may be silent before it is
	// closed 4408.
	PushSilence = 60 * time.Second
	// PushSubDeadline is the time from hello to the first valid sub (and,
	// for a connection whose subscriptions have all ended, the time it may
	// stay without one), after which the connection is closed 4401.
	PushSubDeadline = 10 * time.Second
	// PushMaxSubs is the most subscriptions one connection carries.
	PushMaxSubs = 64
	// PushSubsPerMinute is the most sub frames one connection may send in
	// a minute.
	PushSubsPerMinute = 120
	// PushWindowItems and PushWindowBytes bound what is in flight per
	// subscription: sent, neither acked nor deferred.
	PushWindowItems = 1000
	PushWindowBytes = 16 << 20
	// PushPageItems and PushPageBytes bound one mail frame: its items and
	// its inline envelope bytes.
	PushPageItems = 100
	PushPageBytes = 1 << 20
	// PushCoalesce is how long the hub waits after a new row before it
	// sends it, so that rows committed together go in one frame.
	PushCoalesce = 50 * time.Millisecond
	// PushRedoEvery is the most often one AID's redo is taken on one
	// connection.
	PushRedoEvery = 10 * time.Second
	// PushNoticeEvery is the longest between two notice frames of one
	// subscription (3.1.5, SR-12).
	PushNoticeEvery = 30 * time.Minute
	// PushFramesPerSecond, PushFramesPerSub, PushFramesMax and
	// PushFrameBurst bound the ack, defer, unsub and notice_req frames of
	// one connection (a token bucket): each may cost a write transaction
	// or a key-history replay, and one connection must not keep the
	// store's single writer busy. The bucket refills at 20 frames a second
	// plus 5 per subscribed identity, at most 200 (H1 re-check R-2), so a
	// node that serves several busy identities on one connection is not
	// pushed into reconnect cycles. A frame over the bucket is answered
	// err rate_limited and not processed; after PushLimitedClose such
	// frames, counted until the node lets the bucket refill to half, the
	// connection is closed 4429.
	PushFramesPerSecond = 20
	PushFramesPerSub    = 5
	PushFramesMax       = 200
	PushFrameBurst      = 200
	PushLimitedClose    = 100
	// PushItemsPerToken: an ack or defer frame costs one token of the
	// bucket per started PushItemsPerToken items (review F-3), so the
	// point reads of a frame of 1,000 ids are paid for like ten frames.
	PushItemsPerToken = 100
	// PushNoticeReqEvery is the most often notice_req is answered for one
	// subscription; the hub sends a new notice on its own anyway.
	PushNoticeReqEvery = time.Minute
	// pushReadLimit is the largest frame a node may send (1 MiB); a larger
	// one closes the connection with 1009.
	pushReadLimit = 1 << 20
	// pushPendingReadLimit is the largest frame a connection without an
	// accepted sub may send: a sub is well under it, and no frame of an
	// unauthenticated peer costs the hub a 1 MiB parse (review L-5).
	pushPendingReadLimit = 4 << 10
)

// The close codes of the channels (3.1.10).
const (
	closeNormalHub websocket.StatusCode = 4000
	closeBadFrame  websocket.StatusCode = 4400
	closeNoSub     websocket.StatusCode = 4401
	closeSilent    websocket.StatusCode = 4408
	closeLimited   websocket.StatusCode = 4429
	closeOverload  websocket.StatusCode = 4503
)

// The reasons a subscription ends with that are not the sub's own refusal.
// A key event is unauthorized, as a sub by a retired key is: the push
// channel's reasons (3.1.10, registry ws_frames.push) have no key_retired.
const (
	reasonKeyChanged = wire3.ReasonUnauthorized
	reasonUnknownAID = wire3.ReasonUnknownAID
)

// ---- authorities (3.1.3) ----

// authorityOf is the authority of a URL of this hub as a node that dials it
// signs it (3.1.3, relayauth.Authority): the lowercase host, followed by
// ":port" unless the port is 443. Unlike relayauth.Authority it also takes
// http and ws URLs (port 80 when none is written), which a hub behind a
// local proxy or under test is configured with; the result must still be
// an authority in the form relayauth.ValidAuthority accepts.
func authorityOf(u *url.URL) (string, error) {
	host := strings.ToLower(u.Hostname())
	if host == "" || u.User != nil {
		return "", fmt.Errorf("the URL %q has no host, or has user info", u.Redacted())
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https", "wss":
			port = "443"
		case "http", "ws":
			port = "80"
		default:
			return "", fmt.Errorf("the URL %q has no port and a scheme without one", u.Redacted())
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	a := host
	if port != "443" {
		a += ":" + port
	}
	if !relayauth.ValidAuthority(a) {
		return "", fmt.Errorf("the URL %q has no valid authority: %w", u.Redacted(), relayauth.ErrAuthority)
	}
	return a, nil
}

// authorityOfURL is authorityOf of a URL string.
func authorityOfURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	return authorityOf(u)
}

// SetRelayURL sets the URL of this hub's relay (--relay-url, the roster
// relay of 4.3.1): its authority is one a sub may name. Empty clears it.
// Call it before serving.
func (s *Server) SetRelayURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		s.relayURL = ""
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("relay URL %q is not an absolute https URL without credentials, query or fragment", raw)
	}
	if _, err := authorityOf(u); err != nil {
		return err
	}
	s.relayURL = raw
	return nil
}

// PushAuthorities are the authorities a sub may name at this hub (3.1.3):
// those of -public-url and --relay-url, and those the roster gives it. A
// hub that knows none of them (no -public-url) takes no sub at all: the
// authority of a request (its Host) is what a relaying hub chooses, so it
// is never one of them.
func (s *Server) PushAuthorities() []string {
	var out []string
	add := func(a string) {
		for _, have := range out {
			if have == a {
				return
			}
		}
		out = append(out, a)
	}
	for _, raw := range []string{s.publicURL, s.relayURL} {
		if raw == "" {
			continue
		}
		if a, err := authorityOfURL(raw); err == nil {
			add(a)
		}
	}
	if f := s.chans.rosterAuths; f != nil {
		for _, a := range f() {
			add(strings.ToLower(a))
		}
	}
	return out
}

// ownAuthority reports whether a is one of PushAuthorities.
func (s *Server) ownAuthority(a string) bool {
	for _, have := range s.PushAuthorities() {
		if a == have {
			return true
		}
	}
	return false
}

// ---- the registry: which connection carries each AID ----

// pushRegistry holds the subscription of each AID: the newest sub wins.
type pushRegistry struct {
	mu    sync.Mutex
	byAID map[string]*pushSub
}

func newPushRegistry() *pushRegistry { return &pushRegistry{byAID: map[string]*pushSub{}} }

// claim makes sub the AID's subscription. One of another connection is
// told it moved.
func (r *pushRegistry) claim(sub *pushSub) {
	r.mu.Lock()
	old := r.byAID[sub.aid]
	r.byAID[sub.aid] = sub
	r.mu.Unlock()
	if old != nil && old.conn != sub.conn {
		old.conn.post(func(in *pushInbox) { in.moved[old] = true })
	}
}

// release forgets sub, if it is still the AID's subscription.
func (r *pushRegistry) release(sub *pushSub) {
	r.mu.Lock()
	if r.byAID[sub.aid] == sub {
		delete(r.byAID, sub.aid)
	}
	r.mu.Unlock()
}

// revoke ends the AID's subscription with reason.
func (r *pushRegistry) revoke(aid string, reason wire3.Reason) {
	r.mu.Lock()
	sub := r.byAID[aid]
	delete(r.byAID, aid)
	r.mu.Unlock()
	if sub != nil {
		sub.conn.post(func(in *pushInbox) { in.revoked[sub] = reason })
	}
}

// count is the number of subscriptions.
// recheck asks the connection that carries aid to check its subscription
// against the store again.
func (r *pushRegistry) recheck(aid string) {
	r.mu.Lock()
	sub := r.byAID[aid]
	r.mu.Unlock()
	if sub != nil {
		sub.conn.post(func(in *pushInbox) { in.recheck[sub] = true })
	}
}

func (r *pushRegistry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byAID)
}

// ---- one connection ----

// pushSub is one subscription of one connection. Only the connection's loop
// touches it, except for its conn and aid, which never change.
type pushSub struct {
	conn    *pushConn
	aid     string
	kel     []byte // the key history the sub was verified against
	standby bool
	// cursor is the highest id offered on this connection; rows above it
	// are still to be sent.
	cursor int64
	// inflight is what was sent and neither acked nor deferred: id to its
	// inline bytes (0 for an announced row).
	inflight      map[int64]int64
	inflightBytes int64
	// blocked: the window is full and rows wait for acks or defers.
	blocked bool
	// dirty: the bus told of a row above cursor; it is sent when the
	// connection's coalescing timer fires.
	dirty      bool
	lastRedo   time.Time
	noticeAt   time.Time
	lastNotice []byte
	// noticeReqAt is when notice_req was last answered.
	noticeReqAt time.Time
}

// pushInbox is what other goroutines hand a connection's loop.
type pushInbox struct {
	mail    map[string]int64
	notices map[string][]byte
	moved   map[*pushSub]bool
	revoked map[*pushSub]wire3.Reason
	// recheck: the subscription's mailbox changed outside the registered
	// agent's hooks (a standby row was rewritten or deleted); the loop
	// checks it against the store again (stillCurrent).
	recheck map[*pushSub]bool
}

func newPushInbox() pushInbox {
	return pushInbox{mail: map[string]int64{}, notices: map[string][]byte{},
		moved: map[*pushSub]bool{}, revoked: map[*pushSub]wire3.Reason{}, recheck: map[*pushSub]bool{}}
}

// wsMessage is one message the reader took from the WebSocket.
type wsMessage struct {
	typ  websocket.MessageType
	data []byte
}

// pushConn is one push connection.
type pushConn struct {
	ch     *channels
	s      *Server
	ws     *websocket.Conn
	ticket *chanTicket
	ip     net.IP
	nonce  []byte
	// ctx ends with the connection; the reader and a ping in flight stop
	// with it.
	ctx      context.Context
	cancel   context.CancelFunc
	frames   chan wsMessage
	lastRecv atomic.Int64 // unix ms of the last message or pong received
	pinging  atomic.Bool

	// owned by the loop
	subs        map[string]*pushSub
	subTokens   float64
	subTokensAt time.Time
	// frameTokens is the bucket of PushFramesPerSecond; limitedRun counts
	// the frames refused by it since the bucket was last half full.
	frameTokens   float64
	frameTokensAt time.Time
	limitedRun    int
	lastPing      time.Time
	deadline      *time.Timer
	coalesce      *time.Timer
	coalescing    bool
	reading       bool // the reader runs
	finishing     bool

	mu    sync.Mutex
	wake  chan struct{}
	inbox pushInbox
}

// post hands the loop something to do and wakes it. It never waits.
func (c *pushConn) post(f func(in *pushInbox)) {
	c.mu.Lock()
	f(&c.inbox)
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// busMail and busNotice make the connection a listener of the bus.
func (c *pushConn) busMail(aid string, id int64) {
	c.post(func(in *pushInbox) {
		if id > in.mail[aid] {
			in.mail[aid] = id
		}
	})
}

func (c *pushConn) busNotice(aid string, notice []byte) {
	c.post(func(in *pushInbox) { in.notices[aid] = notice })
}

// PushHandler serves GET /v4/push (3.1.2): the upgrade's checks and the
// budget of 3.1.6, then the connection. It is mounted on the API mux and on
// the edge listener (package H3) alike.
func (s *Server) PushHandler() http.Handler { return http.HandlerFunc(s.servePush) }

// sentencePushIdentityHeaders is the refusal of a push upgrade that carries
// the relayauth headers: the channel is signed per identity, in its frames.
const sentencePushIdentityHeaders = "The push channel is signed per identity in its sub frames; open it without the X-ANet-AID, X-ANet-TS, X-ANet-Seq and X-ANet-Sig headers."

// refuseUpgrade checks what every upgrade of the two channels must be: GET,
// wire 4, a WebSocket upgrade offering proto. It answers and returns false
// when the request is not one.
func refuseUpgrade(w http.ResponseWriter, r *http.Request, proto string) bool {
	wire3.StampAnswer(w, r)
	if r.Method != http.MethodGet {
		wire3.Refuse(w, wire3.ReasonNotFound)
		return true
	}
	if wire3.Declared(r) != wire3.Version4 {
		wire3.RefuseNotWire4(w, r)
		return true
	}
	if !headerHasToken(r.Header, "Connection", "upgrade") || !headerHasToken(r.Header, "Upgrade", "websocket") {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest,
			Error: "This route takes only a WebSocket upgrade with the subprotocol " + proto + "."})
		return true
	}
	if !headerHasToken(r.Header, "Sec-WebSocket-Protocol", proto) {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest,
			Error: "Offer the WebSocket subprotocol " + proto + " (Sec-WebSocket-Protocol) and connect again."})
		return true
	}
	return false
}

// headerHasToken reports whether one of the comma-separated values of the
// header name is token, ignoring case and white space.
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// hasAnyIdentityHeader reports any of the four relayauth headers.
func hasAnyIdentityHeader(r *http.Request) bool {
	for _, h := range []string{relayauth.HeaderAID, relayauth.HeaderTS, relayauth.HeaderSeq, relayauth.HeaderSig} {
		if _, ok := r.Header[http.CanonicalHeaderKey(h)]; ok {
			return true
		}
	}
	return false
}

// acceptOptions are the WebSocket options of both channels: one
// subprotocol, no compression, and no origin check (no cookie or other
// ambient authority reaches either channel; a push subscription is signed
// in its frame, a watch is anonymous).
func acceptOptions(proto string, onPong func()) *websocket.AcceptOptions {
	return &websocket.AcceptOptions{Subprotocols: []string{proto}, InsecureSkipVerify: true,
		CompressionMode: websocket.CompressionDisabled,
		OnPongReceived:  func(context.Context, []byte) { onPong() }}
}

func (s *Server) servePush(w http.ResponseWriter, r *http.Request) {
	if refuseUpgrade(w, r, PushSubprotocol) {
		return
	}
	if hasAnyIdentityHeader(r) {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: sentencePushIdentityHeaders})
		return
	}
	addr, net48, proxied := clientNets(r)
	ticket, refusal := s.chans.budget.admitPush(addr, net48, proxied)
	if refusal != nil {
		s.chans.counters.pushRefused.Add(1)
		wire3.Write(w, *refusal)
		return
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		ticket.release()
		wire3.Internal(w, err)
		return
	}
	c := &pushConn{ch: s.chans, s: s, ticket: ticket, ip: clientAddr(r), nonce: nonce,
		frames: make(chan wsMessage), subs: map[string]*pushSub{}, wake: make(chan struct{}, 1),
		inbox: newPushInbox(), subTokens: PushSubsPerMinute}
	hj := &hijackRecorder{ResponseWriter: w}
	ws, err := websocket.Accept(hj, r, acceptOptions(PushSubprotocol, c.touch))
	if err != nil {
		ticket.release()
		return
	}
	s.chans.track(ws, hj.conn)
	defer s.chans.untrack(ws)
	c.ws = ws
	ws.SetReadLimit(pushPendingReadLimit)
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.run()
}

// touch records that something arrived from the node.
func (c *pushConn) touch() { c.lastRecv.Store(time.Now().UnixMilli()) }

// readLoop hands each message to the loop until the connection ends.
func (c *pushConn) readLoop(frames chan<- wsMessage) {
	defer close(frames)
	for {
		typ, data, err := c.ws.Read(c.ctx)
		if err != nil {
			return
		}
		c.touch()
		select {
		case frames <- wsMessage{typ, data}:
		case <-c.ctx.Done():
			return
		}
	}
}

// errConnDone ends the loop: the connection is closed, or is being closed.
var errConnDone = errors.New("hub: push connection done")

// run is the connection's loop: every frame, every bus event, every timer
// is handled here, one at a time, so the state of the subscriptions needs
// no lock.
func (c *pushConn) run() {
	defer c.finish()
	cfg := c.ch.cfg
	now := time.Now()
	c.touch()
	c.subTokensAt = now
	c.frameTokens, c.frameTokensAt = PushFrameBurst, now
	c.lastPing = now
	hello := helloFrame{T: "hello", V: wire3.Version4, Hub: c.s.hubAID, Nonce: wire3.EncodeB64URL(c.nonce),
		TS: uint64(now.UnixMilli()), InlineMax: PushInlineMax, HB: int(cfg.heartbeat / time.Second)}
	if f := c.ch.rosterSeq; f != nil {
		hello.RosterSeq = f()
	}
	if c.send(hello) != nil {
		return
	}
	c.reading = true
	go c.readLoop(c.frames)
	c.deadline = time.NewTimer(cfg.subDeadline)
	c.coalesce = time.NewTimer(time.Hour)
	c.coalesce.Stop()
	tick := time.NewTicker(cfg.tick)
	defer tick.Stop()
	defer c.deadline.Stop()
	defer c.coalesce.Stop()
	for {
		var err error
		select {
		case m, ok := <-c.frames:
			if !ok {
				return
			}
			err = c.onMessage(m)
		case <-c.wake:
			err = c.onInbox()
		case <-c.coalesce.C:
			c.coalescing = false
			err = c.pumpDirty()
		case <-c.deadline.C:
			if len(c.subs) == 0 {
				c.close(closeNoSub)
				return
			}
		case <-tick.C:
			err = c.onTick()
		case <-c.ch.ctx.Done():
			_ = c.send(byeFrame{T: "bye", Reason: string(wire3.ReasonShutdown), RetryAfter: uint64(retryPendingFull / time.Second)})
			c.close(closeOverload)
			return
		}
		if err != nil {
			return
		}
	}
}

// finish releases what the connection held.
func (c *pushConn) finish() {
	c.finishing = true
	for _, sub := range c.subs {
		c.drop(sub)
	}
	c.cancel()
	_ = c.ws.CloseNow()
	c.ticket.release()
	if c.reading {
		// The reader ends with the connection; drain what it still hands
		// over.
		for range c.frames {
		}
	}
}

// drop ends sub on this connection.
func (c *pushConn) drop(sub *pushSub) {
	if c.subs[sub.aid] != sub {
		return
	}
	delete(c.subs, sub.aid)
	c.ch.counters.pushSubs.Add(-1)
	c.s.store.bus.unlistenAID(sub.aid, c)
	c.ch.push.release(sub)
	if len(c.subs) == 0 && !c.finishing {
		c.deadline.Reset(c.ch.cfg.subDeadline)
	}
}

// close closes the connection with code after what was sent.
func (c *pushConn) close(code websocket.StatusCode) {
	_ = c.ws.Close(code, "")
}

// send writes one frame within the write timeout. An error ends the
// connection (the library closes it).
func (c *pushConn) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.ch.cfg.writeTimeout)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageText, b); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			c.ch.counters.pushSlowClosed.Add(1)
		}
		return errConnDone
	}
	c.ch.counters.pushBytesOut.Add(int64(len(b)))
	return nil
}

// badFrame answers a frame that is not one the channel takes and closes.
func (c *pushConn) badFrame() error {
	c.ch.counters.pushBadFrames.Add(1)
	_ = c.send(errFrame{T: "err", Reason: string(wire3.ReasonBadFrame)})
	c.close(closeBadFrame)
	return errConnDone
}

// onMessage handles one frame from the node.
func (c *pushConn) onMessage(m wsMessage) error {
	if m.typ != websocket.MessageText {
		return c.badFrame()
	}
	t, err := frameType(m.data)
	if err != nil {
		return c.badFrame()
	}
	switch t {
	case "ack", "defer", "unsub", "notice_req":
		if !c.takeFrameToken(time.Now()) {
			return c.refuseLimited(nil, "")
		}
		// A node that keeps sending above the rate keeps the bucket near
		// empty, and its refusals add up whatever frames pass between
		// them; one that backed off lets it refill.
		if c.frameTokens >= PushFrameBurst/2 {
			c.limitedRun = 0
		}
	}
	switch t {
	case "sub":
		var f subFrame
		if decodeFrame(m.data, &f) != nil {
			return c.badFrame()
		}
		return c.onSub(&f)
	case "unsub":
		var f aidFrame
		if decodeFrame(m.data, &f) != nil {
			return c.badFrame()
		}
		if sub := c.subs[*f.AID]; sub != nil {
			c.drop(sub)
		}
		return nil
	case "ack":
		var f ackFrame
		if decodeFrame(m.data, &f) != nil {
			return c.badFrame()
		}
		return c.onAck(&f)
	case "defer":
		var f deferFrame
		if decodeFrame(m.data, &f) != nil {
			return c.badFrame()
		}
		return c.onDefer(&f)
	case "redo":
		var f redoFrame
		if decodeFrame(m.data, &f) != nil {
			return c.badFrame()
		}
		return c.onRedo(&f)
	case "notice_req":
		var f aidFrame
		if decodeFrame(m.data, &f) != nil {
			return c.badFrame()
		}
		sub := c.subs[*f.AID]
		if sub == nil {
			return c.send(errFrame{T: "err", Reason: string(wire3.ReasonNotSubscribed), AID: *f.AID})
		}
		now := time.Now()
		if !sub.noticeReqAt.IsZero() && now.Sub(sub.noticeReqAt) < c.ch.cfg.noticeReqEvery {
			return c.send(errFrame{T: "err", Reason: string(wire3.ReasonRateLimited), AID: *f.AID})
		}
		sub.noticeReqAt = now
		return c.sendNotice(sub, true)
	}
	return c.badFrame()
}

// refuseLimited answers a frame over the bucket with err rate_limited
// (with the frame's ref and aid when they are known), or closes the
// connection 4429 when the node keeps sending above the rate.
func (c *pushConn) refuseLimited(ref *uint64, aid string) error {
	c.limitedRun++
	if c.limitedRun >= PushLimitedClose {
		c.close(closeLimited)
		return errConnDone
	}
	return c.send(errFrame{T: "err", Reason: string(wire3.ReasonRateLimited), Ref: ref, AID: aid})
}

// chargeItems takes the tokens an ack or defer frame of n items costs
// beyond the one its frame took (one per started PushItemsPerToken items),
// and reports false, taking none, when the bucket does not hold them.
func (c *pushConn) chargeItems(n int) bool {
	extra := float64((n - 1) / PushItemsPerToken)
	if extra <= 0 {
		return true
	}
	if c.frameTokens < extra {
		return false
	}
	c.frameTokens -= extra
	return true
}

// pushFrameRate is the refill rate of the frame bucket of a connection
// with subs subscribed identities, in frames per second.
func pushFrameRate(subs int) float64 {
	return min(float64(PushFramesPerSecond+PushFramesPerSub*subs), PushFramesMax)
}

// takeFrameToken takes one token of the connection's frame bucket.
func (c *pushConn) takeFrameToken(now time.Time) bool {
	c.frameTokens += now.Sub(c.frameTokensAt).Seconds() * pushFrameRate(len(c.subs))
	c.frameTokensAt = now
	if c.frameTokens > PushFrameBurst {
		c.frameTokens = PushFrameBurst
	}
	if c.frameTokens < 1 {
		return false
	}
	c.frameTokens--
	return true
}

// takeSubToken takes one of the connection's sub frames per minute.
func (c *pushConn) takeSubToken(now time.Time) bool {
	c.subTokens += now.Sub(c.subTokensAt).Minutes() * PushSubsPerMinute
	c.subTokensAt = now
	if c.subTokens > PushSubsPerMinute {
		c.subTokens = PushSubsPerMinute
	}
	if c.subTokens < 1 {
		return false
	}
	c.subTokens--
	return true
}

// subRefusal is why a sub was not taken: the reason of its sub_err.
type subRefusal struct {
	reason     wire3.Reason
	retryAfter uint64
}

// onSub handles a sub (3.1.3).
func (c *pushConn) onSub(f *subFrame) error {
	aid := *f.AID
	now := time.Now()
	if !c.takeSubToken(now) {
		return c.send(errFrame{T: "err", Reason: string(wire3.ReasonRateLimited), AID: aid})
	}
	old := c.subs[aid]
	if old == nil && len(c.subs) >= PushMaxSubs {
		c.ch.counters.pushSubsRefused.Add(1)
		return c.send(subErrFrame{T: "sub_err", AID: aid, Reason: string(wire3.ReasonSubLimit)})
	}
	v, ref := c.s.verifySub(f, c.nonce, c.ip)
	if ref != nil {
		c.ch.counters.pushSubsRefused.Add(1)
		return c.send(subErrFrame{T: "sub_err", AID: aid, Reason: string(ref.reason), RetryAfter: ref.retryAfter})
	}
	// The connection's first accepted sub makes it a subscribed one of its
	// address, within that budget (3.1.6); a connection that was pending
	// when the address filled stays pending.
	if !c.ticket.activate() {
		c.ch.counters.pushSubsRefused.Add(1)
		return c.send(subErrFrame{T: "sub_err", AID: aid, Reason: string(wire3.ReasonRateLimited),
			RetryAfter: uint64(retryPushFull / time.Second)})
	}
	c.ws.SetReadLimit(pushReadLimit)
	if old != nil {
		c.drop(old)
	}
	sub := &pushSub{conn: c, aid: aid, kel: v.kel, standby: v.standby, cursor: int64(*f.After),
		inflight: map[int64]int64{}}
	// Listen before anything is read, so that no row committed from now on
	// goes unnoticed.
	c.s.store.bus.listenAID(aid, c)
	c.subs[aid] = sub
	c.ch.counters.pushSubs.Add(1)
	c.deadline.Stop()
	c.ch.push.claim(sub)
	// The key history may have changed between the check and the claim; a
	// key event after the claim reaches this connection by revoke.
	if why := c.s.stillCurrent(aid, v); why != "" {
		c.drop(sub)
		c.ch.counters.pushSubsRefused.Add(1)
		return c.send(subErrFrame{T: "sub_err", AID: aid, Reason: string(why)})
	}
	// A standby AID's row is never written by a sub (N-4): its liveness
	// is its home hub's to keep.
	if !sub.standby {
		c.s.store.SeenSubscribed(aid)
	}
	pending, err := c.s.store.pushPending(aid, sub.cursor)
	if err != nil {
		log.Printf("hub: push: counting a mailbox: %v", redactAIDs(err))
	}
	ok := subOKFrame{T: "sub_ok", AID: aid, Pending: pending}
	notice, why := c.noticeOf(sub)
	if notice != nil {
		ok.Notice = wire3.EncodeB64URL(notice)
	} else {
		ok.NoticeError = why
	}
	sub.noticeAt, sub.lastNotice = now, notice
	if err := c.send(ok); err != nil {
		return err
	}
	return c.pump(sub)
}

// noticeOf is the witness notice of sub's AID now, or why there is none. A
// standby AID's notice is its witness's word, not this hub's: not_witness.
func (c *pushConn) noticeOf(sub *pushSub) ([]byte, string) {
	if sub.standby {
		return nil, NoticeErrNotWitness
	}
	n, why, err := c.s.store.NoticeFor(sub.aid)
	if err != nil {
		log.Printf("hub: push: a witness notice: %v", redactAIDs(err))
		return nil, ""
	}
	return n, why
}

// sendNotice sends sub's notice frame with the notice of its AID now:
// asked (notice_req), or at least every PushNoticeEvery (3.1.5). A standby
// AID has none from this hub; it is told so only when it asks.
func (c *pushConn) sendNotice(sub *pushSub, asked bool) error {
	notice, why := c.noticeOf(sub)
	sub.noticeAt = time.Now()
	if notice == nil && (why == "" || !asked && sub.standby) {
		return nil
	}
	sub.lastNotice = notice
	f := noticeFrame{T: "notice", AID: sub.aid}
	if notice != nil {
		f.Notice = wire3.EncodeB64URL(notice)
	} else {
		f.NoticeError = why
	}
	return c.send(f)
}

// verifiedSub is what an accepted sub was checked against.
type verifiedSub struct {
	kel     []byte
	standby bool
}

// verifySub checks a sub as authRegistered checks a signed request (3.1.3),
// in this order: the authority is one of this hub's (bad_authority); the AID
// has a mailbox here (unknown_aid); ts within MaxSkew (unauthorized); seq
// and the signature under the tip of the stored key history (unauthorized,
// a retired key included); RC1 (ts_stale, replayed). For an AID that is not
// registered here the signature comes first (verifyStandbySub): without a
// key of the identity the sub is refused unknown_aid whether or not a
// standby row exists (3.3.5). A standby AID is accepted while its row
// exists, also when its last notice is stale, so that queued mail drains
// (3.3.6, N-13). For a registered AID it also does what an
// authenticated request does: the release from a restore quarantine and the
// trial credit.
func (s *Server) verifySub(f *subFrame, nonce []byte, ip net.IP) (verifiedSub, *subRefusal) {
	aid, authority := *f.AID, *f.Authority
	if !s.ownAuthority(authority) {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonBadAuthority}
	}
	if s.hubAID == "" {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonInternal}
	}
	var v verifiedSub
	kelBytes, err := s.store.AgentKEL(aid)
	if err != nil {
		// Not registered here: a standby AID or nobody, refused alike until
		// a key of the identity signed (standby.go, 3.3.5).
		return s.verifyStandbySub(f, nonce, aid, authority)
	}
	kel, err := identity.UnmarshalKEL(kelBytes)
	if err != nil {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonInternal}
	}
	v.kel = kelBytes
	sig, err := relayauth.DecodeSig(*f.Sig)
	if err != nil {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonUnauthorized}
	}
	a := v2Auth{AID: aid, TS: *f.TS, Seq: *f.Seq, Sig: sig}
	now := time.Now().UnixMilli()
	if !rc1InWindow(a.TS, now) {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonUnauthorized}
	}
	pre, err := relayauth.PushPreimage(aid, s.hubAID, a.TS, nonce, authority)
	if err != nil {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonInternal}
	}
	if af := signatureFailure(relayauth.ActionPush, a, pre, kel); af != nil {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonUnauthorized}
	}
	if af := s.rc1Check(a, relayauth.ActionPush, now); af != nil {
		switch af.reason {
		case wire3.ReasonTSStale, wire3.ReasonReplayed:
			return verifiedSub{}, &subRefusal{reason: af.reason}
		}
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonUnauthorized}
	}
	s.store.releaseOnCurrentKey(aid)
	if _, err := s.store.maybeGrantTrial(aid, ip); err != nil {
		log.Printf("hub: push: a trial credit: %v", redactAIDs(err))
	}
	return v, nil
}

// stillCurrent reports why an accepted sub no longer speaks for its AID
// ("" when it does): the AID's registration or standby row is gone
// (unknown_aid), or its key history is no longer the one the sub was
// verified against (unauthorized). A standby row that cannot be read ends
// the subscription too: the node subscribes again and is answered then.
func (s *Server) stillCurrent(aid string, v verifiedSub) wire3.Reason {
	if v.standby {
		if s.chans.standby == nil {
			return wire3.ReasonUnknownAID
		}
		kel, ok, err := s.chans.standby(aid)
		switch {
		case err != nil:
			return reasonKeyChanged
		case !ok:
			return wire3.ReasonUnknownAID
		case !bytes.Equal(kel, v.kel):
			return reasonKeyChanged
		}
		return ""
	}
	cur, err := s.store.AgentKEL(aid)
	if err != nil {
		return wire3.ReasonUnknownAID
	}
	if !bytes.Equal(cur, v.kel) {
		return reasonKeyChanged
	}
	return ""
}

// redactAIDs is an error's text with every AID in it replaced, for the log
// (nothing of a frame is logged under an AID, DLV-H-6, SSR-H19).
func redactAIDs(err error) string {
	if err == nil {
		return ""
	}
	fields := strings.FieldsFunc(err.Error(), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	})
	out := err.Error()
	for _, f := range fields {
		if ValidAID(f) {
			out = strings.ReplaceAll(out, f, "<aid>")
		}
	}
	return out
}

// onInbox takes what other goroutines handed the loop.
func (c *pushConn) onInbox() error {
	c.mu.Lock()
	in := c.inbox
	c.inbox = newPushInbox()
	c.mu.Unlock()
	for sub := range in.recheck {
		if _, gone := in.revoked[sub]; gone || c.subs[sub.aid] != sub {
			continue
		}
		if why := c.s.stillCurrent(sub.aid, verifiedSub{kel: sub.kel, standby: sub.standby}); why != "" {
			in.revoked[sub] = why
		}
	}
	for sub, reason := range in.revoked {
		if c.subs[sub.aid] != sub {
			continue
		}
		c.drop(sub)
		if err := c.send(subErrFrame{T: "sub_err", AID: sub.aid, Reason: string(reason)}); err != nil {
			return err
		}
	}
	for sub := range in.moved {
		if c.subs[sub.aid] != sub {
			continue
		}
		c.drop(sub)
		c.ch.counters.pushMoved.Add(1)
		if err := c.send(movedFrame{T: "moved", AID: sub.aid}); err != nil {
			return err
		}
	}
	for aid, notice := range in.notices {
		sub := c.subs[aid]
		if sub == nil || sub.standby || bytes.Equal(notice, sub.lastNotice) {
			continue
		}
		sub.lastNotice, sub.noticeAt = notice, time.Now()
		if err := c.send(noticeFrame{T: "notice", AID: aid, Notice: wire3.EncodeB64URL(notice)}); err != nil {
			return err
		}
	}
	for aid, id := range in.mail {
		sub := c.subs[aid]
		if sub == nil || id <= sub.cursor {
			continue
		}
		sub.dirty = true
		if !c.coalescing {
			c.coalescing = true
			c.coalesce.Reset(c.ch.cfg.coalesce)
		}
	}
	return nil
}

// pumpDirty sends the new rows of every subscription the bus told of.
func (c *pushConn) pumpDirty() error {
	for _, sub := range c.subs {
		if !sub.dirty {
			continue
		}
		sub.dirty = false
		if err := c.pump(sub); err != nil {
			return err
		}
	}
	return nil
}

// pump sends sub's rows above its cursor in mail frames of at most
// PushPageItems items and PushPageBytes inline bytes, while its window has
// room (3.1.5, 3.1.6).
func (c *pushConn) pump(sub *pushSub) error {
	for {
		roomItems := PushWindowItems - len(sub.inflight)
		roomBytes := int64(PushWindowBytes) - sub.inflightBytes
		if roomItems <= 0 || roomBytes <= 0 {
			sub.blocked = true
			return nil
		}
		items, more, err := c.s.store.pushPage(sub.aid, sub.cursor, min(PushPageItems, roomItems),
			PushInlineMax, min(int64(PushPageBytes), roomBytes))
		if err != nil {
			log.Printf("hub: push: reading a mailbox: %v", redactAIDs(err))
			return nil
		}
		if len(items) == 0 {
			// Nothing above the cursor, or a next row that does not fit
			// what the window has left.
			sub.blocked = more
			return nil
		}
		sub.blocked = false
		f := mailFrame{T: "mail", AID: sub.aid, Items: make([]mailFrameItem, len(items)), More: more}
		for i, it := range items {
			f.Items[i] = mailFrameItem{ID: it.ID, At: uint64(it.At), Size: it.Size}
			inline := int64(0)
			if it.Env != nil {
				f.Items[i].Env = wire3.EncodeB64URL(it.Env)
				inline = it.Size
			}
			if _, had := sub.inflight[it.ID]; !had {
				sub.inflight[it.ID] = inline
				sub.inflightBytes += inline
			}
		}
		sub.cursor = items[len(items)-1].ID
		if err := c.send(f); err != nil {
			return err
		}
		c.ch.counters.pushMailFrames.Add(1)
		if !more {
			return nil
		}
	}
}

// settle takes ids out of sub's window, and sends what then fits.
func (c *pushConn) settle(sub *pushSub, ids []int64) error {
	for _, id := range ids {
		if b, ok := sub.inflight[id]; ok {
			sub.inflightBytes -= b
			delete(sub.inflight, id)
		}
	}
	if sub.blocked {
		return c.pump(sub)
	}
	return nil
}

// onAck handles an ack: the checks and the effect of POST /relay/ack
// (DLV-W-14: an invalid item refuses the whole frame, nothing deleted).
func (c *pushConn) onAck(f *ackFrame) error {
	aid, ref := *f.AID, *f.Ref
	if !c.chargeItems(len(f.Items)) {
		return c.refuseLimited(&ref, aid)
	}
	// A revocation handed to the loop before this frame is taken first,
	// and the key history is read again: an ack never deletes rows under
	// a subscription a key event or a deregistration has ended (review
	// L-1).
	if err := c.onInbox(); err != nil {
		return err
	}
	if sub := c.subs[aid]; sub != nil {
		if why := c.s.stillCurrent(aid, verifiedSub{kel: sub.kel, standby: sub.standby}); why != "" {
			c.drop(sub)
			return c.send(subErrFrame{T: "sub_err", AID: aid, Reason: string(why)})
		}
	}
	sub := c.subs[aid]
	if sub == nil {
		return c.send(errFrame{T: "err", Reason: string(wire3.ReasonNotSubscribed), Ref: &ref, AID: aid})
	}
	items, bad := decodeAckFrameItems(f.Items)
	if bad >= 0 {
		return c.send(errFrame{T: "err", Reason: string(wire3.ReasonBadAckItem), Ref: &ref, AID: aid, Item: &bad})
	}
	// An ack of rows none of which is queued changes nothing: answered
	// after a read, without the store's write transaction.
	var res AckResult
	queued, err := c.s.store.anyQueued(aid, items)
	if err == nil && queued {
		res, err = c.s.store.StoreDAcks(aid, items)
	}
	if err != nil {
		log.Printf("hub: push: an ack: %v", redactAIDs(err))
		return c.send(errFrame{T: "err", Reason: string(wire3.ReasonInternal), Ref: &ref, AID: aid})
	}
	c.s.delivery.counters.stored.Add(int64(res.Stored))
	c.s.delivery.counters.evicted.Add(int64(res.Evicted))
	c.ch.counters.pushAcks.Add(int64(res.Acked))
	if err := c.send(ackedFrame{T: "acked", AID: aid, Ref: ref, Acked: res.Acked, Stored: res.Stored}); err != nil {
		return err
	}
	ids := make([]int64, len(items))
	for i, it := range items {
		ids[i] = it.ID
	}
	return c.settle(sub, ids)
}

// onDefer takes rows the node refused for now out of the window; they stay
// in the mailbox and are offered again on redo.
func (c *pushConn) onDefer(f *deferFrame) error {
	if !c.chargeItems(len(f.IDs)) {
		return c.refuseLimited(nil, *f.AID)
	}
	sub := c.subs[*f.AID]
	if sub == nil {
		return c.send(errFrame{T: "err", Reason: string(wire3.ReasonNotSubscribed), AID: *f.AID})
	}
	ids := make([]int64, len(f.IDs))
	for i, id := range f.IDs {
		ids[i] = int64(id)
	}
	return c.settle(sub, ids)
}

// onRedo offers again every row of the AID above after, at most once per
// PushRedoEvery.
func (c *pushConn) onRedo(f *redoFrame) error {
	aid := *f.AID
	sub := c.subs[aid]
	if sub == nil {
		return c.send(errFrame{T: "err", Reason: string(wire3.ReasonNotSubscribed), AID: aid})
	}
	now := time.Now()
	if !sub.lastRedo.IsZero() && now.Sub(sub.lastRedo) < c.ch.cfg.redoEvery {
		return c.send(errFrame{T: "err", Reason: string(wire3.ReasonRateLimited), AID: aid})
	}
	sub.lastRedo = now
	after := int64(*f.After)
	if after < sub.cursor {
		// Rows above after go out again: what of them is in flight now
		// counts once, when it is sent again.
		for id, b := range sub.inflight {
			if id > after {
				sub.inflightBytes -= b
				delete(sub.inflight, id)
			}
		}
		sub.cursor = after
	}
	return c.pump(sub)
}

// onTick looks at the silence, the pings, the liveness and the notices.
func (c *pushConn) onTick() error {
	cfg := c.ch.cfg
	now := time.Now()
	if now.UnixMilli()-c.lastRecv.Load() > cfg.silence.Milliseconds() {
		c.ch.counters.pushSilenceClosed.Add(1)
		c.close(closeSilent)
		return errConnDone
	}
	if now.Sub(c.lastPing) < cfg.heartbeat {
		return nil
	}
	c.lastPing = now
	if c.pinging.CompareAndSwap(false, true) {
		go func() {
			defer c.pinging.Store(false)
			if c.ws.Ping(c.ctx) == nil {
				c.touch()
			}
		}()
	}
	for _, sub := range c.subs {
		if !sub.standby {
			c.s.store.SeenSubscribed(sub.aid)
		}
		if now.Sub(sub.noticeAt) >= cfg.noticeEvery {
			if err := c.sendNotice(sub, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---- the store's side ----

// pushItem is one row of a mail frame: Env is set when the envelope goes
// inline.
type pushItem struct {
	ID, At, Size int64
	Env          []byte
}

// pushPage reads the rows of aid's mailbox above after, oldest first: at
// most limit of them, their inline envelopes (size <= inlineMax) together
// at most budget bytes. more says that a row past the page exists. Expired
// rows (outer exp passed) are neither returned nor counted, as in RelayPoll.
// The page is read in one read transaction, so it is one snapshot.
func (s *Store) pushPage(aid string, after int64, limit int, inlineMax, budget int64) (items []pushItem, more bool, err error) {
	if after < 0 {
		after = 0
	}
	nowMS := s.now().UnixMilli()
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT id, size, created_at FROM relay_message
	    WHERE to_aid=? AND id>? AND (exp IS NULL OR exp>?) ORDER BY id LIMIT ?`, aid, after, nowMS, limit+1)
	if err != nil {
		return nil, false, err
	}
	var acc int64
	inline := 0
	for rows.Next() {
		var it pushItem
		if err := rows.Scan(&it.ID, &it.Size, &it.At); err != nil {
			rows.Close()
			return nil, false, err
		}
		cost := int64(0)
		if it.Size <= inlineMax {
			cost = it.Size
		}
		if len(items) == limit || acc+cost > budget {
			more = true
			break
		}
		acc += cost
		if cost > 0 {
			inline++
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if inline == 0 {
		return items, more, nil
	}
	prows, err := tx.Query(`SELECT id, payload FROM relay_message
	    WHERE to_aid=? AND id BETWEEN ? AND ? AND size<=? AND (exp IS NULL OR exp>?) ORDER BY id`,
		aid, items[0].ID, items[len(items)-1].ID, inlineMax, nowMS)
	if err != nil {
		return nil, false, err
	}
	defer prows.Close()
	i := 0
	for prows.Next() {
		var id int64
		var payload []byte
		if err := prows.Scan(&id, &payload); err != nil {
			return nil, false, err
		}
		for i < len(items) && items[i].ID < id {
			i++
		}
		if i == len(items) || items[i].ID != id {
			return nil, false, errors.New("hub: a mailbox changed within one read")
		}
		items[i].Env = payload
	}
	return items, more, prows.Err()
}

// pushPending counts aid's rows above after that can still be opened: the
// pending of sub_ok.
func (s *Store) pushPending(aid string, after int64) (int64, error) {
	var n int64
	err := s.db.QueryRow(`SELECT COUNT(*) FROM relay_message WHERE to_aid=? AND id>? AND (exp IS NULL OR exp>?)`,
		aid, max(after, 0), s.now().UnixMilli()).Scan(&n)
	return n, err
}

// anyQueued reports whether any of the rows items names is in aid's
// mailbox: a read, so that an ack of rows that are not there costs no
// write transaction.
func (s *Store) anyQueued(aid string, items []AckItem) (bool, error) {
	for _, it := range items {
		var one int
		switch err := s.db.QueryRow(`SELECT 1 FROM relay_message WHERE id=? AND to_aid=?`, it.ID, aid).Scan(&one); {
		case err == nil:
			return true, nil
		case !errors.Is(err, sql.ErrNoRows):
			return false, err
		}
	}
	return false, nil
}
