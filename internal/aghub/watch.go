package aghub

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The watch channel, hub side (connectivity v2, 3.2; reviews SR-16, SR-22,
// N-5).
//
// A sender that handed a row to this hub opens GET /v4/watch (subprotocol
// anet.watch.v4, X-ANet-Wire: 4) from its anonymous side, with no identity
// header, and names in one watch frame the versions of exactly one row: the
// 1-64 (rid, handle) items, all with one via_hub, that one /relay/status
// request carries. The hub answers at once with the status of every item,
// as /relay/status does, except that a pushed done never shortens the stored
// confirmation; then one status frame per item whose state changes to done
// or unknown. The node confirms each done item it processed with got, and
// only got cuts the stored confirmation to DAckFetchedTTL (SR-16). When
// every item is final and every done one confirmed, the hub closes 4000.
//
// Rows queued at a peer hub (via_hub) are asked of that peer by
// /fed/v3/relay-status, signed as this hub and naming no sender: when the
// peer's event channel (package H2) says a row left, and otherwise at 5, 15,
// 30 and 60 seconds and then every minute while the watch is open.
//
// The hub keeps nothing of a watch after it closes and logs nothing of it
// (DLV-W-17). Its limits (N-5): the address's /relay/status bucket for each
// new connection, the watch budget of chanlimits.go, 10 seconds from hello
// to the watch frame (4401), and 16 minutes in all (4000).

// watchReadLimit is the largest frame a node may send on the watch
// channel (64 KiB, registry ws_frames.watch max_bytes); a larger one
// closes the connection 1009.
const watchReadLimit = 64 << 10

// WatchLifetime is how long the hub keeps a watch connection open (N-5):
// the node closes it after 15 minutes, the hub a minute later.
const WatchLifetime = 16 * time.Minute

// watchPeerAsks are the times after the watch frame at which the items of a
// row queued at a peer hub are asked of that peer when no event channel
// tells of them; after the last, every minute.
var watchPeerAsks = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, 60 * time.Second}

// WatchHandler serves GET /v4/watch (3.2). It is mounted on the API mux and
// on the edge listener (package H3) alike.
func (s *Server) WatchHandler() http.Handler { return http.HandlerFunc(s.serveWatch) }

func (s *Server) serveWatch(w http.ResponseWriter, r *http.Request) {
	if refuseUpgrade(w, r, WatchSubprotocol) {
		return
	}
	if ok, wait := s.delivery.byAddr.take(clientIP(r), rateRelayStatus); !ok {
		s.chans.counters.watchRefused.Add(1)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait, Error: sentenceStatusRateLimited})
		return
	}
	if hasAnyIdentityHeader(r) {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonIdentityHeadersNotAllowed,
			Error: "The watch channel is anonymous: open it without X-ANet identity headers."})
		return
	}
	addr, net48, proxied := clientNets(r)
	ticket, refusal := s.chans.budget.admitWatch(addr, net48, proxied)
	if refusal != nil {
		s.chans.counters.watchRefused.Add(1)
		wire3.Write(w, *refusal)
		return
	}
	c := &watchConn{ch: s.chans, s: s, ticket: ticket, frames: make(chan wsMessage),
		wake: make(chan struct{}, 1), gone: map[[RIDLen]byte][]string{}}
	hj := &hijackRecorder{ResponseWriter: w}
	ws, err := websocket.Accept(hj, r, acceptOptions(WatchSubprotocol, c.touch))
	if err != nil {
		ticket.release()
		return
	}
	s.chans.track(ws, hj.conn)
	defer s.chans.untrack(ws)
	c.ws = ws
	ws.SetReadLimit(watchReadLimit)
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.run()
}

// watchItem is one watched version of the row.
type watchItem struct {
	rid    [RIDLen]byte
	handle []byte
	state  string // "" until the first answer
	dack   []byte
	got    bool
}

func (it *watchItem) final() bool {
	return it.state == RelayStatusDone || it.state == RelayStatusUnknown
}

// watchConn is one watch connection.
type watchConn struct {
	ch       *channels
	s        *Server
	ws       *websocket.Conn
	ticket   *chanTicket
	ctx      context.Context
	cancel   context.CancelFunc
	frames   chan wsMessage
	reading  bool
	lastRecv atomic.Int64
	pinging  atomic.Bool

	// owned by the loop
	items    []*watchItem
	byRID    map[[RIDLen]byte]*watchItem
	via      string // "" for this hub's own mailbox
	unknown  bool   // via names a hub this one does not deliver to
	watching time.Time
	lastPing time.Time
	asked    int // peer asks made on the schedule
	lastAsk  time.Time
	checked  time.Time
	// answered: the first status frame, with every item, was sent.
	answered bool

	mu   sync.Mutex
	wake chan struct{}
	gone map[[RIDLen]byte][]string // rid -> where it left: "" here, else the peer's AID
}

func (c *watchConn) touch() { c.lastRecv.Store(time.Now().UnixMilli()) }

// busGone makes the connection a listener of the bus.
func (c *watchConn) busGone(rid [RIDLen]byte, from string) {
	c.mu.Lock()
	if !slices.Contains(c.gone[rid], from) {
		c.gone[rid] = append(c.gone[rid], from)
	}
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *watchConn) readLoop() {
	defer close(c.frames)
	for {
		typ, data, err := c.ws.Read(c.ctx)
		if err != nil {
			return
		}
		c.touch()
		select {
		case c.frames <- wsMessage{typ, data}:
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *watchConn) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.ch.cfg.writeTimeout)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageText, b); err != nil {
		return errConnDone
	}
	return nil
}

func (c *watchConn) badFrame() error {
	c.ch.counters.watchBadFrames.Add(1)
	_ = c.send(errFrame{T: "err", Reason: string(wire3.ReasonBadFrame)})
	_ = c.ws.Close(closeBadFrame, "")
	return errConnDone
}

// run is the connection's loop.
func (c *watchConn) run() {
	defer c.finish()
	cfg := c.ch.cfg
	now := time.Now()
	c.touch()
	c.lastPing = now
	if c.send(watchHelloFrame{T: "hello", V: wire3.Version4, Hub: c.s.hubAID}) != nil {
		return
	}
	c.reading = true
	go c.readLoop()
	deadline := time.NewTimer(cfg.subDeadline)
	defer deadline.Stop()
	life := time.NewTimer(cfg.watchLife)
	defer life.Stop()
	tick := time.NewTicker(cfg.tick)
	defer tick.Stop()
	for {
		var err error
		select {
		case m, ok := <-c.frames:
			if !ok {
				return
			}
			if c.items == nil {
				deadline.Stop()
				err = c.onWatch(m)
			} else {
				err = c.onGot(m)
			}
		case <-c.wake:
			err = c.onGone()
		case <-deadline.C:
			if c.items == nil {
				_ = c.ws.Close(closeNoSub, "")
				return
			}
		case <-life.C:
			_ = c.ws.Close(closeNormalHub, "")
			return
		case <-tick.C:
			err = c.onTick()
		case <-c.ch.ctx.Done():
			_ = c.ws.Close(closeOverload, "")
			return
		}
		if err != nil {
			return
		}
	}
}

func (c *watchConn) finish() {
	for rid := range c.byRID {
		c.s.store.bus.unlistenRID(rid, c)
	}
	c.cancel()
	_ = c.ws.CloseNow()
	c.ticket.release()
	if c.reading {
		for range c.frames {
		}
	}
}

// onWatch takes the one watch frame and answers it at once.
func (c *watchConn) onWatch(m wsMessage) error {
	if m.typ != websocket.MessageText {
		return c.badFrame()
	}
	if t, err := frameType(m.data); err != nil || t != "watch" {
		return c.badFrame()
	}
	var f watchFrame
	if decodeFrame(m.data, &f) != nil {
		return c.badFrame()
	}
	items, ok := decodeStatusItems(len(f.Items), func(i int) (string, string) { return *f.Items[i].RID, *f.Items[i].Handle })
	if !ok {
		c.ch.counters.watchBadFrames.Add(1)
		_ = c.send(errFrame{T: "err", Reason: string(wire3.ReasonBadStatusQuery)})
		_ = c.ws.Close(closeBadFrame, "")
		return errConnDone
	}
	if f.ViaHub != nil && *f.ViaHub != c.s.hubAID {
		c.via = *f.ViaHub
		c.unknown = c.s.fed == nil || !c.s.fed.IsDeliveryPeer(c.via)
	}
	c.ticket.active()
	c.watching = time.Now()
	c.checked = c.watching
	c.byRID = make(map[[RIDLen]byte]*watchItem, len(items))
	c.items = make([]*watchItem, 0, len(items))
	for _, it := range items {
		wi := &watchItem{rid: [RIDLen]byte(it.RID), handle: it.Handle}
		c.items = append(c.items, wi)
		if c.byRID[wi.rid] == nil {
			c.byRID[wi.rid] = wi
			// Listen before the first answer, so that no change after it
			// goes unnoticed.
			c.s.store.bus.listenRID(wi.rid, c)
		}
	}
	return c.refresh(c.items)
}

// refresh asks the state of items and sends those that changed to a final
// state; the first answer the connection gives holds every item.
func (c *watchConn) refresh(items []*watchItem) error {
	first := !c.answered
	if first {
		items = c.items
	}
	var ask []*watchItem
	for _, it := range items {
		if !it.final() {
			ask = append(ask, it)
		}
	}
	if len(ask) == 0 && !first {
		return c.maybeDone()
	}
	results, err := c.states(ask)
	if err != nil {
		if first {
			// The answer is owed now and the peer did not give one (or
			// this hub failed): the connection ends 4503, and the node
			// asks /relay/status on its schedule, which answers
			// home_unreachable with Retry-After as before (3.2,
			// "Fallback"). A later ask that fails waits for the next.
			c.ch.counters.watchRefused.Add(1)
			_ = c.ws.Close(closeOverload, "")
			return errConnDone
		}
		return nil
	}
	var out []statusFrameItem
	for i, it := range ask {
		r := results[i]
		if r.State == it.state {
			continue
		}
		it.state, it.dack = r.State, r.DAck
		if first || it.final() {
			out = append(out, statusItemOf(it))
		}
	}
	if first {
		c.answered = true
		out = out[:0]
		for _, it := range c.items {
			if it.state == "" {
				it.state = RelayStatusQueued
			}
			out = append(out, statusItemOf(it))
		}
	}
	if len(out) > 0 {
		if err := c.send(watchStatusFrame{T: "status", Items: out}); err != nil {
			return err
		}
	}
	return c.maybeDone()
}

func statusItemOf(it *watchItem) statusFrameItem {
	out := statusFrameItem{RID: wire3.EncodeB64URL(it.rid[:]), State: it.state}
	if it.state == RelayStatusDone {
		out.DAck = wire3.EncodeB64URL(it.dack)
	}
	return out
}

// states is the answer for items: this hub's mailbox and confirmations
// without the cut; for a delivery peer, the copies this hub keeps in
// custody and the peer's answer by /fed/v3/relay-status for the rest
// (peer_dack.go); or unknown for a hub this one does not deliver to.
func (c *watchConn) states(items []*watchItem) ([]StatusResult, error) {
	q := make([]StatusItem, len(items))
	for i, it := range items {
		q[i] = StatusItem{RID: it.rid[:], Handle: it.handle}
	}
	switch {
	case c.unknown:
		out := make([]StatusResult, len(items))
		for i := range out {
			out[i].State = RelayStatusUnknown
		}
		return out, nil
	case c.via != "":
		c.lastAsk = time.Now()
		// The copies in custody answer first; the peer's done answers
		// are committed to relay_dack_via before any status frame
		// carries them, and a failed commit is a failed ask (SR-16).
		results, _, err := c.s.viaStatus(c.ctx, c.via, q, false)
		return results, err
	}
	return c.s.store.RelayStatusPeek(q)
}

// maybeDone closes the connection 4000 once every item is final and every
// done item is confirmed by got.
func (c *watchConn) maybeDone() error {
	for _, it := range c.items {
		if !it.final() || it.state == RelayStatusDone && !it.got {
			return nil
		}
	}
	c.ch.counters.watchDone.Add(1)
	_ = c.ws.Close(closeNormalHub, "")
	return errConnDone
}

// onGot takes a got frame: each rid is one of this connection's; a done
// item it names has its stored confirmation cut (SR-16).
func (c *watchConn) onGot(m wsMessage) error {
	if m.typ != websocket.MessageText {
		return c.badFrame()
	}
	if t, err := frameType(m.data); err != nil || t != "got" {
		return c.badFrame()
	}
	var f gotFrame
	if decodeFrame(m.data, &f) != nil {
		return c.badFrame()
	}
	var cut, cutVia [][]byte
	for _, raw := range f.RIDs {
		rid, err := wire3.DecodeB64URLSize("rids", raw, RIDLen)
		if err != nil {
			return c.badFrame()
		}
		it := c.byRID[[RIDLen]byte(rid)]
		if it == nil {
			return c.badFrame()
		}
		for _, x := range c.items {
			if x.rid == it.rid && x.state == RelayStatusDone && !x.got {
				x.got = true
				c.ch.counters.watchGot.Add(1)
				c.s.delivery.counters.fetched.Add(1)
				// A row of this hub, or the copy of a peer's dack
				// this hub keeps until got (peer_dack.go).
				switch {
				case c.via == "":
					cut = append(cut, x.handle)
				case !c.unknown:
					cutVia = append(cutVia, x.handle)
				}
			}
		}
	}
	if err := c.s.store.CutDAcks(cut); err != nil {
		_ = err // the confirmation keeps its time; nothing is lost
	}
	if err := c.s.store.CutViaDAcks(c.via, cutVia); err != nil {
		_ = err // as above
	}
	return c.maybeDone()
}

// onGone answers the rows the bus said left the mailbox (here, or at the
// peer by its event channel).
func (c *watchConn) onGone() error {
	c.mu.Lock()
	gone := c.gone
	c.gone = map[[RIDLen]byte][]string{}
	c.mu.Unlock()
	var items []*watchItem
	for _, it := range c.items {
		// A peer's gone counts only for a watch of rows forwarded to that
		// peer: another member cannot hurry the asks (review L-5).
		for _, from := range gone[it.rid] {
			if from == "" || from == c.via {
				items = append(items, it)
				break
			}
		}
	}
	if len(items) == 0 {
		return nil
	}
	return c.refresh(items)
}

// onTick looks at the silence and the pings, and asks again: a peer on its
// schedule, this hub's mailbox every watchRecheck (a row deleted by another
// process, a deregistration).
func (c *watchConn) onTick() error {
	cfg := c.ch.cfg
	now := time.Now()
	if now.UnixMilli()-c.lastRecv.Load() > cfg.silence.Milliseconds() {
		_ = c.ws.Close(closeSilent, "")
		return errConnDone
	}
	if now.Sub(c.lastPing) >= cfg.heartbeat && c.pinging.CompareAndSwap(false, true) {
		c.lastPing = now
		go func() {
			defer c.pinging.Store(false)
			if c.ws.Ping(c.ctx) == nil {
				c.touch()
			}
		}()
	}
	if c.items == nil {
		return nil
	}
	switch {
	case c.via != "" && !c.unknown:
		next := cfg.watchRecheck
		if c.asked < len(watchPeerAsks) {
			next = watchPeerAsks[c.asked]
			if now.Sub(c.watching) < next {
				return nil
			}
			c.asked++
		} else if now.Sub(c.lastAsk) < next {
			return nil
		}
		return c.refresh(c.items)
	case c.via == "" && now.Sub(c.checked) >= cfg.watchRecheck:
		c.checked = now
		return c.refresh(c.items)
	}
	return nil
}
