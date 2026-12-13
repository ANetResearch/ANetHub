package aghub

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// Hub wire 4, package H1 (connectivity v2, 3.1 and 3.2): the push channel,
// the watch channel and the long poll of /relay/poll. This file holds what
// the three share and the routes they add to the API mux; the channels are
// push.go, watch.go and longpoll.go, the mailbox bus bus.go, the budgets
// chanlimits.go and the event sink eventsink.go.
//
// The edge listener on 8443 (package H3) mounts PushHandler and
// WatchHandler as they are: each checks the wire, the upgrade and its
// budget itself, so neither depends on the mux or on wire3.Contract around
// it.

// PushPath and WatchPath are the routes of the two channels, on the API
// listener and on the edge listener alike. The path is part of every sub
// signature (3.1.3).
const (
	PushPath  = "/v4/push"
	WatchPath = "/v4/watch"
)

// routesH1 adds the routes of package H1 to the API mux.
func (s *Server) routesH1(mux *http.ServeMux) {
	mux.Handle("GET "+PushPath, s.PushHandler())
	mux.Handle("GET "+WatchPath, s.WatchHandler())
}

// channels is what the push channel, the watch channel and the long poll
// keep in this process's memory. Nothing of it is written anywhere.
type channels struct {
	srv    *Server
	budget *chanBudget
	push   *pushRegistry
	polls  *pollWaiters
	cfg    chanConfig
	// rosterSeq and authorities are the seams of the roster (package H2):
	// the roster seq hello states, and the authorities of this hub a sub
	// may name besides those of its configured URLs (3.1.3).
	rosterSeq   func() uint64
	rosterAuths func() []string
	// standby, when set (package H2), is the standby mailbox of an AID not
	// registered here: its key history and whether its row exists (3.3.6).
	standby func(aid string) (kel []byte, ok bool, err error)
	// standbyCheck, when set (package H2, with the store's standby rows),
	// checks a sub's signature under the current key of aid's standby row
	// before any row is read, and then returns the row's key history
	// (3.3.5). Without it the sub is checked against standby's answer.
	standbyCheck func(aid string, seq uint64, pre, sig []byte) (kel []byte, ok bool, err error)

	// done is closed when the hub stops serving (Shutdown).
	ctx    context.Context
	cancel context.CancelFunc
	// live is the push and watch connections being served, so that
	// ShutdownChannels can wait for them and end those that do not close.
	liveMu sync.Mutex
	live   map[*websocket.Conn]net.Conn

	counters chanCounters
}

// chanConfig holds the timings of the channels. They are code constants;
// tests shorten them.
type chanConfig struct {
	heartbeat      time.Duration // the hub's ping interval (hb, 25 s)
	silence        time.Duration // a connection silent this long is closed 4408 (60 s)
	tick           time.Duration // how often the silence, the notices and the liveness are looked at
	subDeadline    time.Duration // hello to the first valid sub or the watch frame (10 s)
	coalesce       time.Duration // rows committed within it go in one mail frame (50 ms)
	redoEvery      time.Duration // the most often one AID's redo is taken (10 s)
	noticeEvery    time.Duration // the longest between two notices of a subscription (30 min)
	noticeReqEvery time.Duration // the most often notice_req is answered per subscription (1 min)
	watchLife      time.Duration // a watch connection is closed 4000 after it (16 min)
	watchRecheck   time.Duration // how often a watch looks at its local rows again (60 s)
	writeTimeout   time.Duration // the longest one frame may take to write
}

func defaultChanConfig() chanConfig {
	return chanConfig{
		heartbeat: PushHeartbeat, silence: PushSilence, tick: 5 * time.Second,
		subDeadline: PushSubDeadline, coalesce: PushCoalesce, redoEvery: PushRedoEvery,
		noticeEvery: PushNoticeEvery, noticeReqEvery: PushNoticeReqEvery, watchLife: WatchLifetime, watchRecheck: time.Minute,
		writeTimeout: 30 * time.Second,
	}
}

func newChannels(s *Server) *channels {
	ctx, cancel := context.WithCancel(context.Background())
	c := &channels{srv: s, budget: newChanBudget(DefaultChannelLimits()), push: newPushRegistry(),
		polls: newPollWaiters(), cfg: defaultChanConfig(), ctx: ctx, cancel: cancel,
		live: map[*websocket.Conn]net.Conn{}}
	// A subscription speaks for its AID only while the key it was signed
	// with is the AID's current one and the AID is registered here: a new
	// key event or a deregistration ends it (sub_err unauthorized or
	// unknown_aid), and the node subscribes again with its current key.
	s.store.OnKELExtended(func(aid string) { c.push.revoke(aid, reasonKeyChanged); c.polls.end(aid) })
	s.store.OnDeregistered(func(aid string) { c.push.revoke(aid, reasonUnknownAID); c.polls.end(aid) })
	return c
}

// SetChannelLimits sets the operator's limits of the push and watch
// channels (--push-max, --push-max-proxied, --watch-max,
// --watch-max-proxied). Call it before serving.
func (s *Server) SetChannelLimits(l ChannelLimits) {
	s.chans.budget.mu.Lock()
	s.chans.budget.limits = l
	s.chans.budget.mu.Unlock()
}

// SetRosterSeq installs the roster seq a push hello states (package H2).
func (s *Server) SetRosterSeq(f func() uint64) { s.chans.rosterSeq = f }

// SetRosterAuthorities installs the authorities this hub has by the roster
// (its roster api host and its relay host and port, package H2), which a
// sub may name besides those of -public-url and --relay-url.
func (s *Server) SetRosterAuthorities(f func() []string) { s.chans.rosterAuths = f }

// PeerRowsGone tells the watch channel that rows this hub forwarded to a
// peer left the peer's mailbox: the gone frames of the peer's federation
// event channel (/fed/v4/events, 3.4.6). A watch of one of those rids asks
// the peer for its state at once instead of waiting for its schedule.
func (s *Server) PeerRowsGone(rids [][]byte) { s.store.bus.publishGone(rids) }

// PeerRowsGoneFrom is PeerRowsGone for the gone frames of peer's event
// channel: only a watch of rows forwarded to peer (via_hub) asks again, so
// that a member cannot hurry the asks about rows it never received (review
// L-5).
func (s *Server) PeerRowsGoneFrom(peer string, rids [][]byte) {
	s.store.bus.publishGoneFrom(peer, rids)
}

// StandbyChanged tells the push channel that the standby row of aid was
// written or deleted (package H2 calls it after every such change: a new
// key history, a deletion, an expiry). The subscription of aid, if any, is
// checked against the row again: it ends with sub_err unknown_aid when the
// row is gone and unauthorized when its key history is no longer the one
// the sub was verified against (3.1.3, rev 5; review M-2). A change that
// keeps the key history leaves it alone.
func (s *Server) StandbyChanged(aid string) { s.chans.push.recheck(aid) }

// SetStandbyMailboxes installs the standby mailboxes (package H2): lookup
// answers, for an AID not registered here, the stored key history of its
// standby row and whether the row exists. The push channel only reads it:
// a sub never writes the row, and a stale row is still accepted, so that
// queued mail drains (3.1.3, 3.3.6; N-4, N-13).
func (s *Server) SetStandbyMailboxes(lookup func(aid string) (kel []byte, ok bool, err error)) {
	s.chans.standby = lookup
	s.chans.standbyCheck = nil
}

// ShutdownChannels ends the push and watch connections and the long polls
// when the hub stops: no new connection is taken (503 shutdown), every push
// connection receives bye shutdown and is closed 4503, every watch
// connection is closed 4503, and every waiting long poll answers its empty
// page. It returns when they have ended or ctx is done.
func (s *Server) ShutdownChannels(ctx context.Context) {
	c := s.chans
	c.budget.close()
	c.cancel()
	if c.waitIdle(ctx) {
		return
	}
	// The budget is spent: a peer that does not answer the close frame
	// would hold its connection for the library's close timeout. End the
	// rest at once, and give their goroutines a moment to return.
	c.liveMu.Lock()
	for ws, conn := range c.live {
		if conn != nil {
			// The library's Close waits 5 seconds for the peer's close
			// frame and cannot be cut short; closing the network
			// connection under it can.
			_ = conn.Close()
		} else {
			_ = ws.CloseNow()
		}
	}
	c.liveMu.Unlock()
	grace, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c.waitIdle(grace)
}

// track and untrack keep the set of connections being served, with the
// network connection under each.
func (c *channels) track(ws *websocket.Conn, conn net.Conn) {
	c.liveMu.Lock()
	c.live[ws] = conn
	c.liveMu.Unlock()
}

// hijackRecorder keeps the network connection websocket.Accept takes over
// from the HTTP server, so that ShutdownChannels can end a connection whose
// peer does not answer the close.
type hijackRecorder struct {
	http.ResponseWriter
	conn net.Conn
}

// Hijack hands over the connection and keeps it.
func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	h.conn = conn
	return conn, brw, err
}

// Unwrap is the ResponseWriter under h, for http.ResponseController.
func (h *hijackRecorder) Unwrap() http.ResponseWriter { return h.ResponseWriter }

func (c *channels) untrack(ws *websocket.Conn) {
	c.liveMu.Lock()
	delete(c.live, ws)
	c.liveMu.Unlock()
}

// waitIdle waits until no connection is served or ctx is done, and
// reports whether none is.
func (c *channels) waitIdle(ctx context.Context) bool {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for {
		c.liveMu.Lock()
		n := len(c.live)
		c.liveMu.Unlock()
		if n == 0 {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
	}
}

// chanCounters are the counters of 3.1.9 and the refusals of the budgets.
// They count and name nothing: no AID, rid, handle, dack or address.
type chanCounters struct {
	pushMailFrames, pushAcks, pushBytesOut atomic.Int64
	pushRefused, watchRefused              atomic.Int64
	pushBadFrames, watchBadFrames          atomic.Int64
	pushSubsRefused, pushMoved             atomic.Int64
	pushSilenceClosed, pushSlowClosed      atomic.Int64
	watchDone, watchGot                    atomic.Int64
	longpollWaiting                        atomic.Int64
	pushSubs                               atomic.Int64
}

// ChannelCounters are the counters of the push channel, the watch channel,
// the long poll and the event sink since the process started, by their
// names (connectivity v2, 3.1.9): push_conns, push_subs and watch_conns and
// longpoll_waiting are the current numbers, the others totals. They name no
// AID, rid, handle, dack or address.
func (s *Server) ChannelCounters() map[string]int64 {
	c := &s.chans.counters
	push, pushPending, watch, _ := s.chans.budget.counts()
	out := map[string]int64{
		"push_conns": int64(push), "push_conns_pending": int64(pushPending),
		"push_subs": c.pushSubs.Load(), "push_mail_frames": c.pushMailFrames.Load(),
		"push_acks": c.pushAcks.Load(), "push_bytes_out": c.pushBytesOut.Load(),
		"push_refused": c.pushRefused.Load(), "push_bad_frames": c.pushBadFrames.Load(),
		"push_subs_refused": c.pushSubsRefused.Load(), "push_moved": c.pushMoved.Load(),
		"push_silence_closed": c.pushSilenceClosed.Load(), "push_slow_closed": c.pushSlowClosed.Load(),
		"watch_conns": int64(watch), "watch_refused": c.watchRefused.Load(),
		"watch_bad_frames": c.watchBadFrames.Load(), "watch_done": c.watchDone.Load(),
		"watch_got":        c.watchGot.Load(),
		"longpoll_waiting": c.longpollWaiting.Load(),
		"events_sent":      0, "events_dropped": 0,
	}
	if s.sink != nil {
		out["events_sent"] = s.sink.sent.Load()
		out["events_dropped"] = s.sink.dropped.Load()
	}
	return out
}
