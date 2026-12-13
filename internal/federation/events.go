package federation

// The federation event channel GET /fed/v4/events (connectivity v2, 3.4.6).
//
// Each hub keeps one WebSocket to each roster peer: the upgrade is signed
// by the connecting hub (relayauth fed_events, GET, /fed/v4/events, empty
// body, hubAID = the peer) and checked by authPeer. The peer sends
// {"t":"gone","rids":[...]} (1 to 256 rids) for the rows that came from
// the connecting hub by /fed/v3/forward and left the mailbox (ack or
// expiry; relay_message.src_hub names the forwarding hub). A gone event
// names no sender and carries no handle and no dack: the connecting hub
// tells its watchers (aghub.Server.PeerRowsGone), which ask
// /fed/v3/relay-status for the state. Both sides ping every 25 s and close
// 4408 after 60 s of silence; a frame that is not one of the channel's
// closes 4400. A gone event for a hub that is not connected is dropped:
// its watchers fall back to polling.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/relayauth"
	"github.com/ANetResearch/ANetCore/wire/wsframe"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The constants of the event channel. None is a flag.
const (
	EventsPath       = "/fed/v4/events"
	eventsChannel    = "fed_events"
	eventsMaxBytes   = 65536
	eventsMaxRIDs    = 256
	eventsHeartbeat  = 25 * time.Second
	eventsSilence    = 60 * time.Second
	eventsQueue      = 1024 // gone batches waiting per connection; more are dropped
	eventsBackoffMin = time.Second
	eventsBackoffMax = 60 * time.Second
	eventsReconcile  = 30 * time.Second
	eventsWriteWait  = 10 * time.Second
	closeBadFrame    = 4400
	closeSilence     = 4408
)

// eventsServer is the serving side: one connection per connecting hub.
type eventsServer struct {
	mu    sync.Mutex
	conns map[string]*eventsConn
}

type eventsConn struct {
	peer string
	out  chan [][]byte
	done chan struct{}
	once sync.Once
}

func (c *eventsConn) stop() { c.once.Do(func() { close(c.done) }) }

func (s *Service) eventsSrv() *eventsServer {
	s.eventsOnce.Do(func() { s.events = &eventsServer{conns: map[string]*eventsConn{}} })
	return s.events
}

// dropEventsNotIn ends the served connections of hubs that roster does not
// list: a hub that left the roster receives no more gone frames (review
// L-5).
func (s *Service) dropEventsNotIn(roster *fedroster.Roster) {
	es := s.eventsSrv()
	es.mu.Lock()
	defer es.mu.Unlock()
	for aid, c := range es.conns {
		if roster.Hub(aid) == nil {
			c.stop()
			delete(es.conns, aid)
		}
	}
}

// ForwardedGone is told, by the kernel (aghub.Store.OnForwardedGone), the
// rids of rows hub forwarded that left the mailbox. It queues gone frames
// for hub's connection, if there is one, without blocking.
func (s *Service) ForwardedGone(hub string, rids [][]byte) {
	es := s.eventsSrv()
	es.mu.Lock()
	c := es.conns[hub]
	es.mu.Unlock()
	if c == nil {
		return
	}
	for len(rids) > 0 {
		n := min(len(rids), eventsMaxRIDs)
		select {
		case c.out <- rids[:n]:
		default:
			log.Printf("hub: federation: the event channel of %s is behind; %d gone events dropped", hub, len(rids))
			return
		}
		rids = rids[n:]
	}
}

// eventsEnabled reports whether this hub serves and opens the event
// channel: in roster mode, with a kernel.
func (s *Service) eventsEnabled() bool {
	return s.cfg.RosterPeers && s.roster != nil && s.kernel != nil
}

type goneFrame struct {
	T    string   `json:"t"`
	RIDs []string `json:"rids"`
}

type errFrame struct {
	T      string `json:"t"`
	Reason string `json:"reason"`
}

// hEvents serves GET /fed/v4/events.
func (s *Service) hEvents(w http.ResponseWriter, r *http.Request) {
	peer, _, ok := s.authPeer(w, r, relayauth.ActionFedEvents, s.eventsEnabled(), 0, nil)
	if !ok {
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true,
		CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	ws.SetReadLimit(eventsMaxBytes)
	c := &eventsConn{peer: peer.AID, out: make(chan [][]byte, eventsQueue), done: make(chan struct{})}
	es := s.eventsSrv()
	es.mu.Lock()
	if old := es.conns[peer.AID]; old != nil {
		old.stop() // the newest connection of a hub replaces the one before
	}
	es.conns[peer.AID] = c
	es.mu.Unlock()
	defer func() {
		es.mu.Lock()
		if es.conns[peer.AID] == c {
			delete(es.conns, peer.AID)
		}
		es.mu.Unlock()
	}()
	s.runEventsConn(r.Context(), ws, c, "hub", nil)
}

// runEventsConn runs one connection of the channel on either side: the
// frames c.out holds are written as gone frames, every frame read is
// checked against the registry (from is "hub" on the serving side, "peer"
// on the connecting side) and given to onGone, pings go out every 25 s, and
// 60 s without a frame or a pong closes 4408.
func (s *Service) runEventsConn(ctx context.Context, ws *websocket.Conn, c *eventsConn, from string, onGone func(peer string, rids [][]byte)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var lastMu sync.Mutex
	last := time.Now()
	touch := func() { lastMu.Lock(); last = time.Now(); lastMu.Unlock() }
	closed := make(chan struct{})
	var closeOnce sync.Once
	closeWith := func(code websocket.StatusCode, why string) {
		closeOnce.Do(func() {
			close(closed)
			_ = ws.Close(code, why)
		})
	}
	defer closeWith(websocket.StatusNormalClosure, "")
	go func() {
		errsLogged := 0
		for {
			_, msg, err := ws.Read(ctx)
			if err != nil {
				closeWith(websocket.StatusNormalClosure, "")
				return
			}
			touch()
			t, err := wsframe.ValidateNamed(eventsChannel, from, msg)
			if err != nil {
				if errors.Is(err, wsframe.ErrBadFrame) {
					raw, _ := json.Marshal(errFrame{T: "err", Reason: string(wire3.ReasonBadFrame)})
					wctx, wcancel := context.WithTimeout(ctx, eventsWriteWait)
					_ = ws.Write(wctx, websocket.MessageText, raw)
					wcancel()
				}
				closeWith(closeBadFrame, "bad_frame")
				return
			}
			switch t {
			case "gone":
				var f goneFrame
				if json.Unmarshal(msg, &f) != nil {
					closeWith(closeBadFrame, "bad_frame")
					return
				}
				rids := make([][]byte, 0, len(f.RIDs))
				for _, r := range f.RIDs {
					if b, err := b64.DecodeString(r); err == nil {
						rids = append(rids, b)
					}
				}
				if onGone != nil && len(rids) > 0 {
					onGone(c.peer, rids)
				}
			case "err":
				// Logged once per connection: a peer cannot fill the log.
				if errsLogged == 0 {
					var f errFrame
					_ = json.Unmarshal(msg, &f)
					log.Printf("hub: federation: the event channel with %s reported %s", c.peer, f.Reason)
				}
				errsLogged++
			}
		}
	}()
	tick := time.NewTicker(eventsHeartbeat)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-closed:
			return
		case <-c.done:
			return
		case rids := <-c.out:
			f := goneFrame{T: "gone", RIDs: make([]string, len(rids))}
			for i, r := range rids {
				f.RIDs[i] = b64.EncodeToString(r)
			}
			raw, _ := json.Marshal(f)
			wctx, wcancel := context.WithTimeout(ctx, eventsWriteWait)
			err := ws.Write(wctx, websocket.MessageText, raw)
			wcancel()
			if err != nil {
				return
			}
		case <-tick.C:
			lastMu.Lock()
			silent := time.Since(last)
			lastMu.Unlock()
			if silent > eventsSilence {
				closeWith(closeSilence, "silence")
				return
			}
			go func() {
				pctx, pcancel := context.WithTimeout(ctx, eventsHeartbeat)
				defer pcancel()
				if ws.Ping(pctx) == nil {
					touch()
				}
			}()
		}
	}
}

// ---- the connecting side ----

// RunEvents keeps one event channel open to each peer until ctx ends,
// handing the peer's AID and the rids of each gone frame to onGone
// (aghub.Server.PeerRowsGoneFrom, which tells only the watches of rows
// forwarded to that peer). Peers that leave the roster are disconnected
// within eventsReconcile.
func (s *Service) RunEvents(ctx context.Context, onGone func(peer string, rids [][]byte)) {
	if !s.cfg.RosterPeers || s.roster == nil {
		return
	}
	running := map[string]context.CancelFunc{}
	defer func() {
		for _, cancel := range running {
			cancel()
		}
	}()
	t := time.NewTicker(eventsReconcile)
	defer t.Stop()
	for {
		want := map[string]Peer{}
		for _, p := range s.peerList() {
			want[p.AID] = p
		}
		for aid, cancel := range running {
			if _, ok := want[aid]; !ok {
				cancel()
				delete(running, aid)
			}
		}
		for aid, p := range want {
			if _, ok := running[aid]; ok {
				continue
			}
			pctx, cancel := context.WithCancel(ctx)
			running[aid] = cancel
			go s.keepEvents(pctx, p, onGone)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// keepEvents dials p's event channel again after each end, with backoff.
func (s *Service) keepEvents(ctx context.Context, p Peer, onGone func(peer string, rids [][]byte)) {
	backoff := eventsBackoffMin
	for ctx.Err() == nil {
		start := time.Now()
		err := s.dialEvents(ctx, p, onGone)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > eventsSilence {
			backoff = eventsBackoffMin
		}
		if err != nil {
			log.Printf("hub: federation: the event channel to %s: %v", p.AID, err)
		}
		wait := backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		backoff = min(backoff*2, eventsBackoffMax)
	}
}

// dialEvents opens one connection to p and serves it until it ends. The
// upgrade is signed by Signer.Do (which also adopts a peer's ts floor once),
// and its dialer sends the signed headers.
func (s *Service) dialEvents(ctx context.Context, p Peer, onGone func(peer string, rids [][]byte)) error {
	u, err := eventsURL(p.Endpoint)
	if err != nil {
		return err
	}
	var ws *websocket.Conn
	dial := func(req *http.Request) (*http.Response, error) {
		dctx, cancel := context.WithTimeout(ctx, streamTimeout)
		defer cancel()
		conn, resp, err := websocket.Dial(dctx, u, &websocket.DialOptions{HTTPHeader: req.Header.Clone(),
			HTTPClient: &http.Client{Transport: s.wire}, CompressionMode: websocket.CompressionDisabled})
		if err != nil {
			if resp != nil {
				if resp.Body == nil {
					resp.Body = http.NoBody
				}
				return resp, nil
			}
			return nil, err
		}
		ws = conn
		return resp, nil
	}
	resp, err := s.signer.Do(ctx, p.AID, relayauth.ActionFedEvents, Request{Method: http.MethodGet,
		URL: strings.TrimSuffix(p.Endpoint, "/") + EventsPath, Header: wire4Header(), do: dial})
	if err != nil {
		return err
	}
	if ws == nil {
		resp.Body.Close()
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	ws.SetReadLimit(eventsMaxBytes)
	c := &eventsConn{peer: p.AID, out: make(chan [][]byte), done: make(chan struct{})}
	s.runEventsConn(ctx, ws, c, "peer", onGone)
	return nil
}

// eventsURL is the event channel's URL at a peer's endpoint: wss for
// https, ws for http (tests).
func eventsURL(endpoint string) (string, error) {
	base := strings.TrimSuffix(endpoint, "/")
	switch {
	case strings.HasPrefix(base, "https://"):
		return "wss://" + strings.TrimPrefix(base, "https://") + EventsPath, nil
	case strings.HasPrefix(base, "http://"):
		return "ws://" + strings.TrimPrefix(base, "http://") + EventsPath, nil
	}
	return "", fmt.Errorf("the endpoint %q is not an http(s) URL", endpoint)
}

// EventsConnectedForTest is how many hubs hold an event channel to this
// one now.
func (s *Service) EventsConnectedForTest() int {
	es := s.eventsSrv()
	es.mu.Lock()
	defer es.mu.Unlock()
	return len(es.conns)
}
