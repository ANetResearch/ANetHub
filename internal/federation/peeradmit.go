package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Relay admission between hubs (connectivity v2, 4.3.3; work package H3):
// POST /fed/v4/peer-admit, by which a hub passes its local admission rows
// (endpoint IDs with an expiry, never an AID) to every roster hub that runs
// a relay, and its sending side. The receiving hub stores them under the
// origin hub:<caller AID> in the kernel's admission table; a withdrawal
// (exp 0) deletes only that origin's row (SR-6). Changes are batched for
// AdmitBatchDelay; every AdmitFullEvery, and after a link to a peer was down
// for more than AdmitLinkDownFull, the sender sends a complete set, after
// which the receiver deletes that origin's rows the set did not name
// (N-10). Withdrawals a peer did not accept are kept in a persistent queue
// per peer and sent again until it does.

// Timings of the propagation (4.3.3). Code constants; tests shorten them
// through the propagator's fields.
const (
	// AdmitBatchDelay is how long changes wait to be sent together (4.3.3:
	// "within 1 s").
	AdmitBatchDelay = 500 * time.Millisecond
	// AdmitFullEvery is the interval of the complete sets.
	AdmitFullEvery = 6 * time.Hour
	// AdmitLinkDownFull is how long a link must have been down for the
	// next send to be a complete set.
	AdmitLinkDownFull = time.Hour
	// admitRequestTimeout bounds one request to a peer.
	admitRequestTimeout = 10 * time.Second
	// fedAdmitBodyLimit caps the body of /fed/v4/peer-admit and
	// /fed/v4/peer-ban: 1,000 items of about 75 bytes, and the set member.
	fedAdmitBodyLimit = 256 << 10
	// fedAdmitMaxItems bounds the items of one request (4.3.3).
	fedAdmitMaxItems = 1000
	// fullSetIDLen is the length of a complete set's id.
	fullSetIDLen = 16
)

// PeerAdmission is what the relay admission routes and their propagation
// need from the kernel (internal/aghub implements it on *aghub.Server). Its
// methods take standard types only (K207). Endpoints are 32-byte endpoint
// IDs, times unix milliseconds.
type PeerAdmission interface {
	// ApplyPeerAdmit stores the items a peer hub propagated, under its
	// origin; fullID is the complete set's id (nil for a delta), last its
	// last request. overLimit is a request that would leave the source
	// more active rows than it may hold.
	ApplyPeerAdmit(source string, endpoints [][]byte, exps []uint64, fullID []byte, last bool) (stored int, overLimit bool, err error)
	// StorePeerBanReports stores an advisory ban report of a peer hub; it
	// changes no ban and no admission.
	StorePeerBanReports(source string, endpoints [][]byte, untils []uint64) (int, error)
	// LocalAdmissions lists the active local rows, for a complete set.
	LocalAdmissions() (endpoints [][]byte, exps []uint64)
	// OnLocalAdmission registers a function called after every change of
	// a local row (exp 0: the row is gone).
	OnLocalAdmission(f func(endpoint []byte, exp uint64))
	// OnEndpointBan registers a function called when a ban takes effect,
	// with the hubs that propagated the endpoint.
	OnEndpointBan(f func(endpoint []byte, until uint64, sources []string))
	// The persistent queue of withdrawals a peer has not accepted.
	QueueAdmitWithdrawal(peer string, endpoint []byte) error
	QueuedAdmitWithdrawals(peer string) ([][]byte, error)
	DequeueAdmitWithdrawals(peer string, endpoints [][]byte) error
	// DropAdmissionSources deletes the rows of hubs keep refuses (hubs that
	// left the roster); DropAdmitQueues the queues of such peers.
	DropAdmissionSources(keep func(aid string) bool) error
	DropAdmitQueues(keep func(aid string) bool) error
}

// FedPeerAdmitRequest is the body of POST /fed/v4/peer-admit.
type FedPeerAdmitRequest struct {
	Items []FedPeerAdmitItem `json:"items"`
	Full  *FedPeerAdmitFull  `json:"full,omitempty"`
}

// FedPeerAdmitItem is one row: exp 0 withdraws the sender's row.
type FedPeerAdmitItem struct {
	Endpoint *string `json:"endpoint"`
	Exp      *uint64 `json:"exp"`
}

// FedPeerAdmitFull marks a request of a complete set (N-10).
type FedPeerAdmitFull struct {
	ID   *string `json:"id"`
	Last *bool   `json:"last"`
}

// FedStoredResponse is the answer of /fed/v4/peer-admit and
// /fed/v4/peer-ban.
type FedStoredResponse struct {
	Stored uint64 `json:"stored"`
}

// SetPeerAdmission wires the kernel's relay admission. Without it
// /fed/v4/peer-admit and /fed/v4/peer-ban refuse every request (not_peer)
// and nothing is propagated.
func (s *Service) SetPeerAdmission(k PeerAdmission) { s.h3.admission = k }

// fedH3 is what the federation module keeps for relay admission (package
// H3): the kernel's admission, the relay peers' source (package H2) and the
// propagation.
type fedH3 struct {
	admission    PeerAdmission
	relayPeersMu sync.Mutex
	relayPeersFn func() []Peer
	propagator   *admitPropagator
	// testAdmitTimings, set by a test, shortens the propagation's timings.
	testAdmitTimings func(*admitPropagator)

	// rateMu guards rate, the peers' buckets of /fed/v4/peer-admit
	// requests (review L-2).
	rateMu sync.Mutex
	rate   map[string]*admitBucket
}

// The bucket of /fed/v4/peer-admit requests per peer (review L-2): the
// sender batches changes every 500 ms, and a complete set of 100,000 rows is
// 100 requests sent in a row.
const (
	fedAdmitRate  = 20.0 // requests per second
	fedAdmitBurst = 200.0
)

// admitBucket is one peer's token bucket.
type admitBucket struct {
	tokens float64
	at     time.Time
}

// fedAdmitBucket refills peerAID's bucket to now, takes a token when take,
// and reports whether one was there, with the wait for the next otherwise.
func (s *Service) fedAdmitBucket(peerAID string, take bool) (bool, time.Duration) {
	now := time.Now()
	s.h3.rateMu.Lock()
	defer s.h3.rateMu.Unlock()
	if s.h3.rate == nil {
		s.h3.rate = map[string]*admitBucket{}
	}
	b := s.h3.rate[peerAID]
	if b == nil {
		b = &admitBucket{tokens: fedAdmitBurst, at: now}
		s.h3.rate[peerAID] = b
	}
	b.tokens = min(fedAdmitBurst, b.tokens+now.Sub(b.at).Seconds()*fedAdmitRate)
	b.at = now
	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) / fedAdmitRate * float64(time.Second))
	}
	if take {
		b.tokens--
	}
	return true, 0
}

// admitGate looks at the named peer's bucket before the signature is
// checked, without taking a token (as sourceGate does): a caller naming a
// peer it is not cannot drain that peer's bucket.
func (s *Service) admitGate(w http.ResponseWriter, peerAID string) bool {
	if ok, wait := s.fedAdmitBucket(peerAID, false); !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: max(wait, time.Second)})
		return false
	}
	return true
}

// SetRelayPeers installs the hubs this hub propagates its admissions to:
// the roster hubs with the role relay (RosterRelayPeers, wired by
// cmd/anet-hub). Without it they are the peer table in force (peerList).
func (s *Service) SetRelayPeers(f func() []Peer) {
	s.h3.relayPeersMu.Lock()
	s.h3.relayPeersFn = f
	s.h3.relayPeersMu.Unlock()
}

// relayPeers is the hubs that receive this hub's admissions, this hub
// excluded.
func (s *Service) relayPeers() []Peer {
	s.h3.relayPeersMu.Lock()
	f := s.h3.relayPeersFn
	s.h3.relayPeersMu.Unlock()
	var peers []Peer
	if f != nil {
		peers = f()
	} else {
		peers = append(peers, s.peerList()...)
	}
	out := peers[:0:0]
	for _, p := range peers {
		if p.AID != s.id.AID && p.AID != "" && p.Endpoint != "" {
			out = append(out, p)
		}
	}
	return out
}

// RosterRelayPeers is the peers that run a relay: in roster mode, the hubs
// of the peer table whose entry in the usable roster has the role relay
// and a relay URL (4.3.3, review M-4); with a static peer table
// (federation.json), the whole table, since it states no roles. A hub that
// holds no usable roster in roster mode propagates to no one.
func (s *Service) RosterRelayPeers() []Peer {
	peers := s.peerList()
	if !s.cfg.RosterPeers {
		return peers
	}
	r, ok := s.UsableRoster()
	if !ok {
		return nil
	}
	var out []Peer
	for _, p := range peers {
		if h := r.Hub(p.AID); h != nil && h.Relay != "" && h.Has(fedroster.RoleRelay) {
			out = append(out, p)
		}
	}
	return out
}

// RelayHub is one relay of the usable roster, for GET /v4/relays.
type RelayHub struct {
	AID, URL, Region string
	QADPort          uint16
	// State is up when the hub's newest record held here says so and is
	// fresh (freshRelayRecord), down otherwise. This hub's own entry is the
	// caller's to state: no hub fetches its own record.
	State string
}

// freshRelayRecord is the record of hub aid when it is fresh enough to
// state a relay up (final check F-1): not expired (exp is at most 6 h after
// signing, 3.4.3) and fetched within RecordServeMaxAge, the age past which
// /v4/hubs no longer serves a record (3.4.4). A hub that stopped answering
// keeps no relay listed up on an old record.
func (s *Service) freshRelayRecord(aid string) (*fedroster.Record, bool) {
	if s.roster == nil {
		return nil, false
	}
	now := s.now()
	s.roster.mu.Lock()
	defer s.roster.mu.Unlock()
	h := s.roster.records[aid]
	if h == nil || now.Sub(h.fetched) > RecordServeMaxAge || uint64(now.UnixMilli()) >= h.rec.Exp {
		return nil, false
	}
	return h.rec, true
}

// RosterRelays lists every hub of the usable roster with the role relay and
// a relay URL, in roster order (3.4.4, GET /v4/relays), each up only on a
// fresh record that says so; none without a usable roster.
func (s *Service) RosterRelays() []RelayHub {
	r, ok := s.UsableRoster()
	if !ok {
		return nil
	}
	var out []RelayHub
	for _, h := range r.Hubs {
		if h.Relay == "" || !h.Has(fedroster.RoleRelay) {
			continue
		}
		e := RelayHub{AID: h.AID, URL: h.Relay, Region: h.Region, QADPort: h.QADPort, State: fedroster.StateDown}
		if rec, ok := s.freshRelayRecord(h.AID); ok && rec.Relay != nil && rec.Relay.State == fedroster.StateUp {
			e.State = fedroster.StateUp
		}
		out = append(out, e)
	}
	return out
}

// PeerAdmitHandler serves POST /fed/v4/peer-admit (4.3.3): authPeer for
// fed_peer_admit, then a strict body of 1 to 1,000 items, each a valid
// endpoint ID and an exp (0: withdraw), and an optional full member with a
// 16-byte id. It answers {"stored": n}, or 429 source_rate when the request
// would leave the caller more than 100,000 active rows here.
func (s *Service) PeerAdmitHandler() http.Handler {
	return s.holdBodies(http.HandlerFunc(s.hPeerAdmit))
}

func (s *Service) hPeerAdmit(w http.ResponseWriter, r *http.Request) {
	peer, body, ok := s.authPeer(w, r, relayauth.ActionFedPeerAdmit, s.h3.admission != nil, fedAdmitBodyLimit, s.admitGate)
	if !ok {
		return
	}
	if ok, wait := s.fedAdmitBucket(peer.AID, true); !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: max(wait, time.Second)})
		return
	}
	var req FedPeerAdmitRequest
	if err := wire3.DecodeStrict(body, &req); err != nil {
		wire3.RefuseDecode(w, err)
		return
	}
	if len(req.Items) < 1 || len(req.Items) > fedAdmitMaxItems {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "items holds 1 to 1000 rows."})
		return
	}
	endpoints := make([][]byte, len(req.Items))
	exps := make([]uint64, len(req.Items))
	seen := make(map[string]bool, len(req.Items))
	for i, it := range req.Items {
		member := "items[" + strconv.Itoa(i) + "]"
		if it.Endpoint == nil || it.Exp == nil {
			wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: member + " needs endpoint and exp."})
			return
		}
		ep, err := wire3.DecodeB64URLSize(member+".endpoint", *it.Endpoint, ed25519.PublicKeySize)
		if err != nil {
			wire3.RefuseDecode(w, err)
			return
		}
		if seen[string(ep)] {
			// One row per endpoint and request (review L-2): a request
			// naming an endpoint twice says two things about one row.
			wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: member + " names an endpoint an earlier item names."})
			return
		}
		seen[string(ep)] = true
		endpoints[i], exps[i] = ep, *it.Exp
	}
	var fullID []byte
	last := false
	if req.Full != nil {
		if req.Full.ID == nil || req.Full.Last == nil {
			wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "full needs id and last."})
			return
		}
		id, err := wire3.DecodeB64URLSize("full.id", *req.Full.ID, fullSetIDLen)
		if err != nil {
			wire3.RefuseDecode(w, err)
			return
		}
		fullID, last = id, *req.Full.Last
	}
	stored, over, err := s.h3.admission.ApplyPeerAdmit(peer.AID, endpoints, exps, fullID, last)
	switch {
	case err != nil && strings.Contains(err.Error(), "items["):
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "An item names a value that is not an endpoint ID."})
		return
	case err != nil:
		wire3.Internal(w, err)
		return
	case over:
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonSourceRate, RetryAfter: time.Minute,
			Error: "This hub holds 100,000 active rows from your hub; send withdrawals first."})
		return
	}
	writeFedJSON(w, FedStoredResponse{Stored: uint64(stored)})
}

// writeFedJSON writes v as a 200 JSON answer.
func writeFedJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

// ---- the sending side ----

// admitPropagator sends this hub's local admission rows to the relay peers:
// one worker per peer, so that a slow peer delays no other.
type admitPropagator struct {
	s *Service
	k PeerAdmission

	batchDelay, fullEvery, linkDownFull, retryMax time.Duration

	mu      sync.Mutex
	workers map[string]*admitWorker // by peer AID
	ctx     context.Context
}

// admitWorker is the link to one peer: the changes not yet sent, and when
// the next complete set is due.
type admitWorker struct {
	p *admitPropagator
	// aid is the peer's AID, never changed; peer (its endpoint may change)
	// is read under mu (review R-3).
	aid  string
	wake chan struct{}
	stop context.CancelFunc

	mu           sync.Mutex
	peer         Peer
	pending      map[[ed25519.PublicKeySize]byte]uint64 // endpoint -> exp, 0 = withdraw
	firstPending time.Time
	needFull     bool
	nextFull     time.Time
	downSince    time.Time
	backoff      time.Duration
	nextTry      time.Time
}

// StartAdmissionPropagation starts sending this hub's local admission rows
// to the relay peers, until ctx ends: a complete set to each peer at once
// (which also repairs what was lost while this hub was stopped) and every
// AdmitFullEvery, the changes batched for AdmitBatchDelay in between. It
// also deletes the rows and queues of hubs that are no longer relay peers,
// once a minute. Call it once, after SetPeerAdmission.
func (s *Service) StartAdmissionPropagation(ctx context.Context) {
	if s.h3.admission == nil {
		return
	}
	p := &admitPropagator{s: s, k: s.h3.admission, batchDelay: AdmitBatchDelay, fullEvery: AdmitFullEvery,
		linkDownFull: AdmitLinkDownFull, retryMax: 60 * time.Second, workers: map[string]*admitWorker{}, ctx: ctx}
	if s.h3.testAdmitTimings != nil {
		s.h3.testAdmitTimings(p)
	}
	s.h3.propagator = p
	s.h3.admission.OnLocalAdmission(p.change)
	if s.roster != nil {
		// A new roster changes the relay peers at once, not at the next
		// look (peerSetEvery).
		s.roster.book.OnRoster(func(*fedroster.Roster) { go p.syncPeers() })
	}
	go p.run()
}

// run keeps one worker per relay peer and drops the rows of hubs that left.
func (p *admitPropagator) run() {
	t := time.NewTicker(peerSetEvery)
	defer t.Stop()
	for {
		p.syncPeers()
		select {
		case <-p.ctx.Done():
			return
		case <-t.C:
		}
	}
}

// peerSetEvery is how often the propagator looks at the relay peers again.
var peerSetEvery = 10 * time.Second

// syncPeers starts a worker for every new relay peer, stops those of peers
// that left, and deletes the rows and queues of hubs that are no peer.
func (p *admitPropagator) syncPeers() {
	peers := p.s.relayPeers()
	keep := map[string]bool{}
	p.mu.Lock()
	for _, peer := range peers {
		keep[peer.AID] = true
		if w := p.workers[peer.AID]; w != nil {
			w.mu.Lock()
			w.peer = peer
			w.mu.Unlock()
			continue
		}
		ctx, cancel := context.WithCancel(p.ctx)
		w := &admitWorker{p: p, aid: peer.AID, peer: peer, wake: make(chan struct{}, 1), stop: cancel,
			pending: map[[ed25519.PublicKeySize]byte]uint64{}, needFull: true}
		p.workers[peer.AID] = w
		go w.run(ctx)
	}
	for aid, w := range p.workers {
		if !keep[aid] {
			w.stop()
			delete(p.workers, aid)
		}
	}
	p.mu.Unlock()
	accept := func(aid string) bool { return keep[aid] || p.s.peer(aid) != nil }
	if err := p.k.DropAdmissionSources(accept); err != nil {
		log.Printf("hub: relay admission: dropping rows of former peers: %v", err)
	}
	if err := p.k.DropAdmitQueues(func(aid string) bool { return keep[aid] }); err != nil {
		log.Printf("hub: relay admission: dropping queues of former peers: %v", err)
	}
}

// change queues a change of a local row for every peer.
func (p *admitPropagator) change(endpoint []byte, exp uint64) {
	if len(endpoint) != ed25519.PublicKeySize {
		return
	}
	ep := [ed25519.PublicKeySize]byte(endpoint)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, w := range p.workers {
		w.mu.Lock()
		if len(w.pending) == 0 {
			w.firstPending = time.Now()
		}
		w.pending[ep] = exp
		w.mu.Unlock()
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// run sends to one peer until ctx ends.
func (w *admitWorker) run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		case <-timer.C:
		}
		next := w.step(ctx)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(next)
	}
}

// step sends what is due and returns how long to wait before the next look.
func (w *admitWorker) step(ctx context.Context) time.Duration {
	now := time.Now()
	w.mu.Lock()
	if now.Before(w.nextTry) {
		d := w.nextTry.Sub(now)
		w.mu.Unlock()
		return d
	}
	full := w.needFull || !now.Before(w.nextFull)
	var batchDue time.Time
	if len(w.pending) > 0 {
		batchDue = w.firstPending.Add(w.p.batchDelay)
	}
	w.mu.Unlock()

	queued, err := w.p.k.QueuedAdmitWithdrawals(w.aid)
	if err != nil {
		log.Printf("hub: relay admission: reading the withdrawal queue: %v", err)
	}
	switch {
	case full:
		w.sendFull(ctx)
	case !batchDue.IsZero() && now.Before(batchDue) && len(queued) == 0:
		return batchDue.Sub(now)
	case !batchDue.IsZero() || len(queued) > 0:
		w.sendDelta(ctx, queued)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	d := time.Until(w.nextFull)
	if t := time.Until(w.nextTry); t > 0 && t < d {
		d = t
	}
	if len(w.pending) > 0 {
		if t := time.Until(w.firstPending.Add(w.p.batchDelay)); t < d {
			d = max(t, time.Millisecond)
		}
	}
	return max(d, time.Millisecond)
}

// takePending moves the changes not yet sent out of the worker.
func (w *admitWorker) takePending() map[[ed25519.PublicKeySize]byte]uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	p := w.pending
	w.pending = map[[ed25519.PublicKeySize]byte]uint64{}
	return p
}

// restorePending puts changes back that were not sent, under newer ones.
func (w *admitWorker) restorePending(p map[[ed25519.PublicKeySize]byte]uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) == 0 && len(p) > 0 {
		w.firstPending = time.Now()
	}
	for ep, exp := range p {
		if _, newer := w.pending[ep]; !newer {
			w.pending[ep] = exp
		}
	}
}

// sendDelta sends the pending changes and the queued withdrawals, at most
// 1,000 items per request.
func (w *admitWorker) sendDelta(ctx context.Context, queued [][]byte) {
	pending := w.takePending()
	items := make([]admitItem, 0, len(pending)+len(queued))
	inBatch := map[[ed25519.PublicKeySize]byte]bool{}
	for ep, exp := range pending {
		items = append(items, admitItem{ep: ep, exp: exp})
		inBatch[ep] = true
	}
	for _, q := range queued {
		if len(q) == ed25519.PublicKeySize && !inBatch[[ed25519.PublicKeySize]byte(q)] {
			items = append(items, admitItem{ep: [ed25519.PublicKeySize]byte(q), exp: 0})
		}
	}
	for start := 0; start < len(items); start += fedAdmitMaxItems {
		chunk := items[start:min(start+fedAdmitMaxItems, len(items))]
		if err := w.post(ctx, chunk, nil, false); err != nil {
			rest := map[[ed25519.PublicKeySize]byte]uint64{}
			for _, it := range items[start:] {
				if _, ok := pending[it.ep]; ok {
					rest[it.ep] = it.exp
				}
				if it.exp == 0 {
					if qerr := w.p.k.QueueAdmitWithdrawal(w.aid, it.ep[:]); qerr != nil {
						log.Printf("hub: relay admission: queueing a withdrawal: %v", qerr)
					}
				}
			}
			w.restorePending(rest)
			w.failed()
			return
		}
		// Every endpoint the peer accepted a row change for is settled
		// there: a queued withdrawal of it is done, or out of date when the
		// endpoint was admitted again since.
		var done [][]byte
		for _, it := range chunk {
			done = append(done, append([]byte(nil), it.ep[:]...))
		}
		if len(done) > 0 {
			if err := w.p.k.DequeueAdmitWithdrawals(w.aid, done); err != nil {
				log.Printf("hub: relay admission: clearing the withdrawal queue: %v", err)
			}
		}
	}
	w.succeeded()
}

// sendFull sends a complete set: every active local row, in requests of at
// most 1,000 items under one random id, the last marked last. With no
// active row the set is one withdrawal of emptySetEndpoint, so that the
// peer still deletes every row of this origin. Changes made while the set
// is sent stay pending and follow it.
func (w *admitWorker) sendFull(ctx context.Context) {
	pending := w.takePending()
	queued, qerr := w.p.k.QueuedAdmitWithdrawals(w.aid)
	endpoints, exps := w.p.k.LocalAdmissions()
	items := make([]admitItem, 0, len(endpoints))
	for i, ep := range endpoints {
		items = append(items, admitItem{ep: [ed25519.PublicKeySize]byte(ep), exp: exps[i]})
	}
	if len(items) == 0 {
		items = append(items, admitItem{ep: emptySetEndpoint, exp: 0})
	}
	id := make([]byte, fullSetIDLen)
	if _, err := rand.Read(id); err != nil {
		w.restorePending(pending)
		w.failed()
		return
	}
	for start := 0; start < len(items); start += fedAdmitMaxItems {
		end := min(start+fedAdmitMaxItems, len(items))
		if err := w.post(ctx, items[start:end], id, end == len(items)); err != nil {
			w.restorePending(pending)
			w.failed()
			return
		}
	}
	// The set carried the state of every row as of its snapshot, which is
	// newer than the changes taken before it and than every withdrawal
	// queued before it: the peer deleted every row the set left out.
	if qerr == nil && len(queued) > 0 {
		if err := w.p.k.DequeueAdmitWithdrawals(w.aid, queued); err != nil {
			log.Printf("hub: relay admission: clearing the withdrawal queue: %v", err)
		}
	}
	w.mu.Lock()
	w.needFull = false
	w.nextFull = time.Now().Add(jitter(w.p.fullEvery))
	w.mu.Unlock()
	w.succeeded()
}

// emptySetEndpoint is the endpoint of the one withdrawal item of a complete
// set without rows: the public key of the Ed25519 seed SHA-256("anet hub
// empty admission set"). It is a valid endpoint ID (a curve point outside the
// small-order set) whose secret is public, so it can never hold an
// admission of its own; withdrawing it is harmless.
var emptySetEndpoint = func() [ed25519.PublicKeySize]byte {
	seed := sha256.Sum256([]byte("anet hub empty admission set"))
	return [ed25519.PublicKeySize]byte(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
}()

// succeeded records an accepted request: the backoff is over, and a link
// that was down for more than linkDownFull is repaired by a complete set.
func (w *admitWorker) succeeded() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.downSince.IsZero() && time.Since(w.downSince) > w.p.linkDownFull {
		w.needFull = true
	}
	w.downSince = time.Time{}
	w.backoff = 0
	w.nextTry = time.Time{}
}

// failed records a request the peer did not accept: the next try waits as a
// reconnect does (3.1.7: from 1 s, doubling, at most 60 s, with jitter).
func (w *admitWorker) failed() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.downSince.IsZero() {
		w.downSince = time.Now()
	}
	switch {
	case w.backoff == 0:
		w.backoff = min(time.Second, w.p.retryMax)
	case w.backoff < w.p.retryMax:
		w.backoff = min(2*w.backoff, w.p.retryMax)
	}
	w.nextTry = time.Now().Add(jitter(w.backoff))
}

// admitItem is one row of a request.
type admitItem struct {
	ep  [ed25519.PublicKeySize]byte
	exp uint64
}

// post sends one /fed/v4/peer-admit request and reports whether the peer
// accepted it (200 with a stored count).
func (w *admitWorker) post(ctx context.Context, items []admitItem, fullID []byte, last bool) error {
	req := FedPeerAdmitRequest{Items: make([]FedPeerAdmitItem, len(items))}
	for i, it := range items {
		ep := wire3.EncodeB64URL(it.ep[:])
		exp := it.exp
		req.Items[i] = FedPeerAdmitItem{Endpoint: &ep, Exp: &exp}
	}
	if fullID != nil {
		id := wire3.EncodeB64URL(fullID)
		req.Full = &FedPeerAdmitFull{ID: &id, Last: &last}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	w.mu.Lock()
	peer := w.peer
	w.mu.Unlock()
	return w.p.s.postWire4(ctx, peer, relayauth.ActionFedPeerAdmit, "/fed/v4/peer-admit", body)
}

// postWire4 sends a signed wire-4 POST to a peer and checks for a 200 with
// a stored count.
func (s *Service) postWire4(ctx context.Context, peer Peer, action, path string, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, admitRequestTimeout)
	defer cancel()
	h := http.Header{}
	h.Set(wire3.Header, strconv.Itoa(wire3.Version4))
	resp, err := s.signer.Do(ctx, peer.AID, action, Request{Method: http.MethodPost,
		URL: strings.TrimRight(peer.Endpoint, "/") + path, ContentType: "application/json", Header: h, Body: body})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("federation: %s answered %d %s", path, resp.StatusCode, refusalReasonOf(raw))
	}
	var out FedStoredResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("federation: %s answered an unreadable body", path)
	}
	return nil
}

// refusalReasonOf is the reason of a wire-3 refusal body, or "".
func refusalReasonOf(body []byte) string {
	var r struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(body, &r)
	return r.Reason
}
