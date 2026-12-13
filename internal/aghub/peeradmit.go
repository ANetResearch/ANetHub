package aghub

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ANetResearch/ANetCore/peertoken"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Relay admission (connectivity v2, 4.3.2 and 4.3.3; work package H3): who
// may use this hub's relay. The admission table, peer_admit, holds endpoint
// IDs and never an AID (D11): an endpoint enters it by redeeming, on the
// anonymous side, a token this hub issued blindly (tokens.go), with a proof
// of possession of the endpoint key, or by propagation from another roster
// hub, under that hub's origin. The relay asks PeerAdmitted, which reads an
// in-memory copy of the table and of the bans; when an endpoint stops being
// admitted (ban, withdrawal of its last row, expiry) its live relay session
// is ended at once.
//
// Nothing here logs an endpoint ID, an address or a time finer than the
// hour: admission exp is on a full hour (N-4), reports carry the hour of
// receipt, and the redemption itself leaves only the spent (kid, nonce,
// endpoint) row.

// Admission limits and timings (4.3.2, 4.3.3). They are code constants.
const (
	// AdmissionLife is how long a redemption admits an endpoint; the
	// admission's exp is now + AdmissionLife rounded up to the hour.
	AdmissionLife = 7 * 24 * time.Hour
	// AdmitTSWindow is how far the ts of an admission or withdrawal may be
	// from this hub's clock (ts_stale beyond it), and how long a used
	// withdrawal proof is remembered.
	AdmitTSWindow = 5 * time.Minute
	// AdmitPerMinute and AdmitBurst bound /v4/peer/admit and
	// /v4/peer/withdraw together, per client address (IPv4 address or
	// IPv6 /64).
	AdmitPerMinute = 10
	AdmitBurst     = 20
	// MaxRowsPerSourceHub bounds the active rows one peer hub may
	// propagate here (source_rate above it).
	MaxRowsPerSourceHub = 100_000
	// MaxFedAdmitItems bounds the items of one /fed/v4/peer-admit or
	// /fed/v4/peer-ban request.
	MaxFedAdmitItems = 1000
	// MaxReportsPerHub bounds the active ban reports stored per reporting
	// hub; further items are answered but not stored.
	MaxReportsPerHub = 1000
	// ReportCap caps a report's until, and is how long a report is kept.
	ReportCap = 30 * 24 * time.Hour
	// admitBodyLimit caps the bodies of /v4/peer/admit and
	// /v4/peer/withdraw.
	admitBodyLimit = 2 << 10
	// maxPopCache bounds the withdrawal proofs remembered at once; past it
	// a withdrawal is refused rate_limited until older proofs expire.
	maxPopCache = 200_000
)

// OriginLocal is the origin of an admission redeemed here; a propagated row
// has the origin "hub:" followed by the AID of the hub that sent it.
const OriginLocal = "local"

// originHub is the origin of rows propagated by the hub aid.
func originHub(aid string) string { return "hub:" + aid }

// endpointKey is an endpoint ID as a map key.
type endpointKey = [ed25519.PublicKeySize]byte

// admitState is what relay admission keeps in this process's memory: the
// token keys, the admission rows and bans as the table holds them (loaded at
// start, updated with every write), the withdrawal proofs already used, and
// the hooks of the relay and of the federation.
type admitState struct {
	tokens tokenState

	mu     sync.Mutex
	loaded bool
	rows   map[endpointKey]map[string]int64 // endpoint -> origin -> exp (ms)
	// perOrigin counts the rows of each origin in rows, so that the bound
	// per source hub needs no scan (review L-2).
	perOrigin map[string]int
	bans      map[endpointKey]int64 // endpoint -> until (ms)
	// reported is the (endpoint, source hub) pairs a ban was reported to
	// in this process, so that the sync does not report one twice.
	reported map[string]bool
	// fedMu serializes the propagated writes (ApplyPeerAdmit), so that the
	// per-source bound is checked against the rows as they are.
	fedMu sync.Mutex

	// pops is the withdrawal proofs used within AdmitTSWindow, with the
	// time each may be forgotten (ms); started is when this process
	// started (ms): a withdrawal signed before it is refused (N-4).
	popMu   sync.Mutex
	pops    map[[ed25519.SignatureSize]byte]int64
	started int64

	byAddr *rateLimiter
	// relays lists the roster's relays for GET /v4/relays (routes_h3.go).
	relays relayLister

	// disconnect ends the live relay sessions of an endpoint and reports
	// whether there was one (SetRelayDisconnect); read by the janitor and
	// the ban sync, which may start before it is installed.
	disconnect atomic.Pointer[func(endpoint []byte) bool]
	// hooks, set before serving
	onLocal []func(endpoint []byte, exp uint64)
	onBan   []func(endpoint []byte, until uint64, sources []string)

	counters admitCounters
	// maxPerSource is MaxRowsPerSourceHub (a test lowers it).
	maxPerSource int
	// popCap is maxPopCache (a test lowers it).
	popCap int
	// edgeState is the edge listener's state (SetEdgeState).
	edgeState atomic.Pointer[func() string]
}

// admitCounters are the counters of 4.3.1 and 9.5 that relay admission
// keeps. They count and name nothing.
type admitCounters struct {
	tokensIssued, issuanceRefused             atomic.Int64
	admissions, withdrawals                   atomic.Int64
	fedRowsStored, banReports                 atomic.Int64
	relayDisconnects                          atomic.Int64
	refusedByReason                           sync.Map // wire3.Reason -> *atomic.Int64
	expired, bansApplied, propagatedWithdrawn atomic.Int64
}

func newAdmitState(now time.Time) *admitState {
	return &admitState{
		rows: map[endpointKey]map[string]int64{}, perOrigin: map[string]int{}, bans: map[endpointKey]int64{},
		reported: map[string]bool{}, pops: map[[ed25519.SignatureSize]byte]int64{},
		started: now.UnixMilli(), byAddr: newRateLimiter(AdmitPerMinute/60.0, AdmitBurst),
		maxPerSource: MaxRowsPerSourceHub, popCap: maxPopCache,
	}
}

// refused counts a refusal of an admission route by its reason.
func (a *admitState) refused(r wire3.Reason) {
	v, _ := a.counters.refusedByReason.LoadOrStore(r, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}

// SetRelayDisconnect installs how this hub ends the live relay sessions of
// an endpoint that stopped being admitted (the relay server's Disconnect,
// fork patch F8); f reports whether there was one. It may be called while
// the janitor and the ban sync run.
func (s *Server) SetRelayDisconnect(f func(endpoint []byte) bool) {
	if f == nil {
		s.admit.disconnect.Store(nil)
		return
	}
	s.admit.disconnect.Store(&f)
}

// OnLocalAdmission registers f to be called after every change of a local
// admission row: exp is the new expiry (ms), 0 when the row is gone
// (withdrawal, ban). The federation module propagates it (4.3.3). f must
// not block.
func (s *Server) OnLocalAdmission(f func(endpoint []byte, exp uint64)) {
	s.admit.onLocal = append(s.admit.onLocal, f)
}

// OnEndpointBan registers f to be called when a ban of an endpoint takes
// effect in this process, with the hubs from which this hub holds
// propagated rows for it, which the federation module sends an advisory
// report (/fed/v4/peer-ban, 4.3.3). f must not block.
func (s *Server) OnEndpointBan(f func(endpoint []byte, until uint64, sources []string)) {
	s.admit.onBan = append(s.admit.onBan, f)
}

// ceilHour rounds t up to the next full hour (a full hour stays).
func ceilHour(t time.Time) time.Time {
	tr := t.Truncate(time.Hour)
	if tr.Equal(t) {
		return t
	}
	return tr.Add(time.Hour)
}

// LoadPeerAdmissions reads the admission rows and bans into memory. The
// hub calls it once at start, before serving the relay; PeerAdmitted
// answers false for everything until then.
func (s *Server) LoadPeerAdmissions() error {
	rows, err := s.store.db.Query(`SELECT endpoint, origin, exp FROM peer_admit`)
	if err != nil {
		return fmt.Errorf("hub: read peer_admit: %w", err)
	}
	defer rows.Close()
	a := s.admit
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rows = map[endpointKey]map[string]int64{}
	a.perOrigin = map[string]int{}
	for rows.Next() {
		var ep []byte
		var origin string
		var exp int64
		if err := rows.Scan(&ep, &origin, &exp); err != nil {
			return fmt.Errorf("hub: read peer_admit: %w", err)
		}
		if len(ep) != len(endpointKey{}) {
			continue
		}
		a.setRowLocked(endpointKey(ep), origin, exp)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("hub: read peer_admit: %w", err)
	}
	bans, err := s.store.activeBans(s.store.now())
	if err != nil {
		return err
	}
	a.bans = bans
	a.loaded = true
	return nil
}

func (a *admitState) setRowLocked(ep endpointKey, origin string, exp int64) {
	m := a.rows[ep]
	if m == nil {
		m = map[string]int64{}
		a.rows[ep] = m
	}
	if _, ok := m[origin]; !ok {
		a.perOrigin[origin]++
	}
	m[origin] = exp
}

func (a *admitState) deleteRowLocked(ep endpointKey, origin string) {
	m := a.rows[ep]
	if m == nil {
		return
	}
	if _, ok := m[origin]; !ok {
		return
	}
	delete(m, origin)
	if len(m) == 0 {
		delete(a.rows, ep)
	}
	if a.perOrigin[origin]--; a.perOrigin[origin] <= 0 {
		delete(a.perOrigin, origin)
	}
}

// admittedLocked is the access decision (4.3.2): any row of the endpoint,
// of any origin, with exp > now, and no active ban.
func (a *admitState) admittedLocked(ep endpointKey, nowMS int64) bool {
	_, ok := a.admittedUntilLocked(ep, nowMS)
	return ok
}

// admittedUntilLocked is the access decision with its end: the latest exp
// (ms) of the endpoint's rows with exp > now, when no ban is active.
func (a *admitState) admittedUntilLocked(ep endpointKey, nowMS int64) (int64, bool) {
	if !a.loaded {
		return 0, false
	}
	if until, ok := a.bans[ep]; ok && until > nowMS {
		return 0, false
	}
	var last int64
	for _, exp := range a.rows[ep] {
		if exp > nowMS && exp > last {
			last = exp
		}
	}
	return last, last > 0
}

// PeerAdmitted is the relay's access decision for an endpoint whose key the
// relay handshake has authenticated (4.3.2): admitted when any of its rows,
// of any origin, has exp > now and no ban is active. It reads memory only.
func (s *Server) PeerAdmitted(endpoint []byte) bool {
	if len(endpoint) != len(endpointKey{}) {
		return false
	}
	a := s.admit
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.admittedLocked(endpointKey(endpoint), s.store.now().UnixMilli())
}

// PeerAdmittedUntil is PeerAdmitted with the time the admission ends: the
// latest exp of the endpoint's rows. The relay enforces it at each frame
// (fork relayserver.WithAccessExpiry), so an endpoint whose admission has
// ended neither sends nor receives another datagram, whether or not a
// removal or the sweep has reached it yet (SR-6).
func (s *Server) PeerAdmittedUntil(endpoint []byte) (time.Time, bool) {
	if len(endpoint) != len(endpointKey{}) {
		return time.Time{}, false
	}
	a := s.admit
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.admittedUntilLocked(endpointKey(endpoint), s.store.now().UnixMilli())
	if !ok {
		return time.Time{}, false
	}
	return time.UnixMilli(exp), true
}

// endSession ends any live relay session of an endpoint that is not
// admitted. Every removal path calls it when the endpoint is not admitted
// afterwards, whatever the table held before (SR-6): a session may outlive
// its admission's exp until the sweep, and a removal inside that window
// must still end it. It counts only sessions that existed.
func (s *Server) endSession(ep endpointKey) {
	if f := s.admit.disconnect.Load(); f != nil && (*f)(ep[:]) {
		s.admit.counters.relayDisconnects.Add(1)
	}
}

func (s *Server) notifyLocal(ep endpointKey, exp int64) {
	for _, f := range s.admit.onLocal {
		f(ep[:], uint64(max(exp, 0)))
	}
}

// PeerAdmitRequest is the body of POST /v4/peer/admit.
type PeerAdmitRequest struct {
	Endpoint *string `json:"endpoint"`
	TS       *uint64 `json:"ts"`
	KID      *uint64 `json:"kid"`
	Nonce    *string `json:"nonce"`
	Out      *string `json:"out"`
	Pop      *string `json:"pop"`
}

// PeerAdmitResponse is the answer of /v4/peer/admit and /v4/peer/withdraw
// (the latter without exp).
type PeerAdmitResponse struct {
	Admitted bool   `json:"admitted"`
	Exp      uint64 `json:"exp"`
}

// PeerWithdrawRequest is the body of POST /v4/peer/withdraw.
type PeerWithdrawRequest struct {
	Endpoint *string `json:"endpoint"`
	TS       *uint64 `json:"ts"`
	Pop      *string `json:"pop"`
}

// PeerWithdrawResponse is its answer.
type PeerWithdrawResponse struct {
	Admitted bool `json:"admitted"`
}

// anonymousAdmitGate makes the checks /v4/peer/admit and /v4/peer/withdraw
// share before the body: no identity header (the anonymous side), then the
// per-address rate. It answers false once it has refused.
func (s *Server) anonymousAdmitGate(w http.ResponseWriter, r *http.Request) bool {
	if hasAnyIdentityHeader(r) {
		s.admit.refused(wire3.ReasonIdentityHeadersNotAllowed)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonIdentityHeadersNotAllowed,
			Error: "Relay admission is anonymous: send it without X-ANet identity headers, on a connection of its own."})
		return false
	}
	if ok, wait := s.admit.byAddr.allow(clientIP(r)); !ok {
		s.admit.refused(wire3.ReasonRateLimited)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
		return false
	}
	return true
}

// tsInWindow reports whether ts (ms) is within AdmitTSWindow of now.
func tsInWindow(ts uint64, now time.Time) bool {
	n := now.UnixMilli()
	w := AdmitTSWindow.Milliseconds()
	return ts <= uint64(n+w) && int64(ts) >= n-w
}

// decodeFixed decodes the b64url member named member of exactly n bytes,
// refusing a missing one.
func decodeFixed(w http.ResponseWriter, member string, v *string, n int) ([]byte, bool) {
	if v == nil {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "The request needs " + member + "."})
		return nil, false
	}
	b, err := wire3.DecodeB64URLSize(member, *v, n)
	if err != nil {
		wire3.RefuseDecode(w, err)
		return nil, false
	}
	return b, true
}

// hPeerAdmit serves POST /v4/peer/admit (4.3.2), the anonymous redemption of
// a token, checks in this order (cheap before expensive):
//
//	1  wire 4 (wire3.Contract)
//	2  no identity header: 400 identity_headers_not_allowed
//	3  per client address 10 per minute, burst 20: 429 rate_limited
//	4  strict body: 400 bad_request
//	5  ts within 5 minutes of the hub's clock: 401 ts_stale
//	6  endpoint not of small order: 400 bad_request
//	7  kid the current or the previous week, with a key this hub may use:
//	   400 token_kid
//	8  (kid, nonce) not spent: 409 token_spent; the same (kid, nonce,
//	   endpoint) with a valid pop answers 200 with the current exp (N-6)
//	9  pop verifies under the endpoint key: 403 pop_invalid
//	10 VerifyFinalize(input, out): 403 token_invalid
//	11 the endpoint is not banned: 403 endpoint_banned
//	12 one transaction: (kid, nonce, endpoint) into peer_token_spent (its
//	   primary key refuses a concurrent double spend), and the local row
//	   with exp = now + 7 days rounded up to the hour
//
// Nothing else about the redemption is stored or logged.
func (s *Server) hPeerAdmit(w http.ResponseWriter, r *http.Request) {
	if !s.anonymousAdmitGate(w, r) {
		return
	}
	var req PeerAdmitRequest
	if !wire3.ReadStrict(w, r, admitBodyLimit, &req) {
		s.admit.refused(wire3.ReasonBadRequest)
		return
	}
	if req.TS == nil || req.KID == nil {
		s.admit.refused(wire3.ReasonBadRequest)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "The request needs ts and kid."})
		return
	}
	endpoint, ok := decodeFixed(w, "endpoint", req.Endpoint, ed25519.PublicKeySize)
	if !ok {
		s.admit.refused(wire3.ReasonBadRequest)
		return
	}
	nonce, ok := decodeFixed(w, "nonce", req.Nonce, peertoken.NonceLen)
	if !ok {
		s.admit.refused(wire3.ReasonBadRequest)
		return
	}
	out, ok := decodeFixed(w, "out", req.Out, peertoken.OutputLen)
	if !ok {
		s.admit.refused(wire3.ReasonBadRequest)
		return
	}
	pop, ok := decodeFixed(w, "pop", req.Pop, ed25519.SignatureSize)
	if !ok {
		s.admit.refused(wire3.ReasonBadRequest)
		return
	}
	now := s.store.now()
	if !tsInWindow(*req.TS, now) {
		s.admit.refused(wire3.ReasonTSStale)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonTSStale,
			Error: "ts is more than 5 minutes from this hub's clock; sign the admission again with the current time."})
		return
	}
	if err := peertoken.CheckEndpoint(endpoint); err != nil {
		s.admit.refused(wire3.ReasonBadRequest)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "endpoint is not a valid endpoint ID."})
		return
	}
	cur := peertoken.KID(uint64(now.UnixMilli()))
	kid := *req.KID
	var key *peertoken.ServerKey
	if kid == cur || kid+1 == cur {
		k, err := s.tokenKey(kid, false)
		if err != nil {
			wire3.Internal(w, err)
			return
		}
		key = k
	}
	if key == nil {
		s.admit.refused(wire3.ReasonTokenKID)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonTokenKID,
			Error: "The token's week is neither the current nor the previous one with a key of this hub; ask for new tokens."})
		return
	}
	ep := endpointKey(endpoint)
	popOK := func() bool { return peertoken.VerifyAdmit(endpoint, s.hubAID, *req.TS, nonce, pop) }
	spentBy, err := s.store.spentEndpoint(kid, nonce)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if spentBy != nil {
		s.answerRepeatedAdmit(w, ep, spentBy, popOK, now)
		return
	}
	if !popOK() {
		s.admit.refused(wire3.ReasonPopInvalid)
		wire3.Refuse(w, wire3.ReasonPopInvalid)
		return
	}
	if !key.VerifyFinalize(nonce, out) {
		s.admit.refused(wire3.ReasonTokenInvalid)
		wire3.Refuse(w, wire3.ReasonTokenInvalid)
		return
	}
	if s.endpointBanned(ep, now) {
		s.admit.refused(wire3.ReasonEndpointBanned)
		wire3.Refuse(w, wire3.ReasonEndpointBanned)
		return
	}
	exp := ceilHour(now.Add(AdmissionLife)).UnixMilli()
	got, spentBy, err := s.store.redeem(kid, nonce, endpoint, exp, now.UnixMilli())
	if errors.Is(err, errRedeemBanned) {
		// A ban another process wrote that this one has not read yet.
		s.admit.refused(wire3.ReasonEndpointBanned)
		wire3.Refuse(w, wire3.ReasonEndpointBanned)
		return
	}
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if spentBy != nil {
		// A concurrent redemption of the same token committed first.
		s.answerRepeatedAdmit(w, ep, spentBy, popOK, now)
		return
	}
	s.admit.mu.Lock()
	s.admit.setRowLocked(ep, OriginLocal, got)
	s.admit.mu.Unlock()
	s.admit.counters.admissions.Add(1)
	s.notifyLocal(ep, got)
	writeJSON(w, http.StatusOK, PeerAdmitResponse{Admitted: true, Exp: uint64(got)})
}

// answerRepeatedAdmit answers a redemption of a spent token: 200 with the
// current exp when it repeats the redemption that spent it (the same
// endpoint, a valid pop, the local row still there; N-6), 409 token_spent
// otherwise.
func (s *Server) answerRepeatedAdmit(w http.ResponseWriter, ep endpointKey, spentBy []byte, popOK func() bool, now time.Time) {
	if string(spentBy) == string(ep[:]) && popOK() {
		s.admit.mu.Lock()
		exp, ok := s.admit.rows[ep][OriginLocal]
		admitted := ok && exp > now.UnixMilli() && s.admit.admittedLocked(ep, now.UnixMilli())
		s.admit.mu.Unlock()
		if admitted {
			writeJSON(w, http.StatusOK, PeerAdmitResponse{Admitted: true, Exp: uint64(exp)})
			return
		}
	}
	s.admit.refused(wire3.ReasonTokenSpent)
	wire3.Refuse(w, wire3.ReasonTokenSpent)
}

// endpointBanned reports whether a ban of ep is active at now.
func (s *Server) endpointBanned(ep endpointKey, now time.Time) bool {
	s.admit.mu.Lock()
	defer s.admit.mu.Unlock()
	until, ok := s.admit.bans[ep]
	return ok && until > now.UnixMilli()
}

// spentEndpoint is the endpoint that spent (kid, nonce), or nil.
func (s *Store) spentEndpoint(kid uint64, nonce []byte) ([]byte, error) {
	var ep []byte
	err := s.db.QueryRow(`SELECT endpoint FROM peer_token_spent WHERE kid=? AND nonce=?`, kid, nonce).Scan(&ep)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("hub: read peer_token_spent: %w", err)
	}
	return ep, nil
}

// errRedeemBanned is a redemption refused because the endpoint is banned
// in the database (review L-1).
var errRedeemBanned = errors.New("hub: the endpoint is banned")

// redeem spends (kid, nonce) for endpoint and writes its local admission row
// with exp (never lowering a later one), in one transaction. When the token
// was spent meanwhile it writes nothing and returns the endpoint that spent
// it; otherwise the row's exp. An endpoint banned in the database at nowMS
// is refused (errRedeemBanned) with nothing written, also when the ban was
// written by another process (anet-hub peer ban) that this one has not read
// yet (review L-1).
func (s *Store) redeem(kid uint64, nonce, endpoint []byte, exp, nowMS int64) (int64, []byte, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()
	var until int64
	switch err := tx.QueryRow(`SELECT until FROM peer_ban WHERE endpoint=?`, endpoint).Scan(&until); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return 0, nil, fmt.Errorf("hub: read peer_ban: %w", err)
	case until > nowMS:
		return 0, nil, errRedeemBanned
	}
	res, err := tx.Exec(`INSERT INTO peer_token_spent(kid, nonce, endpoint) VALUES(?,?,?) ON CONFLICT(kid, nonce) DO NOTHING`,
		kid, nonce, endpoint)
	if err != nil {
		return 0, nil, fmt.Errorf("hub: write peer_token_spent: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var by []byte
		if err := tx.QueryRow(`SELECT endpoint FROM peer_token_spent WHERE kid=? AND nonce=?`, kid, nonce).Scan(&by); err != nil {
			return 0, nil, fmt.Errorf("hub: read peer_token_spent: %w", err)
		}
		return 0, by, nil
	}
	if _, err := tx.Exec(`INSERT INTO peer_admit(endpoint, origin, exp, full_set) VALUES(?,?,?,NULL)
		ON CONFLICT(endpoint, origin) DO UPDATE SET exp=max(exp, excluded.exp)`, endpoint, OriginLocal, exp); err != nil {
		return 0, nil, fmt.Errorf("hub: write peer_admit: %w", err)
	}
	var got int64
	if err := tx.QueryRow(`SELECT exp FROM peer_admit WHERE endpoint=? AND origin=?`, endpoint, OriginLocal).Scan(&got); err != nil {
		return 0, nil, fmt.Errorf("hub: read peer_admit: %w", err)
	}
	return got, nil, tx.Commit()
}

// hPeerWithdraw serves POST /v4/peer/withdraw (4.3.2), checks in order:
// wire 4; no identity header; the per-address rate; strict body; ts within
// 5 minutes and not before this process started (ts_stale); a valid
// endpoint; the pop under the endpoint key (pop_invalid); a pop not used
// before within the window (ts_stale). It deletes the local row of the
// endpoint, ends its relay session when no other row admits it, and
// propagates the withdrawal.
func (s *Server) hPeerWithdraw(w http.ResponseWriter, r *http.Request) {
	if !s.anonymousAdmitGate(w, r) {
		return
	}
	var req PeerWithdrawRequest
	if !wire3.ReadStrict(w, r, admitBodyLimit, &req) {
		s.admit.refused(wire3.ReasonBadRequest)
		return
	}
	if req.TS == nil {
		s.admit.refused(wire3.ReasonBadRequest)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "The request needs ts."})
		return
	}
	endpoint, ok := decodeFixed(w, "endpoint", req.Endpoint, ed25519.PublicKeySize)
	if !ok {
		s.admit.refused(wire3.ReasonBadRequest)
		return
	}
	pop, ok := decodeFixed(w, "pop", req.Pop, ed25519.SignatureSize)
	if !ok {
		s.admit.refused(wire3.ReasonBadRequest)
		return
	}
	now := s.store.now()
	if !tsInWindow(*req.TS, now) || int64(*req.TS) < s.admit.started {
		s.admit.refused(wire3.ReasonTSStale)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonTSStale,
			Error: "ts is more than 5 minutes from this hub's clock, or earlier than this hub's start; sign the withdrawal again with the current time."})
		return
	}
	if err := peertoken.CheckEndpoint(endpoint); err != nil {
		s.admit.refused(wire3.ReasonBadRequest)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "endpoint is not a valid endpoint ID."})
		return
	}
	if !peertoken.VerifyWithdraw(endpoint, s.hubAID, *req.TS, pop) {
		s.admit.refused(wire3.ReasonPopInvalid)
		wire3.Refuse(w, wire3.ReasonPopInvalid)
		return
	}
	ep := endpointKey(endpoint)
	s.admit.mu.Lock()
	hasRow := len(s.admit.rows[ep]) > 0
	s.admit.mu.Unlock()
	switch s.admit.usePop([ed25519.SignatureSize]byte(pop), now, hasRow) {
	case popReplayed:
		s.admit.refused(wire3.ReasonTSStale)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonTSStale,
			Error: "This withdrawal was received before; sign a new one with the current time."})
		return
	case popCacheFull:
		s.admit.refused(wire3.ReasonRateLimited)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: AdmitTSWindow})
		return
	}
	if err := s.withdrawLocal(ep, now); err != nil {
		wire3.Internal(w, err)
		return
	}
	s.admit.counters.withdrawals.Add(1)
	writeJSON(w, http.StatusOK, PeerWithdrawResponse{Admitted: false})
}

// withdrawLocal deletes the local row of ep, ends its relay session when it
// is no longer admitted, and propagates the withdrawal when there was a row.
func (s *Server) withdrawLocal(ep endpointKey, now time.Time) error {
	res, err := s.store.db.Exec(`DELETE FROM peer_admit WHERE endpoint=? AND origin=?`, ep[:], OriginLocal)
	if err != nil {
		return fmt.Errorf("hub: delete from peer_admit: %w", err)
	}
	n, _ := res.RowsAffected()
	a := s.admit
	a.mu.Lock()
	_, had := a.rows[ep][OriginLocal]
	a.deleteRowLocked(ep, OriginLocal)
	still := a.admittedLocked(ep, now.UnixMilli())
	a.mu.Unlock()
	if !still {
		s.endSession(ep)
	}
	if n > 0 || had {
		s.notifyLocal(ep, 0)
	}
	return nil
}

type popVerdict int

const (
	popFresh popVerdict = iota
	popReplayed
	popCacheFull
)

// usePop records a withdrawal proof as used for AdmitTSWindow and reports
// whether it was fresh (N-4: the single-use cache that replaces
// admitted_at).
//
// hasRow is whether the endpoint has an admission row. A withdrawal of an
// endpoint without one changes nothing a replay could undo, so its proof is
// remembered only while the cache is less than half full: withdrawals of
// self-made keys cannot fill the cache and refuse the withdrawals of
// admitted endpoints (review L-3), whose proofs are always remembered.
func (a *admitState) usePop(pop [ed25519.SignatureSize]byte, now time.Time, hasRow bool) popVerdict {
	a.popMu.Lock()
	defer a.popMu.Unlock()
	n := now.UnixMilli()
	if exp, ok := a.pops[pop]; ok && exp > n {
		return popReplayed
	}
	if !hasRow && len(a.pops) >= a.popCap/2 {
		return popFresh // not remembered; the janitor sweeps the cache
	}
	if len(a.pops) >= a.popCap {
		for k, exp := range a.pops {
			if exp <= n {
				delete(a.pops, k)
			}
		}
		if len(a.pops) >= a.popCap {
			return popCacheFull
		}
	}
	// A proof is good for a ts up to AdmitTSWindow ahead of the clock and
	// is accepted until that ts is AdmitTSWindow behind it: remember it for
	// both windows.
	a.pops[pop] = n + 2*AdmitTSWindow.Milliseconds()
	return popFresh
}

// sweepPops forgets the withdrawal proofs whose window is over.
func (a *admitState) sweepPops(now time.Time) {
	a.popMu.Lock()
	defer a.popMu.Unlock()
	n := now.UnixMilli()
	for k, exp := range a.pops {
		if exp <= n {
			delete(a.pops, k)
		}
	}
}

// ---- bans (4.3.2) ----

// activeBans reads the bans in force at now.
func (s *Store) activeBans(now time.Time) (map[endpointKey]int64, error) {
	rows, err := s.db.Query(`SELECT endpoint, until FROM peer_ban WHERE until > ?`, now.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("hub: read peer_ban: %w", err)
	}
	defer rows.Close()
	out := map[endpointKey]int64{}
	for rows.Next() {
		var ep []byte
		var until int64
		if err := rows.Scan(&ep, &until); err != nil {
			return nil, fmt.Errorf("hub: read peer_ban: %w", err)
		}
		if len(ep) == len(endpointKey{}) {
			out[endpointKey(ep)] = until
		}
	}
	return out, rows.Err()
}

// BanEndpoint bans endpoint at this hub's relay until until and deletes its
// local admission row, in one transaction (anet-hub peer ban). The running
// hub picks the ban up within PeerBanSyncEvery (SyncPeerBans): it ends the
// endpoint's relay session, propagates the withdrawal and reports the ban
// to the hubs that propagated the endpoint. A later ban replaces an earlier
// one.
func (s *Store) BanEndpoint(endpoint []byte, until time.Time) error {
	if err := peertoken.CheckEndpoint(endpoint); err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO peer_ban(endpoint, until) VALUES(?,?)
		ON CONFLICT(endpoint) DO UPDATE SET until=excluded.until`, endpoint, until.UnixMilli()); err != nil {
		return fmt.Errorf("hub: write peer_ban: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM peer_admit WHERE endpoint=? AND origin=?`, endpoint, OriginLocal); err != nil {
		return fmt.Errorf("hub: delete from peer_admit: %w", err)
	}
	return tx.Commit()
}

// BanEndpoint bans endpoint in this process (BanEndpoint of the store, then
// the effects at once).
func (s *Server) BanEndpoint(endpoint []byte, until time.Time) error {
	if err := s.store.BanEndpoint(endpoint, until); err != nil {
		return err
	}
	s.applyBan(endpointKey(endpoint), until.UnixMilli(), s.store.now())
	return nil
}

// applyBan makes a ban effective in memory: the local row is gone (the
// store deleted it with the ban), the relay session is ended, the
// withdrawal is propagated and the hubs that propagated the endpoint are
// sent an advisory report.
func (s *Server) applyBan(ep endpointKey, until int64, now time.Time) {
	a := s.admit
	a.mu.Lock()
	prev, had := a.bans[ep]
	a.bans[ep] = until
	_, hadLocal := a.rows[ep][OriginLocal]
	a.deleteRowLocked(ep, OriginLocal)
	// The local row also goes from the database: the ban's own write
	// deleted the one it found, and none can be written after it (redeem
	// reads the ban), but a row that predates a ban read from the database
	// at start must not outlive the ban (review L-1).
	if _, err := s.store.db.Exec(`DELETE FROM peer_admit WHERE endpoint=? AND origin=?`, ep[:], OriginLocal); err != nil {
		log.Printf("hub: relay admission: deleting a banned endpoint's row: %v", err)
	}
	var sources []string
	for origin := range a.rows[ep] {
		if aid, ok := strings.CutPrefix(origin, "hub:"); ok && !a.reported[string(ep[:])+aid] {
			a.reported[string(ep[:])+aid] = true
			sources = append(sources, aid)
		}
	}
	a.mu.Unlock()
	sort.Strings(sources)
	if !had || prev != until {
		a.counters.bansApplied.Add(1)
	}
	s.endSession(ep)
	if hadLocal {
		s.notifyLocal(ep, 0)
	}
	if len(sources) > 0 {
		for _, f := range a.onBan {
			f(ep[:], uint64(until), sources)
		}
	}
}

// PeerBanSyncEvery is how often the hub looks for bans another process
// (anet-hub peer ban) wrote.
const PeerBanSyncEvery = 2 * time.Second

// SyncPeerBans applies the bans another process wrote, once per
// PeerBanSyncEvery until ctx ends: whenever another connection committed to
// the database (PRAGMA data_version), the active bans are read again and
// each new or changed one takes effect (applyBan). At its first pass it
// also reports every active ban of an endpoint that other hubs propagated,
// which a hub that was stopped when the ban was written has not reported.
func (s *Server) SyncPeerBans(ctx context.Context) error {
	conn, err := s.store.db.Conn(ctx)
	if err != nil {
		return err
	}
	var last int64 = -1
	go func() {
		defer conn.Close()
		t := time.NewTicker(PeerBanSyncEvery)
		defer t.Stop()
		for {
			var v int64
			if err := conn.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&v); err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Printf("hub: watching for relay bans: %v", err)
			} else if v != last {
				last = v
				s.syncBansOnce()
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return nil
}

// syncBansOnce reads the active bans and applies those memory does not
// hold yet, or holds with another until, and those whose reports are due.
func (s *Server) syncBansOnce() {
	now := s.store.now()
	bans, err := s.store.activeBans(now)
	if err != nil {
		log.Printf("hub: watching for relay bans: %v", err)
		return
	}
	a := s.admit
	var apply []endpointKey
	a.mu.Lock()
	for ep, until := range bans {
		prev, ok := a.bans[ep]
		_, local := a.rows[ep][OriginLocal]
		unreported := false
		for origin := range a.rows[ep] {
			if aid, ok := strings.CutPrefix(origin, "hub:"); ok && !a.reported[string(ep[:])+aid] {
				unreported = true
			}
		}
		if !ok || prev != until || local || unreported {
			apply = append(apply, ep)
		}
	}
	a.mu.Unlock()
	for _, ep := range apply {
		s.applyBan(ep, bans[ep], now)
	}
}

// ---- propagation from other hubs (4.3.3) ----

// ApplyPeerAdmit stores the items a peer hub (source, its AID) propagated
// with /fed/v4/peer-admit, under the origin hub:<source>: an exp of 0
// deletes that origin's row of the endpoint (never a local row or another
// hub's row, SR-6); any other exp is rounded up to the hour, capped at now
// + AdmissionLife rounded up, and upserted. With fullID (a complete set),
// every row stored is marked with it, and with last the origin's rows not
// marked with it are deleted (N-10). It refuses (overLimit) a request that
// would leave the source more than MaxRowsPerSourceHub active rows. It
// returns how many items it stored.
func (s *Server) ApplyPeerAdmit(source string, endpoints [][]byte, exps []uint64, fullID []byte, last bool) (stored int, overLimit bool, err error) {
	if len(endpoints) != len(exps) {
		return 0, false, errors.New("hub: endpoints and exps differ in length")
	}
	origin := originHub(source)
	now := s.store.now()
	nowMS := now.UnixMilli()
	capExp := ceilHour(now.Add(AdmissionLife)).UnixMilli()
	items := make([]fedItem, len(endpoints))
	seen := make(map[endpointKey]bool, len(endpoints))
	for i, e := range endpoints {
		if err := peertoken.CheckEndpoint(e); err != nil {
			return 0, false, fmt.Errorf("hub: items[%d]: %w", i, err)
		}
		if seen[endpointKey(e)] {
			return 0, false, fmt.Errorf("hub: items[%d]: an endpoint named twice", i)
		}
		seen[endpointKey(e)] = true
		// An exp at or before now is a withdrawal, whatever its hour.
		exp := int64(0)
		if exps[i] > uint64(nowMS) {
			if exps[i] > uint64(capExp) {
				exp = capExp
			} else {
				exp = ceilHour(time.UnixMilli(int64(exps[i]))).UnixMilli()
			}
		}
		items[i] = fedItem{endpointKey(e), exp}
	}

	a := s.admit
	a.fedMu.Lock()
	defer a.fedMu.Unlock()
	// The source's rows after the request, counted from memory without a
	// scan (review L-2): the rows held, which include those expired since
	// the last sweep (at most PeerAdmitSweepEvery ago).
	a.mu.Lock()
	active := a.perOrigin[origin]
	for _, it := range items {
		_, had := a.rows[it.ep][origin]
		switch {
		case it.exp > 0 && !had:
			active++
		case it.exp == 0 && had:
			active--
		}
	}
	a.mu.Unlock()
	if active > a.maxPerSource {
		return 0, true, nil
	}

	dropped, err := s.store.applyPeerAdmit(origin, items, fullID, last)
	if err != nil {
		return 0, false, err
	}
	var ended []endpointKey
	a.mu.Lock()
	change := func(ep endpointKey, f func()) {
		f()
		if !a.admittedLocked(ep, nowMS) {
			ended = append(ended, ep)
		}
	}
	for _, it := range items {
		if it.exp == 0 {
			change(it.ep, func() { a.deleteRowLocked(it.ep, origin) })
		} else {
			a.setRowLocked(it.ep, origin, it.exp)
		}
	}
	for _, ep := range dropped {
		change(ep, func() { a.deleteRowLocked(ep, origin) })
	}
	a.mu.Unlock()
	a.counters.fedRowsStored.Add(int64(len(items)))
	a.counters.propagatedWithdrawn.Add(int64(len(dropped)))
	for _, ep := range ended {
		s.endSession(ep)
	}
	return len(items), false, nil
}

// fedItem is one propagated row: an endpoint and its exp (ms), 0 for a
// withdrawal.
type fedItem struct {
	ep  endpointKey
	exp int64
}

// applyPeerAdmit writes the items of one /fed/v4/peer-admit request under
// origin in one transaction, and with a complete set's last request deletes
// the origin's rows not marked with fullID. It returns the endpoints whose
// rows that deleted.
func (s *Store) applyPeerAdmit(origin string, items []fedItem, fullID []byte, last bool) ([]endpointKey, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var set any
	if fullID != nil {
		set = fullID
	}
	for _, it := range items {
		if it.exp == 0 {
			if _, err := tx.Exec(`DELETE FROM peer_admit WHERE endpoint=? AND origin=?`, it.ep[:], origin); err != nil {
				return nil, fmt.Errorf("hub: delete from peer_admit: %w", err)
			}
			continue
		}
		if _, err := tx.Exec(`INSERT INTO peer_admit(endpoint, origin, exp, full_set) VALUES(?,?,?,?)
			ON CONFLICT(endpoint, origin) DO UPDATE SET exp=excluded.exp, full_set=excluded.full_set`,
			it.ep[:], origin, it.exp, set); err != nil {
			return nil, fmt.Errorf("hub: write peer_admit: %w", err)
		}
	}
	var dropped []endpointKey
	if fullID != nil && last {
		rows, err := tx.Query(`SELECT endpoint FROM peer_admit WHERE origin=? AND (full_set IS NULL OR full_set <> ?)`, origin, fullID)
		if err != nil {
			return nil, fmt.Errorf("hub: read peer_admit: %w", err)
		}
		for rows.Next() {
			var ep []byte
			if err := rows.Scan(&ep); err != nil {
				rows.Close()
				return nil, fmt.Errorf("hub: read peer_admit: %w", err)
			}
			if len(ep) == len(endpointKey{}) {
				dropped = append(dropped, endpointKey(ep))
			}
		}
		rows.Close()
		if _, err := tx.Exec(`DELETE FROM peer_admit WHERE origin=? AND (full_set IS NULL OR full_set <> ?)`, origin, fullID); err != nil {
			return nil, fmt.Errorf("hub: delete from peer_admit: %w", err)
		}
	}
	return dropped, tx.Commit()
}

// DropAdmissionSources deletes the rows propagated by hubs keep does not
// accept (hubs that left the roster, 4.3.3), and ends the relay sessions
// that only those rows admitted.
func (s *Server) DropAdmissionSources(keep func(aid string) bool) error {
	a := s.admit
	a.mu.Lock()
	gone := map[string]bool{}
	for _, m := range a.rows {
		for origin := range m {
			if aid, ok := strings.CutPrefix(origin, "hub:"); ok && !keep(aid) {
				gone[origin] = true
			}
		}
	}
	a.mu.Unlock()
	if len(gone) == 0 {
		return nil
	}
	now := s.store.now().UnixMilli()
	for origin := range gone {
		if _, err := s.store.db.Exec(`DELETE FROM peer_admit WHERE origin=?`, origin); err != nil {
			return fmt.Errorf("hub: delete from peer_admit: %w", err)
		}
		a.mu.Lock()
		var ended []endpointKey
		for ep, m := range a.rows {
			if _, ok := m[origin]; !ok {
				continue
			}
			a.deleteRowLocked(ep, origin)
			if !a.admittedLocked(ep, now) {
				ended = append(ended, ep)
			}
		}
		a.mu.Unlock()
		for _, ep := range ended {
			s.endSession(ep)
		}
	}
	return nil
}

// LocalAdmissions lists the active local rows (endpoint, exp in ms), for a
// complete set to a peer hub (4.3.3).
func (s *Server) LocalAdmissions() (endpoints [][]byte, exps []uint64) {
	now := s.store.now().UnixMilli()
	a := s.admit
	a.mu.Lock()
	defer a.mu.Unlock()
	keys := make([]endpointKey, 0, len(a.rows))
	for ep, m := range a.rows {
		if exp, ok := m[OriginLocal]; ok && exp > now {
			keys = append(keys, ep)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return string(keys[i][:]) < string(keys[j][:]) })
	for _, ep := range keys {
		endpoints = append(endpoints, append([]byte(nil), ep[:]...))
		exps = append(exps, uint64(a.rows[ep][OriginLocal]))
	}
	return endpoints, exps
}

// StorePeerBanReports stores the items of a peer hub's advisory ban report
// (/fed/v4/peer-ban, 4.3.3; N-1) in peer_ban_report: until capped at
// ReportCap from now, received_hour on the hour, at most MaxReportsPerHub
// active reports per reporting hub (further items are answered but not
// stored). It changes neither the bans nor the admissions. It returns how
// many items it stored.
func (s *Server) StorePeerBanReports(source string, endpoints [][]byte, untils []uint64) (int, error) {
	if len(endpoints) != len(untils) {
		return 0, errors.New("hub: endpoints and untils differ in length")
	}
	now := s.store.now()
	nowMS := now.UnixMilli()
	capMS := now.Add(ReportCap).UnixMilli()
	hour := now.Truncate(time.Hour).UnixMilli()
	tx, err := s.store.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var active int
	if err := tx.QueryRow(`SELECT count(*) FROM peer_ban_report WHERE reported_by=? AND until > ?`, source, nowMS).Scan(&active); err != nil {
		return 0, fmt.Errorf("hub: read peer_ban_report: %w", err)
	}
	stored := 0
	for i, ep := range endpoints {
		if err := peertoken.CheckEndpoint(ep); err != nil {
			return 0, fmt.Errorf("hub: items[%d]: %w", i, err)
		}
		until := int64(min(untils[i], uint64(capMS)))
		if until <= nowMS {
			continue
		}
		var prev int64
		err := tx.QueryRow(`SELECT until FROM peer_ban_report WHERE endpoint=? AND reported_by=?`, ep, source).Scan(&prev)
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("hub: read peer_ban_report: %w", err)
		}
		if !(exists && prev > nowMS) {
			if active >= MaxReportsPerHub {
				continue
			}
			active++
		}
		if _, err := tx.Exec(`INSERT INTO peer_ban_report(endpoint, reported_by, until, received_hour) VALUES(?,?,?,?)
			ON CONFLICT(endpoint, reported_by) DO UPDATE SET until=excluded.until, received_hour=excluded.received_hour`,
			ep, source, until, hour); err != nil {
			return 0, fmt.Errorf("hub: write peer_ban_report: %w", err)
		}
		stored++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.admit.counters.banReports.Add(int64(stored))
	return stored, nil
}

// BanReport is one stored advisory ban report (anet-hub peer reports).
type BanReport struct {
	Endpoint     []byte
	ReportedBy   string
	Until        time.Time
	ReceivedHour time.Time
}

// BanReports lists the active reports, newest first.
func (s *Store) BanReports(now time.Time) ([]BanReport, error) {
	rows, err := s.db.Query(`SELECT endpoint, reported_by, until, received_hour FROM peer_ban_report
		WHERE until > ? ORDER BY received_hour DESC, reported_by, endpoint`, now.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("hub: read peer_ban_report: %w", err)
	}
	defer rows.Close()
	var out []BanReport
	for rows.Next() {
		var r BanReport
		var until, hour int64
		if err := rows.Scan(&r.Endpoint, &r.ReportedBy, &until, &hour); err != nil {
			return nil, fmt.Errorf("hub: read peer_ban_report: %w", err)
		}
		r.Until, r.ReceivedHour = time.UnixMilli(until), time.UnixMilli(hour)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ReportedUntil is the latest until of the active reports of endpoint, for
// anet-hub peer ban --from-report without --for; ok is false when no active
// report names it.
func (s *Store) ReportedUntil(endpoint []byte, now time.Time) (time.Time, bool, error) {
	var until sql.NullInt64
	if err := s.db.QueryRow(`SELECT max(until) FROM peer_ban_report WHERE endpoint=? AND until > ?`,
		endpoint, now.UnixMilli()).Scan(&until); err != nil {
		return time.Time{}, false, fmt.Errorf("hub: read peer_ban_report: %w", err)
	}
	if !until.Valid {
		return time.Time{}, false, nil
	}
	return time.UnixMilli(until.Int64), true, nil
}

// ---- the queue of withdrawals not yet accepted by a peer (4.3.3, N-10) ----

// QueueAdmitWithdrawal records that peer has not yet accepted the
// withdrawal of endpoint.
func (s *Server) QueueAdmitWithdrawal(peer string, endpoint []byte) error {
	_, err := s.store.db.Exec(`INSERT INTO peer_admit_outq(peer, endpoint) VALUES(?,?) ON CONFLICT DO NOTHING`, peer, endpoint)
	if err != nil {
		return fmt.Errorf("hub: write peer_admit_outq: %w", err)
	}
	return nil
}

// QueuedAdmitWithdrawals lists the withdrawals queued for peer.
func (s *Server) QueuedAdmitWithdrawals(peer string) ([][]byte, error) {
	rows, err := s.store.db.Query(`SELECT endpoint FROM peer_admit_outq WHERE peer=? ORDER BY endpoint LIMIT ?`, peer, MaxFedAdmitItems)
	if err != nil {
		return nil, fmt.Errorf("hub: read peer_admit_outq: %w", err)
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var ep []byte
		if err := rows.Scan(&ep); err != nil {
			return nil, fmt.Errorf("hub: read peer_admit_outq: %w", err)
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

// DequeueAdmitWithdrawals removes the withdrawals peer accepted.
func (s *Server) DequeueAdmitWithdrawals(peer string, endpoints [][]byte) error {
	tx, err := s.store.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, ep := range endpoints {
		if _, err := tx.Exec(`DELETE FROM peer_admit_outq WHERE peer=? AND endpoint=?`, peer, ep); err != nil {
			return fmt.Errorf("hub: delete from peer_admit_outq: %w", err)
		}
	}
	return tx.Commit()
}

// DropAdmitQueues deletes the queues of peers keep does not accept.
func (s *Server) DropAdmitQueues(keep func(aid string) bool) error {
	rows, err := s.store.db.Query(`SELECT DISTINCT peer FROM peer_admit_outq`)
	if err != nil {
		return fmt.Errorf("hub: read peer_admit_outq: %w", err)
	}
	var drop []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return fmt.Errorf("hub: read peer_admit_outq: %w", err)
		}
		if !keep(p) {
			drop = append(drop, p)
		}
	}
	rows.Close()
	for _, p := range drop {
		if _, err := s.store.db.Exec(`DELETE FROM peer_admit_outq WHERE peer=?`, p); err != nil {
			return fmt.Errorf("hub: delete from peer_admit_outq: %w", err)
		}
	}
	return nil
}

// ---- janitor (4.3.2) ----

// PeerAdmitSweepEvery is how often expired admissions are dropped and the
// relay sessions they admitted ended.
const PeerAdmitSweepEvery = 30 * time.Second

// RunPeerAdmissionJanitor ends the relay sessions of endpoints whose last
// admission expired, every PeerAdmitSweepEvery, and once a minute deletes
// what 4.3.2 lets go: issued and spent rows of weeks before the previous
// one, published keys older than 8 weeks, admissions with exp <= now,
// expired bans, and reports after 30 days. It runs until ctx ends.
func (s *Server) RunPeerAdmissionJanitor(ctx context.Context) {
	t := time.NewTicker(PeerAdmitSweepEvery)
	defer t.Stop()
	var lastPurge time.Time
	for {
		now := s.store.now()
		s.sweepExpiredAdmissions(now)
		s.admit.sweepPops(now)
		if now.Sub(lastPurge) >= time.Minute {
			lastPurge = now
			if err := s.store.purgePeerAdmission(now); err != nil {
				log.Printf("hub: relay admission janitor: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sweepExpiredAdmissions drops expired rows and bans from memory and ends
// the relay sessions of endpoints that are no longer admitted.
func (s *Server) sweepExpiredAdmissions(now time.Time) {
	n := now.UnixMilli()
	a := s.admit
	var ended []endpointKey
	a.mu.Lock()
	for ep, m := range a.rows {
		any := false
		for origin, exp := range m {
			if exp <= n {
				a.deleteRowLocked(ep, origin)
				any = true
			}
		}
		if any && !a.admittedLocked(ep, n) {
			ended = append(ended, ep)
		}
	}
	for ep, until := range a.bans {
		if until <= n {
			delete(a.bans, ep)
		}
	}
	a.mu.Unlock()
	for _, ep := range ended {
		a.counters.expired.Add(1)
		s.endSession(ep)
	}
}

// purgePeerAdmission deletes the rows 4.3.2 lets go at now.
func (s *Store) purgePeerAdmission(now time.Time) error {
	n := now.UnixMilli()
	cur := peertoken.KID(uint64(n))
	stmts := []struct {
		q    string
		args []any
	}{
		{`DELETE FROM peer_token_issued WHERE kid < ?`, []any{int64(cur) - 1}},
		{`DELETE FROM peer_token_spent WHERE kid < ?`, []any{int64(cur) - 1}},
		{`DELETE FROM peer_token_pub WHERE kid < ?`, []any{int64(cur) - tokenPubRetainWeeks}},
		{`DELETE FROM peer_admit WHERE exp <= ?`, []any{n}},
		{`DELETE FROM peer_ban WHERE until <= ?`, []any{n}},
		{`DELETE FROM peer_token_ban WHERE until <= ?`, []any{n}},
		{`DELETE FROM peer_ban_report WHERE until <= ? OR received_hour < ?`, []any{n, now.Add(-ReportCap).UnixMilli()}},
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st.q, st.args...); err != nil {
			return fmt.Errorf("%s: %w", st.q, err)
		}
	}
	return nil
}

// AdmissionCounters are the counters of relay admission since the process
// started, by name (4.3.1, 9.5): tokens issued, admissions and refusals by
// reason, withdrawals, rows propagated here, reports received, relay
// sessions ended. They name no AID, endpoint or address.
func (s *Server) AdmissionCounters() map[string]int64 {
	c := &s.admit.counters
	out := map[string]int64{
		"peer_tokens_issued":           c.tokensIssued.Load(),
		"peer_tokens_refused":          c.issuanceRefused.Load(),
		"peer_admissions":              c.admissions.Load(),
		"peer_withdrawals":             c.withdrawals.Load(),
		"peer_fed_rows_stored":         c.fedRowsStored.Load(),
		"peer_fed_rows_dropped_by_set": c.propagatedWithdrawn.Load(),
		"peer_ban_reports":             c.banReports.Load(),
		"peer_bans_applied":            c.bansApplied.Load(),
		"peer_admissions_expired":      c.expired.Load(),
		"relay_disconnected_by_hub":    c.relayDisconnects.Load(),
	}
	c.refusedByReason.Range(func(k, v any) bool {
		out["peer_admit_refused_"+string(k.(wire3.Reason))] = v.(*atomic.Int64).Load()
		return true
	})
	s.admit.mu.Lock()
	out["peer_admitted_endpoints"] = int64(len(s.admit.rows))
	out["peer_bans_active"] = int64(len(s.admit.bans))
	s.admit.mu.Unlock()
	return out
}
