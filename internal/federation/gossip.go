package federation

// Automatic federation (connectivity v2, 3.4.4, 3.4.6; rev 3 N-3, rev 4
// F-1, F-4): with "peers": "roster" in federation.json the peers are every
// hub of the roster this hub holds other than itself; a hub the roster no
// longer lists stops being a peer at once, and authPeer pins each peer's
// AID from the roster. Every 10 minutes (plus or minus 10 %) the hub asks
// each peer GET /fed/v4/roster and holds a valid roster with a higher seq;
// every hour it fetches each roster hub's record (GET /v4/hub/record) and
// verifies it with fedroster.VerifyRecord against its token-key log, so
// that it neither serves nor relays a record that changes a stored token
// key (the immutability rule; a hub never asks for tokens, so it applies
// no confirmation rule). The log is persisted in the data directory.
//
// A roster published on this hub (anet-hub roster publish) is taken every
// minute (ImportIncoming).

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/relayauth"
	"github.com/ANetResearch/ANetCore/seal"

	"github.com/ANetResearch/ANetHub/internal/hubid"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The timings of automatic federation (3.4.6). Code constants; tests use
// the Once methods directly.
const (
	// RosterGossipEvery is how often each peer is asked for its roster,
	// with plus or minus 10 % of jitter.
	RosterGossipEvery = 10 * time.Minute
	// RecordFetchEvery is how often each roster hub's record is fetched.
	RecordFetchEvery = time.Hour
	// RecordServeMaxAge is the oldest a peer record /v4/hubs serves.
	RecordServeMaxAge = 2 * time.Hour
	// IncomingEvery is how often a published roster is looked for.
	IncomingEvery = time.Minute
)

// TokenLogFile is the hub's token-key log (3.4.3, rev 4) in its data
// directory.
const TokenLogFile = "record-tokens.json"

// maxHubsAnswer bounds a peer's /fed/v4/roster answer: a roster, eight
// chain rosters and 64 records with their KELs.
const maxHubsAnswer = 16 << 20

// heldRecord is a peer's record as this hub last fetched and verified it.
type heldRecord struct {
	rec     *fedroster.Record
	signed  fedroster.Signed
	kel     []byte // the hub's KEL as served beside it (MarshalKEL)
	fetched time.Time
}

// SignedRecord is a hub record with its signature and the hub's KEL, as
// /v4/hubs and /v4/hub/record carry them.
type SignedRecord struct {
	Record []byte
	Sig    []byte
	KEL    []byte
}

// rosterMode is the roster state of a Service: the book, the peers'
// records and the token-key log.
type rosterMode struct {
	book *RosterBook
	dir  string

	mu      sync.Mutex
	records map[string]*heldRecord
	tokens  *fedroster.TokenKeyLog
	// equivocations counts the records refused for a changed token key
	// (record-equivocation, 3.4.3).
	equivocations int64
	// ownRecord is this hub's own record (the kernel signs it).
	ownRecord func() (SignedRecord, bool)
}

// EnableRoster gives the Service the roster book of its data directory
// (OpenRosterBook with the compiled keys and the key epoch) and loads the
// token-key log. In roster mode ("peers": "roster") the peers follow the
// held roster from now on. A hub that holds a roster serves /v4/hubs in
// either mode.
func (s *Service) EnableRoster(dir string, compiled []ed25519.PublicKey, epoch uint64) error {
	book, err := OpenRosterBook(dir, compiled, epoch, func() time.Time { return s.now() })
	if err != nil {
		return err
	}
	log, err := loadTokenLog(dir)
	if err != nil {
		return err
	}
	s.roster = &rosterMode{book: book, dir: dir, records: map[string]*heldRecord{}, tokens: log}
	if s.cfg.RosterPeers {
		book.OnRoster(s.rosterPeers)
		if r, _, ok := book.Held(); ok {
			// Expired or not: a hub keeps its last federation peers until a
			// valid roster arrives (3.4.2, Expiry).
			s.rosterPeers(r)
		}
	}
	book.OnRoster(func(r *fedroster.Roster) {
		s.roster.mu.Lock()
		s.roster.tokens.Retain(r)
		for aid := range s.roster.records {
			if r.Hub(aid) == nil {
				delete(s.roster.records, aid)
			}
		}
		s.roster.mu.Unlock()
		s.saveTokenLog()
		s.dropEventsNotIn(r)
	})
	return nil
}

// Roster is the roster book, nil when EnableRoster was not called.
func (s *Service) Roster() *RosterBook {
	if s.roster == nil {
		return nil
	}
	return s.roster.book
}

// RosterMode reports whether the peers come from the roster.
func (s *Service) RosterMode() bool { return s.cfg.RosterPeers }

// SetOwnRecord installs the source of this hub's own record (the kernel
// signs it, aghub.Server.HubRecord).
func (s *Service) SetOwnRecord(f func() (SignedRecord, bool)) {
	if s.roster != nil {
		s.roster.ownRecord = f
	}
}

// rosterPeers makes the hubs of r other than this one the peer table.
func (s *Service) rosterPeers(r *fedroster.Roster) {
	var peers []Peer
	for _, h := range r.Hubs {
		if h.AID == s.id.AID {
			continue
		}
		peers = append(peers, Peer{AID: h.AID, Endpoint: h.API})
	}
	s.peers.Store(&peers)
}

// loadTokenLog reads the token-key log of the data directory, empty when
// there is none.
func loadTokenLog(dir string) (*fedroster.TokenKeyLog, error) {
	raw, err := os.ReadFile(filepath.Join(dir, TokenLogFile))
	if errors.Is(err, os.ErrNotExist) {
		return fedroster.NewTokenKeyLog(), nil
	}
	if err != nil {
		return nil, err
	}
	var entries []fedroster.TokenKeyEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("federation: %s: %w", TokenLogFile, err)
	}
	return fedroster.LoadTokenKeyLog(entries)
}

// saveTokenLog writes the token-key log.
func (s *Service) saveTokenLog() {
	if s.roster == nil {
		return
	}
	s.roster.mu.Lock()
	// Token keys of weeks before the last are no longer offered by anyone
	// (review L-7).
	s.roster.tokens.Prune(uint64(s.now().UnixMilli()))
	raw, err := json.MarshalIndent(s.roster.tokens.Entries(), "", " ")
	s.roster.mu.Unlock()
	if err == nil {
		err = hubid.WriteFileAtomic(filepath.Join(s.roster.dir, TokenLogFile), append(raw, '\n'), 0o600)
	}
	if err != nil {
		log.Printf("hub: federation: saving %s: %v", TokenLogFile, err)
	}
}

// RecordEquivocations is how many peer records were refused because they
// changed a stored token key.
func (s *Service) RecordEquivocations() int64 {
	if s.roster == nil {
		return 0
	}
	s.roster.mu.Lock()
	defer s.roster.mu.Unlock()
	return s.roster.equivocations
}

// ---- the loop ----

// RunRosterGossip takes published rosters every minute, asks the peers for
// their rosters every 10 minutes and fetches the records every hour, until
// ctx ends. It returns at once without a roster book.
func (s *Service) RunRosterGossip(ctx context.Context) {
	if s.roster == nil {
		return
	}
	s.importIncoming()
	nextGossip := time.Now()
	nextRecords := time.Now()
	t := time.NewTicker(IncomingEvery)
	defer t.Stop()
	for {
		if !time.Now().Before(nextGossip) && s.cfg.RosterPeers {
			if s.GossipRosterOnce(ctx) {
				nextRecords = time.Now() // a new roster: the records again
			}
			nextGossip = time.Now().Add(jitter(RosterGossipEvery))
		}
		if !time.Now().Before(nextRecords) {
			s.FetchRecordsOnce(ctx)
			nextRecords = time.Now().Add(RecordFetchEvery)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.importIncoming() {
			nextRecords = time.Now()
		}
	}
}

// jitter is d plus or minus 10 %.
func jitter(d time.Duration) time.Duration {
	return d - d/10 + time.Duration(rand.Int64N(int64(d/5)+1))
}

func (s *Service) importIncoming() bool {
	changed, err := s.roster.book.ImportIncoming()
	if err != nil {
		log.Printf("hub: federation: the published roster was refused: %v", err)
	}
	if changed {
		log.Printf("hub: federation: holding roster %d", s.roster.book.Seq())
	}
	return changed
}

// GossipRosterOnce asks each peer for its roster (GET /fed/v4/roster,
// since the held seq) and holds the first valid one with a higher seq. It
// reports whether the held roster changed.
func (s *Service) GossipRosterOnce(ctx context.Context) bool {
	if s.roster == nil {
		return false
	}
	changed := false
	for _, p := range s.peerList() {
		ans, err := s.askRoster(ctx, p)
		if err != nil {
			log.Printf("hub: federation: roster gossip with %s: %v", p.AID, err)
			continue
		}
		ok, err := s.roster.book.Accept(ans.roster, ans.chain)
		if err != nil {
			if !errors.Is(err, fedroster.ErrRosterRollback) {
				log.Printf("hub: federation: the roster of %s was refused: %v", p.AID, err)
			}
			continue
		}
		if ok {
			log.Printf("hub: federation: holding roster %d (from %s)", s.roster.book.Seq(), p.AID)
			changed = true
		}
	}
	return changed
}

// hubsAnswer is a decoded /v4/hubs or /fed/v4/roster answer.
type hubsAnswer struct {
	roster  fedroster.Signed
	records []SignedRecord
	chain   []fedroster.Signed
}

// hubsAnswerJSON is the wire shape of /v4/hubs (3.4.4).
type hubsAnswerJSON struct {
	Roster  string       `json:"roster"`
	Sig     string       `json:"sig"`
	Records []recordJSON `json:"records"`
	Chain   []signedJSON `json:"chain,omitempty"`
}

type recordJSON struct {
	Record string `json:"record"`
	Sig    string `json:"sig"`
	KEL    string `json:"kel"`
}

// askRoster sends GET /fed/v4/roster?since=<held seq> to p, signed.
func (s *Service) askRoster(ctx context.Context, p Peer) (*hubsAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, streamTimeout)
	defer cancel()
	resp, err := s.signer.Do(ctx, p.AID, relayauth.ActionFedRoster, Request{Method: http.MethodGet, Header: wire4Header(),
		URL: strings.TrimSuffix(p.Endpoint, "/") + "/fed/v4/roster?since=" + strconv.FormatUint(s.roster.book.Seq(), 10)})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHubsAnswer+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d%s", resp.StatusCode, reasonSuffix(raw))
	}
	if len(raw) > maxHubsAnswer {
		return nil, errors.New("the answer is too large")
	}
	return decodeHubsAnswer(raw)
}

func decodeHubsAnswer(raw []byte) (*hubsAnswer, error) {
	var a hubsAnswerJSON
	if err := wire3.DecodeStrict(raw, &a); err != nil {
		return nil, err
	}
	roster, err := decodeSigned(signedJSON{Roster: a.Roster, Sig: a.Sig})
	if err != nil {
		return nil, err
	}
	out := &hubsAnswer{roster: roster}
	if len(a.Chain) > fedroster.MaxChain {
		return nil, errors.New("a chain longer than 8 rosters")
	}
	for _, c := range a.Chain {
		d, err := decodeSigned(c)
		if err != nil {
			return nil, err
		}
		out.chain = append(out.chain, d)
	}
	if len(a.Records) > fedroster.MaxRosterHubs {
		return nil, errors.New("more records than roster hubs")
	}
	for _, r := range a.Records {
		rec, err1 := b64.DecodeString(r.Record)
		sig, err2 := b64.DecodeString(r.Sig)
		kel, err3 := b64.DecodeString(r.KEL)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, errors.New("a record that is not base64url")
		}
		out.records = append(out.records, SignedRecord{Record: rec, Sig: sig, KEL: kel})
	}
	return out, nil
}

// FetchRecordsOnce fetches each other roster hub's record from the hub
// itself (GET <api>/v4/hub/record) and holds it when fedroster.VerifyRecord
// accepts it with this hub's token-key log, the source being that hub. The
// hub's KEL served beside it extends the pin this hub holds for it.
func (s *Service) FetchRecordsOnce(ctx context.Context) {
	if s.roster == nil {
		return
	}
	r, _, ok := s.roster.book.Held()
	if !ok {
		return
	}
	for _, h := range r.Hubs {
		if h.AID == s.id.AID || ctx.Err() != nil {
			continue
		}
		if err := s.fetchRecord(ctx, r, h); err != nil {
			log.Printf("hub: federation: the record of %s: %v", h.AID, err)
		}
	}
	s.saveTokenLog()
}

// recordAnswerLimit bounds a /v4/hub/record answer.
const recordAnswerLimit = 1 << 20

func (s *Service) fetchRecord(ctx context.Context, r *fedroster.Roster, h *fedroster.Hub) error {
	ctx, cancel := context.WithTimeout(ctx, streamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(h.API, "/")+"/v4/hub/record", nil)
	if err != nil {
		return err
	}
	req.Header = wire4Header()
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, recordAnswerLimit+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || len(raw) > recordAnswerLimit {
		return fmt.Errorf("HTTP %d%s", resp.StatusCode, reasonSuffix(raw))
	}
	var a recordJSON
	if err := wire3.DecodeStrict(raw, &a); err != nil {
		return err
	}
	rec, err1 := b64.DecodeString(a.Record)
	sig, err2 := b64.DecodeString(a.Sig)
	kelBlob, err3 := b64.DecodeString(a.KEL)
	if err1 != nil || err2 != nil || err3 != nil {
		return errors.New("an answer that is not base64url")
	}
	// A hub's own route serves its own record: another hub's, genuine or
	// not, would keep a hub that is down listed as fetched (review L-3).
	if p, err := fedroster.ParseRecord(rec); err != nil {
		return err
	} else if p.AID != h.AID {
		return fmt.Errorf("it served the record of %s", p.AID)
	}
	return s.AdmitRecord(r, SignedRecord{Record: rec, Sig: sig, KEL: kelBlob}, h.AID)
}

// AdmitRecord verifies one record of a roster hub served by source (the AID
// of the roster hub whose authenticated answer carried it) and holds it
// when it is newer than the one held. A record that changes a stored token
// key is refused and counted (record-equivocation), and the record held
// before stays.
func (s *Service) AdmitRecord(r *fedroster.Roster, sr SignedRecord, source string) error {
	kel, err := seal.ParseKEL(sr.KEL)
	if err != nil {
		return fmt.Errorf("the served KEL: %w", err)
	}
	parsed, err := fedroster.ParseRecord(sr.Record)
	if err != nil {
		return err
	}
	aid := parsed.AID
	if aid == s.id.AID {
		return errors.New("this hub's own record is not fetched")
	}
	heldKEL, _ := s.pinnedPeerKEL(aid)
	s.roster.mu.Lock()
	var held fedroster.Held
	held.KEL = heldKEL
	if h := s.roster.records[aid]; h != nil {
		held.Record = h.rec
	}
	rec, longer, err := fedroster.VerifyRecord(r, fedroster.Signed{Bytes: sr.Record, Sig: sr.Sig}, kel, held,
		s.roster.tokens, source, uint64(s.now().UnixMilli()))
	if errors.Is(err, fedroster.ErrEquivocation) {
		s.roster.equivocations++
	}
	if err != nil {
		s.roster.mu.Unlock()
		if errors.Is(err, fedroster.ErrEquivocation) {
			// The alarm of 3.4.3: a log line naming the hub and the kid.
			log.Printf("hub: federation: ALARM record-equivocation: %v", err)
		}
		return err
	}
	s.roster.mu.Unlock()
	longerBlob, err := identity.MarshalKEL(longer)
	if err != nil {
		return err
	}
	// The events the served KEL adds to the pin are checked (no event from
	// the future) and pinned before the record is held (fedroster's caller
	// obligation, KEL H-15).
	if len(longer) > len(heldKEL) {
		// Under the peer's fetch lock, as every pin (pinPeerKEL; review
		// L-4).
		f := s.peerKELFetchOf(aid)
		f.mu.Lock()
		_, err := s.pinPeerKEL(aid, longer, longerBlob)
		f.mu.Unlock()
		if err != nil {
			return fmt.Errorf("the KEL served with the record: %w", err)
		}
	}
	s.roster.mu.Lock()
	defer s.roster.mu.Unlock()
	cur := s.roster.records[aid]
	switch {
	case cur == nil || rec.Seq > cur.rec.Seq:
		s.roster.records[aid] = &heldRecord{rec: rec, signed: fedroster.Signed{Bytes: sr.Record, Sig: sr.Sig},
			kel: longerBlob, fetched: s.now()}
	case rec.Seq == cur.rec.Seq:
		cur.fetched = s.now()
	}
	return nil
}

// PeerRecord is the record of hub aid as this hub holds it, if any.
func (s *Service) PeerRecord(aid string) (*fedroster.Record, bool) {
	if s.roster == nil {
		return nil, false
	}
	s.roster.mu.Lock()
	defer s.roster.mu.Unlock()
	h := s.roster.records[aid]
	if h == nil {
		return nil, false
	}
	return h.rec, true
}

// ---- the answers ----

// HubsAnswer is the body of GET /v4/hubs[?since=] and GET /fed/v4/roster
// (3.4.4): the held roster and its signature, every roster hub's record as
// this hub last fetched it (at most 2 h old) with this hub's own first,
// and with since the chain. ok is false when this hub holds no roster.
func (s *Service) HubsAnswer(since *uint64) ([]byte, bool) {
	if s.roster == nil {
		return nil, false
	}
	r, d, ok := s.roster.book.Held()
	if !ok {
		return nil, false
	}
	a := hubsAnswerJSON{Roster: b64.EncodeToString(d.Bytes), Sig: b64.EncodeToString(d.Sig), Records: []recordJSON{}}
	if s.roster.ownRecord != nil {
		if own, ok := s.roster.ownRecord(); ok && r.Hub(s.id.AID) != nil {
			a.Records = append(a.Records, encodeRecord(own))
		}
	}
	now := s.now()
	s.roster.mu.Lock()
	for _, h := range r.Hubs {
		hr := s.roster.records[h.AID]
		if h.AID == s.id.AID || hr == nil || now.Sub(hr.fetched) > RecordServeMaxAge {
			continue
		}
		a.Records = append(a.Records, encodeRecord(SignedRecord{Record: hr.signed.Bytes, Sig: hr.signed.Sig, KEL: hr.kel}))
	}
	s.roster.mu.Unlock()
	if since != nil {
		a.Chain = []signedJSON{}
		for _, c := range s.roster.book.Chain(*since) {
			a.Chain = append(a.Chain, encodeSigned(c))
		}
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, false
	}
	return raw, true
}

func encodeRecord(r SignedRecord) recordJSON {
	return recordJSON{Record: b64.EncodeToString(r.Record), Sig: b64.EncodeToString(r.Sig), KEL: b64.EncodeToString(r.KEL)}
}

// ParseSince reads the since query of /v4/hubs: absent is nil, anything
// else a uint in canonical decimal (ok false otherwise).
func ParseSince(r *http.Request) (*uint64, bool) {
	q := r.URL.Query()
	vs, present := q["since"]
	if !present {
		return nil, true
	}
	if len(vs) != 1 {
		return nil, false
	}
	n, err := strconv.ParseUint(vs[0], 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != vs[0] {
		return nil, false
	}
	return &n, true
}

// hRoster serves GET /fed/v4/roster (relayauth fed_roster, roster peer
// hubs only): the answer of /v4/hubs.
func (s *Service) hRoster(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authPeer(w, r, relayauth.ActionFedRoster, s.roster != nil && s.cfg.RosterPeers, 0, nil); !ok {
		return
	}
	since, ok := ParseSince(r)
	if !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest,
			Error: "The query member \"since\" is the seq of the roster you hold, a non-negative integer; send it once, or not at all."})
		return
	}
	raw, ok := s.HubsAnswer(since)
	if !ok {
		wire3.Refuse(w, wire3.ReasonNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// wire4Header declares hub wire 4, which the /fed/v4 and /v4 planes ask
// for (the peer transport otherwise states wire 3).
func wire4Header() http.Header {
	h := http.Header{}
	h.Set(wire3.Header, strconv.Itoa(wire3.Version4))
	return h
}

// UsableRoster is the held roster while it is usable (aghub.HubDirectory).
func (s *Service) UsableRoster() (*fedroster.Roster, bool) {
	if s.roster == nil {
		return nil, false
	}
	return s.roster.book.Usable()
}

// RosterWarnings are the roster's warnings for /healthz
// (aghub.HubDirectory): expiry, and TransitionMissed.
func (s *Service) RosterWarnings() []string {
	if s.roster == nil {
		return nil
	}
	return s.roster.book.Health().Warnings
}

// RosterSeq is the seq of the held roster, 0 for none (aghub.HubDirectory).
func (s *Service) RosterSeq() uint64 {
	if s.roster == nil {
		return 0
	}
	return s.roster.book.Seq()
}

// RosterAuthorities are this hub's authorities by the roster (3.1.3): its
// roster api host and its roster relay host and port; none without a
// roster that lists it.
func (s *Service) RosterAuthorities() []string {
	if s.roster == nil {
		return nil
	}
	r, _, ok := s.roster.book.Held()
	if !ok {
		return nil
	}
	h := r.Hub(s.id.AID)
	if h == nil {
		return nil
	}
	var out []string
	if a := authorityOfURL(h.API); a != "" {
		out = append(out, a)
	}
	if h.Relay != "" {
		if a := authorityOfURL(h.Relay); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// authorityOfURL is the lowercase host of an https URL, with ":port" unless
// the port is 443 (3.1.3).
func authorityOfURL(raw string) string {
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, "/")
	host = strings.ToLower(host)
	return strings.TrimSuffix(host, ":443")
}

// SetPeerTransportForTest replaces the transport under every request to a
// peer (the wire stamping and checking stay): a test maps the roster's
// https hosts to its local servers with it. Call it before any request.
func (s *Service) SetPeerTransportForTest(rt http.RoundTripper) {
	s.wire.base = wire3.Transport(rt)
}

// reasonSuffix is " (<reason>)" for an error body whose reason is a
// registered-looking code (lowercase letters and underscores), else "".
func reasonSuffix(raw []byte) string {
	var r struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Reason == "" || len(r.Reason) > 40 {
		return ""
	}
	for _, c := range r.Reason {
		if (c < 'a' || c > 'z') && c != '_' {
			return ""
		}
	}
	return " (" + r.Reason + ")"
}
