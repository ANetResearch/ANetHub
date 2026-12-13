package aghub

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/peertoken"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Relay admission tokens, the issuing half (connectivity v2, 4.3.2; work
// package H3). An AID with a mailbox here obtains at most
// peertoken.WeeklyQuota tokens per week, blinded (RFC 9497 VOPRF,
// ristretto255-SHA512, verifiable mode, ANetCore peertoken); the hub learns
// that the AID obtained n tokens in week kid and nothing that links a token
// to the redemption that later admits an endpoint (peeradmit.go).
//
// Each week's key is derived from the hub's master secret (--peer-token-key,
// 32 random bytes, mode 0600, made at the first start). Every public key the
// hub publishes is stored in peer_token_pub and never replaced: a week whose
// stored key the master secret does not derive (a lost or replaced secret)
// issues and verifies nothing, and the new secret applies from the first
// week without a stored key (N-3).

// PeerTokenKeyFile is the default name of the token master secret in the
// data directory (--peer-token-key).
const PeerTokenKeyFile = "peer-token.key"

// TokenNextLead is how long before a week begins the hub lists that week's
// key in its record besides the current one (at least 24 hours, 4.3.2), so
// that a second roster hub has served the pair before a node needs it.
const TokenNextLead = 48 * time.Hour

// tokenPubRetainWeeks is how many weeks a published key stays in
// peer_token_pub (4.3.2 janitor: 8 weeks).
const tokenPubRetainWeeks = 8

// peerTokenBodyLimit caps the body of POST /v4/peer/tokens: four elements
// of 44 characters and the kid fit many times over.
const peerTokenBodyLimit = 4 << 10

// ErrPeerTokenKey is a master secret file this hub cannot use.
var ErrPeerTokenKey = errors.New("hub: the peer token master secret file is not usable")

// LoadPeerTokenMaster reads the token master secret at path, or makes one
// (32 random bytes, mode 0600) when there is none. A file of another size is
// refused, and one readable by others is narrowed to 0600.
func LoadPeerTokenMaster(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		m := make([]byte, peertoken.MasterLen)
		if _, err := rand.Read(m); err != nil {
			return nil, err
		}
		if err := writeSecretFileKeepDir(path, m); err != nil {
			return nil, fmt.Errorf("hub: write the peer token master secret: %w", err)
		}
		log.Printf("hub: made the peer token master secret")
		return m, nil
	case err != nil:
		return nil, fmt.Errorf("hub: read the peer token master secret: %w", err)
	case len(b) != peertoken.MasterLen:
		return nil, fmt.Errorf("%w: %s holds %d bytes, not %d", ErrPeerTokenKey, path, len(b), peertoken.MasterLen)
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("hub: narrow the peer token master secret to 0600: %w", err)
		}
	}
	return b, nil
}

// tokenState is the issuing side's memory: the master secret, the keys of
// the weeks it may use (derived and checked against peer_token_pub), and
// the weeks it may not.
type tokenState struct {
	mu     sync.Mutex
	master []byte
	keys   map[uint64]*peertoken.ServerKey
	void   map[uint64]bool
}

// TokenKey is one entry of the tokens member of this hub's record (3.4.3):
// a week and its public key.
type TokenKey struct {
	KID uint64
	Pub []byte
}

// SetPeerTokenMaster installs the token master secret (LoadPeerTokenMaster).
// Without one, /v4/peer/tokens answers token_kid and /v4/peer/admit
// verifies no token. Call it before serving.
func (s *Server) SetPeerTokenMaster(master []byte) {
	s.admit.tokens.mu.Lock()
	defer s.admit.tokens.mu.Unlock()
	s.admit.tokens.master = append([]byte(nil), master...)
	s.admit.tokens.keys = map[uint64]*peertoken.ServerKey{}
	s.admit.tokens.void = map[uint64]bool{}
}

// tokenKey is the key of week kid when this hub may use it: its public key
// is stored in peer_token_pub and the master secret derives it. With
// publish, a week without a stored key gets the derived one stored first
// (the only way a key is ever published). It answers nil for a week the
// hub must not use.
func (s *Server) tokenKey(kid uint64, publish bool) (*peertoken.ServerKey, error) {
	t := &s.admit.tokens
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.master == nil || t.void[kid] {
		return nil, nil
	}
	if k := t.keys[kid]; k != nil {
		return k, nil
	}
	k, err := peertoken.DeriveKey(t.master, kid)
	if err != nil {
		return nil, err
	}
	stored, err := s.store.tokenPub(kid)
	if err != nil {
		return nil, err
	}
	if stored == nil {
		if !publish {
			return nil, nil
		}
		if stored, err = s.store.publishTokenPub(kid, k.Public()); err != nil {
			return nil, err
		}
	}
	if !bytes.Equal(stored, k.Public()) {
		t.void[kid] = true
		log.Printf("hub: the peer token key of week %d is not the one this hub published (the master secret was replaced); that week issues and verifies no token", kid)
		return nil, nil
	}
	t.keys[kid] = k
	return k, nil
}

// TokenKeys is the tokens member of this hub's record at now (3.4.3, 4.3.2):
// the current week's key, and the next week's from TokenNextLead before it
// begins, or at once when the current week has none this hub may use (after
// a master-secret replacement). Listing a key publishes it. It may be empty
// (a record then carries no admission keys).
func (s *Server) TokenKeys(now time.Time) ([]TokenKey, error) {
	cur := peertoken.KID(uint64(now.UnixMilli()))
	var out []TokenKey
	k, err := s.tokenKey(cur, true)
	if err != nil {
		return nil, err
	}
	if k != nil {
		out = append(out, TokenKey{KID: cur, Pub: k.Public()})
	}
	nextStart := time.UnixMilli(int64((cur + 1) * peertoken.WeekMillis))
	if k == nil || !now.Before(nextStart.Add(-TokenNextLead)) {
		n, err := s.tokenKey(cur+1, true)
		if err != nil {
			return nil, err
		}
		if n != nil {
			out = append(out, TokenKey{KID: cur + 1, Pub: n.Public()})
		}
	}
	return out, nil
}

// RecordTokenKeys is TokenKeys in the form of the hub record's tokens
// member, for SetRecordTokens (package H2's record; review M-4). A failure to
// read or publish a key is logged, and the record then lists no key (a hub
// with none publishes no record).
func (s *Server) RecordTokenKeys(now time.Time) []fedroster.TokenKey {
	keys, err := s.TokenKeys(now)
	if err != nil {
		log.Printf("hub: the token keys of the hub record: %v", err)
		return nil
	}
	out := make([]fedroster.TokenKey, len(keys))
	for i, k := range keys {
		out[i] = fedroster.TokenKey{KID: k.KID, Pub: append([]byte(nil), k.Pub...)}
	}
	return out
}

// SetEdgeState installs the state of this hub's edge listener
// (edge.Edge.State, "up" while it serves). It may be called while the hub
// serves: the edge starts after the API listener.
func (s *Server) SetEdgeState(f func() string) { s.admit.edgeState.Store(&f) }

// LocalRelayState is the state of this hub's relay, fedroster.StateUp while
// the edge listener serves and StateDown otherwise. cmd/anet-hub installs
// it as the record's relay state (SetRelayState) before the hub serves.
func (s *Server) LocalRelayState() string {
	if f := s.admit.edgeState.Load(); f != nil && (*f)() == fedroster.StateUp {
		return fedroster.StateUp
	}
	return fedroster.StateDown
}

// tokenPub reads the stored public key of week kid, or nil.
func (s *Store) tokenPub(kid uint64) ([]byte, error) {
	var pub []byte
	err := s.db.QueryRow(`SELECT pub FROM peer_token_pub WHERE kid=?`, kid).Scan(&pub)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("hub: read peer_token_pub: %w", err)
	}
	return pub, nil
}

// publishTokenPub stores pub as week kid's key unless one is stored, and
// returns the stored one: a stored key is never replaced (N-3).
func (s *Store) publishTokenPub(kid uint64, pub []byte) ([]byte, error) {
	if _, err := s.db.Exec(`INSERT INTO peer_token_pub(kid, pub) VALUES(?,?) ON CONFLICT(kid) DO NOTHING`, kid, pub); err != nil {
		return nil, fmt.Errorf("hub: write peer_token_pub: %w", err)
	}
	return s.tokenPub(kid)
}

// PeerTokensRequest is the body of POST /v4/peer/tokens.
type PeerTokensRequest struct {
	KID     *uint64  `json:"kid"`
	Blinded []string `json:"blinded"`
}

// PeerTokensResponse is its answer.
type PeerTokensResponse struct {
	KID       uint64   `json:"kid"`
	Evaluated []string `json:"evaluated"`
	Proof     string   `json:"proof"`
}

// hPeerTokens serves POST /v4/peer/tokens (4.3.2), checks in this order:
//
//	1  wire 4 (wire3.Contract)
//	2  the relayauth peer_token signature of an AID with a mailbox here
//	   (authRegistered; a stale standby is refused there)
//	3  the AID is not banned from issuance: 403 issuance_banned
//	4  strict body; kid is the current week and has a key this hub may
//	   use: 400 token_kid
//	5  1 to 4 blinded elements, each a canonical ristretto255 element that
//	   is not the identity: 400 bad_request
//	6  a request whose hash over the decoded elements was counted for this
//	   AID and week before is evaluated again without counting (N-6);
//	   otherwise the tokens already issued this week plus the request's
//	   count at most 4: 429 token_quota, Retry-After the start of the next
//	   week
//	7  the count and the request hash are committed, then the batch is
//	   evaluated with one DLEQ proof
//
// The hub stores only how many tokens the AID obtained this week and the
// hashes of the requests counted; nothing of the request is logged.
func (s *Server) hPeerTokens(w http.ResponseWriter, r *http.Request) {
	a, ok := s.authRegistered(w, r, relayauth.ActionPeerToken, peerTokenBodyLimit)
	if !ok {
		return
	}
	now := s.store.now()
	if banned, err := s.store.issuanceBanned(a.AID, now); err != nil {
		wire3.Internal(w, err)
		return
	} else if banned {
		s.admit.counters.issuanceRefused.Add(1)
		wire3.Refuse(w, wire3.ReasonIssuanceBanned)
		return
	}
	var req PeerTokensRequest
	if err := wire3.DecodeStrict(a.Body, &req); err != nil {
		wire3.RefuseDecode(w, err)
		return
	}
	if req.KID == nil || req.Blinded == nil {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "The request needs kid and blinded."})
		return
	}
	cur := peertoken.KID(uint64(now.UnixMilli()))
	if *req.KID != cur {
		s.admit.counters.issuanceRefused.Add(1)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonTokenKID,
			Error: fmt.Sprintf("Tokens are issued for the current week only, kid %d; ask again with it.", cur)})
		return
	}
	key, err := s.tokenKey(cur, true)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if key == nil {
		s.admit.counters.issuanceRefused.Add(1)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonTokenKID,
			Error: "This hub issues no tokens this week; ask again next week."})
		return
	}
	if n := len(req.Blinded); n < 1 || n > peertoken.MaxBatch {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "blinded holds 1 to 4 elements."})
		return
	}
	blinded := make([][]byte, len(req.Blinded))
	h := sha256.New()
	for i, b64 := range req.Blinded {
		b, err := wire3.DecodeB64URLSize(fmt.Sprintf("blinded[%d]", i), b64, peertoken.ElementLen)
		if err != nil {
			wire3.RefuseDecode(w, err)
			return
		}
		if _, err := peertoken.DecodeElement(b); err != nil {
			wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest,
				Error: fmt.Sprintf("blinded[%d] is not a canonical ristretto255 element other than the identity.", i)})
			return
		}
		blinded[i] = b
		h.Write(b)
	}
	counted, err := s.store.countIssuance(a.AID, cur, len(blinded), h.Sum(nil))
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if !counted {
		s.admit.counters.issuanceRefused.Add(1)
		// retry_after in the body is the seconds to the next week (the
		// registry); the Retry-After header stays within a day (wire3).
		wait := time.UnixMilli(int64((cur + 1) * peertoken.WeekMillis)).Sub(now)
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonTokenQuota, RetryAfter: wait,
			Extra: map[string]any{"retry_after": uint64(math.Ceil(wait.Seconds()))}})
		return
	}
	evaluated, proof, err := key.Evaluate(blinded)
	if err != nil {
		wire3.Internal(w, fmt.Errorf("evaluating a token batch: %w", err))
		return
	}
	out := PeerTokensResponse{KID: cur, Evaluated: make([]string, len(evaluated)), Proof: wire3.EncodeB64URL(proof)}
	for i, e := range evaluated {
		out.Evaluated[i] = wire3.EncodeB64URL(e)
	}
	s.admit.counters.tokensIssued.Add(int64(len(evaluated)))
	writeJSON(w, http.StatusOK, out)
}

// countIssuance counts n tokens for aid in week kid, under the request hash
// h, in one transaction: a request whose hash is already counted is
// answered again without counting (true); otherwise it is counted when the
// week's total stays within peertoken.WeeklyQuota (true) and refused when it
// would not (false).
func (s *Store) countIssuance(aid string, kid uint64, n int, h []byte) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var have int
	var reqs []byte
	err = tx.QueryRow(`SELECT n, reqs FROM peer_token_issued WHERE aid=? AND kid=?`, aid, kid).Scan(&have, &reqs)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("hub: read peer_token_issued: %w", err)
	}
	for i := 0; i+sha256.Size <= len(reqs); i += sha256.Size {
		if bytes.Equal(reqs[i:i+sha256.Size], h) {
			return true, nil
		}
	}
	if have+n > peertoken.WeeklyQuota {
		return false, nil
	}
	if _, err := tx.Exec(`INSERT INTO peer_token_issued(aid, kid, n, reqs) VALUES(?,?,?,?)
		ON CONFLICT(aid, kid) DO UPDATE SET n=excluded.n, reqs=excluded.reqs`,
		aid, kid, have+n, append(append([]byte(nil), reqs...), h...)); err != nil {
		return false, fmt.Errorf("hub: write peer_token_issued: %w", err)
	}
	return true, tx.Commit()
}

// issuanceBanned reports whether aid is banned from token issuance at now.
func (s *Store) issuanceBanned(aid string, now time.Time) (bool, error) {
	var until int64
	err := s.db.QueryRow(`SELECT until FROM peer_token_ban WHERE aid=?`, aid).Scan(&until)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("hub: read peer_token_ban: %w", err)
	}
	return until > now.UnixMilli(), nil
}

// BanIssuance bans aid from token issuance until until (anet-hub peer
// ban-issuance). A later ban of the same AID replaces the earlier one.
func (s *Store) BanIssuance(aid string, until time.Time) error {
	if !ValidAID(aid) {
		return fmt.Errorf("hub: %q is not an AID", aid)
	}
	_, err := s.db.Exec(`INSERT INTO peer_token_ban(aid, until) VALUES(?,?)
		ON CONFLICT(aid) DO UPDATE SET until=excluded.until`, aid, until.UnixMilli())
	if err != nil {
		return fmt.Errorf("hub: write peer_token_ban: %w", err)
	}
	return nil
}
