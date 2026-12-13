package aghub

// The standby buckets (connectivity v2, 3.3.6, SR-10).
//
// Server side: POST /fed/v4/standby:bucket, which the federation module
// authenticates (relayauth fed_standby_bucket, roster peer hubs only) and
// hands to ServeStandbyBucket: the standby AIDs of this hub whose directory
// hash falls in the bucket, each as {hash, kel, keys}, under the rules of
// /directory:bucket (decodeBucketQuery, DirPageBytes pages). It is never
// merged into any public directory answer.
//
// Origin side: when a sender's X-ANet-Home names a roster hub that is not
// the recipient's witness and the recipient's mailbox key is not held,
// resolveOwner asks that hub's standby bucket (lookupStandby) and verifies
// the entry exactly as it verifies a directory entry (verifyStandbyEntry)
// before it uses the mailbox key.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/ANetResearch/ANetCore/dirbox"
	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/seal"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// StandbyBuckets is the federation module's client of /fed/v4/standby:bucket,
// which a Federation offers when it runs from a roster.
type StandbyBuckets interface {
	// StandbyBucket asks the peer for a standby bucket; body is the JSON
	// request. The response is the caller's to close.
	StandbyBucket(ctx context.Context, peerAID string, body []byte) (*http.Response, error)
}

// StandbyBucketEntry is one entry of a standby bucket answer.
type StandbyBucketEntry struct {
	Hash string `json:"hash"`
	KEL  string `json:"kel"`
	Keys string `json:"keys"`
}

// StandbyBucketResponse is the answer of /fed/v4/standby:bucket.
type StandbyBucketResponse struct {
	Entries []StandbyBucketEntry `json:"entries"`
	Next    string               `json:"next,omitempty"`
}

// standbyIndex is the directory hashes of the standby AIDs, sorted, built
// from mailbox_standby (whose schema has no hash column) at its first use
// and then kept by inserting and removing single hashes (review L-1). A
// slice once handed out is never changed: an update makes a new one.
type standbyIndex struct {
	mu    sync.Mutex
	built bool
	items []standbyHash
}

type standbyHash struct {
	h   []byte
	aid string
}

func compareStandbyHash(e standbyHash, t []byte) int { return bytes.Compare(e.h, t) }

// insert adds aid's hash, when the index is built and does not hold it.
func (x *standbyIndex) insert(aid string) {
	h, err := dirbox.Hash(aid)
	if err != nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.built {
		return
	}
	i, found := slices.BinarySearchFunc(x.items, h, compareStandbyHash)
	if found {
		return
	}
	next := make([]standbyHash, 0, len(x.items)+1)
	next = append(append(append(next, x.items[:i]...), standbyHash{h: h, aid: aid}), x.items[i:]...)
	x.items = next
}

// remove drops aid's hash, when the index is built and holds it.
func (x *standbyIndex) remove(aid string) {
	h, err := dirbox.Hash(aid)
	if err != nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.built {
		return
	}
	i, found := slices.BinarySearchFunc(x.items, h, compareStandbyHash)
	if !found {
		return
	}
	next := make([]standbyHash, 0, len(x.items)-1)
	x.items = append(append(next, x.items[:i]...), x.items[i+1:]...)
}

// standbyHashes is the sorted index, built at the first call. A row of an
// AID registered here meanwhile stays in it; StandbyBucket skips it.
func (s *Store) standbyHashes() ([]standbyHash, error) {
	x := &s.standbyIdx
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.built {
		return x.items, nil
	}
	rows, err := s.db.Query(`SELECT aid FROM mailbox_standby`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []standbyHash
	for rows.Next() {
		var aid string
		if err := rows.Scan(&aid); err != nil {
			return nil, err
		}
		h, err := dirbox.Hash(aid)
		if err != nil {
			continue
		}
		items = append(items, standbyHash{h: h, aid: aid})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(items, func(a, b standbyHash) int { return bytes.Compare(a.h, b.h) })
	x.items, x.built = items, true
	return items, nil
}

// StandbyBucket is a page of the standby bucket (prefix, bits) after the
// hash after: each standby AID's hash, its key history and its key set.
func (s *Store) StandbyBucket(prefix []byte, bits int, after []byte) (entries []StandbyBucketEntry, next []byte, err error) {
	if err := dirbox.CheckPrefix(prefix, bits); err != nil {
		return nil, nil, err
	}
	items, err := s.standbyHashes()
	if err != nil {
		return nil, nil, err
	}
	lo, hi := bucketRange(prefix, bits)
	i, _ := slices.BinarySearchFunc(items, lo, compareStandbyHash)
	entries = []StandbyBucketEntry{}
	size := dirBucketAnswerOverhead
	for ; i < len(items) && bytes.Compare(items[i].h, hi) <= 0; i++ {
		it := items[i]
		if after != nil && bytes.Compare(it.h, after) <= 0 {
			continue
		}
		var kel, keys []byte
		err := s.db.QueryRow(`SELECT s.kel, k.keyset FROM mailbox_standby s JOIN agent_keys k ON k.aid = s.aid
		    WHERE s.aid = ? AND NOT EXISTS (SELECT 1 FROM agent WHERE agent.aid = s.aid)`, it.aid).Scan(&kel, &keys)
		if err != nil {
			continue // deleted since the index was built, or no key set
		}
		e := StandbyBucketEntry{Hash: wire3.EncodeB64URL(it.h), KEL: wire3.EncodeB64URL(kel), Keys: wire3.EncodeB64URL(keys)}
		n := len(e.Hash) + len(e.KEL) + len(e.Keys) + dirBucketEntryOverhead
		if size+n > DirPageBytes && len(entries) > 0 {
			last, err := wire3.DecodeB64URL("hash", entries[len(entries)-1].Hash)
			if err != nil {
				return nil, nil, err
			}
			return entries, last, nil
		}
		size += n
		entries = append(entries, e)
	}
	return entries, nil, nil
}

// ServeStandbyBucket is /fed/v4/standby:bucket for a request a roster peer
// hub signed (federation authPeer), whose body is body.
func (s *Server) ServeStandbyBucket(w http.ResponseWriter, peer string, body []byte) {
	if ok, wait := s.h2.standbyBucketLimiter.allow(peer); !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
		return
	}
	q, ok := s.decodeBucketQuery(w, body)
	if !ok {
		return
	}
	entries, next, err := s.store.StandbyBucket(q.prefix, q.bits, q.after)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	out := StandbyBucketResponse{Entries: entries}
	if next != nil {
		out.Next = wire3.EncodeB64URL(next)
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- the origin ----

// standbyLookupMaxPages bounds the pages of one standby bucket answer.
const standbyLookupMaxPages = 16

// lookupStandby finds owner's standby entry at the roster hub peer, which
// the sender named as the recipient's hub (X-ANet-Home) and which is not
// its witness, and verifies it (verifyStandbyEntry). ok is false when the
// federation has no standby buckets, the peer does not answer, or no entry
// for owner verifies.
func (s *Server) lookupStandby(ctx context.Context, owner, peer string) (*resolvedEntry, bool) {
	sb, ok := s.fed.(StandbyBuckets)
	if !ok || !s.isRosterMailboxHub(peer) {
		return nil, false
	}
	h, err := dirbox.Hash(owner)
	if err != nil {
		return nil, false
	}
	bits := FedLookupMaxBits
	if pb := s.fedState.bitsOf(peer); pb >= 0 && pb < bits {
		bits = pb
	}
	prefix := truncatePrefix(h, bits)
	ctx, cancel := context.WithTimeout(ctx, PeerBucketWait)
	defer cancel()
	cursor := ""
	now := s.store.now()
	for pages := 0; pages < standbyLookupMaxPages; pages++ {
		body, err := json.Marshal(DirBucketRequest{Prefix: ptr(wire3.EncodeB64URL(prefix)), Bits: ptr(uint(bits)), Cursor: cursor})
		if err != nil {
			return nil, false
		}
		resp, err := sb.StandbyBucket(ctx, peer, body)
		if err != nil {
			return nil, false
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, DirPageBytes+1<<20))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			return nil, false
		}
		var ans StandbyBucketResponse
		if err := wire3.DecodeStrict(raw, &ans); err != nil {
			return nil, false
		}
		for _, e := range ans.Entries {
			eh, err := wire3.DecodeB64URLSize("hash", e.Hash, dirbox.HashLen)
			if err != nil || !bytes.Equal(eh, h) {
				continue
			}
			if r, ok := s.verifyStandbyEntry(owner, peer, e, now); ok {
				return r, true
			}
		}
		if ans.Next == "" {
			return nil, false
		}
		next, err := wire3.DecodeB64URLSize("next", ans.Next, dirbox.HashLen)
		if err != nil || bytes.Compare(next, h) >= 0 || !dirbox.InBucket(next, prefix, bits) {
			// Past the owner's hash, or outside the bucket: nothing more.
			return nil, false
		}
		cursor = ans.Next
	}
	return nil, false
}

// verifyStandbyEntry verifies a standby bucket entry of owner as a
// directory entry is verified (SR-10 note): the key history decodes within
// the caps, replays to owner and is not deactivated; its witness is a
// roster mailbox hub other than the hub that served the entry; the key set
// verifies under the key history and has a usable mailbox key. The entry's
// home is the witness.
func (s *Server) verifyStandbyEntry(owner, peer string, e StandbyBucketEntry, now time.Time) (*resolvedEntry, bool) {
	kelRaw, err1 := wire3.DecodeB64URL("kel", e.KEL)
	keysRaw, err2 := wire3.DecodeB64URL("keys", e.Keys)
	if errors.Join(err1, err2) != nil {
		return nil, false
	}
	kel, err := seal.ParseKEL(kelRaw)
	if err != nil {
		return nil, false
	}
	states, err := identity.Replay(kel)
	if err != nil {
		return nil, false
	}
	tip := states[len(states)-1]
	if tip.AID != owner || tip.Status == identity.StatusDeactivated || tip.Toad != identity.ToadAgent ||
		tip.Witness == "" || tip.Witness == peer || !s.isRosterMailboxHub(tip.Witness) {
		return nil, false
	}
	signed, err := seal.UnmarshalSignedEncKeySet(keysRaw)
	if err != nil {
		return nil, false
	}
	set, err := seal.VerifyEncKeySet(signed, owner, kel, uint64(now.UnixMilli()))
	if err != nil || !usableMbox(set.Mbox) {
		return nil, false
	}
	return &resolvedEntry{home: tip.Witness, mbox: set.Mbox, kel: kel, keysSeq: set.Seq}, true
}

// isRosterMailboxHub reports whether aid is a hub with the role mailbox in
// the usable roster this hub holds.
func (s *Server) isRosterMailboxHub(aid string) bool {
	r, ok := s.usableRoster()
	return ok && r.IsMailboxHub(aid)
}
