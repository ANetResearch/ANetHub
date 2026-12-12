package aghub

// Standby mailboxes (connectivity v2, 3.3.6; SR-2, SR-10, rev 3 N-4, N-13,
// rev 5): a roster hub with the role mailbox keeps a mailbox for an
// identity whose home (KEL witness) is another roster hub, so that mail
// reaches it while its home is down.
//
//   - POST /v4/mailbox/standby (relayauth standby, signer = aid) registers
//     or refreshes the row, checks 1 to 7 and 4a of 3.3.6 in order;
//   - POST /v4/mailbox/standby:leave (relayauth standby_leave) deletes it
//     with its queued rows.
//
// The row (mailbox_standby, schema4.go) stores coarse times only: the hour
// of the witness notice, the UTC day of creation and the UTC day it ends,
// 30 days after the notice's day. Nothing else writes it: neither sub, poll
// nor a key-set publication extends it. A standby AID passes authRegistered
// for poll, ack, keys, revoke and peer_token, and the push channel's sub;
// when its notice is more than 7 days old it is stale, and keys and
// peer_token are refused 403 standby_notice_stale while the draining
// actions stay open. It is never offered a session, never listed (it is not
// in the agent table), and its mailbox holds at most 500 rows and 128 MiB.
// Every change of the row tells the push channel (Server.StandbyChanged): a
// replaced key history ends a standby subscription with sub_err
// unauthorized, a deleted row with unknown_aid (3.1.3, rev 5).

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/relayauth"
	"github.com/ANetResearch/ANetCore/seal"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The standby constants of 3.3.6. None is a flag.
const (
	// MaxStandbyRows is the most standby rows one hub holds (standby_full).
	MaxStandbyRows = 200_000
	// StandbyMailboxMessages and StandbyMailboxBytes are the quota of one
	// standby mailbox (a failover buffer; mailbox_full above it).
	StandbyMailboxMessages = 500
	StandbyMailboxBytes    = 128 << 20
	// StandbyStaleAfter is the age of the last witness notice past which a
	// standby is stale: keys and peer_token are refused.
	StandbyStaleAfter = 7 * 24 * time.Hour
	// StandbyDays is how many UTC days after the day of its last notice a
	// standby row and its mailbox live.
	StandbyDays = 30
	// StandbyPerWitnessPerSecond bounds the standby registrations of the
	// identities of one witness hub.
	StandbyPerWitnessPerSecond = 10
	// StandbyBodyLimit bounds a registration's body.
	StandbyBodyLimit = 1 << 20
)

// The per-address buckets of POST /v4/mailbox/standby (N-13): 30 a minute
// with a burst of 60 per IPv4 address or IPv6 /64, and 120 a minute per
// IPv6 /48.
const (
	StandbyPerMinute     = 30
	StandbyBurst         = 60
	StandbyPer48PerMin   = 120
	standbyPer48Burst    = 240
	standbyWitnessBurst  = 10
	standbyRouteRegister = "/v4/mailbox/standby"
	standbyRouteLeave    = "/v4/mailbox/standby:leave"
)

// StandbyRow is one row of mailbox_standby.
type StandbyRow struct {
	AID        string
	Witness    string
	KEL        []byte
	NoticeHour int64 // unix hours of the notice's observed_at
	CreatedDay int64 // UTC days since 1970-01-01
	ExpDay     int64 // the last UTC day of the row
}

// Stale reports whether the row's last notice is more than
// StandbyStaleAfter old at now.
func (r *StandbyRow) Stale(now time.Time) bool {
	return now.Unix()/3600-r.NoticeHour > int64(StandbyStaleAfter/time.Hour)
}

// ExpMillis is the end of the row's last day, in unix ms.
func (r *StandbyRow) ExpMillis() int64 { return (r.ExpDay + 1) * 86_400_000 }

// Standby is the standby row of aid; ok is false when there is none. An AID
// registered here has no standby row that counts: its registration wins.
func (s *Store) Standby(aid string) (*StandbyRow, bool, error) {
	return standbyRow(s.db, aid)
}

func standbyRow(q rowQuerier, aid string) (*StandbyRow, bool, error) {
	r := &StandbyRow{AID: aid}
	err := q.QueryRow(`SELECT witness, kel, notice_hour, created_day, exp_day FROM mailbox_standby
	    WHERE aid = ? AND NOT EXISTS (SELECT 1 FROM agent WHERE agent.aid = mailbox_standby.aid)`, aid).
		Scan(&r.Witness, &r.KEL, &r.NoticeHour, &r.CreatedDay, &r.ExpDay)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return r, true, nil
}

// StandbyKEL is the stored key history of aid's standby row and whether the
// row exists: the push channel's lookup (SetStandbyMailboxes).
func (s *Store) StandbyKEL(aid string) ([]byte, bool, error) {
	r, ok, err := s.Standby(aid)
	if err != nil || !ok {
		return nil, false, err
	}
	return r.KEL, true, nil
}

// standbyMboxOf is the mailbox key of the key set a standby AID published
// here; registered reports that aid has a standby row (it then holds a
// mailbox here), found that it has a usable key set.
func (s *Store) standbyMboxOf(aid string) (mbox seal.Mbox, found, registered bool, err error) {
	if _, ok, err := s.Standby(aid); err != nil || !ok {
		return seal.Mbox{}, false, false, err
	}
	var keyset []byte
	err = s.db.QueryRow(`SELECT keyset FROM agent_keys WHERE aid=?`, aid).Scan(&keyset)
	if errors.Is(err, sql.ErrNoRows) {
		return seal.Mbox{}, false, true, nil
	}
	if err != nil {
		return seal.Mbox{}, false, true, err
	}
	return mboxOfStored(keyset)
}

// mailboxMboxOf is ownerMboxOf for a recipient that holds a mailbox here
// by a registration or by a standby row: a forward to a standby AID is
// checked against its stored mailbox key exactly as for a registered agent
// (SSR-H14, 3.3.6).
func (s *Store) mailboxMboxOf(aid string) (mbox seal.Mbox, found, registered bool, err error) {
	mbox, found, registered, err = s.ownerMboxOf(aid)
	if err != nil || registered {
		return mbox, found, registered, err
	}
	return s.standbyMboxOf(aid)
}

// StandbyCount is how many standby rows the hub holds.
func (s *Store) StandbyCount() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM mailbox_standby`).Scan(&n)
	return n, err
}

// mailboxHere reports whether aid holds a mailbox here: a registration or a
// standby row.
func (s *Store) mailboxHere(aid string) (bool, error) {
	if ok, err := s.agentRegistered(aid); ok || err != nil {
		return ok, err
	}
	_, ok, err := s.Standby(aid)
	return ok, err
}

// standbyQuota is the mailbox bound of to inside tx: the hub's quota, and
// for a standby AID at most StandbyMailboxMessages and StandbyMailboxBytes.
func (s *Store) standbyQuota(tx rowQuerier, to string) (messages int, bytes int64, err error) {
	messages, bytes = s.quota.messages, s.quota.bytes
	if _, ok, err := standbyRow(tx, to); err != nil || !ok {
		return messages, bytes, err
	}
	return min(messages, StandbyMailboxMessages), min(bytes, StandbyMailboxBytes), nil
}

// putStandby is check 6 and step 7 of /v4/mailbox/standby under the
// store's lock: the key set follows the stored one (keys_rollback) and
// verifies under kel, then the row and the set in one transaction. It
// writes only what changed and reports whether the row's key history did
// (or the row is new), which ends a standby subscription made against the
// old one.
func (s *Store) putStandby(row *StandbyRow, kel []identity.SignedEvent, rawKeys []byte, prevSeq uint64, now time.Time) (kelChanged bool, err error) {
	signed, err := seal.UnmarshalSignedEncKeySet(rawKeys)
	if err != nil {
		return false, keysInvalid("it does not decode as a signed key set ("+err.Error()+")", "publish the set as anet encodes it")
	}
	canon, err := signed.Marshal()
	if err != nil {
		return false, keysInvalid("it does not encode again ("+err.Error()+")", "publish the set as anet encodes it")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	seen, storedRaw, err := storedKeys(tx, row.AID)
	if err != nil {
		return false, err
	}
	decision, err := followsStored(seen, signed, prevSeq)
	if err != nil {
		return false, err
	}
	set, err := seal.VerifyEncKeySet(signed, row.AID, kel, uint64(now.UnixMilli()))
	if err != nil {
		return false, keysInvalid("it does not verify against this agent's key history ("+err.Error()+")",
			"sign a new key set with the identity's current key and publish it")
	}
	var prev *seal.Mbox
	if seen != nil {
		if prev, err = mboxOf(seen.Set); err != nil {
			return false, fmt.Errorf("hub: stored key set for %s undecodable: %w", row.AID, err)
		}
	}
	if err := checkMboxEpoch(prev, set.Mbox); err != nil {
		return false, err
	}
	old, had, err := standbyRow(tx, row.AID)
	if err != nil {
		return false, err
	}
	if had && !bytes.Equal(old.KEL, row.KEL) {
		// The stored history is a prefix of the new one: check 3 compared
		// them outside the lock; again here, in the writing transaction.
		held, err := seal.ParseKEL(old.KEL)
		if err != nil || identity.ExtendsKEL(held, kel) != nil {
			return false, ErrKELNotExtended
		}
	}
	kelChanged = !had || !bytes.Equal(old.KEL, row.KEL)
	if had && !kelChanged && row.NoticeHour < old.NoticeHour {
		// An older notice about the same tip, replayed within its 6
		// hours, never moves the row back.
		row.NoticeHour, row.ExpDay = old.NoticeHour, old.ExpDay
	}
	changed := kelChanged || old.NoticeHour != row.NoticeHour || old.ExpDay != row.ExpDay || old.Witness != row.Witness
	if had {
		row.CreatedDay = old.CreatedDay
	}
	if !had {
		defer s.standbyIdx.invalidate()
	}
	if changed {
		if _, err := tx.Exec(`INSERT INTO mailbox_standby(aid, witness, kel, notice_hour, created_day, exp_day)
		    VALUES(?,?,?,?,?,?) ON CONFLICT(aid) DO UPDATE SET witness=excluded.witness, kel=excluded.kel,
		    notice_hour=excluded.notice_hour, exp_day=excluded.exp_day`,
			row.AID, row.Witness, row.KEL, row.NoticeHour, row.CreatedDay, row.ExpDay); err != nil {
			return false, err
		}
	}
	if !(decision == seal.Same && bytes.Equal(canon, storedRaw)) {
		if _, err := tx.Exec(`INSERT INTO agent_keys(aid, seq, keyset, stored_at) VALUES(?,?,?,?)
		    ON CONFLICT(aid) DO UPDATE SET seq=excluded.seq, keyset=excluded.keyset, stored_at=excluded.stored_at`,
			row.AID, set.Seq, canon, nowStamp()); err != nil {
			return false, err
		}
		if prev != nil && set.Mbox.Epoch > prev.Epoch {
			if _, err := tx.Exec(`DELETE FROM cap_revocation WHERE owner=?`, row.AID); err != nil {
				return false, err
			}
			defer s.revoked.forget()
		}
	}
	return kelChanged, tx.Commit()
}

// DeleteStandby deletes the standby row of aid with its mailbox, its key
// set and its revocations, and returns how many queued rows went with it.
// An AID registered here keeps all of these: its registration owns them.
func (s *Store) DeleteStandby(aid string) (pending int, existed bool, err error) {
	s.mu.Lock()
	tx, err := s.db.Begin()
	if err != nil {
		s.mu.Unlock()
		return 0, false, err
	}
	defer tx.Rollback()
	_, existed, err = standbyRow(tx, aid)
	if err != nil || !existed {
		s.mu.Unlock()
		return 0, false, err
	}
	var gone goneRows
	if gone, err = deleteGone(tx, `DELETE FROM relay_message WHERE to_aid=? RETURNING rid, src_hub`, aid); err != nil {
		s.mu.Unlock()
		return 0, false, err
	}
	for _, q := range []string{`DELETE FROM agent_keys WHERE aid=?`, `DELETE FROM cap_revocation WHERE owner=?`,
		`DELETE FROM mailbox_standby WHERE aid=?`} {
		if _, err := tx.Exec(q, aid); err != nil {
			s.mu.Unlock()
			return 0, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		s.mu.Unlock()
		return 0, false, err
	}
	s.mu.Unlock()
	s.standbyIdx.invalidate()
	s.revoked.forget()
	s.publishGoneRows(gone)
	return len(gone.rids), true, nil
}

// pushStandbyKEL is POST /agents/kel:push for a standby AID (SR-11): the
// pushed key history must extend the row's (409 kel_fork, kel_rollback) and
// its new events pass R-9 and R-10; it then replaces the row's history in
// one transaction, with the key set dropped unless it is signed under the
// new tip (KEL H-2). A history ending in a dip deletes the row with its
// mailbox: nobody can sign for the AID any more. The notice hour and the
// days stay: only a standby registration with a fresh notice moves them.
// The push channel is told, so that a subscription made under the old key
// ends (sub_err unauthorized, or unknown_aid for the deleted row).
func (s *Server) pushStandbyKEL(aid string, kel []identity.SignedEvent) (KELPushResult, error) {
	var res KELPushResult
	now := s.store.now()
	raw, err := identity.MarshalKEL(kel)
	if err != nil {
		return res, err
	}
	states, err := identity.Replay(kel)
	if err != nil {
		return res, err
	}
	tip := states[len(states)-1]
	st := s.store
	st.mu.Lock()
	tx, err := st.db.Begin()
	if err != nil {
		st.mu.Unlock()
		return res, err
	}
	defer tx.Rollback()
	row, ok, err := standbyRow(tx, aid)
	if err != nil || !ok {
		st.mu.Unlock()
		if err == nil {
			err = errNoKEL
		}
		return res, err
	}
	held, err := identity.UnmarshalKEL(row.KEL)
	if err != nil {
		st.mu.Unlock()
		return res, fmt.Errorf("hub: the standby key history of %s does not decode: %w", aid, err)
	}
	if err := identity.ExtendsKEL(held, kel); err != nil {
		st.mu.Unlock()
		return res, fmt.Errorf("%w: %w", ErrKELNotExtended, err)
	}
	last := kel[len(kel)-1]
	res.Seq, res.Head = last.Event.Seq, last.EventID
	if len(kel) == len(held) {
		st.mu.Unlock()
		res.Unchanged = true
		return res, nil
	}
	if err := identity.CheckNewEvents(held, kel, uint64(now.UnixMilli()), firstWitness(kel, s.hubAID)); err != nil {
		st.mu.Unlock()
		return res, err
	}
	var gone goneRows
	if last.Event.Type == identity.Deactivation {
		if gone, err = deleteGone(tx, `DELETE FROM relay_message WHERE to_aid=? RETURNING rid, src_hub`, aid); err != nil {
			st.mu.Unlock()
			return res, err
		}
		for _, q := range []string{`DELETE FROM agent_keys WHERE aid=?`, `DELETE FROM cap_revocation WHERE owner=?`,
			`DELETE FROM mailbox_standby WHERE aid=?`} {
			if _, err := tx.Exec(q, aid); err != nil {
				st.mu.Unlock()
				return res, err
			}
		}
		res.Deregistered = true
	} else {
		witness := row.Witness
		if tip.Witness != "" {
			witness = tip.Witness
		}
		if _, err := tx.Exec(`UPDATE mailbox_standby SET kel=?, witness=? WHERE aid=?`, raw, witness, aid); err != nil {
			st.mu.Unlock()
			return res, err
		}
		if err := kelChangedTx(tx, aid, raw); err != nil {
			st.mu.Unlock()
			return res, err
		}
	}
	if err := tx.Commit(); err != nil {
		st.mu.Unlock()
		return res, err
	}
	st.mu.Unlock()
	if res.Deregistered {
		st.standbyIdx.invalidate()
		st.revoked.forget()
		st.publishGoneRows(gone)
	}
	s.standbyChanged(aid)
	return res, nil
}

// expiredStandbys are the standby AIDs whose last day ended before today.
func (s *Store) expiredStandbys(today int64) ([]string, error) {
	rows, err := s.db.Query(`SELECT aid FROM mailbox_standby WHERE exp_day < ?`, today)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var aid string
		if err := rows.Scan(&aid); err != nil {
			return nil, err
		}
		out = append(out, aid)
	}
	return out, rows.Err()
}

// PurgeExpiredStandby deletes every standby row whose last day ended before
// now, each with its mailbox (DeleteStandby), and tells the push channel.
// A row of an AID that is registered here meanwhile is dropped without its
// registration's data.
func (s *Server) PurgeExpiredStandby(now time.Time) (int, error) {
	aids, err := s.store.expiredStandbys(utcDay(now))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, aid := range aids {
		_, existed, err := s.store.DeleteStandby(aid)
		if err != nil {
			return n, err
		}
		if !existed {
			// Registered here: only the row goes.
			if _, err := s.store.db.Exec(`DELETE FROM mailbox_standby WHERE aid=? AND exp_day < ?`, aid, utcDay(now)); err != nil {
				return n, err
			}
		}
		n++
		s.standbyChanged(aid)
	}
	return n, nil
}

// RunStandbyJanitor deletes the expired standby rows every interval until
// done is closed.
func (s *Server) RunStandbyJanitor(done <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := s.PurgeExpiredStandby(s.store.now()); err != nil {
			log.Printf("hub: deleting expired standby mailboxes: %v", err)
		}
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}

// standbyChanged tells the push channel that the standby row of aid was
// written with a new key history or deleted (Server.StandbyChanged, H1's
// seam): a subscription of aid verified against the old row ends with
// sub_err unauthorized, or unknown_aid when the row is gone (rev 5).
func (s *Server) standbyChanged(aid string) {
	if testHookStandbyChanged != nil {
		testHookStandbyChanged(aid)
	}
	s.StandbyChanged(aid)
}

// testHookStandbyChanged, when a test sets it, sees every call of
// standbyChanged.
var testHookStandbyChanged func(aid string)

// ---- the routes ----

// StandbyRequest is the body of POST /v4/mailbox/standby (strict JSON).
type StandbyRequest struct {
	AID     *string `json:"aid"`
	KEL     *string `json:"kel"`
	Keys    *string `json:"keys"`
	Notice  *string `json:"notice"`
	PrevSeq *uint64 `json:"prev_seq"`
}

// StandbyResponse is its answer.
type StandbyResponse struct {
	Status  string `json:"status"`
	Witness string `json:"witness"`
	Exp     int64  `json:"exp"`
}

// standbyLimits are the buckets of the registration route.
type standbyLimits struct {
	byAddr    *rateLimiter
	by48      *rateLimiter
	byWitness *rateLimiter
}

func newStandbyLimits() standbyLimits {
	return standbyLimits{byAddr: newRateLimiter(StandbyPerMinute/60.0, StandbyBurst),
		by48:      newRateLimiter(StandbyPer48PerMin/60.0, standbyPer48Burst),
		byWitness: newRateLimiter(StandbyPerWitnessPerSecond, standbyWitnessBurst)}
}

// hStandby serves POST /v4/mailbox/standby, checks 1 to 7 of 3.3.6 in
// order, each refusal costing no more than the checks before it.
func (s *Server) hStandby(w http.ResponseWriter, r *http.Request) {
	// 1. Wire 4; the client address's buckets; the body's size.
	if wire3.Declared(r) != wire3.Version4 {
		wire3.RefuseNotWire4(w, r)
		return
	}
	addr, net48, _ := clientNets(r)
	if ok, wait := s.h2.standbyLimits.byAddr.allow(addr); !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
		return
	}
	if net48 != "" {
		if ok, wait := s.h2.standbyLimits.by48.allow(net48); !ok {
			wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
			return
		}
	}
	a, err := parseV2Headers(r)
	if err != nil {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonUnauthorized, Error: sentence(err)})
		return
	}
	body, f := readRawBody(w, r, StandbyBodyLimit)
	if f != nil {
		writeAuthFailure(w, f)
		return
	}
	// 2. The strict body; X-ANet-AID is aid.
	var req StandbyRequest
	if err := wire3.DecodeStrict(body, &req); err != nil {
		wire3.RefuseDecode(w, err)
		return
	}
	if req.AID == nil || req.KEL == nil || req.Keys == nil || req.Notice == nil || req.PrevSeq == nil {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest,
			Error: "A standby registration carries aid, kel, keys, notice and prev_seq; add them and send again."})
		return
	}
	if *req.AID != a.AID {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonUnauthorized,
			Error: relayauth.HeaderAID + " does not name the agent in the body; an agent registers a standby mailbox only for itself."})
		return
	}
	kelBlob, err1 := wire3.DecodeB64URL("kel", *req.KEL)
	keys, err2 := wire3.DecodeB64URL("keys", *req.Keys)
	notice, err3 := wire3.DecodeB64URL("notice", *req.Notice)
	if err := errors.Join(err1, err2, err3); err != nil {
		wire3.RefuseDecode(w, err)
		return
	}
	// 3. The key history decodes, replays to aid and is active; the
	// signature verifies under its tip; it equals or extends the stored one.
	kel, err := seal.ParseKEL(kelBlob)
	if err != nil {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonKELInvalid, Error: "The key history does not decode: " + err.Error() + "."})
		return
	}
	states, err := identity.Replay(kel)
	if err != nil || states[len(states)-1].AID != a.AID {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonKELInvalid, Error: "The key history does not replay to the signer."})
		return
	}
	tip := states[len(states)-1]
	if tip.Status == identity.StatusDeactivated {
		wire3.Refuse(w, wire3.ReasonAIDDeactivated)
		return
	}
	if tip.Toad != identity.ToadAgent {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonKELInvalid, Error: "The key history is not an agent's."})
		return
	}
	if f := s.verifyV2(r, relayauth.ActionStandby, body, a, kel); f != nil {
		writeAuthFailure(w, f)
		return
	}
	now := s.store.now()
	old, had, err := s.store.Standby(a.AID)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if had {
		held, err := seal.ParseKEL(old.KEL)
		if err != nil || identity.ExtendsKEL(held, kel) != nil {
			wire3.Refuse(w, wire3.ReasonKELRollback)
			return
		}
		if err := s.checkNewEvents(held, kel, now); err != nil {
			refuseEventTime(w, err)
			return
		}
	} else if err := s.checkNewEvents(nil, kel, now); err != nil {
		refuseEventTime(w, err)
		return
	}
	// 4. The witness is a roster hub with the role mailbox, and not this
	// hub.
	witness := tip.Witness
	registered, err := s.store.agentRegistered(a.AID)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if witness == s.hubAID || registered {
		// The witness takes /register; an AID registered here holds its
		// mailbox here already.
		wire3.Refuse(w, wire3.ReasonStandbyIsWitness)
		return
	}
	roster, ok := s.usableRoster()
	if !ok || witness == "" || !roster.IsMailboxHub(witness) {
		wire3.Refuse(w, wire3.ReasonStandbyWitnessNotMember)
		return
	}
	// 4a. A witness notice about the tip, under the KEL this hub pins for
	// the witness, at most 6 hours old (SR-2).
	_, env, derr := identity.DecodeNotice(notice)
	if derr != nil {
		wire3.Refuse(w, wire3.ReasonStandbyNoticeInvalid)
		return
	}
	hubKELs := func(hubAID string) ([]identity.SignedEvent, bool) {
		if hubAID != witness {
			return nil, false
		}
		k, err := s.store.peerKELFor(s.peerKEL, hubAID, env.KeyStateSeq)
		return k, err == nil
	}
	if err := identity.VerifyNotice(notice, kel, hubKELs, uint64(now.UnixMilli())); err != nil {
		wire3.Refuse(w, wire3.ReasonStandbyNoticeInvalid)
		return
	}
	body2, _, _ := identity.DecodeNotice(notice)
	// 5. Per witness hub 10 registrations a second; per hub 200,000 rows.
	if ok, wait := s.h2.standbyLimits.byWitness.allow(witness); !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
		return
	}
	if !had {
		n, err := s.store.StandbyCount()
		if err != nil {
			wire3.Internal(w, err)
			return
		}
		if n >= MaxStandbyRows {
			wire3.Refuse(w, wire3.ReasonStandbyFull)
			return
		}
	}
	// 6 and 7. The key set, then the row and the set in one transaction.
	noticeHour := int64(body2.ObservedAt / 3_600_000)
	canonKEL, err := identity.MarshalKEL(kel)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	row := StandbyRow{AID: a.AID, Witness: witness, KEL: canonKEL, NoticeHour: noticeHour, CreatedDay: utcDay(now),
		ExpDay: noticeHour/24 + StandbyDays}
	kelChanged, err := s.store.putStandby(&row, kel, keys, *req.PrevSeq, now)
	switch {
	case errors.Is(err, ErrKELNotExtended):
		wire3.Refuse(w, wire3.ReasonKELRollback)
		return
	case err != nil:
		refuseKeys(w, err)
		return
	}
	if kelChanged {
		s.standbyChanged(a.AID)
	}
	writeJSON(w, http.StatusOK, StandbyResponse{Status: "standby", Witness: witness, Exp: row.ExpMillis()})
}

// StandbyLeaveResponse is the answer of POST /v4/mailbox/standby:leave.
type StandbyLeaveResponse struct {
	Status  string `json:"status"`
	Pending int    `json:"pending"`
}

// hStandbyLeave serves POST /v4/mailbox/standby:leave (relayauth
// standby_leave, body {}): the row goes at once with its queued rows; the
// node drained first, and pending tells it what was dropped.
func (s *Server) hStandbyLeave(w http.ResponseWriter, r *http.Request) {
	a, err := parseV2Headers(r)
	if err != nil {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonUnauthorized, Error: sentence(err)})
		return
	}
	row, ok, err := s.store.Standby(a.AID)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if !ok {
		wire3.Refuse(w, wire3.ReasonUnknownAID)
		return
	}
	kel, err := seal.ParseKEL(row.KEL)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	body, f := readRawBody(w, r, signedBodyLimit)
	if f != nil {
		writeAuthFailure(w, f)
		return
	}
	if f := s.verifyV2(r, relayauth.ActionStandbyLeave, body, a, kel); f != nil {
		writeAuthFailure(w, f)
		return
	}
	var empty struct{}
	if err := wire3.DecodeStrict(body, &empty); err != nil {
		wire3.RefuseDecode(w, err)
		return
	}
	pending, _, err := s.store.DeleteStandby(a.AID)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	s.standbyChanged(a.AID)
	writeJSON(w, http.StatusOK, StandbyLeaveResponse{Status: "left", Pending: pending})
}

// standbyActions are the signed actions a standby AID may take here
// (3.3.6 Effects), and whether a stale standby may still take them.
var standbyActions = map[string]bool{
	relayauth.ActionPoll:      true,
	relayauth.ActionAck:       true,
	relayauth.ActionRevoke:    true,
	relayauth.ActionKeys:      false,
	relayauth.ActionPeerToken: false,
}

// standbyAuth is authRegistered's answer for a signer that is not
// registered here: its standby row's key history when the action is one a
// standby AID may take, refused standby_notice_stale for keys and
// peer_token once the row is stale. handled is false when the signer has
// no standby row or the action is not one of them: the caller refuses as
// before.
func (s *Server) standbyAuth(w http.ResponseWriter, aid, action string) (kel []byte, handled, ok bool) {
	drain, allowed := standbyActions[action]
	if !allowed {
		return nil, false, false
	}
	row, found, err := s.store.Standby(aid)
	if err != nil {
		wire3.Internal(w, err)
		return nil, true, false
	}
	if !found {
		return nil, false, false
	}
	if !drain && row.Stale(s.store.now()) {
		wire3.Refuse(w, wire3.ReasonStandbyNoticeStale)
		return nil, true, false
	}
	return row.KEL, true, true
}

// usableRoster is the held roster while it is usable.
func (s *Server) usableRoster() (*fedroster.Roster, bool) {
	if s.h2.hubDir == nil {
		return nil, false
	}
	return s.h2.hubDir.UsableRoster()
}
