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
//
// Nobody learns without a key of the identity whether this hub keeps a
// standby for it (3.3.5): until a signature verifies under the row's key
// history, every request is answered as for an AID this hub does not know,
// at one cost (standbySigned, review H-1). The rows of one witness hub are
// bounded (standbyWitnessCap, review M-1); when the witness leaves the
// roster they are stale and live at most 7 more days (rev 5).

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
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
	// StandbyWitnessGoneDays is how many UTC days after today a row lives
	// at most once the roster no longer lists its witness (rev 5): it is
	// stale meanwhile, so that a node offline at that moment can still
	// drain its mail.
	StandbyWitnessGoneDays = 7
	// StandbyPerWitnessPerSecond bounds the standby registrations of the
	// identities of one witness hub that create a row (or move one to the
	// witness); a repeated registration of an existing row does not count
	// (review M-1).
	StandbyPerWitnessPerSecond = 10
	// StandbyPerAIDPerMinute and StandbyAIDBurst bound the registrations of
	// one AID ahead of the witness bucket, so that one identity repeating
	// its own request cannot hold up the others of its witness. The node
	// re-posts once per UTC day (3.3.4). Proposed by review M-1; the
	// specification gives no value.
	StandbyPerAIDPerMinute = 1
	StandbyAIDBurst        = 5
	// StandbyWitnessRowsFloor is the least share of MaxStandbyRows one
	// witness hub's identities may hold: each witness may hold
	// max(StandbyWitnessRowsFloor, MaxStandbyRows / other mailbox hubs of
	// the roster) rows (standbyWitnessCap). StandbyKELBytesPerRow is the
	// key-history budget per row: a witness's rows may hold at most its row
	// cap times this many bytes of key histories, and the hub at most
	// MaxStandbyRows times it (1.5 GiB). Proposed by review M-1; the
	// specification gives no value.
	StandbyWitnessRowsFloor = 10_000
	StandbyKELBytesPerRow   = 8 << 10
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

// errStandbyFull is putStandby's refusal of a new row past a bound
// (standby_full, check 5).
var errStandbyFull = errors.New("standby-full")

// standbyTally counts the standby rows and the bytes of their key histories
// per witness hub. It is read and changed under Store.mu only, built from
// the table at its first use and then kept by every change of a row.
type standbyTally struct {
	built      bool
	rows       map[string]int
	bytes      map[string]int64
	totalRows  int
	totalBytes int64
}

// ensure builds the tally from the table, inside tx, when it is not built.
func (t *standbyTally) ensure(tx *sql.Tx) error {
	if t.built {
		return nil
	}
	rows, err := tx.Query(`SELECT witness, COUNT(*), COALESCE(SUM(length(kel)), 0) FROM mailbox_standby GROUP BY witness`)
	if err != nil {
		return err
	}
	defer rows.Close()
	t.rows, t.bytes, t.totalRows, t.totalBytes = map[string]int{}, map[string]int64{}, 0, 0
	for rows.Next() {
		var w string
		var n int
		var b int64
		if err := rows.Scan(&w, &n, &b); err != nil {
			return err
		}
		t.rows[w], t.bytes[w] = n, b
		t.totalRows += n
		t.totalBytes += b
	}
	if err := rows.Err(); err != nil {
		return err
	}
	t.built = true
	return nil
}

// add applies a committed change: rows rows and bytes bytes more for
// witness (negative for fewer). Nothing is kept before the tally is built.
func (t *standbyTally) add(witness string, rows int, bytes int64) {
	if !t.built {
		return
	}
	t.rows[witness] += rows
	t.bytes[witness] += bytes
	if t.rows[witness] <= 0 {
		delete(t.rows, witness)
		delete(t.bytes, witness)
	}
	t.totalRows += rows
	t.totalBytes += bytes
}

// standbyChange is a write of one row as the tally sees it: the row's
// witness and key-history size after it, and before it (had false: a new
// row).
type standbyChange struct {
	witness  string
	kelBytes int64
	had      bool
	oldWit   string
	oldBytes int64
}

// admits reports whether c stays within the bounds of check 5. A new row
// needs room under MaxStandbyRows; a row new to its witness (new, or moved
// from another witness) needs room under witnessCap rows; and every write
// that grows the key-history bytes of the hub or of the witness needs room
// under their budgets, MaxStandbyRows and witnessCap times
// StandbyKELBytesPerRow (review M-1, R-1). A write that grows nothing is
// always admitted.
func (t *standbyTally) admits(c standbyChange, witnessCap int) bool {
	hubBudget := int64(MaxStandbyRows) * StandbyKELBytesPerRow
	witBudget := int64(witnessCap) * StandbyKELBytesPerRow
	moved := !c.had || c.oldWit != c.witness
	if !c.had && t.totalRows >= MaxStandbyRows {
		return false
	}
	if moved && t.rows[c.witness] >= witnessCap {
		return false
	}
	if delta := c.kelBytes - c.oldBytes; delta > 0 && t.totalBytes+delta > hubBudget {
		return false
	}
	witGrowth := c.kelBytes
	if !moved {
		witGrowth = c.kelBytes - c.oldBytes
	}
	return witGrowth <= 0 || t.bytes[c.witness]+witGrowth <= witBudget
}

// standbyWitnessCap is how many standby rows the identities of one witness
// hub may hold at this hub under roster: MaxStandbyRows shared among the
// roster's mailbox hubs other than this one, at least
// StandbyWitnessRowsFloor (review M-1).
func standbyWitnessCap(roster *fedroster.Roster, self string) int {
	n := 0
	if roster != nil {
		for _, h := range roster.Hubs {
			if h.AID != self && roster.IsMailboxHub(h.AID) {
				n++
			}
		}
	}
	return max(StandbyWitnessRowsFloor, MaxStandbyRows/max(n, 1))
}

// standbyWitnessCapOf is standbyWitnessCap; a test lowers it.
var standbyWitnessCapOf = standbyWitnessCap

// deleteStandbyRowTx deletes aid's standby row inside tx and returns its
// witness and key-history size for the tally; existed is false when there
// was no row.
func deleteStandbyRowTx(tx *sql.Tx, aid string) (witness string, kelBytes int64, existed bool, err error) {
	err = tx.QueryRow(`DELETE FROM mailbox_standby WHERE aid=? RETURNING witness, length(kel)`, aid).Scan(&witness, &kelBytes)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	return witness, kelBytes, err == nil, err
}

// dropStandbyRow deletes aid's standby row alone (its registration owned
// the mailbox, the key set and the revocations): the OnDeregistered
// callback of initH2.
func (s *Store) dropStandbyRow(aid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	witness, n, existed, err := deleteStandbyRowTx(tx, aid)
	if err != nil || !existed {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.standbyTally.add(witness, -1, -n)
	s.standbyIdx.remove(aid)
	s.standbyTips.remove(aid)
	return nil
}

// putStandby is check 6 and step 7 of /v4/mailbox/standby under the
// store's lock: the key set follows the stored one (keys_rollback) and
// verifies under kel, then the row and the set in one transaction. It
// writes only what changed and reports whether the row's key history did
// (or the row is new), which ends a standby subscription made against the
// old one.
func (s *Store) putStandby(row *StandbyRow, kel []identity.SignedEvent, rawKeys []byte, prevSeq uint64, now time.Time, witnessCap int) (kelChanged bool, err error) {
	signed, decodeErr := seal.UnmarshalSignedEncKeySet(rawKeys)
	var canon []byte
	if decodeErr == nil {
		canon, decodeErr = signed.Marshal()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	old, had, err := standbyRow(tx, row.AID)
	if err != nil {
		return false, err
	}
	// Check 5: a new row, a row moving to another witness, and a longer
	// key history, within the bounds of the hub and of the witness
	// (review M-1, R-1).
	change := standbyChange{witness: row.Witness, kelBytes: int64(len(row.KEL)), had: had}
	if had {
		change.oldWit, change.oldBytes = old.Witness, int64(len(old.KEL))
	}
	if !had || old.Witness != row.Witness || change.kelBytes > change.oldBytes {
		if err := s.standbyTally.ensure(tx); err != nil {
			return false, err
		}
		if !s.standbyTally.admits(change, witnessCap) {
			return false, errStandbyFull
		}
	}
	if decodeErr != nil {
		return false, keysInvalid("it does not decode as a signed key set ("+decodeErr.Error()+")", "publish the set as anet encodes it")
	}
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
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if changed {
		if had {
			s.standbyTally.add(old.Witness, -1, -int64(len(old.KEL)))
		}
		s.standbyTally.add(row.Witness, 1, int64(len(row.KEL)))
	}
	if !had {
		s.standbyIdx.insert(row.AID)
	}
	if kelChanged {
		s.standbyTips.set(row.AID, kel)
	}
	return kelChanged, nil
}

// DeleteStandby deletes the standby row of aid with its mailbox, its key
// set and its revocations, and returns how many queued rows went with it.
// An AID registered here keeps all of these: its registration owns them.
func (s *Store) DeleteStandby(aid string) (pending int, existed bool, err error) {
	n, deleted, err := s.deleteStandbys([]string{aid})
	if err != nil || len(deleted) == 0 {
		return 0, false, err
	}
	return n, true, nil
}

// deleteStandbys deletes, in one transaction, the standby rows of aids with
// their mailboxes, key sets and revocations; of an AID registered here only
// the row goes. It returns how many queued rows went and the AIDs whose
// row was deleted. The forwarded rows are reported (publishGoneRows) and
// the hash index updated after the commit.
func (s *Store) deleteStandbys(aids []string) (pending int, deleted []string, err error) {
	s.mu.Lock()
	tx, err := s.db.Begin()
	if err != nil {
		s.mu.Unlock()
		return 0, nil, err
	}
	defer tx.Rollback()
	var gone goneRows
	type tallied struct {
		witness string
		bytes   int64
	}
	var counts []tallied
	for _, aid := range aids {
		witness, n, existed, err := deleteStandbyRowTx(tx, aid)
		if err != nil {
			s.mu.Unlock()
			return 0, nil, err
		}
		if !existed {
			continue
		}
		counts = append(counts, tallied{witness, n})
		registered, err := agentRegisteredTx(tx, aid)
		if err != nil {
			s.mu.Unlock()
			return 0, nil, err
		}
		if !registered {
			g, err := deleteGone(tx, `DELETE FROM relay_message WHERE to_aid=? RETURNING rid, src_hub`, aid)
			if err != nil {
				s.mu.Unlock()
				return 0, nil, err
			}
			gone.rids = append(gone.rids, g.rids...)
			for hub, rids := range g.fed {
				if gone.fed == nil {
					gone.fed = map[string][][]byte{}
				}
				gone.fed[hub] = append(gone.fed[hub], rids...)
			}
			for _, q := range []string{`DELETE FROM agent_keys WHERE aid=?`, `DELETE FROM cap_revocation WHERE owner=?`} {
				if _, err := tx.Exec(q, aid); err != nil {
					s.mu.Unlock()
					return 0, nil, err
				}
			}
		}
		deleted = append(deleted, aid)
	}
	if err := tx.Commit(); err != nil {
		s.mu.Unlock()
		return 0, nil, err
	}
	for _, c := range counts {
		s.standbyTally.add(c.witness, -1, -c.bytes)
	}
	s.mu.Unlock()
	for _, aid := range deleted {
		s.standbyIdx.remove(aid)
		s.standbyTips.remove(aid)
	}
	if len(deleted) > 0 {
		s.revoked.forget()
	}
	s.publishGoneRows(gone)
	return len(gone.rids), deleted, nil
}

// agentRegisteredTx reports whether aid has a registration, inside tx.
func agentRegisteredTx(tx *sql.Tx, aid string) (bool, error) {
	var one int
	err := tx.QueryRow(`SELECT 1 FROM agent WHERE aid=?`, aid).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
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
	if last.Event.Type != identity.Deactivation {
		// The longer history is charged to the witness's share like a
		// registration's (review R-1); past it the push is not taken.
		roster, _ := s.usableRoster()
		if err := st.standbyTally.ensure(tx); err != nil {
			st.mu.Unlock()
			return res, err
		}
		c := standbyChange{witness: row.Witness, kelBytes: int64(len(raw)), had: true, oldWit: row.Witness, oldBytes: int64(len(row.KEL))}
		if !st.standbyTally.admits(c, standbyWitnessCapOf(roster, s.hubAID)) {
			st.mu.Unlock()
			return res, errStandbyFull
		}
	}
	if last.Event.Type == identity.Deactivation {
		tx.Rollback()
		st.mu.Unlock()
		// Nobody can sign for the AID any more: the row goes with its
		// mailbox, as a standby:leave would take it.
		if _, deleted, err := st.deleteStandbys([]string{aid}); err != nil || len(deleted) == 0 {
			if err == nil {
				err = errNoKEL
			}
			return res, err
		}
		res.Deregistered = true
		s.standbyChanged(aid)
		return res, nil
	}
	// The witness stays: only a standby registration, with a notice of the
	// new witness and its roster check, moves the row (review L-6).
	if _, err := tx.Exec(`UPDATE mailbox_standby SET kel=? WHERE aid=?`, raw, aid); err != nil {
		st.mu.Unlock()
		return res, err
	}
	if err := kelChangedTx(tx, aid, raw); err != nil {
		st.mu.Unlock()
		return res, err
	}
	if err := tx.Commit(); err != nil {
		st.mu.Unlock()
		return res, err
	}
	st.standbyTally.add(row.Witness, 0, int64(len(raw))-int64(len(row.KEL)))
	st.standbyTips.set(aid, kel)
	st.mu.Unlock()
	s.standbyChanged(aid)
	return res, nil
}

// standbyPurgeBatch is how many standby rows the janitor deletes in one
// transaction (review L-9).
const standbyPurgeBatch = 256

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

// shortenOrphanedStandbys sets exp_day to at most today plus
// StandbyWitnessGoneDays for every row whose witness roster no longer lists
// (rev 5), and returns how many rows it changed. A witness that is still
// listed but lost the role mailbox only closes registration (check 4): its
// rows run out through staleness, so that a mistaken roster edit drops no
// mail. A re-post after the witness returns to the roster sets exp_day
// from its notice again (putStandby).
func (s *Store) shortenOrphanedStandbys(today int64, roster *fedroster.Roster) (int, error) {
	last := today + StandbyWitnessGoneDays
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT aid, witness FROM mailbox_standby WHERE exp_day > ?`, last)
	if err != nil {
		return 0, err
	}
	var orphans []string
	for rows.Next() {
		var aid, witness string
		if err := rows.Scan(&aid, &witness); err != nil {
			rows.Close()
			return 0, err
		}
		if roster.Hub(witness) == nil {
			orphans = append(orphans, aid)
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	for _, aid := range orphans {
		if _, err := tx.Exec(`UPDATE mailbox_standby SET exp_day=? WHERE aid=?`, last, aid); err != nil {
			return 0, err
		}
	}
	return len(orphans), tx.Commit()
}

// PurgeExpiredStandby is the janitor's run at now. While a usable roster is
// held, a row whose witness it no longer lists is given at most
// StandbyWitnessGoneDays more days (rev 5; it is stale meanwhile,
// standbyWitnessGone). Then every row whose last day ended before now is
// deleted with its mailbox, in batches, and the push channel is told. A
// row of an AID that is registered here meanwhile is dropped without its
// registration's data. It returns how many rows were deleted.
func (s *Server) PurgeExpiredStandby(now time.Time) (int, error) {
	today := utcDay(now)
	if roster, ok := s.usableRoster(); ok {
		if _, err := s.store.shortenOrphanedStandbys(today, roster); err != nil {
			return 0, err
		}
	}
	aids, err := s.store.expiredStandbys(today)
	if err != nil {
		return 0, err
	}
	n := 0
	for len(aids) > 0 {
		batch := aids[:min(len(aids), standbyPurgeBatch)]
		aids = aids[len(batch):]
		_, deleted, err := s.store.deleteStandbys(batch)
		if err != nil {
			return n, err
		}
		for _, aid := range deleted {
			s.standbyChanged(aid)
		}
		n += len(deleted)
	}
	return n, nil
}

// standbyWitnessGone reports whether the usable roster no longer lists
// witness: the rows it vouched for are then stale (rev 5). A role change
// alone does not make them stale. Without a usable roster nothing is
// judged.
func (s *Server) standbyWitnessGone(witness string) bool {
	roster, ok := s.usableRoster()
	return ok && roster.Hub(witness) == nil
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
	byAID     *rateLimiter
	byWitness *rateLimiter
}

func newStandbyLimits() standbyLimits {
	return standbyLimits{byAddr: newRateLimiter(StandbyPerMinute/60.0, StandbyBurst),
		by48:      newRateLimiter(StandbyPer48PerMin/60.0, standbyPer48Burst),
		byAID:     newRateLimiter(StandbyPerAIDPerMinute/60.0, StandbyAIDBurst),
		byWitness: newRateLimiter(StandbyPerWitnessPerSecond, standbyWitnessBurst)}
}

// setClock makes every bucket read now (a test's frozen clock).
func (l standbyLimits) setClock(now func() time.Time) {
	for _, r := range []*rateLimiter{l.byAddr, l.by48, l.byAID, l.byWitness} {
		r.mu.Lock()
		r.now = now
		r.mu.Unlock()
	}
}

// hStandby serves POST /v4/mailbox/standby, checks 1 to 7 of 3.3.6 in
// order, each refusal costing no more than the checks before it.
func (s *Server) hStandby(w http.ResponseWriter, r *http.Request) {
	// 1. Wire 4; the client address's buckets; the body's size.
	if wire3.Declared(r) != wire3.Version4 {
		wire3.RefuseNotWire4(w, r)
		return
	}
	if !s.standbyAddrAllow(w, r) {
		return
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
	if !roster.IsMailboxHub(s.hubAID) {
		// This hub keeps standby mailboxes only while the roster names it
		// a mailbox hub; its record says standby closed (review L-6).
		wire3.Refuse(w, wire3.ReasonStandbyFull)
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
	// 5. Per AID a few registrations a minute; per witness hub 10 a second
	// that create a row or move one to it (a repeat does not count, review
	// M-1); per hub 200,000 rows and per witness its share (putStandby).
	if ok, wait := s.h2.standbyLimits.byAID.allow(a.AID); !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
		return
	}
	if !had || old.Witness != witness {
		if ok, wait := s.h2.standbyLimits.byWitness.allow(witness); !ok {
			wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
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
	kelChanged, err := s.store.putStandby(&row, kel, keys, *req.PrevSeq, now, standbyWitnessCapOf(roster, s.hubAID))
	switch {
	case errors.Is(err, errStandbyFull):
		wire3.Refuse(w, wire3.ReasonStandbyFull)
		return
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
// node drained first, and pending tells it what was dropped. The route
// shares the client-address buckets of the registration. Until a key of
// the identity has signed, a request is refused alike whether or not a row
// exists (refuseNotRegistered; 3.3.5): a repeated leave is answered so too.
func (s *Server) hStandbyLeave(w http.ResponseWriter, r *http.Request) {
	if !s.standbyAddrAllow(w, r) {
		return
	}
	a, err := parseV2Headers(r)
	if err != nil {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonUnauthorized, Error: sentence(err)})
		return
	}
	body, f := readRawBody(w, r, signedBodyLimit)
	if f != nil {
		writeAuthFailure(w, f)
		return
	}
	pre := relayauth.PreimageV2(relayauth.ActionStandbyLeave, a.AID, s.hubAID, a.TS, r.Method, r.URL.RequestURI(), body)
	_, kel, ok, err := s.standbySigned(a.AID, a.Seq, pre, a.Sig)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if !ok {
		refuseNotRegistered(w, a.AID)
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

// standbyAddrAllow takes a token from the client address's buckets of the
// standby routes (30 a minute, burst 60, per IPv4 address or IPv6 /64; 120
// a minute per IPv6 /48) and answers 429 when one is empty.
func (s *Server) standbyAddrAllow(w http.ResponseWriter, r *http.Request) bool {
	addr, net48, _ := clientNets(r)
	if ok, wait := s.h2.standbyLimits.byAddr.allow(addr); !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
		return false
	}
	if net48 != "" {
		if ok, wait := s.h2.standbyLimits.by48.allow(net48); !ok {
			wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonRateLimited, RetryAfter: wait})
			return false
		}
	}
	return true
}

// refuseNotRegistered is the one answer every request signed as an AID
// that is not registered here gets until its signature has verified under
// a standby row's key history: the same status and body whether or not a
// standby row exists, so that nobody learns without the identity's key
// which hubs keep a standby mailbox for it (3.3.5; review H-1).
func refuseNotRegistered(w http.ResponseWriter, aid string) {
	wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonUnauthorized,
		Error: "The signer " + aid + " is not registered here; register first."})
}

// standbySigned checks that sig over pre is a signature by the current
// key of aid's standby row, at key-state seq the row's tip, and then reads
// the row. The check reads no row and decodes no key history: it looks the
// key up in memory (standbyTips) and makes exactly one Ed25519
// verification, under equalVerifyKey, which nothing verifies under, when
// there is no row, the seq is another or the identity is deactivated. Both
// cases thus cost the same (review H-1, R-2); only a caller that holds the
// identity's current key gets past it.
func (s *Server) standbySigned(aid string, seq uint64, pre, sig []byte) (row *StandbyRow, kel []identity.SignedEvent, ok bool, err error) {
	tip, found, err := s.store.standbyTipOf(aid)
	if err != nil {
		return nil, nil, false, err
	}
	usable := found && tip.seq == seq && len(tip.key) == ed25519.PublicKeySize
	key := equalVerifyKey
	if usable {
		key = tip.key
	}
	if verified := verifyEd25519(key, pre, sig); !verified || !usable {
		return nil, nil, false, nil
	}
	row, found, err = s.store.Standby(aid)
	if err != nil || !found {
		return nil, nil, false, err
	}
	if kel, err = identity.UnmarshalKEL(row.KEL); err != nil {
		return nil, nil, false, nil
	}
	return row, kel, true, nil
}

// standbySubKEL is the signature check of a sub for an AID not registered
// here, and then the key history of its standby row: standbySigned (through
// the push channel's seam, standbyCheck) when the store's rows are in use,
// as initH2 installs; otherwise, for standby mailboxes installed with
// SetStandbyMailboxes alone, against what that lookup answers, with one
// Ed25519 verification in either case .
func (s *Server) standbySubKEL(aid string, seq uint64, pre, sig []byte) ([]byte, bool, error) {
	if s.chans.standbyCheck != nil {
		return s.chans.standbyCheck(aid, seq, pre, sig)
	}
	var raw []byte
	var kel []identity.SignedEvent
	if s.chans.standby != nil {
		k, found, err := s.chans.standby(aid)
		if err != nil {
			return nil, false, err
		}
		if found {
			if decoded, err := identity.UnmarshalKEL(k); err == nil {
				raw, kel = k, decoded
			}
		}
	}
	t := tipOf(kel)
	usable := len(kel) > 0 && t.seq == seq && len(t.key) == ed25519.PublicKeySize
	key := equalVerifyKey
	if usable {
		key = t.key
	}
	if verified := verifyEd25519(key, pre, sig); !verified || !usable {
		return nil, false, nil
	}
	return raw, true, nil
}

// standbyTip is what the signature check of a standby AID needs before its
// row is read: the key-state seq of the tip of the row's key history and
// its signing key (nil after a deactivation).
type standbyTip struct {
	seq uint64
	key ed25519.PublicKey
}

// tipOf is the standbyTip of kel.
func tipOf(kel []identity.SignedEvent) standbyTip {
	t := standbyTip{seq: uint64(len(kel)) - 1}
	if len(kel) == 0 || kel[len(kel)-1].Event.Type == identity.Deactivation {
		return t
	}
	for _, se := range kel {
		if ty := se.Event.Type; (ty == identity.Inception || ty == identity.Rotation) && len(se.Event.Keys) > 0 {
			t.key = se.Event.Keys[0]
		}
	}
	return t
}

// standbyTips is the standbyTip of every standby row, in memory, built from
// mailbox_standby at its first use and then kept by every write of a row's
// key history and every deletion (set, remove). A row of an AID registered
// here meanwhile stays in it; standbySigned reads the row after the
// signature, which finds none for such an AID.
type standbyTips struct {
	mu    sync.Mutex
	built bool
	m     map[string]standbyTip
}

func (x *standbyTips) set(aid string, kel []identity.SignedEvent) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.built {
		x.m[aid] = tipOf(kel)
	}
}

func (x *standbyTips) remove(aid string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.built {
		delete(x.m, aid)
	}
}

// standbyTipOf is the standbyTip of aid's standby row, if there is one.
func (s *Store) standbyTipOf(aid string) (standbyTip, bool, error) {
	x := &s.standbyTips
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.built {
		rows, err := s.db.Query(`SELECT aid, kel FROM mailbox_standby`)
		if err != nil {
			return standbyTip{}, false, err
		}
		m := map[string]standbyTip{}
		for rows.Next() {
			var a string
			var raw []byte
			if err := rows.Scan(&a, &raw); err != nil {
				rows.Close()
				return standbyTip{}, false, err
			}
			if kel, err := identity.UnmarshalKEL(raw); err == nil {
				m[a] = tipOf(kel)
			}
		}
		if err := rows.Close(); err != nil {
			return standbyTip{}, false, err
		}
		x.m, x.built = m, true
	}
	t, ok := x.m[aid]
	return t, ok, nil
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

// authStandby is authRegistered for a signer that is not registered here.
// The body is read and the signature checked under the standby row's key
// history (standbySigned) before anything depends on the row: a stranger
// gets refuseNotRegistered whether or not a row exists. Once a key of the
// identity signed, the checks of verifyV2 answer with their own reasons,
// then the action must be one a standby AID takes, and keys and peer_token
// are refused standby_notice_stale for a stale row: its notice is more than
// 7 days old, or its witness left the roster (3.3.6, rev 5).
func (s *Server) authStandby(w http.ResponseWriter, r *http.Request, a v2Auth, action string, limit int64) (authed, bool) {
	body, f := readRawBody(w, r, limit)
	if f != nil {
		writeAuthFailure(w, f)
		return authed{}, false
	}
	pre := relayauth.PreimageV2(action, a.AID, s.hubAID, a.TS, r.Method, r.URL.RequestURI(), body)
	row, kel, ok, err := s.standbySigned(a.AID, a.Seq, pre, a.Sig)
	if err != nil {
		wire3.Internal(w, err)
		return authed{}, false
	}
	if !ok {
		refuseNotRegistered(w, a.AID)
		return authed{}, false
	}
	if f := s.verifyV2(r, action, body, a, kel); f != nil {
		writeAuthFailure(w, f)
		return authed{}, false
	}
	drain, allowed := standbyActions[action]
	if !allowed {
		refuseNotRegistered(w, a.AID)
		return authed{}, false
	}
	if !drain && (row.Stale(s.store.now()) || s.standbyWitnessGone(row.Witness)) {
		wire3.Refuse(w, wire3.ReasonStandbyNoticeStale)
		return authed{}, false
	}
	return authed{AID: a.AID, Body: body, KEL: row.KEL, Standby: true}, true
}

// verifyStandbySub is verifySub (push.go) for an AID that is not registered
// here: the signature is checked under the standby row's key history
// before anything else depends on the row, so a sub without a key of the
// identity is refused unknown_aid whether or not a row exists (3.3.5).
// After that the checks of verifySub follow in its order; a stale row is
// accepted, so that queued mail drains (3.3.6, N-13).
func (s *Server) verifyStandbySub(f *subFrame, nonce []byte, aid, authority string) (verifiedSub, *subRefusal) {
	sig, err := relayauth.DecodeSig(*f.Sig)
	if err != nil {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonUnknownAID}
	}
	a := v2Auth{AID: aid, TS: *f.TS, Seq: *f.Seq, Sig: sig}
	pre, err := relayauth.PushPreimage(aid, s.hubAID, a.TS, nonce, authority)
	if err != nil {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonInternal}
	}
	kelBytes, ok, err := s.standbySubKEL(aid, a.Seq, pre, sig)
	if err != nil {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonInternal}
	}
	if !ok {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonUnknownAID}
	}
	kel, err := identity.UnmarshalKEL(kelBytes)
	if err != nil {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonInternal}
	}
	now := time.Now().UnixMilli()
	if !rc1InWindow(a.TS, now) {
		return verifiedSub{}, &subRefusal{reason: wire3.ReasonUnauthorized}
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
	return verifiedSub{kel: kelBytes, standby: true}, nil
}

// usableRoster is the held roster while it is usable.
func (s *Server) usableRoster() (*fedroster.Roster, bool) {
	if s.h2.hubDir == nil {
		return nil, false
	}
	return s.h2.hubDir.UsableRoster()
}
