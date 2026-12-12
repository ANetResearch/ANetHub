package aghub

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/ANetResearch/ANetCore/seal"
)

// Custody of a peer's dack (connectivity v2, 3.2, rev 5; SR-16 for via_hub
// rows; H1 review M-3).
//
// A peer hub that answers done over /fed/v3/relay-status cuts its own copy
// of the dack to DAckFetchedTTL at once (the federation wire is unchanged,
// and 0.3.x peers behave so). The hub answering a watch therefore takes
// custody of the dack before it pushes it: it commits (handle, via_hub,
// dack, exp = now + DAckTTL) to relay_dack_via, insert only, and only then
// writes the status frame; when the commit fails the ask counts as failed.
// The copy follows the rules of a local dack: a pushed status never
// shortens it, got cuts it to DAckFetchedTTL, and a /relay/status or a
// watch for a via_hub row reads the copy of that (handle, via_hub) before
// it asks the peer and answers done from it, /relay/status cutting it as
// RelayStatus cuts. A local query never reads relay_dack_via, and a via_hub
// query reads only the copies of the hub it names, so a peer cannot plant
// a dack for another hub's rows or for local rows. The table holds nothing
// else (no rid, no address, nothing of the connection: DLV-W-17), is purged
// with relay_dack and is in no backup (restoreCleared).
//
// Bound (H1 re-check R-1): the copies never enter relay_dack and never
// count against MaxDAckRows, so no peer can evict a local confirmation.
// Each peer hub has a quota of MaxDAckViaPerPeer rows; past it the copies
// of that peer that expire first are deleted, and only those, so a peer
// that answers done for every handle a flood of anonymous watches names can
// displace only its own copies. A copy is saved only for a handle the
// watch connection asked about (the peer's answer carries no handle), at
// the peer that connection names.

// MaxDAckViaPerPeer bounds the copies kept of one peer hub's dacks.
const MaxDAckViaPerPeer = 100_000

// dackViaState is what the store keeps in memory of relay_dack_via, under
// Store.mu: the row count of each peer once counted (nil after a purge),
// the evictions of each peer, the counts read from the table, and the quota
// a test lowers. Only this process writes the table, and every write that
// changes a peer's count (insert and eviction here, the purge) runs under
// Store.mu, so a known count is exact.
type dackViaState struct {
	rows     map[string]int64
	evicted  map[string]int64
	recounts int64
	max      int64 // 0: MaxDAckViaPerPeer
}

func (d *dackViaState) quota() int64 {
	if d.max > 0 {
		return d.max
	}
	return MaxDAckViaPerPeer
}

// DAckViaEvictions is how many copies of each peer hub's dacks were deleted
// to keep that peer within MaxDAckViaPerPeer, by peer hub AID (a hub, never
// an agent).
func (s *Store) DAckViaEvictions() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int64, len(s.dackVia.evicted))
	for k, v := range s.dackVia.evicted {
		out[k] = v
	}
	return out
}

const (
	dackViaTable = `CREATE TABLE IF NOT EXISTS relay_dack_via (
	   handle BLOB NOT NULL,
	   via_hub TEXT NOT NULL,
	   dack BLOB NOT NULL,
	   exp INTEGER NOT NULL,
	   PRIMARY KEY(handle, via_hub)
	 )`
	dackViaIndex = `CREATE INDEX IF NOT EXISTS idx_relay_dack_via_exp ON relay_dack_via(exp)`
	// dackViaPeerIndex serves the per-peer count and eviction.
	dackViaPeerIndex = `CREATE INDEX IF NOT EXISTS idx_relay_dack_via_peer ON relay_dack_via(via_hub, exp)`
)

// ensureDAckVia creates relay_dack_via in a database that predates it (a
// 0.3.x hub.db, user_version 3). The change is additive and leaves
// user_version alone: a 0.3.x hub opens the database as before, and the
// schema-4 migration (package H2) carries the same statements.
func (s *Store) ensureDAckVia() error {
	for _, q := range []string{dackViaTable, dackViaIndex, dackViaPeerIndex} {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("hub: create relay_dack_via: %w", err)
		}
	}
	return nil
}

// errPeerNoAnswer is viaStatus's error when the peer gave no answer this
// hub can read; the Retry-After comes with it.
var errPeerNoAnswer = errors.New("hub: the peer hub did not answer")

// viaStatus answers items queued at the delivery peer via: from the copies
// kept for that peer, and from the peer for the rest (none asked when every
// item has a copy). For a watch (fetch false) the peer's done answers are
// committed to relay_dack_via before they are returned, and the dack
// returned is the one in custody. For /relay/status (fetch true) nothing is
// committed and the copies answered are cut to DAckFetchedTTL. It returns
// errPeerNoAnswer with a Retry-After when the peer did not answer, and the
// store's error when a read or the commit failed.
func (s *Server) viaStatus(ctx context.Context, via string, items []StatusItem, fetch bool) ([]StatusResult, time.Duration, error) {
	copies, err := s.store.viaCopies(via, items)
	if err != nil {
		return nil, 0, err
	}
	results := make([]StatusResult, len(items))
	var ask []StatusItem
	var at []int
	for i, it := range items {
		if c, ok := copies[i]; ok {
			results[i] = StatusResult{State: RelayStatusDone, DAck: c.dack}
			continue
		}
		ask = append(ask, it)
		at = append(at, i)
	}
	if len(ask) > 0 {
		peer, wait := s.askPeerStatus(ctx, via, ask)
		if peer == nil {
			s.delivery.counters.statusPeerError.Add(1)
			return nil, wait, errPeerNoAnswer
		}
		if !fetch {
			if err := s.store.saveViaDAcks(via, ask, peer); err != nil {
				return nil, 0, err
			}
		}
		for j, i := range at {
			results[i] = peer[j]
		}
	}
	if fetch {
		fetched := s.store.now().Add(DAckFetchedTTL).UnixMilli()
		var cut [][]byte
		for i, c := range copies {
			if c.exp > fetched {
				cut = append(cut, items[i].Handle)
			}
		}
		if err := s.store.CutViaDAcks(via, cut); err != nil {
			return nil, 0, err
		}
	}
	return results, 0, nil
}

// viaCopy is one kept copy: the dack and when it is deleted (unix ms).
type viaCopy struct {
	dack []byte
	exp  int64
}

// viaCopies reads the live copies kept for via of the items' handles, by
// item index.
func (s *Store) viaCopies(via string, items []StatusItem) (map[int]viaCopy, error) {
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	nowMS := s.now().UnixMilli()
	out := map[int]viaCopy{}
	for i, it := range items {
		var c viaCopy
		switch err := tx.QueryRow(`SELECT dack, exp FROM relay_dack_via WHERE handle=? AND via_hub=? AND exp>?`,
			it.Handle, via, nowMS).Scan(&c.dack, &c.exp); {
		case errors.Is(err, sql.ErrNoRows):
			continue
		case err != nil:
			return nil, err
		}
		out[i] = c
	}
	return out, tx.Commit()
}

// saveViaDAcks commits the dack of every item results answers done to
// relay_dack_via for via, for DAckTTL, in one transaction, insert only: a
// copy already kept stays as it is, and results then carries the kept dack
// in place of the peer's. items are the ones the watch connection asked
// about; via's copies are then kept within its quota (boundViaTx).
func (s *Store) saveViaDAcks(via string, items []StatusItem, results []StatusResult) error {
	var done []int
	for i, r := range results {
		if r.State != RelayStatusDone {
			continue
		}
		if len(items[i].Handle) != seal.HandleLen || len(r.DAck) != seal.DAckLen {
			return fmt.Errorf("hub: a peer's confirmation of %d and %d bytes", len(items[i].Handle), len(r.DAck))
		}
		done = append(done, i)
	}
	if len(done) == 0 {
		return nil
	}
	exp := s.now().Add(DAckTTL).UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	inserted := int64(0)
	for _, i := range done {
		res, err := tx.Exec(`INSERT OR IGNORE INTO relay_dack_via(handle, via_hub, dack, exp) VALUES(?,?,?,?)`,
			items[i].Handle, via, results[i].DAck, exp)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
			continue
		}
		var kept []byte
		if err := tx.QueryRow(`SELECT dack FROM relay_dack_via WHERE handle=? AND via_hub=?`, items[i].Handle, via).Scan(&kept); err != nil {
			return err
		}
		results[i].DAck = kept
	}
	rows, evicted, err := s.boundViaTx(tx, via, inserted)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		delete(s.dackVia.rows, via)
		return err
	}
	if s.dackVia.rows == nil {
		s.dackVia.rows = map[string]int64{}
	}
	s.dackVia.rows[via] = rows
	if evicted > 0 {
		if s.dackVia.evicted == nil {
			s.dackVia.evicted = map[string]int64{}
		}
		s.dackVia.evicted[via] += evicted
	}
	return nil
}

// boundViaTx keeps via's copies within the quota once inserted rows were
// added in tx: what is over is deleted, via's copies that expire first
// first, and no row of another peer. It returns via's rows left and how
// many it deleted. The caller holds s.mu.
//
// The table is counted only when the count of via is not known (first use,
// after a purge, after a failed commit); otherwise the kept count is used,
// also at the quota (review F-1), so an insert and its eviction cost index
// lookups through (via_hub, exp), not a count of the peer's rows.
func (s *Store) boundViaTx(tx *sql.Tx, via string, inserted int64) (rows, evicted int64, err error) {
	if n, ok := s.dackVia.rows[via]; ok {
		rows = n + inserted
	} else {
		s.dackVia.recounts++
		if err := tx.QueryRow(`SELECT COUNT(*) FROM relay_dack_via WHERE via_hub=?`, via).Scan(&rows); err != nil {
			return 0, 0, err
		}
	}
	quota := s.dackVia.quota()
	if rows <= quota {
		return rows, 0, nil
	}
	res, err := tx.Exec(`DELETE FROM relay_dack_via WHERE rowid IN
	                       (SELECT rowid FROM relay_dack_via WHERE via_hub=? ORDER BY exp, rowid LIMIT ?)`, via, rows-quota)
	if err != nil {
		return 0, 0, err
	}
	evicted, _ = res.RowsAffected()
	return rows - evicted, evicted, nil
}

// CutViaDAcks shortens the time left of the copies kept for via of handles
// to at most DAckFetchedTTL from now (got, or the fetch by /relay/status).
func (s *Store) CutViaDAcks(via string, handles [][]byte) error {
	if len(handles) == 0 {
		return nil
	}
	fetched := s.now().Add(DAckFetchedTTL).UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, h := range handles {
		if _, err := tx.Exec(`UPDATE relay_dack_via SET exp=MIN(exp, ?) WHERE handle=? AND via_hub=?`, fetched, h, via); err != nil {
			return err
		}
	}
	return tx.Commit()
}
