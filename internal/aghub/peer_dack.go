package aghub

import (
	"context"
	"database/sql"
	"errors"

	"github.com/ANetResearch/ANetCore/seal"
)

// Rows queued at a peer hub (via_hub) and SR-16 (connectivity v2, 3.2;
// review M-3).
//
// The peer answers /fed/v3/relay-status as today (wire 3 is unchanged): it
// cuts a done item's stored dack to DAckFetchedTTL at the ask. A status
// frame lost on a dying watch connection would then leave the sender's
// later /relay/status with unknown once the peer's 10 minutes are over,
// the loss SR-16 rules out. The hub answering the watch therefore keeps the
// dack the peer gave it in its own relay_dack, for DAckTTL, until the node
// confirms with got (which cuts it to DAckFetchedTTL, as for a row of this
// hub), and answers a status check of that row from it when the peer no
// longer holds it. The kept row is what a row of this hub keeps: a handle,
// a dack and an expiry, no rid, no peer and no sender.

// holdPeerDAcks completes a peer's answer to a watch (no cut): every done
// item's dack is kept here, and an item the peer answers unknown is done
// when its dack is kept here. results is changed in place.
func (s *Store) holdPeerDAcks(items []StatusItem, results []StatusResult) error {
	if err := s.fillFromKept(items, results, nil); err != nil {
		return err
	}
	var keep []StatusItem
	var dacks [][]byte
	for i, r := range results {
		if r.State == RelayStatusDone && !r.kept && len(items[i].Handle) == seal.HandleLen && len(r.DAck) == seal.DAckLen {
			keep = append(keep, items[i])
			dacks = append(dacks, r.DAck)
		}
	}
	if len(keep) == 0 {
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
	for i, it := range keep {
		// A dack already kept for the handle keeps its own lifetime: it
		// is the same confirmation, and its got may have cut it.
		res, err := tx.Exec(`INSERT OR IGNORE INTO relay_dack(handle, dack, exp) VALUES(?,?,?)`, it.Handle, dacks[i], exp)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
	}
	rows, _, err := s.boundDAcksTx(tx, inserted)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		s.dack.known = false
		return err
	}
	s.dack.known, s.dack.rows = true, rows
	return nil
}

// fetchPeerDAcks completes a peer's answer to /relay/status: an item the
// peer answers unknown is done when its dack is kept here, and the kept
// dack of every done item is cut to DAckFetchedTTL, as /relay/status cuts
// on done. results is changed in place.
func (s *Store) fetchPeerDAcks(items []StatusItem, results []StatusResult) error {
	var cut [][]byte
	if err := s.fillFromKept(items, results, &cut); err != nil {
		return err
	}
	return s.CutDAcks(cut)
}

// fillFromKept answers from relay_dack the items results holds as
// unknown, in a read transaction. With cut non-nil it collects the handles
// of done items whose kept dack has more time than DAckFetchedTTL.
func (s *Store) fillFromKept(items []StatusItem, results []StatusResult, cut *[][]byte) error {
	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	nowMS := s.now().UnixMilli()
	fetched := nowMS + DAckFetchedTTL.Milliseconds()
	for i := range results {
		r := &results[i]
		if r.State != RelayStatusUnknown && (cut == nil || r.State != RelayStatusDone) {
			continue
		}
		var dack []byte
		var exp int64
		switch err := tx.QueryRow(`SELECT dack, exp FROM relay_dack WHERE handle=? AND exp>?`, items[i].Handle, nowMS).Scan(&dack, &exp); {
		case errors.Is(err, sql.ErrNoRows):
			continue
		case err != nil:
			return err
		}
		if r.State == RelayStatusUnknown {
			*r = StatusResult{State: RelayStatusDone, DAck: dack, kept: true}
		}
		if cut != nil && exp > fetched {
			*cut = append(*cut, items[i].Handle)
		}
	}
	return tx.Commit()
}
