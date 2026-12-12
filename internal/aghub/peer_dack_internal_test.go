package aghub

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/seal"
)

const (
	peerA = "bafyreia2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
	peerB = "bafyreib2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
)

func randBytes(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func openTestStore(t *testing.T) *Store {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// saveOne commits one done answer of via for handle.
func saveOne(t *testing.T, s *Store, via string, handle, dack []byte) []byte {
	t.Helper()
	res := []StatusResult{{State: RelayStatusDone, DAck: dack}}
	if err := s.saveViaDAcks(via, []StatusItem{{RID: randBytes(t, 16), Handle: handle}}, res); err != nil {
		t.Fatal(err)
	}
	return res[0].DAck
}

// A peer's answer never replaces a stored copy; the copies of two peers for
// one handle are apart, and a local query never reads them (3.2, rev 5).
func TestViaCopiesInsertOnlyAndApart(t *testing.T) {
	s := openTestStore(t)
	h := randBytes(t, seal.HandleLen)
	d1, d2 := randBytes(t, seal.DAckLen), randBytes(t, seal.DAckLen)
	if got := saveOne(t, s, peerA, h, d1); !bytes.Equal(got, d1) {
		t.Fatal("the first copy")
	}
	if got := saveOne(t, s, peerA, h, d2); !bytes.Equal(got, d1) {
		t.Fatal("a later answer of the peer replaced the kept copy")
	}
	if got := saveOne(t, s, peerB, h, d2); !bytes.Equal(got, d2) {
		t.Fatal("another peer's copy of the same handle")
	}
	items := []StatusItem{{RID: randBytes(t, 16), Handle: h}}
	for via, want := range map[string][]byte{peerA: d1, peerB: d2} {
		c, err := s.viaCopies(via, items)
		if err != nil || !bytes.Equal(c[0].dack, want) {
			t.Fatalf("copies of %s: %v %v", via, c, err)
		}
	}
	if c, _ := s.viaCopies("bafyreic2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y", items); len(c) != 0 {
		t.Fatal("a third peer read the copies")
	}
	if r, err := s.RelayStatus(items); err != nil || r[0].State != RelayStatusUnknown {
		t.Fatalf("a local query read relay_dack_via: %v %v", r, err)
	}
}

// A flooding peer displaces only its own copies (H1 re-check R-1): past its
// quota its copies that expire first are deleted, and neither another
// peer's copies nor a local confirmation is touched; the evictions are
// counted per peer.
func TestViaQuotaPerPeer(t *testing.T) {
	s := openTestStore(t)
	s.dackVia.max = 5
	s.dack.max = 3
	local := randBytes(t, seal.HandleLen)
	if _, err := s.db.Exec(`INSERT INTO relay_dack(handle, dack, exp) VALUES(?,?,?)`,
		local, randBytes(t, seal.DAckLen), time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	var bHandles [][]byte
	for i := 0; i < 2; i++ {
		h := randBytes(t, seal.HandleLen)
		bHandles = append(bHandles, h)
		saveOne(t, s, peerB, h, randBytes(t, seal.DAckLen))
	}
	var first []byte
	for i := 0; i < 50; i++ {
		h := randBytes(t, seal.HandleLen)
		if i == 0 {
			first = h
		}
		saveOne(t, s, peerA, h, randBytes(t, seal.DAckLen))
	}
	count := func(q string, args ...any) int {
		var n int
		if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT COUNT(*) FROM relay_dack_via WHERE via_hub=?`, peerA); n != 5 {
		t.Fatalf("peer A keeps %d copies, want its quota 5", n)
	}
	for _, h := range bHandles {
		if count(`SELECT COUNT(*) FROM relay_dack_via WHERE via_hub=? AND handle=?`, peerB, h) != 1 {
			t.Fatal("peer A's flood evicted a copy of peer B")
		}
	}
	if count(`SELECT COUNT(*) FROM relay_dack WHERE handle=?`, local) != 1 || count(`SELECT COUNT(*) FROM relay_dack`) != 1 {
		t.Fatal("peer A's flood touched relay_dack")
	}
	if count(`SELECT COUNT(*) FROM relay_dack_via WHERE handle=?`, first) != 0 {
		t.Fatal("the oldest copy of peer A was kept")
	}
	if ev := s.DAckViaEvictions(); ev[peerA] != 45 || ev[peerB] != 0 {
		t.Fatalf("evictions %v, want 45 of peer A", ev)
	}
	// After a purge the count is read again.
	if _, err := s.PurgeExpiredDAcks(time.Now()); err != nil {
		t.Fatal(err)
	}
	saveOne(t, s, peerA, randBytes(t, seal.HandleLen), randBytes(t, seal.DAckLen))
	if n := count(`SELECT COUNT(*) FROM relay_dack_via WHERE via_hub=?`, peerA); n != 5 {
		t.Fatalf("peer A keeps %d copies after a purge, want 5", n)
	}
}

// A database that predates relay_dack_via (a 0.3.x hub.db) gains the table
// at open, with its user_version unchanged.
func TestViaTableMigration(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP INDEX idx_relay_dack_via_peer`, `DROP INDEX idx_relay_dack_via_exp`, `DROP TABLE relay_dack_via`} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil || v != SchemaVersion {
		t.Fatalf("user_version %d %v", v, err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name IN ('relay_dack_via', 'idx_relay_dack_via_exp', 'idx_relay_dack_via_peer')`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d of the table and its indexes after the open: %v", n, err)
	}
	h := randBytes(t, seal.HandleLen)
	saveOne(t, s, peerA, h, randBytes(t, seal.DAckLen))
}

// At its quota a peer's copies are not counted again for each insert
// (review F-1): the kept count is exact and used, and the table is counted
// only when the count is unknown (first use, after a purge that deleted
// rows). Within one peer the newest copies stay (review F-2: a party with
// many genuine rows at an honest peer displaces only that peer's older
// copies, as docs/PUSH.md states).
func TestViaQuotaKeepsTheCount(t *testing.T) {
	s := openTestStore(t)
	s.dackVia.max = 5
	var handles [][]byte
	for i := 0; i < 50; i++ {
		h := randBytes(t, seal.HandleLen)
		handles = append(handles, h)
		saveOne(t, s, peerA, h, randBytes(t, seal.DAckLen))
	}
	if s.dackVia.recounts != 1 {
		t.Fatalf("the table was counted %d times for 50 inserts, want once", s.dackVia.recounts)
	}
	var n int64
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM relay_dack_via WHERE via_hub=?`, peerA).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 5 || s.dackVia.rows[peerA] != 5 {
		t.Fatalf("%d rows, %d counted, want 5", n, s.dackVia.rows[peerA])
	}
	for _, h := range handles[45:] {
		if c, _ := s.viaCopies(peerA, []StatusItem{{Handle: h}}); len(c) != 1 {
			t.Fatal("a newest copy was evicted")
		}
	}
	// A purge that deletes nothing keeps the count; one that deletes rows
	// makes the next insert count again.
	if _, err := s.PurgeExpiredDAcks(time.Now()); err != nil {
		t.Fatal(err)
	}
	saveOne(t, s, peerA, randBytes(t, seal.HandleLen), randBytes(t, seal.DAckLen))
	if s.dackVia.recounts != 1 {
		t.Fatal("a purge that deleted nothing made the count unknown")
	}
	if _, err := s.db.Exec(`UPDATE relay_dack_via SET exp=1 WHERE rowid IN (SELECT rowid FROM relay_dack_via LIMIT 2)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PurgeExpiredDAcks(time.Now()); err != nil {
		t.Fatal(err)
	}
	saveOne(t, s, peerA, randBytes(t, seal.HandleLen), randBytes(t, seal.DAckLen))
	if s.dackVia.recounts != 2 || s.dackVia.rows[peerA] != 4 {
		t.Fatalf("after a purge of 2: %d counts, %d rows, want 2 and 4", s.dackVia.recounts, s.dackVia.rows[peerA])
	}
}
