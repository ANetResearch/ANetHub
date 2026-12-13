package aghub

import (
	"bytes"
	"net/http"
	"testing"
	"time"
)

// Review M-1 (SR-6): every removal ends any live relay session of an
// endpoint that is not admitted afterwards, whatever the table held before.
// A row removed between its exp and the next sweep (withdrawal, the origin's
// withdrawal, a complete set, a hub leaving the roster) ends the session.
func TestPeerRemovalAfterExpiryEndsTheSession(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(2*time.Hour))
	local := newEndpoint(t)
	ans := admitAnswer(t, "local", a.admit(local, a.tokens(a.bareAgent(), 1)[0]))
	soon := uint64(a.clock().Add(30 * time.Minute).UnixMilli())
	withdrawn, dropped, left := pubOf(newEndpoint(t)), pubOf(newEndpoint(t)), pubOf(newEndpoint(t))
	for _, p := range []struct {
		hub string
		ep  []byte
	}{{"hubX", withdrawn}, {"hubX", dropped}, {"hubZ", left}} {
		if _, over, err := a.srv.ApplyPeerAdmit(p.hub, [][]byte{p.ep}, []uint64{soon}, nil, false); err != nil || over {
			t.Fatal(err, over)
		}
	}
	// Past every exp, before any sweep: nothing is admitted, nothing ended.
	a.advance(time.UnixMilli(int64(ans.Exp)).Sub(a.clock()) + time.Millisecond)
	for _, ep := range [][]byte{pubOf(local), withdrawn, dropped, left} {
		if _, ok := a.srv.PeerAdmittedUntil(ep); ok || a.srv.PeerAdmitted(ep) {
			t.Fatal("an endpoint past its exp is admitted")
		}
		if a.endedFor(ep) != 0 {
			t.Fatal("a session ended before any removal or sweep")
		}
	}

	if rec := a.withdrawAt(local, uint64(a.clock().UnixMilli())); rec.Code != http.StatusOK {
		t.Fatalf("withdrawal after exp: %d %s", rec.Code, rec.Body)
	}
	if a.endedFor(pubOf(local)) != 1 {
		t.Fatal("a withdrawal just after exp left the session")
	}
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{withdrawn}, []uint64{0}, nil, false); err != nil {
		t.Fatal(err)
	}
	if a.endedFor(withdrawn) != 1 {
		t.Fatal("the origin's withdrawal after exp left the session")
	}
	other := pubOf(newEndpoint(t))
	far := uint64(a.clock().Add(3 * time.Hour).UnixMilli())
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{other}, []uint64{far}, bytes.Repeat([]byte{7}, 16), true); err != nil {
		t.Fatal(err)
	}
	if a.endedFor(dropped) != 1 || a.endedFor(other) != 0 {
		t.Fatalf("a complete set without the expired row: ended %d, the kept row %d", a.endedFor(dropped), a.endedFor(other))
	}
	if err := a.srv.DropAdmissionSources(func(aid string) bool { return aid != "hubZ" }); err != nil {
		t.Fatal(err)
	}
	if a.endedFor(left) != 1 {
		t.Fatal("a hub leaving after exp left the session")
	}
	// A withdrawal of an endpoint that another origin still admits ends
	// nothing.
	both := newEndpoint(t)
	admitAnswer(t, "both", a.admit(both, a.tokens(a.bareAgent(), 1)[0]))
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{pubOf(both)}, []uint64{far}, nil, false); err != nil {
		t.Fatal(err)
	}
	if rec := a.withdrawAt(both, uint64(a.clock().UnixMilli())); rec.Code != http.StatusOK {
		t.Fatalf("withdrawal: %d", rec.Code)
	}
	if a.endedFor(pubOf(both)) != 0 || !a.srv.PeerAdmitted(pubOf(both)) {
		t.Fatal("a withdrawal ended the session that hub X's row admits")
	}
}

// PeerAdmittedUntil is the latest exp of the endpoint's live rows, which the
// relay enforces at each frame; nothing under a ban.
func TestPeerAdmittedUntil(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(2*time.Hour))
	ep := newEndpoint(t)
	ans := admitAnswer(t, "local", a.admit(ep, a.tokens(a.bareAgent(), 1)[0]))
	if u, ok := a.srv.PeerAdmittedUntil(pubOf(ep)); !ok || u.UnixMilli() != int64(ans.Exp) {
		t.Fatalf("until %v %v, want the local exp %d", u, ok, ans.Exp)
	}
	short := uint64(a.clock().Add(time.Hour).UnixMilli())
	long := uint64(a.clock().Add(7*24*time.Hour + time.Hour).UnixMilli())
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{pubOf(ep)}, []uint64{short}, nil, false); err != nil {
		t.Fatal(err)
	}
	if u, _ := a.srv.PeerAdmittedUntil(pubOf(ep)); u.UnixMilli() != int64(ans.Exp) {
		t.Fatalf("a shorter propagated row changed the end to %v", u)
	}
	if _, _, err := a.srv.ApplyPeerAdmit("hubY", [][]byte{pubOf(ep)}, []uint64{long}, nil, false); err != nil {
		t.Fatal(err)
	}
	capped := ceilHour(a.clock().Add(AdmissionLife)).UnixMilli()
	if u, _ := a.srv.PeerAdmittedUntil(pubOf(ep)); u.UnixMilli() != capped {
		t.Fatalf("end %v, want hub Y's capped exp %v", u, time.UnixMilli(capped))
	}
	if err := a.srv.BanEndpoint(pubOf(ep), a.clock().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.srv.PeerAdmittedUntil(pubOf(ep)); ok {
		t.Fatal("a banned endpoint has an admission end")
	}
	if _, ok := a.srv.PeerAdmittedUntil([]byte{1, 2}); ok {
		t.Fatal("a short endpoint is admitted")
	}
}

// After a master-secret replacement the admissions already made stay until
// their exp (4.3.2: "nodes whose tokens become unverifiable keep their
// admissions until expiry"); at exp they end like any other.
func TestPeerAdmissionAfterMasterReplacement(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(2*time.Hour))
	ep := newEndpoint(t)
	ans := admitAnswer(t, "before the replacement", a.admit(ep, a.tokens(a.bareAgent(), 1)[0]))
	a.master = bytes.Repeat([]byte{9}, 32)
	a.restart()
	if u, ok := a.srv.PeerAdmittedUntil(pubOf(ep)); !ok || u.UnixMilli() != int64(ans.Exp) {
		t.Fatalf("after the replacement: %v %v", u, ok)
	}
	a.advance(time.UnixMilli(int64(ans.Exp)).Sub(a.clock()))
	if _, ok := a.srv.PeerAdmittedUntil(pubOf(ep)); ok {
		t.Fatal("admitted at its exp")
	}
	a.srv.sweepExpiredAdmissions(a.clock())
	if a.endedFor(pubOf(ep)) != 1 {
		t.Fatal("the sweep did not end the expired session")
	}
}

// Review L-1: a ban written by another process (anet-hub peer ban) refuses a
// redemption at once, before this process has read it, and leaves no local
// row that could admit the endpoint after the ban ends or a restart; the
// token is not spent.
func TestPeerBanFromAnotherProcessRefusesRedemptionAtOnce(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(time.Hour))
	ep := newEndpoint(t)
	tok := a.tokens(a.bareAgent(), 1)[0]
	other, err := Open(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.BanEndpoint(pubOf(ep), a.clock().Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// No sync has run: memory does not know the ban.
	refusedWith(t, "a redemption after another process's ban", a.admit(ep, tok), http.StatusForbidden, "endpoint_banned")
	var rows, spent int
	if err := a.store.db.QueryRow(`SELECT count(*) FROM peer_admit WHERE endpoint=?`, pubOf(ep)).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("rows of the banned endpoint: %d %v", rows, err)
	}
	if err := a.store.db.QueryRow(`SELECT count(*) FROM peer_token_spent`).Scan(&spent); err != nil || spent != 0 {
		t.Fatalf("spent tokens: %d %v", spent, err)
	}
	// After the ban ends and a restart, nothing admits the endpoint.
	a.advance(3 * time.Hour)
	a.restart()
	if a.srv.PeerAdmitted(pubOf(ep)) {
		t.Fatal("the endpoint is admitted after the ban from a row written during it")
	}
}

// Review L-3: withdrawals of endpoints without a row (self-made keys) cannot
// fill the withdrawal proof cache: theirs are remembered only while it is
// less than half full, and a withdrawal of an admitted endpoint is still
// taken, and its replay refused.
func TestPeerWithdrawalCacheResistsFlood(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(time.Hour))
	a.srv.admit.popCap = 8
	admitted := newEndpoint(t)
	admitAnswer(t, "admit", a.admit(admitted, a.tokens(a.bareAgent(), 1)[0]))
	for i := 0; i < 40; i++ {
		if rec := a.withdrawAt(newEndpoint(t), uint64(a.clock().UnixMilli())); rec.Code != http.StatusOK {
			t.Fatalf("withdrawal %d of an unknown endpoint: %d %s", i, rec.Code, rec.Body)
		}
	}
	a.srv.admit.popMu.Lock()
	n := len(a.srv.admit.pops)
	a.srv.admit.popMu.Unlock()
	if n != 4 {
		t.Fatalf("proofs remembered after the flood: %d, want half the cache (4)", n)
	}
	ts := uint64(a.clock().UnixMilli())
	if rec := a.withdrawAt(admitted, ts); rec.Code != http.StatusOK {
		t.Fatalf("the admitted endpoint's withdrawal after the flood: %d %s", rec.Code, rec.Body)
	}
	if a.srv.PeerAdmitted(pubOf(admitted)) || a.endedFor(pubOf(admitted)) != 1 {
		t.Fatal("the withdrawal did not take effect")
	}
	refusedWith(t, "its replay", a.withdrawAt(admitted, ts), http.StatusUnauthorized, "ts_stale")
}

// Review L-2: ApplyPeerAdmit refuses an endpoint named twice in one request,
// so that [E:0, E:exp] cannot count as a net decrease, and keeps the rows of
// each origin counted through writes, withdrawals, complete sets, the sweep
// and a restart, so that the bound needs no scan of the table.
func TestApplyPeerAdmitCountsPerOrigin(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(2*time.Hour))
	a.srv.admit.maxPerSource = 3
	e1, e2, e3, e4 := pubOf(newEndpoint(t)), pubOf(newEndpoint(t)), pubOf(newEndpoint(t)), pubOf(newEndpoint(t))
	soon := uint64(a.clock().Add(30 * time.Minute).UnixMilli())
	far := uint64(a.clock().Add(5 * time.Hour).UnixMilli())
	count := func() int {
		a.srv.admit.mu.Lock()
		defer a.srv.admit.mu.Unlock()
		return a.srv.admit.perOrigin[originHub("hubX")]
	}
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{e1, e1}, []uint64{0, far}, nil, false); err == nil {
		t.Fatal("an endpoint named twice was accepted")
	}
	if _, over, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{e1, e2, e3}, []uint64{soon, far, far}, nil, false); err != nil || over || count() != 3 {
		t.Fatalf("three rows: over %v, %v, count %d", over, err, count())
	}
	if _, over, _ := a.srv.ApplyPeerAdmit("hubX", [][]byte{e4}, []uint64{far}, nil, false); !over {
		t.Fatal("a fourth row past the bound of 3 was accepted")
	}
	if _, over, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{e3, e4}, []uint64{0, far}, nil, false); err != nil || over || count() != 3 {
		t.Fatalf("a withdrawal and a new row: over %v, %v, count %d", over, err, count())
	}
	a.advance(time.Hour)
	a.srv.sweepExpiredAdmissions(a.clock())
	if count() != 2 {
		t.Fatalf("after the sweep of e1: count %d, want 2", count())
	}
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{e2}, []uint64{far}, bytes.Repeat([]byte{3}, 16), true); err != nil || count() != 1 {
		t.Fatalf("a complete set of e2 only: %v, count %d", err, count())
	}
	a.restart()
	if count() != 1 {
		t.Fatalf("after a restart: count %d, want 1", count())
	}
}
