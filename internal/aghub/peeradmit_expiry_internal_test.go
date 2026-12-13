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
