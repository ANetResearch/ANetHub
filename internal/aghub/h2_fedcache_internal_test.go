package aghub

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/relayauth"
	"github.com/ANetResearch/ANetCore/seal"
)

// Review M-2: a mailbox key found in a standby bucket serves only sends
// hinted to the hub whose bucket gave it; it never enters the owner-wide
// cache, never lowers the key history length or the key epoch this hub
// holds for the owner, and a credential that fails against it has it made
// again.
func TestStandbyKeyScopedToHintedHub(t *testing.T) {
	_, h, s, o := standbyNet(t)
	r := h.witnessedAgent()
	s.registerStandby(t, h, r)
	h.setDown(true)
	env := withCap(t, envelope(t, r.aid, []byte("failover")), h.issue(r, seal.CapClassContact, time.Hour))
	req := kind1Request(t, env)
	req.Header.Set(relayauth.HeaderHome, s.hubAID)
	if rec := o.serve(req, relayClientIP); rec.Code != http.StatusOK {
		t.Fatalf("send through o hinted to the standby: %d %s", rec.Code, rec.Body)
	}
	now := o.store.now()
	fs := o.srv.fedState
	if _, ok := fs.home(r.aid, now); ok {
		t.Fatal("a standby bucket entry entered the owner-wide cache")
	}
	sb, ok := fs.standbyHome(r.aid, s.hubAID, now)
	if !ok || sb.home != h.hubAID || sb.kel != len(r.c.KEL()) {
		t.Fatalf("the standby entry kept for s: %+v %v", sb, ok)
	}
	ctx := context.Background()
	if _, _, ok := o.srv.resolveOwner(ctx, r.aid, "", sb.mbox.Epoch); ok {
		t.Fatal("a send without a hint used the standby bucket's key")
	}
	if _, _, ok := o.srv.resolveOwner(ctx, r.aid, h.hubAID, sb.mbox.Epoch); ok {
		t.Fatal("a send hinted to another hub used s's standby bucket's key")
	}
	if home, mbox, ok := o.srv.resolveOwner(ctx, r.aid, s.hubAID, sb.mbox.Epoch); !ok || home != s.hubAID || mbox.Epoch != sb.mbox.Epoch {
		t.Fatalf("a send hinted to s: %q %v", home, ok)
	}

	// Nothing lowers what is held: a shorter key history or a lower epoch
	// than the directory gave, or than the same hub gave before.
	f := newFedState()
	dir := homeInfo{home: h.hubAID, mbox: seal.Mbox{Epoch: 2, Pub: sb.mbox.Pub}, at: now, kel: 3}
	f.putHome(r.aid, dir)
	for _, c := range []homeInfo{
		{home: h.hubAID, mbox: seal.Mbox{Epoch: 2, Pub: sb.mbox.Pub}, at: now, kel: 2},
		{home: h.hubAID, mbox: seal.Mbox{Epoch: 1, Pub: sb.mbox.Pub}, at: now, kel: 3},
	} {
		if f.putStandbyHome(r.aid, s.hubAID, c) {
			t.Fatalf("a standby entry lower than the directory's was kept: %+v", c)
		}
	}
	f = newFedState()
	if !f.putStandbyHome(r.aid, s.hubAID, homeInfo{mbox: seal.Mbox{Epoch: 3, Pub: sb.mbox.Pub}, at: now, kel: 4}) {
		t.Fatal("the first standby entry was refused")
	}
	if f.putStandbyHome(r.aid, s.hubAID, homeInfo{mbox: seal.Mbox{Epoch: 3, Pub: sb.mbox.Pub}, at: now, kel: 3}) {
		t.Fatal("a shorter key history from the same hub replaced the entry")
	}
	if !f.putStandbyHome(r.aid, o.hubAID, homeInfo{mbox: seal.Mbox{Epoch: 1, Pub: sb.mbox.Pub}, at: now, kel: 1}) {
		t.Fatal("another hub's entry was blocked by s's")
	}
	// A credential that failed has the entries made again: they are kept
	// stale (used only until a refresh succeeds), and then replaceable.
	f.markStale(r.aid, now)
	if e, ok := f.standbyHome(r.aid, s.hubAID, now); !ok || !e.stale {
		t.Fatalf("after markStale: %+v %v", e, ok)
	}
	if !f.putStandbyHome(r.aid, s.hubAID, homeInfo{mbox: seal.Mbox{Epoch: 2, Pub: sb.mbox.Pub}, at: now, kel: 3}) {
		t.Fatal("a stale entry was not replaced")
	}
}
