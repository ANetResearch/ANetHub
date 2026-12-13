package edge_test

import (
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ANetResearch/ANetHub/internal/edge"
	"github.com/ANetResearch/ANetHub/internal/edge/edgetest"
)

// untilTable is an access decision with an end per endpoint, as
// aghub.Server.PeerAdmittedUntil answers.
type untilTable struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (u *untilTable) set(ep []byte, t time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if t.IsZero() {
		delete(u.until, string(ep))
		return
	}
	u.until[string(ep)] = t
}

func (u *untilTable) admittedUntil(ep []byte) (time.Time, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	t, ok := u.until[string(ep)]
	if !ok || !time.Now().Before(t) {
		return time.Time{}, false
	}
	return t, true
}

// The relay enforces the end of an admission at the time of each frame
// (SR-6): once it has passed, a datagram addressed to the endpoint or sent
// by it is dropped and its session ends, with no Disconnect from the hub
// and no sweep. An admission extended before its end continues.
func TestEdgeRefusesTrafficAfterTheAdmissionEnds(t *testing.T) {
	tab := &untilTable{until: map[string]time.Time{}}
	te := newTestEdge(t, func(c *edge.Config) { c.Admitted = nil; c.AdmittedUntil = tab.admittedUntil })
	ctx := testCtx(t, 15*time.Second)
	dial := func(until time.Time) *edgetest.Client {
		t.Helper()
		k := newKey(t)
		tab.set(k.Public().(ed25519.PublicKey), until)
		c, err := te.dial(ctx, k, edgetest.Options{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	far := time.Now().Add(time.Hour)
	end := time.Now().Add(500 * time.Millisecond)
	receiver := dial(end) // its admission ends; it only receives
	sender := dial(end)   // its admission ends; it sends
	extended := dial(end) // its admission is extended before the end
	peer := dial(far)     // admitted throughout
	for _, c := range []*edgetest.Client{receiver, sender, extended} {
		if err := c.Send(ctx, peer.ID(), []byte("hello")); err != nil { // solicit peer's answers
			t.Fatal(err)
		}
	}
	if n, _ := recvCount(ctx, peer, 200*time.Millisecond); n != 3 {
		t.Fatalf("peer received %d datagrams before the end, want 3", n)
	}
	tab.set(extended.ID(), far)
	time.Sleep(time.Until(end) + 100*time.Millisecond)

	// Addressed to the receiver after its end: dropped, its session ends.
	if err := peer.Send(ctx, receiver.ID(), []byte("late")); err != nil {
		t.Fatal(err)
	}
	// Sent by the sender after its end: dropped, its session ends.
	if err := sender.Send(ctx, peer.ID(), []byte("late")); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*edgetest.Client{"receiver": receiver, "sender": sender} {
		select {
		case <-c.Ended():
		case <-time.After(3 * time.Second):
			t.Fatalf("the %s's session lives 3 s after its admission ended", name)
		}
	}
	if n, _ := recvCount(ctx, receiver, 100*time.Millisecond); n != 0 {
		t.Fatalf("the receiver got %d datagrams after its admission ended", n)
	}
	// The extended endpoint still sends and receives.
	if err := extended.Send(ctx, peer.ID(), []byte("still here")); err != nil {
		t.Fatal(err)
	}
	if err := peer.Send(ctx, extended.ID(), []byte("still here")); err != nil {
		t.Fatal(err)
	}
	if n, _ := recvCount(ctx, peer, 200*time.Millisecond); n != 1 {
		t.Fatalf("peer received %d datagrams from the extended endpoint, want 1", n)
	}
	if n, _ := recvCount(ctx, extended, 200*time.Millisecond); n != 1 {
		t.Fatalf("the extended endpoint received %d datagrams, want 1", n)
	}
	got := te.e.Counters()
	if got["relay_expired"] != 2 || got["relay_disconnected"] != 0 {
		t.Fatalf("counters %v: want relay_expired 2 and no Disconnect", got)
	}
	// Ended admissions are refused at the handshake.
	k := newKey(t)
	tab.set(k.Public().(ed25519.PublicKey), time.Now().Add(-time.Second))
	if _, err := te.dial(ctx, k, edgetest.Options{}); !errors.Is(err, edgetest.ErrDenied) {
		t.Fatalf("an ended admission at the handshake: %v", err)
	}
}

// Review I-5: a reload that finds a certificate already expired keeps the
// one in use.
func TestEdgeReloadRefusesAnExpiredCertificate(t *testing.T) {
	te := newTestEdge(t, nil)
	if _, _, err := testCA.WriteLeafUntil(te.dir, 7, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := te.certs.Reload(); err == nil {
		t.Fatal("an expired certificate was loaded")
	}
	c, _ := te.certs.GetCertificate(nil)
	if c.Leaf.SerialNumber.Int64() != 2 {
		t.Fatalf("serial %d in use, want 2", c.Leaf.SerialNumber.Int64())
	}
	if got := te.e.Counters()["edge_cert_reload_failures"]; got != 1 {
		t.Fatalf("edge_cert_reload_failures %d", got)
	}
}
