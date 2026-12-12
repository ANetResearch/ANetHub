package aghub_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/identity/identitytest"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

// The push and watch channels and long poll log no AID, rid, handle or
// dack (DLV-W-17; connectivity v2, 3.1.9 and 3.2): the log of a run through
// every path of theirs, refusals and failures included, holds none.

// syncBuffer is a log destination safe for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// failingFed is a delivery peer that never answers.
type failingFed struct{ fakeFed }

func (f *failingFed) RelayStatus(context.Context, string, []byte) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestPushWatchLogNoIdentifiers(t *testing.T) {
	h := newPushHub(t, aghub.ChannelTimings{Tick: 20 * time.Millisecond, Coalesce: 20 * time.Millisecond,
		Heartbeat: 100 * time.Millisecond, Silence: 400 * time.Millisecond})
	bob, carol := h.agent(t, "bob"), h.agent(t, "carol")
	stranger, err := aghub.NewAgentForTest()
	if err != nil {
		t.Fatal(err)
	}
	peer := newHubIdentity(t)
	h.s.SetFederation(&failingFed{fakeFed{peer: peer.AID}})

	var secrets []string
	note := func(bs ...[]byte) {
		for _, b := range bs {
			secrets = append(secrets, b64(b), hex.EncodeToString(b))
		}
	}
	secrets = append(secrets, bob.AID(), carol.AID(), stranger.AID())

	buf := &syncBuffer{}
	log.SetOutput(buf)
	defer log.SetOutput(os.Stderr)

	// Push: subscriptions accepted and refused, mail, acks good and bad.
	q1, q2 := h.queue(t, bob, uniqueCT(32)), h.queue(t, bob, uniqueCT(32))
	handle, dack := random(16), random(80)
	note(q1.RID, q2.RID, handle, dack)
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	p.mailIDs(bob.AID(), 2)
	p.subscribe(carol, 0)
	p.subRefused(p.subFrame(stranger, subSpec{}), "unknown_aid")
	p.subRefused(p.subFrame(bob, subSpec{authority: "elsewhere.example"}), "bad_authority")
	p.subRefused(p.subFrame(bob, subSpec{nonce: bytes.Repeat([]byte{2}, 32)}), "unauthorized")
	p.send(map[string]any{"t": "ack", "ref": 1, "aid": bob.AID(), "items": []map[string]any{
		{"id": q1.ID, "handle": b64(handle), "dack": b64(dack)}, {"id": q2.ID}}})
	p.expect("acked")
	p.send(map[string]any{"t": "ack", "ref": 2, "aid": bob.AID(), "items": []map[string]any{{"id": 1, "handle": "AAAA"}}})
	p.expect("err")
	p.send(map[string]any{"t": "notice_req", "aid": stranger.AID()})
	p.expect("err")
	// A newer connection takes carol; a rotation ends bob's subscription.
	p2 := h.dialPush(t)
	p2.subscribe(carol, 0)
	p.expect("moved")
	if err := identitytest.Rotate(bob, uint64(time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	register(t, h.srv, bob, "bob", nil)
	p.expect("sub_err")
	// A bad frame.
	bad := h.dialPush(t)
	bad.send([]byte(`{"t":"ack","aid":"` + carol.AID() + `","x":1}`))
	bad.closedWith(4400)

	// Watch: queued, done, got; a bad frame; a peer that does not answer.
	q3 := h.queue(t, carol, uniqueCT(32))
	h3, d3 := random(16), random(80)
	note(q3.RID, h3, d3)
	w := h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "items": []map[string]any{{"rid": b64(q3.RID), "handle": b64(h3)}}})
	w.expect("status")
	if _, err := h.store.StoreDAcks(carol.AID(), []aghub.AckItem{{ID: q3.ID, Handle: h3, DAck: d3}}); err != nil {
		t.Fatal(err)
	}
	w.expect("status")
	w.send(map[string]any{"t": "got", "rids": []string{b64(q3.RID)}})
	w.closedWith(4000)
	wb := h.dialWatch(t)
	r4 := random(16)
	note(r4)
	wb.send([]byte(`{"t":"got","rids":["` + b64(r4) + `"]}`))
	wb.closedWith(4400)
	wv := h.dialWatch(t)
	wv.send(map[string]any{"t": "watch", "via_hub": peer.AID, "items": []map[string]any{{"rid": b64(r4), "handle": b64(h3)}}})
	wv.closedWith(4503)

	// Long poll, held and preempted; the event sink with no reader.
	h.s.SetMailboxEvents(shortSocketPath(t))
	done := make(chan struct{})
	go func() {
		defer close(done)
		longPoll(t, h, carol, "4", map[string]any{"wait_ms": 5000})
	}()
	time.Sleep(200 * time.Millisecond)
	longPoll(t, h, carol, "4", map[string]any{"wait_ms": 200})
	<-done
	q5 := h.queue(t, carol, uniqueCT(32))
	note(q5.RID)

	// Silence and shutdown.
	h.noReader = true
	silent, _, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, nil)
	h.noReader = false
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	silent.closedWith(4408)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h.s.ShutdownChannels(ctx)

	out := buf.String()
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("the log holds %q:\n%s", s, out)
		}
	}
}
