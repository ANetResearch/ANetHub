package aghub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

// Connectivity v2, 3.1.8: long poll, the fallback of the push channel.

// longPoll is one /relay/poll of c on wire 4 with the body given; it
// returns the status, the body, the answer's wire and how long it took.
func longPoll(t *testing.T, h *pushHub, c *identity.Controller, wire string, body map[string]any) (int, []byte, string, time.Duration) {
	t.Helper()
	req := signedRequest(t, h.srv, c, relayauth.ActionPoll, http.MethodPost, "/relay/poll", body)
	req.Header.Set("X-ANet-Wire", wire)
	start := time.Now()
	code, b, hdr := send(t, req)
	return code, b, hdr.Get("X-ANet-Wire"), time.Since(start)
}

func messagesOf(t *testing.T, b []byte) []int64 {
	t.Helper()
	var p polled
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("poll answer %s: %v", b, err)
	}
	ids := make([]int64, len(p.Messages))
	for i, m := range p.Messages {
		ids[i] = m.ID
	}
	return ids
}

// A wire-4 poll with wait_ms on an empty mailbox is held until a row
// arrives, and answered on wire 4 with the row.
func TestLongPollHoldsUntilMail(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	queued := make(chan aghub.Queued, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		q, err := h.store.QueueEnvelope(bob.AID(), testEnvelope(t, bob.AID(), uniqueCT(16)))
		if err != nil {
			t.Error(err)
		}
		queued <- q
	}()
	code, b, wire, took := longPoll(t, h, bob, "4", map[string]any{"wait_ms": 10_000})
	q := <-queued
	if code != 200 || wire != "4" {
		t.Fatalf("%d %s wire %q", code, b, wire)
	}
	if ids := messagesOf(t, b); len(ids) != 1 || ids[0] != q.ID {
		t.Fatalf("held poll answered %v", ids)
	}
	if took < 250*time.Millisecond || took > 5*time.Second {
		t.Fatalf("answered after %s", took)
	}
	if c := h.s.ChannelCounters(); c["longpoll_waiting"] != 0 {
		t.Fatalf("counters after the poll: %v", c)
	}
}

// Nothing arrives: the answer is the empty page when wait_ms is over; a
// poll with rows, or with wait_ms 0, is answered at once.
func TestLongPollTimeoutAndImmediate(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	code, b, _, took := longPoll(t, h, bob, "4", map[string]any{"wait_ms": 400})
	if code != 200 || len(messagesOf(t, b)) != 0 || took < 350*time.Millisecond {
		t.Fatalf("%d %s after %s", code, b, took)
	}
	code, b, _, took = longPoll(t, h, bob, "4", map[string]any{"wait_ms": 0})
	if code != 200 || took > 2*time.Second {
		t.Fatalf("wait_ms 0: %d %s after %s", code, b, took)
	}
	q := h.queue(t, bob, uniqueCT(16))
	code, b, _, took = longPoll(t, h, bob, "4", map[string]any{"wait_ms": 20_000})
	if ids := messagesOf(t, b); code != 200 || len(ids) != 1 || ids[0] != q.ID || took > 2*time.Second {
		t.Fatalf("a poll with a row: %d %v after %s", code, ids, took)
	}
}

// One long poll per AID: a newer one ends the older with the empty page.
func TestLongPollPreemption(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	var wg sync.WaitGroup
	var firstTook time.Duration
	var firstIDs []int64
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, b, _, took := longPoll(t, h, bob, "4", map[string]any{"wait_ms": 20_000})
		firstTook, firstIDs = took, messagesOf(t, b)
	}()
	time.Sleep(300 * time.Millisecond)
	go func() {
		time.Sleep(300 * time.Millisecond)
		if _, err := h.store.QueueEnvelope(bob.AID(), testEnvelope(t, bob.AID(), uniqueCT(16))); err != nil {
			t.Error(err)
		}
	}()
	_, b, _, _ := longPoll(t, h, bob, "4", map[string]any{"wait_ms": 20_000})
	wg.Wait()
	if len(firstIDs) != 0 || firstTook > 3*time.Second {
		t.Fatalf("the older poll: %v after %s", firstIDs, firstTook)
	}
	if ids := messagesOf(t, b); len(ids) != 1 {
		t.Fatalf("the newer poll: %v", ids)
	}
}

// Wire 3 keeps its body: wait_ms is an unknown member (7.4). Wire 4 bounds
// it at 25 000.
func TestLongPollWireRules(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	code, b, wire, _ := longPoll(t, h, bob, "3", map[string]any{"wait_ms": 1000})
	if code != 400 || wire != "3" || !bytes.Contains(b, []byte(`"bad_request"`)) {
		t.Fatalf("wire 3 with wait_ms: %d %s %q", code, b, wire)
	}
	code, b, wire, _ = longPoll(t, h, bob, "4", map[string]any{"wait_ms": aghub.MaxWaitMS + 1})
	if code != 400 || wire != "4" || !bytes.Contains(b, []byte(`"bad_request"`)) || !bytes.Contains(b, []byte("25000")) {
		t.Fatalf("wait_ms above the bound: %d %s %q", code, b, wire)
	}
	code, b, wire, _ = longPoll(t, h, bob, "4", map[string]any{"wait_ms": -1})
	if code != 400 || wire != "4" {
		t.Fatalf("negative wait_ms: %d %s", code, b)
	}
	code, b, wire, _ = longPoll(t, h, bob, "3", map[string]any{})
	if code != 200 || wire != "3" {
		t.Fatalf("a wire-3 poll: %d %s %q", code, b, wire)
	}
}

// A long poll writes the liveness at most once an hour; a short poll
// writes it every time, as before (3.1.9).
func TestLongPollLiveness(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	long := time.Now().Add(-6 * time.Hour)
	if err := h.store.SetLastSeenForTest(bob.AID(), long); err != nil {
		t.Fatal(err)
	}
	h.store.SeenThrottleForgetForTest(bob.AID())
	longPoll(t, h, bob, "4", map[string]any{"wait_ms": 0})
	if l, _ := h.store.LivenessOf(bob.AID()); l.Quiet {
		t.Fatalf("after the first long poll: %+v", l)
	}
	if err := h.store.SetLastSeenForTest(bob.AID(), long); err != nil {
		t.Fatal(err)
	}
	longPoll(t, h, bob, "4", map[string]any{"wait_ms": 0})
	if l, _ := h.store.LivenessOf(bob.AID()); !l.Quiet {
		t.Fatalf("a second long poll within the hour wrote the liveness: %+v", l)
	}
	longPoll(t, h, bob, "4", map[string]any{})
	if l, _ := h.store.LivenessOf(bob.AID()); l.Quiet {
		t.Fatalf("a short poll did not write the liveness: %+v", l)
	}
}

// A held long poll ended by a key event answers 401 key_retired, and one
// ended by a deregistration 401 unauthorized, at once and never an empty
// 200 (review L-2).
func TestLongPollEndedByKeyEventOrDeregistration(t *testing.T) {
	h := newPushHub(t, fastChannels)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.store.StartDeregWatcher(ctx); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, reason string
		act          func(c *identity.Controller)
	}{
		{"key event", "key_retired", func(c *identity.Controller) {
			if err := identitytest.Rotate(c, uint64(time.Now().UnixMilli())); err != nil {
				t.Error(err)
				return
			}
			register(t, h.srv, c, "agent", nil)
		}},
		{"deregistration", "unauthorized", func(c *identity.Controller) {
			code, b := signedDo(t, h.srv, c, "deregister", http.MethodPost, "/agents/"+c.AID()+"/deregister", map[string]any{})
			if code != http.StatusOK {
				t.Errorf("deregister: %d %s", code, b)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := h.agent(t, "agent")
			type answer struct {
				code int
				body []byte
				took time.Duration
			}
			done := make(chan answer, 1)
			req := signedRequest(t, h.srv, c, relayauth.ActionPoll, http.MethodPost, "/relay/poll", map[string]any{"wait_ms": 20_000})
			req.Header.Set("X-ANet-Wire", "4")
			go func() {
				start := time.Now()
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					done <- answer{}
					return
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				done <- answer{resp.StatusCode, b, time.Since(start)}
			}()
			time.Sleep(300 * time.Millisecond)
			tc.act(c)
			a := <-done
			if a.code != http.StatusUnauthorized || !bytes.Contains(a.body, []byte(`"`+tc.reason+`"`)) || a.took > 10*time.Second {
				t.Fatalf("%d %s after %s, want 401 %s", a.code, a.body, a.took, tc.reason)
			}
		})
	}
}
