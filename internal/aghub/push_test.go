package aghub_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
	"github.com/ANetResearch/ANetCore/seal"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

// Connectivity v2, 3.1: the push channel, hub side.

// hello states the hub's own AID (the node compares it with the AID it
// pinned, SR-1), a fresh nonce, the inline limit, the ping interval and the
// roster seq; sub_ok counts the rows above the cursor and carries the
// notice; a row queued afterwards arrives in a mail frame; an ack with a
// confirmation deletes the row and stores the confirmation.
func TestPushSubscribeReceiveAck(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	first := h.queue(t, bob, uniqueCT(64))

	p := h.dialPush(t)
	if p.hello.num("v") != 4 || p.hello.str("hub") != h.aid || p.hello.num("inline_max") != aghub.PushInlineMax ||
		p.hello.num("hb") != 25 || p.hello.num("roster_seq") != 0 || p.hello.num("ts") == 0 {
		t.Fatalf("hello %v", p.hello)
	}
	if other := h.dialPush(t); bytes.Equal(other.nonce, p.nonce) {
		t.Fatal("two connections got one nonce")
	}
	ok := p.subscribe(bob, 0)
	if ok.num("pending") != 1 || ok.str("notice") == "" {
		t.Fatalf("sub_ok %v", ok)
	}
	if ids := p.mailIDs(bob.AID(), 1); ids[0] != first.ID {
		t.Fatalf("backlog %v, want [%d]", ids, first.ID)
	}
	second := h.queue(t, bob, uniqueCT(64))
	m := p.expect("mail")
	it := m.items()
	if len(it) != 1 || it[0].num("id") != second.ID || it[0].str("env") == "" || m["more"] != false {
		t.Fatalf("mail %v", m)
	}
	env, err := base64.RawURLEncoding.DecodeString(it[0].str("env"))
	if err != nil || int64(len(env)) != it[0].num("size") || it[0].num("at") == 0 {
		t.Fatalf("mail item %v", it[0])
	}

	handle, dack := make([]byte, seal.HandleLen), make([]byte, seal.DAckLen)
	_, _ = rand.Read(handle)
	_, _ = rand.Read(dack)
	p.send(map[string]any{"t": "ack", "ref": 7, "aid": bob.AID(), "items": []map[string]any{
		{"id": first.ID}, {"id": second.ID, "handle": base64.RawURLEncoding.EncodeToString(handle),
			"dack": base64.RawURLEncoding.EncodeToString(dack)}}})
	acked := p.expect("acked")
	if acked.num("ref") != 7 || acked.num("acked") != 2 || acked.num("stored") != 1 || acked.str("aid") != bob.AID() {
		t.Fatalf("acked %v", acked)
	}
	if n, err := h.store.RelayPending(bob.AID()); err != nil || n != 0 {
		t.Fatalf("mailbox after the ack: %d %v", n, err)
	}
	res, err := h.store.RelayStatus([]aghub.StatusItem{{RID: second.RID, Handle: handle}})
	if err != nil || res[0].State != aghub.RelayStatusDone || !bytes.Equal(res[0].DAck, dack) {
		t.Fatalf("status of the acked row: %+v %v", res, err)
	}
}

// The upgrade: wire 4 only (a wire-3 caller gets the 426 that names wire 4),
// a WebSocket upgrade with the subprotocol, and no relayauth headers.
func TestPushUpgradeRefusals(t *testing.T) {
	h := newPushHub(t, fastChannels)
	for _, tc := range []struct {
		name   string
		hdr    http.Header
		status int
	}{
		{"wire 3", http.Header{"X-Anet-Wire": {"3"}}, 426},
		{"no wire", http.Header{"X-Anet-Wire": {""}}, 426},
		{"wire 5", http.Header{"X-Anet-Wire": {"5"}}, 400},
		{"identity headers", http.Header{"X-Anet-Aid": {"bafyx"}}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, resp, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, tc.hdr)
			if err == nil || resp == nil || resp.StatusCode != tc.status || resp.Header.Get("X-ANet-Wire") == "" {
				t.Fatalf("%v %s", err, respStatus(resp))
			}
		})
	}
	_, resp, err := h.dialWS(t, aghub.PushPath, "anet.other", nil)
	if err == nil || resp == nil || resp.StatusCode != 400 {
		t.Fatalf("another subprotocol: %v %s", err, respStatus(resp))
	}
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+aghub.PushPath, nil)
	req.Header.Set("X-ANet-Wire", "4")
	code, body, _ := send(t, req)
	if code != 400 || !bytes.Contains(body, []byte(`"bad_request"`)) {
		t.Fatalf("a GET without upgrade: %d %s", code, body)
	}
	req, _ = http.NewRequest(http.MethodGet, h.srv.URL+aghub.PushPath, nil)
	req.Header.Set("X-ANet-Wire", "3")
	code, body, hdr := send(t, req)
	if code != 426 || !bytes.Contains(body, []byte(`"required_wire":4`)) || !bytes.Contains(body, []byte(`"required_anet":"0.4.0"`)) ||
		hdr.Get("X-ANet-Wire") != "3" {
		t.Fatalf("a wire-3 GET: %d %s %v", code, body, hdr)
	}
}

// The refusals of 3.1.2 as amended in rev 5, in their order, on both
// channels (review L-4): non-GET 404 not_found; wire 3 or none 426
// wire_too_old; wire 5 400 wire_too_new; no upgrade or no subprotocol 400
// bad_request, never 426.
func TestChannelUpgradeRefusalsRev5(t *testing.T) {
	h := newPushHub(t, fastChannels)
	for _, path := range []string{aghub.PushPath, aghub.WatchPath} {
		for _, tc := range []struct {
			name, method, wire string
			upgrade            bool
			status             int
			reason             string
		}{
			{"POST", http.MethodPost, "4", true, 404, "not_found"},
			// On the API mux the wire contract answers every wire-3
			// request to /v4/* first (7.4, the /v4/* row): 426.
			{"POST wire 3", http.MethodPost, "3", true, 426, "wire_too_old"},
			{"wire 3", http.MethodGet, "3", true, 426, "wire_too_old"},
			{"no wire", http.MethodGet, "", true, 426, "wire_too_old"},
			{"wire 5", http.MethodGet, "5", true, 400, "wire_too_new"},
			{"no upgrade", http.MethodGet, "4", false, 400, "bad_request"},
			{"no upgrade, wire 3", http.MethodGet, "3", false, 426, "wire_too_old"},
		} {
			t.Run(path+" "+tc.name, func(t *testing.T) {
				req, _ := http.NewRequest(tc.method, h.srv.URL+path, nil)
				if tc.wire != "" {
					req.Header.Set("X-ANet-Wire", tc.wire)
				}
				if tc.upgrade {
					req.Header.Set("Connection", "Upgrade")
					req.Header.Set("Upgrade", "websocket")
					req.Header.Set("Sec-WebSocket-Version", "13")
					req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
				}
				code, body, _ := send(t, req)
				if code != tc.status || !bytes.Contains(body, []byte(`"`+tc.reason+`"`)) {
					t.Fatalf("%d %s, want %d %s", code, body, tc.status, tc.reason)
				}
			})
		}
	}
}

// No valid sub within the deadline: closed 4401.
func TestPushSubDeadline(t *testing.T) {
	h := newPushHub(t, aghub.ChannelTimings{Tick: 20 * time.Millisecond, SubDeadline: 300 * time.Millisecond})
	p := h.dialPush(t)
	start := time.Now()
	p.closedWith(4401)
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Fatalf("closed after %s", d)
	}
}

// hello states the roster seq the roster seam gives (package of the
// roster); 0 without a roster.
func TestPushHelloRosterSeq(t *testing.T) {
	h := newPushHub(t, fastChannels)
	h.s.SetRosterSeq(func() uint64 { return 7 })
	if p := h.dialPush(t); p.hello.num("roster_seq") != 7 {
		t.Fatalf("hello %v", p.hello)
	}
}

// A standby mailbox (3.3.6) is subscribed with the key history its row
// holds, also when its notice is stale; the sub writes nothing of it (N-4),
// and the AID has no notice from this hub: notice_error not_witness when
// asked.
func TestPushStandbyMailbox(t *testing.T) {
	h := newPushHub(t, fastChannels)
	standby, err := aghub.NewAgentForTest()
	if err != nil {
		t.Fatal(err)
	}
	kel, err := identity.MarshalKEL(standby.KEL())
	if err != nil {
		t.Fatal(err)
	}
	var lookups atomic.Int32
	h.s.SetStandbyMailboxes(func(aid string) ([]byte, bool, error) {
		lookups.Add(1)
		if aid != standby.AID() {
			return nil, false, nil
		}
		return kel, true, nil
	})
	p := h.dialPush(t)
	ok := p.subscribe(standby, 0)
	if ok.str("notice") != "" || ok.num("pending") != 0 {
		t.Fatalf("sub_ok of a standby AID %v", ok)
	}
	p.send(map[string]any{"t": "notice_req", "aid": standby.AID()})
	if n := p.expect("notice"); n.str("notice_error") != "not_witness" || n.str("notice") != "" {
		t.Fatalf("notice of a standby AID %v", n)
	}
	if l, err := h.store.LivenessOf(standby.AID()); err == nil && l.LastSeen != "" {
		t.Fatalf("the sub of a standby AID wrote a liveness %+v", l)
	}
	stranger, err := aghub.NewAgentForTest()
	if err != nil {
		t.Fatal(err)
	}
	p.subRefused(p.subFrame(stranger, subSpec{}), "unknown_aid")
	// The standby sub reads the row when it is verified and again after
	// the claim; the stranger's once.
	if n := lookups.Load(); n != 3 {
		t.Fatalf("%d standby lookups, want 3", n)
	}
}

// A standby subscription ends when its row changes under it (review M-2):
// H2 calls StandbyChanged after every write or deletion of a standby row,
// and the subscription is checked against the row again: a new key history
// ends it with unauthorized, a deleted row with unknown_aid; a write that
// keeps the key history leaves it alone.
func TestPushStandbyRevocation(t *testing.T) {
	h := newPushHub(t, fastChannels)
	standby, err := aghub.NewAgentForTest()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	rows := map[string][]byte{}
	setRow := func() {
		kel, err := identity.MarshalKEL(standby.KEL())
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		rows[standby.AID()] = kel
		mu.Unlock()
	}
	setRow()
	h.s.SetStandbyMailboxes(func(aid string) ([]byte, bool, error) {
		mu.Lock()
		defer mu.Unlock()
		kel, ok := rows[aid]
		return kel, ok, nil
	})
	p := h.dialPush(t)
	p.subscribe(standby, 0)
	h.s.StandbyChanged(standby.AID())
	p.quiet(300 * time.Millisecond)

	if err := identitytest.Rotate(standby, uint64(time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	setRow()
	h.s.StandbyChanged(standby.AID())
	if f := p.expect("sub_err"); f.str("reason") != "unauthorized" || f.str("aid") != standby.AID() {
		t.Fatalf("after a new key history: %v", f)
	}
	p.subscribe(standby, 0)

	mu.Lock()
	delete(rows, standby.AID())
	mu.Unlock()
	h.s.StandbyChanged(standby.AID())
	if f := p.expect("sub_err"); f.str("reason") != "unknown_aid" {
		t.Fatalf("after the row was deleted: %v", f)
	}
	p.send(map[string]any{"t": "notice_req", "aid": standby.AID()})
	if e := p.expect("err"); e.str("reason") != "not_subscribed" {
		t.Fatalf("the ended subscription still answers: %v", e)
	}
}

// An ack sent after a key event is not executed under the ended
// subscription (review L-1): the key history is read again first.
func TestPushAckAfterKeyEvent(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	q := h.queue(t, bob, uniqueCT(8))
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	p.mailIDs(bob.AID(), 1)
	// The key history changes in the store without the hook that would
	// tell the connection, as if the ack had overtaken it.
	if err := identitytest.Rotate(bob, uint64(time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	kel, err := identity.MarshalKEL(bob.KEL())
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetAgentKELForTest(bob.AID(), kel); err != nil {
		t.Fatal(err)
	}
	p.send(map[string]any{"t": "ack", "ref": 1, "aid": bob.AID(), "items": []map[string]any{{"id": q.ID}}})
	if f := p.expect("sub_err"); f.str("reason") != "unauthorized" {
		t.Fatalf("an ack after the key event: %v", f)
	}
	if n, _ := h.store.RelayPending(bob.AID()); n != 1 {
		t.Fatal("the ack deleted the row under the ended subscription")
	}
}
