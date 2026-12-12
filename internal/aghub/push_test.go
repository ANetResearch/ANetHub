package aghub_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"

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

var _ = websocket.StatusNormalClosure
