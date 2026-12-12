package aghub_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ANetResearch/ANetCore/identity/identitytest"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

// Connectivity v2, 3.1.3 to 3.1.7: the sub's checks, frames, delivery, flow
// control and keep-alive.

// The checks of a sub, case by case (8.1 "sub signature cases").
func TestPushSubRefusals(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	p := h.dialPush(t)

	otherNonce := bytes.Repeat([]byte{1}, 32)
	p.subRefused(p.subFrame(bob, subSpec{nonce: otherNonce}), "unauthorized")
	p.subRefused(p.subFrame(bob, subSpec{hubAID: "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"}), "unauthorized")
	p.subRefused(p.subFrame(bob, subSpec{authority: "hub.example.org"}), "bad_authority")
	p.subRefused(p.subFrame(bob, subSpec{ts: time.Now().Add(-6 * time.Minute)}), "unauthorized")
	p.subRefused(p.subFrame(bob, subSpec{ts: time.Now().Add(6 * time.Minute)}), "unauthorized")
	p.subRefused(p.subFrame(bob, subSpec{sigSeq: u64(bob.CurrentSeq() + 1)}), "unauthorized")
	stranger, err := aghub.NewAgentForTest()
	if err != nil {
		t.Fatal(err)
	}
	p.subRefused(p.subFrame(stranger, subSpec{}), "unknown_aid")

	// A captured sub: on its own connection again it is replayed (RC1);
	// on another connection the nonce differs.
	sub := p.subFrame(bob, subSpec{})
	p.send(sub)
	p.expect("sub_ok")
	p.subRefused(sub, "replayed")
	other := h.dialPush(t)
	other.subRefused(sub, "unauthorized")
	// A sub whose ts is below the floor RC1 took from the accepted one,
	// within the skew and correctly signed: ts_stale.
	other.subRefused(other.subFrame(bob, subSpec{ts: signingNow().Add(-time.Minute)}), "ts_stale")

	// A retired key: bob rotates; a sub signed with the old key is
	// unauthorized, and the subscription it had ends with sub_err
	// unauthorized (the push channel has no key_retired, 3.1.10).
	old := bob.Snapshot()
	if err := identitytest.Rotate(bob, uint64(time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	register(t, h.srv, bob, "bob", nil)
	if f := p.expect("sub_err"); f.str("reason") != "unauthorized" || f.str("aid") != bob.AID() {
		t.Fatalf("the subscription signed with the retired key: %v", f)
	}
	ts := uint64(signingNow().UnixMilli())
	sig, seq := old.Sign(pushPreimage(t, bob.AID(), h.aid, ts, other.nonce, h.authority))
	other.subRefused(map[string]any{"t": "sub", "aid": bob.AID(), "seq": seq, "ts": ts, "authority": h.authority,
		"sig": relayauth.EncodeSig(sig), "after": 0}, "unauthorized")
	other.subscribe(bob, 0)
}

// A key event ends the subscription with unauthorized and deletes no row;
// a sub under the new key is accepted on the same connection and receives
// the rows (rev 5, 3.1.3).
func TestPushReSubAfterKeyEvent(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	q := h.queue(t, bob, uniqueCT(8))
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	p.mailIDs(bob.AID(), 1)
	if err := identitytest.Rotate(bob, uint64(time.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	register(t, h.srv, bob, "bob", nil)
	if f := p.expect("sub_err"); f.str("reason") != "unauthorized" {
		t.Fatalf("after the key event: %v", f)
	}
	if n, _ := h.store.RelayPending(bob.AID()); n != 1 {
		t.Fatalf("%d rows queued after the key event, want 1", n)
	}
	p.subscribe(bob, 0)
	if ids := p.mailIDs(bob.AID(), 1); ids[0] != q.ID {
		t.Fatalf("after the re-sub: %v", ids)
	}
}

// A deregistration ends the subscription: sub_err unknown_aid.
func TestPushDeregistrationEndsSubscription(t *testing.T) {
	h := newPushHub(t, fastChannels)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := h.store.StartDeregWatcher(ctx); err != nil {
		t.Fatal(err)
	}
	bob := h.agent(t, "bob")
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	code, b := signedDo(t, h.srv, bob, "deregister", http.MethodPost, "/agents/"+bob.AID()+"/deregister", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("deregister: %d %s", code, b)
	}
	if f := p.expect("sub_err"); f.str("reason") != "unknown_aid" {
		t.Fatalf("after the deregistration: %v", f)
	}
}

// Frames are decoded strictly: anything else is err bad_frame and close
// 4400 (3.1.4, CORE-E7).
func TestPushFrameStrictness(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	aid := bob.AID()
	for _, tc := range []struct {
		name  string
		frame string
	}{
		{"not JSON", `{"t":`},
		{"not an object", `["sub"]`},
		{"no t", `{"aid":"` + aid + `"}`},
		{"unknown t", `{"t":"hello"}`},
		{"unknown member", `{"t":"unsub","aid":"` + aid + `","x":1}`},
		{"member case", `{"T":"unsub","aid":"` + aid + `"}`},
		{"duplicate member", `{"t":"unsub","aid":"` + aid + `","aid":"` + aid + `"}`},
		{"missing member", `{"t":"redo","aid":"` + aid + `"}`},
		{"null member", `{"t":"redo","aid":"` + aid + `","after":null}`},
		{"wrong type", `{"t":"redo","aid":"` + aid + `","after":"1"}`},
		{"not an integer", `{"t":"redo","aid":"` + aid + `","after":1.5}`},
		{"exponent", `{"t":"redo","aid":"` + aid + `","after":1e3}`},
		{"negative", `{"t":"redo","aid":"` + aid + `","after":-1}`},
		{"above 2^53-1", `{"t":"redo","aid":"` + aid + `","after":9007199254740992}`},
		{"U+0000", `{"t":"unsub","aid":"` + aid + `\u0000"}`},
		{"not an AID", `{"t":"unsub","aid":"bafyx"}`},
		{"trailing data", `{"t":"unsub","aid":"` + aid + `"} {}`},
		{"sig length", `{"t":"sub","aid":"` + aid + `","seq":0,"ts":1,"authority":"a","sig":"x","after":0}`},
		{"empty authority", `{"t":"sub","aid":"` + aid + `","seq":0,"ts":1,"authority":"","sig":"` + strings.Repeat("A", 86) + `","after":0}`},
		{"long authority", `{"t":"sub","aid":"` + aid + `","seq":0,"ts":1,"authority":"` + strings.Repeat("a", 256) + `","sig":"` + strings.Repeat("A", 86) + `","after":0}`},
		{"defer without ids", `{"t":"defer","aid":"` + aid + `","ids":[]}`},
		{"defer id above 2^53-1", `{"t":"defer","aid":"` + aid + `","ids":[9007199254740992]}`},
		{"ack without items", `{"t":"ack","ref":1,"aid":"` + aid + `"}`},
		{"invalid UTF-8", "{\"t\":\"unsub\",\"aid\":\"\xff\"}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := h.dialPush(t)
			p.send([]byte(tc.frame))
			if f := p.expect("err"); f.str("reason") != "bad_frame" {
				t.Fatalf("err %v", f)
			}
			p.closedWith(4400)
		})
	}
	t.Run("binary message", func(t *testing.T) {
		p := h.dialPush(t)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := p.ws.Write(ctx, websocket.MessageBinary, []byte(`{"t":"unsub"}`)); err != nil {
			t.Fatal(err)
		}
		p.expect("err")
		p.closedWith(4400)
	})
	t.Run("frame above 1 MiB", func(t *testing.T) {
		p := h.dialPush(t)
		p.subscribe(bob, 0)
		// The hub may close before the whole frame is written.
		_ = p.ws.Write(context.Background(), websocket.MessageText, []byte(`{"t":"unsub","aid":"`+strings.Repeat("a", 1<<20)+`"}`))
		p.closedWith(websocket.StatusMessageTooBig)
	})
}

// ack, defer, redo and notice_req for an AID the connection does not carry
// are err not_subscribed; an ack item that decodes but fails the item
// checks (an id of 0) refuses the whole frame with err bad_ack_item and its
// index, deletes nothing and keeps the connection (DLV-W-14); a schema
// violation inside an item is bad_frame with close 4400 (3.1.4, rev 5).
func TestPushNotSubscribedAndBadAckItem(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob, carol := h.agent(t, "bob"), h.agent(t, "carol")
	q := h.queue(t, bob, uniqueCT(16))
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	p.mailIDs(bob.AID(), 1)
	for _, f := range []map[string]any{
		{"t": "ack", "ref": 3, "aid": carol.AID(), "items": []map[string]any{{"id": 1}}},
		{"t": "defer", "aid": carol.AID(), "ids": []int{1}},
		{"t": "redo", "aid": carol.AID(), "after": 0},
		{"t": "notice_req", "aid": carol.AID()},
	} {
		p.send(f)
		if e := p.expect("err"); e.str("reason") != "not_subscribed" || e.str("aid") != carol.AID() {
			t.Fatalf("%v: %v", f["t"], e)
		}
	}
	p.send(map[string]any{"t": "ack", "ref": 9, "aid": bob.AID(), "items": []map[string]any{
		{"id": q.ID}, {"id": 0}}})
	e := p.expect("err")
	if e.str("reason") != "bad_ack_item" || e.num("item") != 1 || e.num("ref") != 9 {
		t.Fatalf("bad item: %v", e)
	}
	if n, _ := h.store.RelayPending(bob.AID()); n != 1 {
		t.Fatalf("a refused ack deleted %d rows", 1-n)
	}
	p.send(map[string]any{"t": "notice_req", "aid": bob.AID()})
	if n := p.expect("notice"); n.str("notice") == "" || n.str("aid") != bob.AID() {
		t.Fatalf("notice %v", n)
	}
	p.send(map[string]any{"t": "unsub", "aid": bob.AID()})
	p.send(map[string]any{"t": "notice_req", "aid": bob.AID()})
	if e := p.expect("err"); e.str("reason") != "not_subscribed" {
		t.Fatalf("after unsub: %v", e)
	}
	handle, dack := b64(random(16)), b64(random(80))
	for name, items := range map[string][]map[string]any{
		"no items":         {},
		"a short handle":   {{"id": q.ID, "handle": "AAAA", "dack": dack}},
		"a short dack":     {{"id": q.ID, "handle": handle, "dack": "AAAA"}},
		"handle only":      {{"id": q.ID, "handle": handle}},
		"no id":            {{"handle": handle, "dack": dack}},
		"padded handle":    {{"id": q.ID, "handle": handle + "==", "dack": dack}},
		"1001 items":       make([]map[string]any, 1001),
		"id above 2^53-1":  {{"id": uint64(1) << 53}},
		"an unknown field": {{"id": q.ID, "x": 1}},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "1001 items" {
				for i := range items {
					items[i] = map[string]any{"id": i + 1}
				}
			}
			c := h.dialPush(t)
			c.subscribe(bob, 0)
			c.send(map[string]any{"t": "ack", "ref": 1, "aid": bob.AID(), "items": items})
			for {
				f := c.read()
				if f.str("t") == "mail" {
					continue
				}
				if f.str("t") != "err" || f.str("reason") != "bad_frame" {
					t.Fatalf("%v", f)
				}
				break
			}
			c.closedWith(4400)
			if n, _ := h.store.RelayPending(bob.AID()); n != 1 {
				t.Fatalf("a bad frame deleted a row")
			}
		})
	}
}

// The backlog in ascending order, in pages of at most 100 items; new rows
// committed together go in one frame; a resubscription from a cursor gets
// only the rows above it.
func TestPushOrderPagesCoalescingResume(t *testing.T) {
	h := newPushHub(t, aghub.ChannelTimings{Tick: 20 * time.Millisecond, Coalesce: 300 * time.Millisecond})
	bob := h.agent(t, "bob")
	var want []int64
	for i := 0; i < 250; i++ {
		want = append(want, h.queue(t, bob, uniqueCT(8)).ID)
	}
	p := h.dialPush(t)
	if ok := p.subscribe(bob, 0); ok.num("pending") != 250 {
		t.Fatalf("sub_ok %v", ok)
	}
	var got []int64
	for _, wantItems := range []int{100, 100, 50} {
		f := p.expect("mail")
		if len(f.items()) != wantItems || (f["more"] == true) != (wantItems == 100) {
			t.Fatalf("page of %d items, more %v; want %d", len(f.items()), f["more"], wantItems)
		}
		for _, it := range f.items() {
			got = append(got, it.num("id"))
		}
	}
	if !equalIDs(got, want) {
		t.Fatal("the backlog is not in ascending id order")
	}
	// Three rows within the coalescing time: one frame.
	var more []int64
	for i := 0; i < 3; i++ {
		more = append(more, h.queue(t, bob, uniqueCT(8)).ID)
	}
	f := p.expect("mail")
	if len(f.items()) != 3 {
		t.Fatalf("three rows came in %d items", len(f.items()))
	}
	// Resume: a new connection from the cursor of the first page.
	q := h.dialPush(t)
	ok := q.subscribe(bob, uint64(want[99]))
	if ok.num("pending") != 153 {
		t.Fatalf("pending from the cursor: %v", ok)
	}
	if f := q.expect("mail"); f.items()[0].num("id") != want[100] {
		t.Fatalf("resumed at %d", f.items()[0].num("id"))
	}
	p.expect("moved")
}

func equalIDs(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Flow control: at most 1000 items or 16 MiB of inline bytes in flight per
// subscription; acks and defers free room; a large envelope is announced
// without env (3.1.5, 3.1.6).
func TestPushWindowAndLargeEnvelopes(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	big := h.queue(t, bob, uniqueCT(aghub.PushInlineMax+1))
	// Rows of just under PushInlineMax bytes: 64 fill the byte window.
	ct := aghub.PushInlineMax - 200
	var ids []int64
	for i := 0; i < 66; i++ {
		ids = append(ids, h.queue(t, bob, uniqueCT(ct)).ID)
	}
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	first := p.expect("mail")
	if it := first.items()[0]; it.num("id") != big.ID || it.str("env") != "" || it.num("size") <= aghub.PushInlineMax {
		t.Fatalf("the large envelope: %v", it)
	}
	var sent []int64
	for _, it := range first.items()[1:] {
		sent = append(sent, it.num("id"))
	}
	// Read until the window is full (a slow run under -race may pause
	// between frames), then nothing more may come.
	size := int64(len(testEnvelope(t, bob.AID(), make([]byte, ct))))
	for int64(len(sent))*size+size <= 16<<20 {
		f, err := p.readWithin(10 * time.Second)
		if err != nil {
			t.Fatalf("%d rows in flight, then %v", len(sent), err)
		}
		for _, it := range f.items() {
			sent = append(sent, it.num("id"))
		}
	}
	p.quiet(500 * time.Millisecond)
	if inline := int64(len(sent)) * size; inline > 16<<20 || inline+size <= 16<<20 {
		t.Fatalf("%d rows (%d bytes) in flight, want the 16 MiB window full", len(sent), inline)
	}
	// A defer frees room: the next row follows.
	p.send(map[string]any{"t": "defer", "aid": bob.AID(), "ids": []int64{sent[0]}})
	f := p.expect("mail")
	if f.items()[0].num("id") != ids[len(sent)] {
		t.Fatalf("after the defer: %v", f.items()[0])
	}
	// redo from below the deferred row offers it again, and every row
	// above it; at most once in 10 seconds.
	p.send(map[string]any{"t": "redo", "aid": bob.AID(), "after": sent[0] - 1})
	f = p.expect("mail")
	if f.items()[0].num("id") != sent[0] {
		t.Fatalf("redo offered %v first", f.items()[0])
	}
	p.send(map[string]any{"t": "redo", "aid": bob.AID(), "after": 0})
	for {
		e := p.read()
		if e.str("t") == "mail" {
			continue
		}
		if e.str("t") != "err" || e.str("reason") != "rate_limited" {
			t.Fatalf("a second redo: %v", e)
		}
		break
	}
}

// The item window: 1000 rows in flight, then nothing until acks free room.
func TestPushItemWindow(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	n := int64(1100)
	if _, err := h.store.SetQuota(bob.AID(), aghub.QuotaChange{NonContactMsgs: &n}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for i := 0; i < 1050; i++ {
		ids = append(ids, h.queue(t, bob, uniqueCT(4)).ID)
	}
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	got := p.mailIDs(bob.AID(), 1000)
	if len(got) != 1000 {
		t.Fatalf("%d items", len(got))
	}
	p.quiet(300 * time.Millisecond)
	p.ack(bob.AID(), 1, got[:10]...)
	if more := p.mailIDs(bob.AID(), 10); more[0] != ids[1000] || len(more) != 10 {
		t.Fatalf("after the ack: %v", more)
	}
	p.quiet(200 * time.Millisecond)
}

// One AID on two connections: the newer sub wins and the older connection
// is told moved; it no longer receives that AID's mail.
func TestPushMoved(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob, carol := h.agent(t, "bob"), h.agent(t, "carol")
	p1 := h.dialPush(t)
	p1.subscribe(bob, 0)
	p1.subscribe(carol, 0)
	p2 := h.dialPush(t)
	p2.subscribe(bob, 0)
	if m := p1.expect("moved"); m.str("aid") != bob.AID() {
		t.Fatalf("moved %v", m)
	}
	q := h.queue(t, bob, uniqueCT(8))
	if ids := p2.mailIDs(bob.AID(), 1); ids[0] != q.ID {
		t.Fatal("the newer connection did not get the mail")
	}
	qc := h.queue(t, carol, uniqueCT(8))
	if ids := p1.mailIDs(carol.AID(), 1); ids[0] != qc.ID {
		t.Fatal("the older connection lost carol too")
	}
}

// 64 subscriptions per connection; a 65th is sub_limit.
func TestPushSubLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("registers 65 agents")
	}
	h := newPushHub(t, fastChannels)
	l := aghub.DefaultLimits()
	l.RegisterBurst = 200
	if err := h.s.SetLimits(l); err != nil {
		t.Fatal(err)
	}
	p := h.dialPush(t)
	for i := 0; i < aghub.PushMaxSubs; i++ {
		p.subscribe(h.agent(t, "a"+strconv.Itoa(i)), 0)
	}
	p.subRefused(p.subFrame(h.agent(t, "last"), subSpec{}), "sub_limit")
}

// 120 sub frames per connection per minute; the next is err rate_limited.
func TestPushSubRate(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	p := h.dialPush(t)
	bad := p.subFrame(bob, subSpec{authority: "elsewhere.example"})
	for i := 0; i < aghub.PushSubsPerMinute; i++ {
		p.subRefused(bad, "bad_authority")
	}
	p.send(bad)
	if e := p.expect("err"); e.str("reason") != "rate_limited" || e.str("aid") != bob.AID() {
		t.Fatalf("the 121st sub: %v", e)
	}
}

// A node that stops answering pings is closed 4408 after the silence; one
// that answers is not.
func TestPushSilenceAndPing(t *testing.T) {
	h := newPushHub(t, aghub.ChannelTimings{Tick: 20 * time.Millisecond, Heartbeat: 100 * time.Millisecond,
		Silence: 400 * time.Millisecond, SubDeadline: 5 * time.Second})
	bob := h.agent(t, "bob")
	live := h.dialPush(t)
	live.subscribe(bob, 0)
	// The reader answers pings: a second of reading, no close.
	live.quiet(time.Second)

	// Not reading: the library sends no pong.
	h.noReader = true
	c, _, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, nil)
	h.noReader = false
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	c.closedWith(4408)
}

// Shutdown: every push connection receives bye shutdown and is closed;
// a new upgrade is refused 503 shutdown.
func TestPushShutdown(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { h.s.ShutdownChannels(ctx); close(done) }()
	b := p.expect("bye")
	if b.str("reason") != "shutdown" || b.num("retry_after") == 0 {
		t.Fatalf("bye %v", b)
	}
	p.closedWith(4503)
	<-done
	_, resp, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, nil)
	if err == nil || resp == nil || resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("an upgrade after the shutdown: %v %s", err, respStatus(resp))
	}
}

// The budgets of 3.1.6 at upgrade: the push total, the proxied budget,
// pending per address and subscribed per address; each refusal is the
// wire-3 body with Retry-After.
func TestPushBudgets(t *testing.T) {
	h := newPushHub(t, aghub.ChannelTimings{Tick: 20 * time.Millisecond, SubDeadline: 10 * time.Second})
	refused := func(hdr http.Header, status int, reason string) {
		t.Helper()
		_, resp, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, hdr)
		if err == nil || resp == nil || resp.StatusCode != status || resp.Header.Get("Retry-After") == "" {
			t.Fatalf("want %d %s: %v %s", status, reason, err, respStatus(resp))
		}
		var body struct{ Reason string }
		_ = json.NewDecoder(resp.Body).Decode(&body)
		if body.Reason != reason {
			t.Fatalf("reason %q, want %s", body.Reason, reason)
		}
	}
	from := func(ip string) http.Header { return http.Header{"X-Real-Ip": {ip}} }
	// 16 pending from one address; the 17th is 429.
	for i := 0; i < aghub.PushPendingPerAddr; i++ {
		if _, resp, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, from("198.51.100.1")); err != nil {
			t.Fatalf("connection %d: %v %s", i, err, respStatus(resp))
		}
	}
	refused(from("198.51.100.1"), 429, "rate_limited")
	// The test server's peer is loopback: every connection counts against
	// the proxied budget too.
	h.s.SetChannelLimits(aghub.ChannelLimits{PushMax: 1000, PushMaxProxied: 17, WatchMax: 10, WatchMaxProxied: 10})
	if _, _, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, from("198.51.100.2")); err != nil {
		t.Fatal(err)
	}
	refused(from("198.51.100.3"), 503, "overloaded")
	h.s.SetChannelLimits(aghub.ChannelLimits{PushMax: 17, PushMaxProxied: 1000, WatchMax: 10, WatchMaxProxied: 10})
	refused(from("198.51.100.4"), 503, "overloaded")
	// IPv6: per /64 and per /48.
	h.s.SetChannelLimits(aghub.ChannelLimits{PushMax: 5000, PushMaxProxied: 5000, WatchMax: 10, WatchMaxProxied: 10})
	if _, _, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, from("2001:db8:1:2::1")); err != nil {
		t.Fatal(err)
	}
	c := h.s.ChannelCounters()
	if c["push_conns"] != 18 || c["push_conns_pending"] != 18 || c["push_refused"] != 3 {
		t.Fatalf("counters %v", c)
	}
}

// Liveness: written at the sub, then at most once an hour while subscribed
// (3.1.9).
func TestPushLivenessWriteRate(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	long := time.Now().Add(-6 * time.Hour)
	if err := h.store.SetLastSeenForTest(bob.AID(), long); err != nil {
		t.Fatal(err)
	}
	h.store.SeenThrottleForgetForTest(bob.AID())
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	if l, _ := h.store.LivenessOf(bob.AID()); l.Quiet || l.LastSeen == "" {
		t.Fatalf("after the sub: %+v", l)
	}
	if err := h.store.SetLastSeenForTest(bob.AID(), long); err != nil {
		t.Fatal(err)
	}
	q := h.dialPush(t)
	q.subscribe(bob, 0)
	if l, _ := h.store.LivenessOf(bob.AID()); !l.Quiet {
		t.Fatalf("a second sub within the hour wrote the liveness again: %+v", l)
	}
}

// The witness notice: in sub_ok, on notice_req, and when the hub signs a
// new one for the subscribed AID.
func TestPushNotices(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	p := h.dialPush(t)
	ok := p.subscribe(bob, 0)
	first := ok.str("notice")
	if first == "" {
		t.Fatalf("sub_ok without a notice: %v", ok)
	}
	// Eleven minutes later the cached notice is due again.
	if err := h.store.AgeNoticeForTest(bob.AID(), 11*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.RefreshNotices(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := p.expect("notice")
	if n.str("notice") == "" || n.str("notice") == first {
		t.Fatalf("renewed notice %v", n)
	}
}

// The periodic notice: at least every 30 minutes, here shortened.
func TestPushNoticeEvery(t *testing.T) {
	h := newPushHub(t, aghub.ChannelTimings{Tick: 20 * time.Millisecond, Heartbeat: 50 * time.Millisecond,
		NoticeEvery: 200 * time.Millisecond})
	bob := h.agent(t, "bob")
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	if n := p.expect("notice"); n.str("notice") == "" {
		t.Fatalf("notice %v", n)
	}
}

// ack, defer, unsub and notice_req share a token bucket per connection
// (review M-1): past the burst a frame is answered err rate_limited and
// not processed, and a node that keeps sending above the rate is closed
// 4429, whatever frames the refill lets through between the refusals.
func TestPushFrameRateLimit(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob, carol := h.agent(t, "bob"), h.agent(t, "carol")
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	frame := []byte(`{"t":"notice_req","aid":"` + carol.AID() + `"}`)
	go func() {
		for i := 0; i < 100_000; i++ {
			if p.ws.Write(context.Background(), websocket.MessageText, frame) != nil {
				return
			}
		}
	}()
	answered, limited := 0, 0
	for {
		f, err := p.readWithin(10 * time.Second)
		if err != nil {
			if got := websocket.CloseStatus(err); got != 4429 {
				t.Fatalf("ended with %v, want close 4429", err)
			}
			break
		}
		switch f.str("reason") {
		case "not_subscribed":
			answered++
		case "rate_limited":
			limited++
		default:
			t.Fatalf("frame %v", f)
		}
	}
	if answered < aghub.PushFrameBurst || limited != aghub.PushLimitedClose-1 {
		t.Fatalf("%d frames answered and %d refused before the close", answered, limited)
	}
}

// notice_req is answered at most once a minute per subscription; an ack of
// rows that are not queued answers acked 0 without changing anything.
func TestPushNoticeReqRateAndEmptyAck(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	p.send(map[string]any{"t": "notice_req", "aid": bob.AID()})
	p.expect("notice")
	p.send(map[string]any{"t": "notice_req", "aid": bob.AID()})
	if e := p.expect("err"); e.str("reason") != "rate_limited" || e.str("aid") != bob.AID() {
		t.Fatalf("a second notice_req: %v", e)
	}
	q := h.queue(t, bob, uniqueCT(8))
	p.mailIDs(bob.AID(), 1)
	if a := p.ack(bob.AID(), 4, q.ID+1000, q.ID+1001); a.num("acked") != 0 || a.num("stored") != 0 {
		t.Fatalf("an ack of absent rows: %v", a)
	}
	if n, _ := h.store.RelayPending(bob.AID()); n != 1 {
		t.Fatalf("%d rows queued, want 1", n)
	}
	if a := p.ack(bob.AID(), 5, q.ID); a.num("acked") != 1 {
		t.Fatalf("an ack of the queued row: %v", a)
	}
}

// A connection without an accepted sub may send frames of at most 4 KiB
// (review L-5); after its first sub the limit is 1 MiB.
func TestPushPendingReadLimit(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	big := func() []byte {
		ids := make([]string, 700)
		for i := range ids {
			ids[i] = strconv.Itoa(1_000_000 + i)
		}
		return []byte(`{"t":"defer","aid":"` + bob.AID() + `","ids":[` + strings.Join(ids, ",") + `]}`)
	}()
	if len(big) <= 4<<10 {
		t.Fatalf("the frame is %d bytes", len(big))
	}
	p := h.dialPush(t)
	_ = p.ws.Write(context.Background(), websocket.MessageText, big)
	p.closedWith(websocket.StatusMessageTooBig)

	p = h.dialPush(t)
	p.subscribe(bob, 0)
	p.send(big)
	p.send(map[string]any{"t": "notice_req", "aid": bob.AID()})
	if n := p.expect("notice"); n.str("aid") != bob.AID() {
		t.Fatalf("after a large frame: %v", n)
	}
}

// Shutdown has a budget of its own (review L-6): connections whose peers do
// not answer the close are ended when it is spent, so the HTTP server's
// shutdown that follows keeps its full time.
func TestPushShutdownEndsSilentPeers(t *testing.T) {
	h := newPushHub(t, fastChannels)
	h.noReader = true
	for i := 0; i < 3; i++ {
		if _, _, err := h.dialWS(t, aghub.PushPath, aghub.PushSubprotocol, nil); err != nil {
			t.Fatal(err)
		}
	}
	h.noReader = false
	w := h.dialWatch(t)
	_ = w
	deadline := time.Now().Add(2 * time.Second)
	for h.s.LiveChannelsForTest() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	h.s.ShutdownChannels(ctx)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("shutdown took %s with peers that do not answer the close", d)
	}
	if n := h.s.LiveChannelsForTest(); n != 0 {
		t.Fatalf("%d connections still served after the shutdown", n)
	}
}

// Acks of 1,000 absent ids are paid by item count (review F-3): the burst
// of 200 tokens pays for about 20 such frames; the rest are answered err
// rate_limited and not processed (with the frame's ref and aid when the
// frame was decoded, that is when its first token was there).
func TestPushAckChargedByItems(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	p := h.dialPush(t)
	p.subscribe(bob, 0)
	items := make([]map[string]any, 1000)
	for i := range items {
		items[i] = map[string]any{"id": 9_000_000 + i}
	}
	const frames = 40
	for i := 1; i <= frames; i++ {
		p.send(map[string]any{"t": "ack", "ref": i, "aid": bob.AID(), "items": items})
	}
	acked, limited, withRef := 0, 0, 0
	for acked+limited < frames {
		f := p.read()
		switch {
		case f.str("t") == "acked":
			acked++
		case f.str("t") == "err" && f.str("reason") == "rate_limited":
			if f.num("ref") != 0 && f.str("aid") == bob.AID() {
				withRef++
			}
			limited++
		default:
			t.Fatalf("frame %v", f)
		}
	}
	if acked > 30 || limited < 10 || withRef == 0 {
		t.Fatalf("%d frames of 1,000 ids processed and %d refused (%d with ref and aid)", acked, limited, withRef)
	}
}
