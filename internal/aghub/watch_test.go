package aghub_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/seal"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

// Connectivity v2, 3.2: the watch channel, hub side (SR-16, N-5).

// dialWatch opens h's watch channel and reads hello.
func (h *pushHub) dialWatch(t *testing.T) *wsClient {
	t.Helper()
	c, resp, err := h.dialWS(t, aghub.WatchPath, aghub.WatchSubprotocol, nil)
	if err != nil {
		t.Fatalf("watch upgrade: %v (%s)", err, respStatus(resp))
	}
	hello := c.expect("hello")
	if hello.num("v") != 4 || hello.str("hub") != h.aid || len(hello) != 3 {
		t.Fatalf("watch hello %v", hello)
	}
	return c
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// dackExp is the exp of the stored confirmation of handle, or 0.
func dackExp(t *testing.T, h *pushHub, handle []byte) int64 {
	t.Helper()
	exp, err := h.store.DAckExpForTest(handle)
	if err != nil {
		t.Fatal(err)
	}
	return exp
}

// One row: queued at once, done with the dack when the recipient acks with
// its confirmation; the pushed done does not shorten the stored dack, the
// node's got does; then the hub closes 4000.
func TestWatchQueuedDoneGot(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	q := h.queue(t, bob, uniqueCT(32))
	handle, dack := random(seal.HandleLen), random(seal.DAckLen)

	w := h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "items": []map[string]any{{"rid": b64(q.RID), "handle": b64(handle)}}})
	st := w.expect("status")
	if it := st.items(); len(it) != 1 || it[0].str("rid") != b64(q.RID) || it[0].str("state") != "queued" || it[0].str("dack") != "" {
		t.Fatalf("status %v", st)
	}

	p := h.dialPush(t)
	p.subscribe(bob, 0)
	p.mailIDs(bob.AID(), 1)
	p.send(map[string]any{"t": "ack", "ref": 1, "aid": bob.AID(), "items": []map[string]any{
		{"id": q.ID, "handle": b64(handle), "dack": b64(dack)}}})
	p.expect("acked")

	done := w.expect("status")
	if it := done.items(); len(it) != 1 || it[0].str("state") != "done" || it[0].str("dack") != b64(dack) {
		t.Fatalf("done %v", done)
	}
	if exp := dackExp(t, h, handle); exp < time.Now().Add(aghub.DAckTTL-time.Hour).UnixMilli() {
		t.Fatalf("the pushed done shortened the stored dack to %s", time.Until(time.UnixMilli(exp)))
	}
	w.send(map[string]any{"t": "got", "rids": []string{b64(q.RID)}})
	w.closedWith(4000)
	if exp := dackExp(t, h, handle); exp > time.Now().Add(aghub.DAckFetchedTTL+time.Minute).UnixMilli() {
		t.Fatalf("got left the stored dack for %s", time.Until(time.UnixMilli(exp)))
	}
}

// A row acked without a confirmation is unknown; every item final and no
// done: the hub closes 4000 at once.
func TestWatchUnknown(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	q1, q2 := h.queue(t, bob, uniqueCT(32)), h.queue(t, bob, uniqueCT(32))
	w := h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "items": []map[string]any{
		{"rid": b64(q1.RID), "handle": b64(random(16))}, {"rid": b64(q2.RID), "handle": b64(random(16))}}})
	if st := w.expect("status"); len(st.items()) != 2 {
		t.Fatalf("status %v", st)
	}
	if _, err := h.store.RelayAck(bob.AID(), []int64{q1.ID}); err != nil {
		t.Fatal(err)
	}
	if st := w.expect("status"); len(st.items()) != 1 || st.items()[0].str("state") != "unknown" || st.items()[0].str("rid") != b64(q1.RID) {
		t.Fatalf("after the ack: %v", st)
	}
	if _, err := h.store.RelayAck(bob.AID(), []int64{q2.ID}); err != nil {
		t.Fatal(err)
	}
	w.expect("status")
	w.closedWith(4000)

	// Rows that were never here: unknown at once, and closed.
	w = h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "items": []map[string]any{{"rid": b64(random(16)), "handle": b64(random(16))}}})
	if st := w.expect("status"); st.items()[0].str("state") != "unknown" {
		t.Fatalf("%v", st)
	}
	w.closedWith(4000)
}

// The expiry sweep publishes on the bus: a watched row that expires is
// unknown.
func TestWatchExpiry(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	q := h.queue(t, bob, uniqueCT(32))
	w := h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "items": []map[string]any{{"rid": b64(q.RID), "handle": b64(random(16))}}})
	w.expect("status")
	if n, err := h.store.PurgeExpiredRelay(time.Millisecond, time.Now().Add(time.Hour)); err != nil || n != 1 {
		t.Fatalf("purge %d %v", n, err)
	}
	if st := w.expect("status"); st.items()[0].str("state") != "unknown" {
		t.Fatalf("%v", st)
	}
	w.closedWith(4000)
}

// The upgrade: anonymous (no identity header), wire 4, the subprotocol; the
// frames strict; exactly one watch frame; got only for this connection's
// rids.
func TestWatchRefusals(t *testing.T) {
	h := newPushHub(t, fastChannels)
	for _, hdr := range []string{"X-Anet-Aid", "X-Anet-Ts", "X-Anet-Seq", "X-Anet-Sig"} {
		_, resp, err := h.dialWS(t, aghub.WatchPath, aghub.WatchSubprotocol, http.Header{hdr: {"x"}})
		if err == nil || resp == nil || resp.StatusCode != 400 {
			t.Fatalf("%s: %v %s", hdr, err, respStatus(resp))
		}
		b, _ := io.ReadAll(resp.Body)
		if !bytes.Contains(b, []byte(`"identity_headers_not_allowed"`)) {
			t.Fatalf("%s: %s", hdr, b)
		}
	}
	_, resp, err := h.dialWS(t, aghub.WatchPath, aghub.WatchSubprotocol, http.Header{"X-Anet-Wire": {"3"}})
	if err == nil || resp == nil || resp.StatusCode != 426 {
		t.Fatalf("wire 3: %v %s", err, respStatus(resp))
	}
	rid, handle := b64(random(16)), b64(random(16))
	for _, tc := range []struct{ name, frame, reason string }{
		{"got first", `{"t":"got","rids":["` + rid + `"]}`, "bad_frame"},
		{"unknown member", `{"t":"watch","items":[{"rid":"` + rid + `","handle":"` + handle + `"}],"x":1}`, "bad_frame"},
		{"item member", `{"t":"watch","items":[{"rid":"` + rid + `","handle":"` + handle + `","via_hub":"x"}]}`, "bad_frame"},
		{"no items", `{"t":"watch","items":[]}`, "bad_frame"},
		{"short rid", `{"t":"watch","items":[{"rid":"AAAA","handle":"` + handle + `"}]}`, "bad_frame"},
		{"65 items", `{"t":"watch","items":[` + strings.Repeat(`{"rid":"`+rid+`","handle":"`+handle+`"},`, 64) +
			`{"rid":"` + rid + `","handle":"` + handle + `"}]}`, "bad_frame"},
		{"via not an AID", `{"t":"watch","items":[{"rid":"` + rid + `","handle":"` + handle + `"}],"via_hub":"x"}`, "bad_frame"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := h.dialWatch(t)
			w.send([]byte(tc.frame))
			if e := w.expect("err"); e.str("reason") != tc.reason {
				t.Fatalf("%v", e)
			}
			w.closedWith(4400)
		})
	}
	bob := h.agent(t, "bob")
	q := h.queue(t, bob, uniqueCT(8))
	w := h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "items": []map[string]any{{"rid": b64(q.RID), "handle": handle}}})
	w.expect("status")
	w.send(map[string]any{"t": "watch", "items": []map[string]any{{"rid": b64(q.RID), "handle": handle}}})
	if e := w.expect("err"); e.str("reason") != "bad_frame" {
		t.Fatalf("a second watch: %v", e)
	}
	w.closedWith(4400)
	w = h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "items": []map[string]any{{"rid": b64(q.RID), "handle": handle}}})
	w.expect("status")
	w.send(map[string]any{"t": "got", "rids": []string{rid}})
	if e := w.expect("err"); e.str("reason") != "bad_frame" {
		t.Fatalf("got for another row: %v", e)
	}
	w.closedWith(4400)
}

// The hub's limits of a watch (N-5): 10 seconds to the watch frame (4401),
// a lifetime (4000), the per-address and total budgets, the /relay/status
// bucket for new connections.
func TestWatchLimits(t *testing.T) {
	h := newPushHub(t, aghub.ChannelTimings{Tick: 20 * time.Millisecond, SubDeadline: 200 * time.Millisecond,
		WatchLife: 600 * time.Millisecond})
	w := h.dialWatch(t)
	w.closedWith(4401)

	bob := h.agent(t, "bob")
	q := h.queue(t, bob, uniqueCT(8))
	w = h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "items": []map[string]any{{"rid": b64(q.RID), "handle": b64(random(16))}}})
	w.expect("status")
	start := time.Now()
	w.closedWith(4000)
	if d := time.Since(start); d < 300*time.Millisecond {
		t.Fatalf("closed after %s, before the lifetime", d)
	}

	h.s.SetChannelLimits(aghub.ChannelLimits{PushMax: 10, PushMaxProxied: 10, WatchMax: 2, WatchMaxProxied: 100})
	from := func(ip string) http.Header { return http.Header{"X-Real-Ip": {ip}} }
	for i := 0; i < 2; i++ {
		if _, _, err := h.dialWS(t, aghub.WatchPath, aghub.WatchSubprotocol, from("192.0.2.7")); err != nil {
			t.Fatal(err)
		}
	}
	_, resp, err := h.dialWS(t, aghub.WatchPath, aghub.WatchSubprotocol, from("192.0.2.8"))
	if err == nil || resp.StatusCode != 503 {
		t.Fatalf("over the total: %v %s", err, respStatus(resp))
	}
	// The /relay/status bucket of an address: 50 at once.
	h.s.SetChannelLimits(aghub.ChannelLimits{PushMax: 10, PushMaxProxied: 10, WatchMax: 1000, WatchMaxProxied: 1000})
	var limited atomic.Int32
	for i := 0; i < 60; i++ {
		_, resp, err := h.dialWS(t, aghub.WatchPath, aghub.WatchSubprotocol, from("192.0.2.9"))
		if err != nil && resp != nil && resp.StatusCode == 429 {
			limited.Add(1)
		}
	}
	if limited.Load() == 0 {
		t.Fatal("60 watch connections from one address at once were all taken")
	}
	c := h.s.ChannelCounters()
	if c["watch_refused"] == 0 {
		t.Fatalf("counters %v", c)
	}
}

// fakeFed is a delivery peer whose /fed/v3/relay-status answers from the
// store of another test hub.
type fakeFed struct {
	peer  string
	store *aghub.Store
	asked atomic.Int32
}

func (f *fakeFed) DeliveryPeers() []string        { return []string{f.peer} }
func (f *fakeFed) IsDeliveryPeer(aid string) bool { return aid == f.peer }
func (f *fakeFed) DeliveryPeerAt(string) string   { return "" }
func (f *fakeFed) Forward(context.Context, string, []byte, string) (*http.Response, error) {
	return nil, io.EOF
}
func (f *fakeFed) Bucket(context.Context, string, []byte) (*http.Response, error) { return nil, io.EOF }
func (f *fakeFed) RelayStatus(_ context.Context, _ string, body []byte) (*http.Response, error) {
	f.asked.Add(1)
	var req aghub.FedRelayStatusRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	items := make([]aghub.StatusItem, len(req.Items))
	for i, it := range req.Items {
		r, _ := base64.RawURLEncoding.DecodeString(it.RID)
		hd, _ := base64.RawURLEncoding.DecodeString(it.Handle)
		items[i] = aghub.StatusItem{RID: r, Handle: hd}
	}
	res, err := f.store.RelayStatus(items)
	if err != nil {
		return nil, err
	}
	out := aghub.RelayStatusResponse{Items: make([]aghub.RelayStatusResult, len(res))}
	for i, r := range res {
		out.Items[i].State = r.State
		if r.DAck != nil {
			out.Items[i].DAck = base64.RawURLEncoding.EncodeToString(r.DAck)
		}
	}
	b, _ := json.Marshal(out)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{}}, nil
}

// A row queued at a peer hub (via_hub): without an event channel the hub
// asks the peer on the schedule (5, 15, 30, 60 s, then every minute) and
// pushes the change; with one (a gone event on the bus) at once.
func TestWatchViaHub(t *testing.T) {
	peer := newPushHubAs(t, newHubIdentity(t), fastChannels)
	h := newPushHub(t, aghub.ChannelTimings{Tick: 100 * time.Millisecond})
	fed := &fakeFed{peer: peer.aid, store: peer.store}
	h.s.SetFederation(fed)
	bob := peer.agent(t, "bob")
	q := peer.queue(t, bob, uniqueCT(8))
	handle, dack := random(16), random(80)

	w := h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "via_hub": peer.aid,
		"items": []map[string]any{{"rid": b64(q.RID), "handle": b64(handle)}}})
	if st := w.expect("status"); st.items()[0].str("state") != "queued" {
		t.Fatalf("%v", st)
	}
	if _, err := peer.store.StoreDAcks(bob.AID(), []aghub.AckItem{{ID: q.ID, Handle: handle, DAck: dack}}); err != nil {
		t.Fatal(err)
	}
	// The schedule's first ask is 5 seconds after the watch frame.
	f, err := w.readWithin(8 * time.Second)
	if err != nil || f.items()[0].str("state") != "done" || f.items()[0].str("dack") != b64(dack) {
		t.Fatalf("%v %v", f, err)
	}
	w.send(map[string]any{"t": "got", "rids": []string{b64(q.RID)}})
	w.closedWith(4000)

	// With the peer's event channel: a gone event (package H2 publishes
	// it on this hub's bus) is answered at once.
	q2 := peer.queue(t, bob, uniqueCT(8))
	w = h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "via_hub": peer.aid,
		"items": []map[string]any{{"rid": b64(q2.RID), "handle": b64(random(16))}}})
	w.expect("status")
	if _, err := peer.store.RelayAck(bob.AID(), []int64{q2.ID}); err != nil {
		t.Fatal(err)
	}
	h.s.PeerRowsGone([][]byte{q2.RID})
	f, err = w.readWithin(2 * time.Second)
	if err != nil || f.items()[0].str("state") != "unknown" {
		t.Fatalf("after the gone event: %v %v", f, err)
	}

	// A via_hub this hub does not deliver to: unknown at once.
	w = h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "via_hub": "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y",
		"items": []map[string]any{{"rid": b64(q2.RID), "handle": b64(random(16))}}})
	if st := w.expect("status"); st.items()[0].str("state") != "unknown" {
		t.Fatalf("%v", st)
	}
	w.closedWith(4000)
}

// A peer that does not answer the first ask: the watch ends 4503 without a
// status, and the node asks /relay/status (3.2, "Fallback"); a frame above
// 64 KiB ends the connection 1009.
func TestWatchPeerDownAndFrameLimit(t *testing.T) {
	h := newPushHub(t, fastChannels)
	peer := newHubIdentity(t)
	h.s.SetFederation(&failingFed{fakeFed{peer: peer.AID}})
	w := h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "via_hub": peer.AID,
		"items": []map[string]any{{"rid": b64(random(16)), "handle": b64(random(16))}}})
	w.closedWith(4503)

	w = h.dialWatch(t)
	w.send([]byte(`{"t":"watch","items":[],"x":"` + strings.Repeat("a", 64<<10) + `"}`))
	w.closedWith(1009)
}

// SR-16 for a row queued at a peer hub (review M-3): the peer cuts its dack
// when this hub asks, so this hub keeps the dack it was given until got. A
// status frame lost with the connection is recovered by /relay/status (and
// by a new watch) after the peer's copy is gone; got, or the fetch by
// /relay/status, cuts the kept dack to 10 minutes.
func TestWatchViaHubKeepsTheDAckUntilGot(t *testing.T) {
	peer := newPushHubAs(t, newHubIdentity(t), fastChannels)
	h := newPushHub(t, fastChannels)
	h.s.SetFederation(&fakeFed{peer: peer.aid, store: peer.store})
	bob := peer.agent(t, "bob")
	fetched := func() int64 { return time.Now().Add(aghub.DAckFetchedTTL + time.Minute).UnixMilli() }
	done := func(t *testing.T) (aghub.Queued, []byte, []byte) {
		q := peer.queue(t, bob, uniqueCT(8))
		handle, dack := random(16), random(80)
		if _, err := peer.store.StoreDAcks(bob.AID(), []aghub.AckItem{{ID: q.ID, Handle: handle, DAck: dack}}); err != nil {
			t.Fatal(err)
		}
		return q, handle, dack
	}
	watch := func(t *testing.T, q aghub.Queued, handle []byte) *wsClient {
		w := h.dialWatch(t)
		w.send(map[string]any{"t": "watch", "via_hub": peer.aid,
			"items": []map[string]any{{"rid": b64(q.RID), "handle": b64(handle)}}})
		return w
	}
	status := func(t *testing.T, q aghub.Queued, handle []byte) aghub.RelayStatusResult {
		b, _ := json.Marshal(aghub.RelayStatusRequest{Items: []aghub.RelayStatusItem{{RID: b64(q.RID), Handle: b64(handle), ViaHub: peer.aid}}})
		req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/relay/status", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ANet-Wire", "3")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out aghub.RelayStatusResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != 200 || len(out.Items) != 1 {
			t.Fatalf("/relay/status: %d %v", resp.StatusCode, err)
		}
		return out.Items[0]
	}

	t.Run("status frame lost", func(t *testing.T) {
		q, handle, dack := done(t)
		w := watch(t, q, handle)
		if st := w.expect("status"); st.items()[0].str("dack") != b64(dack) {
			t.Fatalf("%v", st)
		}
		// The connection dies before the node processes the frame; the
		// peer's dack was cut at the ask and is gone 10 minutes later.
		w.ws.CloseNow()
		if exp, _ := peer.store.DAckExpForTest(handle); exp == 0 || exp > fetched() {
			t.Fatalf("the peer's dack expires at %d", exp)
		}
		if err := peer.store.ExpireDAckForTest(handle); err != nil {
			t.Fatal(err)
		}
		if exp, _ := h.store.DAckExpForTest(handle); exp < time.Now().Add(aghub.DAckTTL-time.Hour).UnixMilli() {
			t.Fatalf("the kept dack expires at %d", exp)
		}
		// A new watch of the row answers from the kept dack, and so does
		// /relay/status, which then cuts it.
		w = watch(t, q, handle)
		if st := w.expect("status"); st.items()[0].str("state") != "done" || st.items()[0].str("dack") != b64(dack) {
			t.Fatalf("a new watch: %v", st)
		}
		w.ws.CloseNow()
		if r := status(t, q, handle); r.State != "done" || r.DAck != b64(dack) {
			t.Fatalf("/relay/status: %+v", r)
		}
		if exp, _ := h.store.DAckExpForTest(handle); exp == 0 || exp > fetched() {
			t.Fatalf("after the fetch the kept dack expires at %d", exp)
		}
	})

	t.Run("got cuts", func(t *testing.T) {
		q, handle, _ := done(t)
		w := watch(t, q, handle)
		w.expect("status")
		w.send(map[string]any{"t": "got", "rids": []string{b64(q.RID)}})
		w.closedWith(4000)
		if exp, _ := h.store.DAckExpForTest(handle); exp == 0 || exp > fetched() {
			t.Fatalf("after got the kept dack expires at %d", exp)
		}
	})
}

// flakyFed is a fakeFed whose status asks fail while fail is set.
type flakyFed struct {
	fakeFed
	fail atomic.Bool
}

func (f *flakyFed) RelayStatus(ctx context.Context, peer string, body []byte) (*http.Response, error) {
	if f.fail.Load() {
		return nil, io.ErrUnexpectedEOF
	}
	return f.fakeFed.RelayStatus(ctx, peer, body)
}

// A later ask at the peer that fails keeps the watch open and sends
// nothing; the next ask that succeeds pushes the change (rev 5, 3.2).
func TestWatchViaHubLaterAskFails(t *testing.T) {
	peer := newPushHubAs(t, newHubIdentity(t), fastChannels)
	h := newPushHub(t, fastChannels)
	fed := &flakyFed{fakeFed: fakeFed{peer: peer.aid, store: peer.store}}
	h.s.SetFederation(fed)
	bob := peer.agent(t, "bob")
	q := peer.queue(t, bob, uniqueCT(8))
	handle, dack := random(16), random(80)
	w := h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "via_hub": peer.aid,
		"items": []map[string]any{{"rid": b64(q.RID), "handle": b64(handle)}}})
	if st := w.expect("status"); st.items()[0].str("state") != "queued" {
		t.Fatalf("%v", st)
	}
	fed.fail.Store(true)
	h.s.PeerRowsGone([][]byte{q.RID})
	w.quiet(300 * time.Millisecond)
	fed.fail.Store(false)
	if _, err := peer.store.StoreDAcks(bob.AID(), []aghub.AckItem{{ID: q.ID, Handle: handle, DAck: dack}}); err != nil {
		t.Fatal(err)
	}
	h.s.PeerRowsGone([][]byte{q.RID})
	f, err := w.readWithin(2 * time.Second)
	if err != nil || f.items()[0].str("state") != "done" || f.items()[0].str("dack") != b64(dack) {
		t.Fatalf("after a failed ask: %v %v", f, err)
	}
	if fed.asked.Load() < 2 {
		t.Fatalf("%d asks", fed.asked.Load())
	}
}
