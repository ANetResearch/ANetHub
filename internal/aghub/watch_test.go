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

	"github.com/ANetResearch/ANetCore/identity"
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
	// extra, when set, is a second delivery peer answered from the same
	// store.
	extra string
}

func (f *fakeFed) DeliveryPeers() []string { return []string{f.peer} }
func (f *fakeFed) IsDeliveryPeer(aid string) bool {
	return aid == f.peer || (f.extra != "" && aid == f.extra)
}
func (f *fakeFed) DeliveryPeerAt(string) string { return "" }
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

// viaScene is a watching hub h with one delivery peer whose /fed/v3
// relay-status answers from the peer's store (and cuts there, as a real
// peer does), and a second delivery peer answered from the same store.
type viaScene struct {
	peer, h *pushHub
	fed     *flakyFed
	other   string
	bob     *identity.Controller
}

func newViaScene(t *testing.T) *viaScene {
	peer := newPushHubAs(t, newHubIdentity(t), fastChannels)
	h := newPushHub(t, fastChannels)
	other := newHubIdentity(t).AID
	fed := &flakyFed{fakeFed: fakeFed{peer: peer.aid, store: peer.store, extra: other}}
	h.s.SetFederation(fed)
	return &viaScene{peer: peer, h: h, fed: fed, other: other, bob: peer.agent(t, "bob")}
}

// delivered queues a row for bob at the peer and acks it with a dack.
func (v *viaScene) delivered(t *testing.T) (aghub.Queued, []byte, []byte) {
	q := v.peer.queue(t, v.bob, uniqueCT(8))
	handle, dack := random(16), random(80)
	if _, err := v.peer.store.StoreDAcks(v.bob.AID(), []aghub.AckItem{{ID: q.ID, Handle: handle, DAck: dack}}); err != nil {
		t.Fatal(err)
	}
	return q, handle, dack
}

func (v *viaScene) watch(t *testing.T, q aghub.Queued, handle []byte) *wsClient {
	w := v.h.dialWatch(t)
	w.send(map[string]any{"t": "watch", "via_hub": v.peer.aid,
		"items": []map[string]any{{"rid": b64(q.RID), "handle": b64(handle)}}})
	return w
}

// status is the sender's POST /relay/status at h for one item.
func (v *viaScene) status(t *testing.T, q aghub.Queued, handle []byte, via string) aghub.RelayStatusResult {
	b, _ := json.Marshal(aghub.RelayStatusRequest{Items: []aghub.RelayStatusItem{{RID: b64(q.RID), Handle: b64(handle), ViaHub: via}}})
	req, _ := http.NewRequest(http.MethodPost, v.h.srv.URL+"/relay/status", bytes.NewReader(b))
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

func within10Minutes(exp int64) bool {
	return exp > 0 && exp <= time.Now().Add(aghub.DAckFetchedTTL+time.Minute).UnixMilli()
}

// Custody of a peer's dack (3.2, rev 5; review M-3): a watcher that
// disconnects between the ask and got loses nothing. The peer cut its copy
// at the ask and it is gone; two hours later a new watch and /relay/status
// answer done from relay_dack_via without asking the peer, and the fetch
// cuts the copy to 10 minutes. A local query and a query naming another
// via_hub never return the copy. got cuts it to 10 minutes.
func TestWatchViaHubCustody(t *testing.T) {
	v := newViaScene(t)
	q, handle, dack := v.delivered(t)
	w := v.watch(t, q, handle)
	if st := w.expect("status"); st.items()[0].str("state") != "done" || st.items()[0].str("dack") != b64(dack) {
		t.Fatalf("%v", st)
	}
	w.ws.CloseNow() // the frame was lost with the connection: no got
	if exp, _ := v.peer.store.DAckExpForTest(handle); !within10Minutes(exp) {
		t.Fatalf("the peer's dack expires at %d, want within 10 minutes", exp)
	}
	if err := v.peer.store.ExpireDAckForTest(handle); err != nil {
		t.Fatal(err)
	}
	if exp, _ := v.h.store.DAckViaExpForTest(handle, v.peer.aid); exp < time.Now().Add(aghub.DAckTTL-time.Minute).UnixMilli() {
		t.Fatalf("the copy expires at %d, want in 7 days", exp)
	}
	if exp, _ := v.h.store.DAckExpForTest(handle); exp != 0 {
		t.Fatal("the copy entered relay_dack")
	}
	if err := v.h.store.AgeDAckViaForTest(2 * time.Hour); err != nil {
		t.Fatal(err)
	}
	asked := v.fed.asked.Load()

	w = v.watch(t, q, handle)
	if st := w.expect("status"); st.items()[0].str("state") != "done" || st.items()[0].str("dack") != b64(dack) {
		t.Fatalf("a new watch two hours later: %v", st)
	}
	w.ws.CloseNow()
	if r := v.status(t, q, handle, ""); r.State != "unknown" {
		t.Fatalf("a local query returned the copy: %+v", r)
	}
	if r := v.status(t, q, handle, v.other); r.State != "unknown" {
		t.Fatalf("a query naming another via_hub returned the copy: %+v", r)
	}
	if r := v.status(t, q, handle, v.peer.aid); r.State != "done" || r.DAck != b64(dack) {
		t.Fatalf("/relay/status two hours later: %+v", r)
	}
	// Only the query naming the other via_hub asked; the new watch and
	// /relay/status answered from the copy.
	if n := v.fed.asked.Load() - asked; n != 1 {
		t.Fatalf("the peer was asked %d times, want 1", n)
	}
	if exp, _ := v.h.store.DAckViaExpForTest(handle, v.peer.aid); !within10Minutes(exp) {
		t.Fatalf("after the fetch the copy expires at %d", exp)
	}

	// got cuts the copy.
	q2, handle2, _ := v.delivered(t)
	w = v.watch(t, q2, handle2)
	w.expect("status")
	if exp, _ := v.h.store.DAckViaExpForTest(handle2, v.peer.aid); within10Minutes(exp) {
		t.Fatal("the pushed status shortened the copy")
	}
	w.send(map[string]any{"t": "got", "rids": []string{b64(q2.RID)}})
	w.closedWith(4000)
	if exp, _ := v.h.store.DAckViaExpForTest(handle2, v.peer.aid); !within10Minutes(exp) {
		t.Fatalf("after got the copy expires at %d", exp)
	}
}

// A failed commit of the copy sends no done: on the first ask the watch
// closes 4503 without a status; on a later ask the watch stays and the next
// ask after the store recovers pushes done (3.2, rev 5).
func TestWatchViaHubFailedSaveSendsNoDone(t *testing.T) {
	v := newViaScene(t)
	if err := v.h.store.FailDAckViaSavesForTest(true); err != nil {
		t.Fatal(err)
	}
	q, handle, _ := v.delivered(t)
	w := v.watch(t, q, handle)
	w.closedWith(4503)

	q2 := v.peer.queue(t, v.bob, uniqueCT(8))
	handle2, dack2 := random(16), random(80)
	w = v.watch(t, q2, handle2)
	if st := w.expect("status"); st.items()[0].str("state") != "queued" {
		t.Fatalf("%v", st)
	}
	if _, err := v.peer.store.StoreDAcks(v.bob.AID(), []aghub.AckItem{{ID: q2.ID, Handle: handle2, DAck: dack2}}); err != nil {
		t.Fatal(err)
	}
	v.h.s.PeerRowsGone([][]byte{q2.RID})
	w.quiet(300 * time.Millisecond)
	if err := v.h.store.FailDAckViaSavesForTest(false); err != nil {
		t.Fatal(err)
	}
	v.h.s.PeerRowsGone([][]byte{q2.RID})
	f, err := w.readWithin(2 * time.Second)
	if err != nil || f.items()[0].str("state") != "done" || f.items()[0].str("dack") != b64(dack2) {
		t.Fatalf("after the store recovered: %v %v", f, err)
	}
	if n, _ := v.h.store.DAckViaRowsForTest(v.peer.aid); n != 1 {
		t.Fatalf("%d copies kept, want 1", n)
	}
}

// A copy ends with its 7 days: then the peer is asked again, and the
// janitor's purge deletes it.
func TestWatchViaHubCopyExpires(t *testing.T) {
	v := newViaScene(t)
	q, handle, _ := v.delivered(t)
	w := v.watch(t, q, handle)
	w.expect("status")
	w.ws.CloseNow()
	if err := v.peer.store.ExpireDAckForTest(handle); err != nil {
		t.Fatal(err)
	}
	if err := v.h.store.AgeDAckViaForTest(aghub.DAckTTL + time.Minute); err != nil {
		t.Fatal(err)
	}
	if r := v.status(t, q, handle, v.peer.aid); r.State != "unknown" {
		t.Fatalf("after 7 days: %+v", r)
	}
	if _, err := v.h.store.PurgeExpiredDAcks(time.Now()); err != nil {
		t.Fatal(err)
	}
	if n, _ := v.h.store.DAckViaRowsForTest(""); n != 0 {
		t.Fatalf("%d copies after the purge", n)
	}
}

// A peer's gone frame wakes only the watches of rows forwarded to that
// peer: the same rid reported by another member asks nothing (review L-5).
func TestWatchViaHubGoneFromAnotherPeer(t *testing.T) {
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
	if _, err := peer.store.StoreDAcks(bob.AID(), []aghub.AckItem{{ID: q.ID, Handle: handle, DAck: dack}}); err != nil {
		t.Fatal(err)
	}
	asked := fed.asked.Load()
	h.s.PeerRowsGoneFrom(newHubIdentity(t).AID, [][]byte{q.RID})
	w.quiet(300 * time.Millisecond)
	if n := fed.asked.Load(); n != asked {
		t.Fatalf("a gone frame of another member asked the peer: %d asks, %d before", n, asked)
	}
	h.s.PeerRowsGoneFrom(peer.aid, [][]byte{q.RID})
	f, err := w.readWithin(2 * time.Second)
	if err != nil || f.items()[0].str("state") != "done" {
		t.Fatalf("after the peer's own gone frame: %v %v", f, err)
	}
}
