package aghub

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/relayauth"
	"github.com/ANetResearch/ANetCore/seal"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Three hubs federated by a roster (connectivity v2, 3.4.2 to 3.4.6): the
// peers follow the held roster; a newer roster published at one hub reaches
// the others by gossip; a key rotation reaches a hub that missed the
// introducing roster through the chain; a hub the roster drops stops being
// a peer at once and its signed requests are refused; /v4/hubs serves the
// roster, the records and the chain; a record that changes a stored token
// key is refused and counted, and the record held before stays.
func TestRosterFederationRotationAndRemoval(t *testing.T) {
	net := newRosterNet(t, 3)
	a, b, c := net.nodes[0], net.nodes[1], net.nodes[2]
	k1, k2 := testFedKey("one"), testFedKey("two")
	ctx := context.Background()

	// Roster 1, signed by the compiled key, at every hub.
	r1 := net.signRoster(1, k1, nil, a, b, c)
	for _, nd := range net.nodes {
		nd.publish(t, r1)
	}
	for _, nd := range net.nodes {
		peers := nd.peersOf()
		if len(peers) != 2 || peers[nd.hubAID] {
			t.Fatalf("%s peers %v", nd.name, peers)
		}
	}

	// Roster 2 introduces k2 as the next key; published at a only, it
	// reaches b by gossip. c misses it.
	r2 := net.signRoster(2, k1, k2.Public().(ed25519.PublicKey), a, b, c)
	a.publish(t, r2)
	if !b.fed.GossipRosterOnce(ctx) || b.fed.RosterSeq() != 2 {
		t.Fatalf("b holds roster %d after gossip", b.fed.RosterSeq())
	}

	// Roster 3 is signed by k2. b takes it from a directly; c, which holds
	// roster 1, takes it through the chain a serves since 1 (roster 2).
	r3 := net.signRoster(3, k2, nil, a, b, c)
	a.publish(t, r3)
	if cur := a.fed.Roster().KeyState().Current; !bytes.Equal(cur, k2.Public().(ed25519.PublicKey)) {
		t.Fatal("a did not move its federation key state to k2")
	}
	b.fed.GossipRosterOnce(ctx)
	if b.fed.RosterSeq() != 3 {
		t.Fatalf("b holds roster %d", b.fed.RosterSeq())
	}
	c.fed.GossipRosterOnce(ctx)
	if c.fed.RosterSeq() != 3 {
		t.Fatalf("c holds roster %d after the chain", c.fed.RosterSeq())
	}
	if cur := c.fed.Roster().KeyState().Current; !bytes.Equal(cur, k2.Public().(ed25519.PublicKey)) {
		t.Fatal("c did not move its federation key state to k2")
	}

	// Roster 4 drops c. b takes it; the removed hub is no peer of a or b
	// any more, at once, and its gossip is refused.
	r4 := net.signRoster(4, k2, nil, a, b)
	a.publish(t, r4)
	b.fed.GossipRosterOnce(ctx)
	if b.fed.RosterSeq() != 4 {
		t.Fatalf("b holds roster %d", b.fed.RosterSeq())
	}
	if pa, pb := a.peersOf(), b.peersOf(); len(pa) != 1 || !pa[b.hubAID] || len(pb) != 1 || !pb[a.hubAID] {
		t.Fatalf("peers after the removal: a %v, b %v", pa, pb)
	}
	if c.fed.GossipRosterOnce(ctx) || c.fed.RosterSeq() != 3 {
		t.Fatalf("the removed hub took roster %d by gossip", c.fed.RosterSeq())
	}
	// A request c signs is refused not_peer.
	req, _ := http.NewRequest(http.MethodGet, a.api+"/fed/v4/roster?since=0", nil)
	req.Header.Set(wire3.Header, "4")
	signHub(t, req, c, a, relayauth.ActionFedRoster, nil)
	resp, err := (&http.Client{Transport: hostTransport{net}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || reasonOfJSON(body) != string(wire3.ReasonNotPeer) {
		t.Fatalf("a request of the removed hub: %d %s", resp.StatusCode, body)
	}

	// Records: a fetches b's; /v4/hubs serves a's own and b's, and with
	// since the chain (roster 2, which introduced k2).
	a.fed.FetchRecordsOnce(ctx)
	if _, ok := a.fed.PeerRecord(b.hubAID); !ok {
		t.Fatal("a holds no record of b")
	}
	hubs := getJSON(t, net, a.api+"/v4/hubs?since=1")
	if hubs.Roster != base64.RawURLEncoding.EncodeToString(r4.Bytes) || len(hubs.Records) != 2 || len(hubs.Chain) != 1 ||
		hubs.Chain[0].Roster != base64.RawURLEncoding.EncodeToString(r2.Bytes) {
		t.Fatalf("/v4/hubs: %d records, %d chain", len(hubs.Records), len(hubs.Chain))
	}
	roster, _ := fedroster.ParseRoster(r4.Bytes)
	for _, rec := range hubs.Records {
		raw := mustB64(t, rec.Record)
		sig := mustB64(t, rec.Sig)
		kel, err := seal.ParseKEL(mustB64(t, rec.KEL))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := fedroster.VerifyRecord(roster, fedroster.Signed{Bytes: raw, Sig: sig}, kel, fedroster.Held{},
			fedroster.NewTokenKeyLog(), a.hubAID, uint64(time.Now().UnixMilli())); err != nil {
			t.Fatalf("a record /v4/hubs serves does not verify: %v", err)
		}
	}

	// Immutability: b now lists another token key for the same week; a
	// refuses the record, counts it, and keeps the one it held.
	held, _ := a.fed.PeerRecord(b.hubAID)
	b.tokenPub = func(uint64) []byte { return a.tokenPub(1) }
	a.fed.FetchRecordsOnce(ctx)
	if n := a.fed.RecordEquivocations(); n != 1 {
		t.Fatalf("%d record equivocations, want 1", n)
	}
	if now, _ := a.fed.PeerRecord(b.hubAID); now.Seq != held.Seq {
		t.Fatalf("a replaced the record of b (seq %d, held %d)", now.Seq, held.Seq)
	}
}

// The event channel (3.4.6): a row hub a forwarded to hub b carries
// src_hub = a; when its recipient acknowledges it at b, b sends a gone
// event naming its rid to a, and to no other hub.
func TestFedEventsReportForwardedRowsGone(t *testing.T) {
	net := newRosterNet(t, 3)
	a, b, c := net.nodes[0], net.nodes[1], net.nodes[2]
	r1 := net.signRoster(1, testFedKey("one"), nil, a, b, c)
	for _, nd := range net.nodes {
		nd.publish(t, r1)
	}
	a.runEvents(t)
	c.runEvents(t)
	eventually(t, "the event channels to b", func() bool { return b.fed.EventsConnectedForTest() == 2 })

	bob := b.agent()
	q := b.forwardFrom(t, a, bob, "gone-1")
	var src string
	if err := b.store.db.QueryRow(`SELECT src_hub FROM relay_message WHERE rid=?`, q).Scan(&src); err != nil || src != a.hubAID {
		t.Fatalf("src_hub %q %v", src, err)
	}
	ids := b.idsOf(bob.aid)
	if _, err := b.store.RelayAck(bob.aid, ids); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the gone event at a", func() bool {
		for _, r := range a.goneRIDs() {
			if bytes.Equal(r, q) {
				return true
			}
		}
		return false
	})
	time.Sleep(200 * time.Millisecond)
	if g := c.goneRIDs(); len(g) != 0 {
		t.Fatalf("c was told of rows it did not forward: %d", len(g))
	}
	a.goneMu.Lock()
	from := append([]string(nil), a.goneFrom...)
	a.goneMu.Unlock()
	for _, f := range from {
		if f != b.hubAID {
			t.Fatalf("a gone frame handed on as from %q, not b", f)
		}
	}
	// a leaves the roster b holds: b ends a's connection at once and does
	// not take it again (review L-5).
	b.publish(t, net.signRoster(2, testFedKey("one"), nil, b, c))
	eventually(t, "b dropping the connection of a removed hub", func() bool { return b.fed.EventsConnectedForTest() == 1 })
	time.Sleep(1500 * time.Millisecond) // a's first redial, refused
	if n := b.fed.EventsConnectedForTest(); n != 1 {
		t.Fatalf("b serves %d event connections after a left its roster", n)
	}
}

// ---- helpers ----

// signHub signs req (whose body is body) as the hub from, for the hub to.
func signHub(t testing.TB, req *http.Request, from, to *rosterNode, action string, body []byte) {
	t.Helper()
	relayTick()
	ts := relaySignTS()
	sig, seq := from.hubID.Ctrl.Sign(relayauth.PreimageV2(action, from.hubAID, to.hubAID, ts, req.Method, req.URL.RequestURI(), body))
	req.Header.Set(relayauth.HeaderAID, from.hubAID)
	req.Header.Set(relayauth.HeaderTS, itoaU(ts))
	req.Header.Set(relayauth.HeaderSeq, itoaU(seq))
	req.Header.Set(relayauth.HeaderSig, relayauth.EncodeSig(sig))
}

func itoaU(v uint64) string { return jsonNumber(v) }

func jsonNumber(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func reasonOfJSON(b []byte) string {
	var r struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(b, &r)
	return r.Reason
}

type hubsJSON struct {
	Roster  string `json:"roster"`
	Sig     string `json:"sig"`
	Records []struct {
		Record string `json:"record"`
		Sig    string `json:"sig"`
		KEL    string `json:"kel"`
	} `json:"records"`
	Chain []struct {
		Roster string `json:"roster"`
		Sig    string `json:"sig"`
	} `json:"chain"`
}

// getJSON GETs an anonymous wire-4 route of a roster hub.
func getJSON(t testing.TB, net *rosterNet, u string) hubsJSON {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set(wire3.Header, "4")
	resp, err := (&http.Client{Transport: hostTransport{net}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", u, resp.StatusCode, raw)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "max-age=300" && bytes.Contains([]byte(u), []byte("/v4/hubs")) {
		t.Fatalf("Cache-Control %q", cc)
	}
	var out hubsJSON
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// forwardFrom has the hub from forward one envelope for to (registered at
// nd) to nd with /fed/v3/forward, under a contact credential, and returns
// its rid.
func (nd *rosterNode) forwardFrom(t testing.TB, from *rosterNode, to *relayAgent, ct string) []byte {
	t.Helper()
	g := nd.issue(to, seal.CapClassContact, time.Hour)
	env := withCap(t, envelope(t, to.aid, []byte(ct)), g)
	resp, err := from.fed.Forward(context.Background(), nd.hubAID, env, base64.RawURLEncoding.EncodeToString(accessRaw(t, env)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forward: %d %s", resp.StatusCode, raw)
	}
	var ans struct {
		RID string `json:"rid"`
	}
	if err := json.Unmarshal(raw, &ans); err != nil {
		t.Fatal(err)
	}
	return mustB64(t, ans.RID)
}

// idsOf is the ids of the rows nd queues for aid.
func (nd *rosterNode) idsOf(aid string) []int64 {
	nd.t.Helper()
	rows, err := nd.store.db.Query(`SELECT id FROM relay_message WHERE to_aid=? ORDER BY id`, aid)
	if err != nil {
		nd.t.Fatal(err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			nd.t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

// The hub record (3.4.3): none without a roster that lists the hub; seq
// rises with every signing and survives a restart; the record is signed
// again when what it states changes and kept otherwise; /v4/hubs refuses a
// since that is not a canonical integer; the push hello states the roster
// seq and a sub may name the roster authorities.
func TestHubRecordLifecycle(t *testing.T) {
	net := newRosterNet(t, 2)
	a, b := net.nodes[0], net.nodes[1]
	if _, _, _, ok := a.srv.HubRecord(); ok {
		t.Fatal("a record without a roster")
	}
	rec := a.rootServe(httptestGet(a.api+"/v4/hub/record"), standbyIP())
	if rec.Code != http.StatusNotFound {
		t.Fatalf("/v4/hub/record without a roster: %d %s", rec.Code, rec.Body)
	}
	r1 := net.signRoster(5, testFedKey("one"), nil, a, b)
	a.publish(t, r1)
	if a.srv.chans.rosterSeq() != 5 {
		t.Fatalf("hello roster seq %d", a.srv.chans.rosterSeq())
	}
	if auths := a.srv.chans.rosterAuths(); len(auths) != 1 || auths[0] != a.name {
		t.Fatalf("roster authorities %v", auths)
	}
	seqOf := func() uint64 {
		raw, _, _, ok := a.srv.HubRecord()
		if !ok {
			t.Fatal("no record")
		}
		r, err := fedroster.ParseRecord(raw)
		if err != nil {
			t.Fatal(err)
		}
		return r.Seq
	}
	if s1, s2 := seqOf(), seqOf(); s1 != 1 || s2 != 1 {
		t.Fatalf("seq %d then %d, want 1 and 1", s1, s2)
	}
	a.tokenPub = func(uint64) []byte { return b.tokenPub(1) }
	if s := seqOf(); s != 2 {
		t.Fatalf("seq after a change %d, want 2", s)
	}
	// A new process on the same store goes on from the stored seq.
	a.restart()
	net.wire(a, testFedKey("one").Public().(ed25519.PublicKey))
	if s := seqOf(); s != 3 {
		t.Fatalf("seq after a restart %d, want 3", s)
	}
	for _, q := range []string{"?since=01", "?since=-1", "?since=1&since=2", "?since=x"} {
		if rec := a.rootServe(httptestGet(a.api+"/v4/hubs"+q), standbyIP()); rec.Code != http.StatusBadRequest {
			t.Errorf("/v4/hubs%s: %d", q, rec.Code)
		}
	}
}

// httptestGet is an anonymous wire-4 GET.
func httptestGet(u string) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set(wire3.Header, "4")
	return req
}
