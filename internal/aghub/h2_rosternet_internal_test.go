package aghub

// Package H2 (connectivity v2, 3.3.6, 3.4): hubs federated by a roster, each
// a relayHub with the real federation module in roster mode, served over
// HTTP. The roster names each hub https://hubN.test; a transport maps those
// hosts to the hubs' local test servers. The federation key is a test key
// derived from a test label; no production key is involved.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/peertoken"

	"github.com/ANetResearch/ANetHub/internal/federation"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// testFedKey is a federation key of these tests: the seed is SHA-256 of a
// test label.
func testFedKey(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("anet-hub-test/federation/" + label))
	return ed25519.NewKeyFromSeed(s[:])
}

// rosterNode is one hub of a rosterNet.
type rosterNode struct {
	*relayHub
	name string // hubN.test
	api  string // https://hubN.test
	fed  *federation.Service
	http *httptest.Server
	dir  string
	mu   sync.Mutex
	root http.Handler
	down bool
	// gone records the rids the event channel reported to this hub.
	goneMu   sync.Mutex
	gone     [][]byte
	goneFrom []string
	// tokenPub is the token key this hub's record lists for each kid.
	tokenPub func(kid uint64) []byte
}

// rosterNet is hubs federated by one roster.
type rosterNet struct {
	t     testing.TB
	nodes []*rosterNode
	hosts sync.Map // host -> *rosterNode
}

// hostTransport sends a request for https://hubN.test to that hub's test
// server over plain HTTP.
type hostTransport struct{ net *rosterNet }

func (h hostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	v, ok := h.net.hosts.Load(req.URL.Host)
	if !ok {
		return nil, fmt.Errorf("no test hub at %s", req.URL.Host)
	}
	nd := v.(*rosterNode)
	u, _ := url.Parse(nd.http.URL)
	r2 := req.Clone(req.Context())
	r2.URL.Scheme, r2.URL.Host = "http", u.Host
	return http.DefaultTransport.RoundTrip(r2)
}

// newRosterNet starts n hubs; none holds a roster yet.
func newRosterNet(t testing.TB, n int) *rosterNet {
	t.Helper()
	net := &rosterNet{t: t}
	for i := 0; i < n; i++ {
		nd := &rosterNode{relayHub: newRelayHub(t), name: fmt.Sprintf("hub%d.test", i), dir: t.TempDir()}
		nd.api = "https://" + nd.name
		master := sha256.Sum256([]byte(nd.name))
		nd.tokenPub = func(kid uint64) []byte {
			k, err := peertoken.DeriveKey(master[:], kid)
			if err != nil {
				t.Fatal(err)
			}
			return k.Public()
		}
		nd.http = httptest.NewServer(http.HandlerFunc(nd.serveHTTP))
		t.Cleanup(nd.http.Close)
		net.hosts.Store(nd.name, nd)
		net.nodes = append(net.nodes, nd)
	}
	for _, nd := range net.nodes {
		net.wire(nd, testFedKey("one").Public().(ed25519.PublicKey))
	}
	return net
}

// wire gives nd its federation module in roster mode, under the compiled
// federation key pub, as cmd/anet-hub does.
func (net *rosterNet) wire(nd *rosterNode, pub ed25519.PublicKey) {
	t := net.t
	fed, err := federation.New(nd.dir, federation.Config{Delivery: "allowlist", Witness: "off", RosterPeers: true}, nd.hubID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fed.Close() })
	fed.SetPeerTransportForTest(hostTransport{net})
	if err := fed.EnableRoster(nd.dir, []ed25519.PublicKey{pub}, 0); err != nil {
		t.Fatal(err)
	}
	nd.fed = fed
	fed.SetKernel(nd.srv)
	fed.SetDeliveryStatus(nd.srv)
	nd.srv.SetFederation(fed)
	nd.srv.SetPeerKELResolver(fed.PeerKEL)
	nd.store.SetPeerKELRefresher(fed.RefreshPeerKEL)
	nd.srv.SetHubDirectory(fed)
	nd.srv.SetRecordTokens(func(now time.Time) []fedroster.TokenKey {
		kid := peertoken.KID(uint64(now.UnixMilli()))
		return []fedroster.TokenKey{{KID: kid, Pub: nd.tokenPub(kid)}}
	})
	fed.SetOwnRecord(func() (federation.SignedRecord, bool) {
		rec, sig, kel, ok := nd.srv.HubRecord()
		return federation.SignedRecord{Record: rec, Sig: sig, KEL: kel}, ok
	})
	nd.store.OnForwardedGone(fed.ForwardedGone)
	mux := http.NewServeMux()
	mux.Handle("/hub/identity", nd.hubID.Handler())
	mux.Handle("/fed/v3/", fed.Handler())
	mux.Handle("/fed/v4/", fed.Handler())
	mux.Handle("/", nd.srv.Handler())
	nd.mu.Lock()
	nd.root = wire3.Contract(mux)
	nd.mu.Unlock()
}

func (nd *rosterNode) serveHTTP(w http.ResponseWriter, r *http.Request) {
	nd.mu.Lock()
	root, down := nd.root, nd.down
	nd.mu.Unlock()
	if down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	root.ServeHTTP(w, r)
}

func (nd *rosterNode) setDown(v bool) {
	nd.mu.Lock()
	nd.down = v
	nd.mu.Unlock()
}

// onGone is the node's PeerRowsGoneFrom, recorded with the peer it came
// from.
func (nd *rosterNode) onGone(peer string, rids [][]byte) {
	nd.goneMu.Lock()
	nd.gone = append(nd.gone, rids...)
	nd.goneFrom = append(nd.goneFrom, peer)
	nd.goneMu.Unlock()
	nd.srv.PeerRowsGoneFrom(peer, rids)
}

func (nd *rosterNode) goneRIDs() [][]byte {
	nd.goneMu.Lock()
	defer nd.goneMu.Unlock()
	return append([][]byte(nil), nd.gone...)
}

// rosterEntry is one hub of a roster document.
type rosterEntry struct {
	AID    string   `json:"aid"`
	API    string   `json:"api"`
	Region string   `json:"region"`
	Roles  []string `json:"roles"`
}

// signRoster is a roster of seq listing nodes (all with the role mailbox),
// naming next as its next_key, signed by key.
func (net *rosterNet) signRoster(seq uint64, key ed25519.PrivateKey, next ed25519.PublicKey, nodes ...*rosterNode) fedroster.Signed {
	net.t.Helper()
	now := uint64(time.Now().UnixMilli())
	doc := struct {
		Format  string        `json:"format"`
		Seq     uint64        `json:"seq"`
		Issued  uint64        `json:"issued"`
		Expires uint64        `json:"expires"`
		Hubs    []rosterEntry `json:"hubs"`
		NextKey string        `json:"next_key"`
	}{Format: "anet-roster/1", Seq: seq, Issued: now - 1000, Expires: now + 20*24*3600*1000}
	for _, nd := range nodes {
		doc.Hubs = append(doc.Hubs, rosterEntry{AID: nd.hubAID, API: nd.api, Region: "cn-east", Roles: []string{fedroster.RoleMailbox}})
	}
	if next != nil {
		doc.NextKey = base64.RawURLEncoding.EncodeToString(next)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		net.t.Fatal(err)
	}
	if _, err := fedroster.ParseRoster(raw); err != nil {
		net.t.Fatalf("the test roster: %v", err)
	}
	return fedroster.Signed{Bytes: raw, Sig: fedroster.SignRoster(key, raw)}
}

// publish hands the roster to nd as anet-hub roster publish does, and has
// nd take it.
func (nd *rosterNode) publish(t testing.TB, r fedroster.Signed) {
	t.Helper()
	if err := federation.WriteIncoming(nd.dir, r); err != nil {
		t.Fatal(err)
	}
	changed, err := nd.fed.Roster().ImportIncoming()
	if err != nil || !changed {
		t.Fatalf("%s did not take the roster: %v %v", nd.name, changed, err)
	}
}

// peersOf is nd's peer table, as AIDs.
func (nd *rosterNode) peersOf() map[string]bool {
	out := map[string]bool{}
	for _, aid := range nd.fed.DeliveryPeers() {
		out[aid] = true
	}
	return out
}

// runEvents keeps nd's event channels open until the test ends.
func (nd *rosterNode) runEvents(t testing.TB) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { nd.fed.RunEvents(ctx, nd.onGone); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// witnessedAgent is an agent whose KEL names nd as its witness, registered
// at nd with a key set (epoch 1).
func (nd *rosterNode) witnessedAgent() *relayAgent {
	nd.t.Helper()
	c, err := NewAgentWitnessedBy(nd.hubAID, nd.clock().Add(-time.Minute))
	if err != nil {
		nd.t.Fatal(err)
	}
	kel, err := identity.MarshalKEL(c.KEL())
	if err != nil {
		nd.t.Fatal(err)
	}
	if err := nd.store.PutAgent(c.AID(), "n", nil, kel); err != nil {
		nd.t.Fatal(err)
	}
	a := &relayAgent{c: c, aid: c.AID()}
	nd.publish1(a)
	return a
}

func (nd *rosterNode) publish1(a *relayAgent) { fixturePublish(nd.t, nd.store, a, 1, nd.clock()) }

// noticeOf is nd's witness notice about a, as nd's store issues it.
func (nd *rosterNode) noticeOf(a *relayAgent) []byte {
	nd.t.Helper()
	n, why, err := nd.store.NoticeFor(a.aid)
	if err != nil || n == nil {
		nd.t.Fatalf("no notice of %s at %s: %q %v", a.aid, nd.name, why, err)
	}
	return n
}

// eventually waits up to 10 s for cond.
func eventually(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// hostOf is the host of an https URL.
func hostOf(u string) string { return strings.TrimPrefix(u, "https://") }
