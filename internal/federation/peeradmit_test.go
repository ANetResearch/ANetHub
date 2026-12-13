package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// fakeAdmission stands in for the kernel's relay admission: local rows a
// test sets, and the propagated rows, reports and queue the routes and the
// propagation write.
type fakeAdmission struct {
	mu        sync.Mutex
	local     map[string]uint64
	applied   []appliedCall
	reports   []reportCall
	queue     map[string]map[string]bool
	onLocal   []func([]byte, uint64)
	onBan     []func([]byte, uint64, []string)
	overLimit bool
	dropped   []string
}

type appliedCall struct {
	source    string
	endpoints [][]byte
	exps      []uint64
	fullID    []byte
	last      bool
}

type reportCall struct {
	source    string
	endpoints [][]byte
	untils    []uint64
}

func newFakeAdmission() *fakeAdmission {
	return &fakeAdmission{local: map[string]uint64{}, queue: map[string]map[string]bool{}}
}

func (f *fakeAdmission) ApplyPeerAdmit(source string, endpoints [][]byte, exps []uint64, fullID []byte, last bool) (int, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, e := range endpoints {
		if e[0] == 1 && bytes.Equal(e[1:], make([]byte, 31)) {
			return 0, false, fmt.Errorf("hub: items[%d]: not an endpoint", i)
		}
	}
	if f.overLimit {
		return 0, true, nil
	}
	f.applied = append(f.applied, appliedCall{source, endpoints, exps, fullID, last})
	return len(endpoints), false, nil
}

func (f *fakeAdmission) StorePeerBanReports(source string, endpoints [][]byte, untils []uint64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, reportCall{source, endpoints, untils})
	return len(endpoints), nil
}

func (f *fakeAdmission) LocalAdmissions() (eps [][]byte, exps []uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ep, exp := range f.local {
		eps = append(eps, []byte(ep))
		exps = append(exps, exp)
	}
	return eps, exps
}

func (f *fakeAdmission) OnLocalAdmission(fn func([]byte, uint64)) {
	f.mu.Lock()
	f.onLocal = append(f.onLocal, fn)
	f.mu.Unlock()
}

func (f *fakeAdmission) OnEndpointBan(fn func([]byte, uint64, []string)) {
	f.mu.Lock()
	f.onBan = append(f.onBan, fn)
	f.mu.Unlock()
}

func (f *fakeAdmission) QueueAdmitWithdrawal(peer string, ep []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queue[peer] == nil {
		f.queue[peer] = map[string]bool{}
	}
	f.queue[peer][string(ep)] = true
	return nil
}

func (f *fakeAdmission) QueuedAdmitWithdrawals(peer string) (out [][]byte, _ error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ep := range f.queue[peer] {
		out = append(out, []byte(ep))
	}
	return out, nil
}

func (f *fakeAdmission) DequeueAdmitWithdrawals(peer string, eps [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ep := range eps {
		delete(f.queue[peer], string(ep))
	}
	return nil
}

func (f *fakeAdmission) DropAdmissionSources(keep func(string) bool) error { return nil }

func (f *fakeAdmission) DropAdmitQueues(keep func(string) bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for peer := range f.queue {
		if !keep(peer) {
			delete(f.queue, peer)
			f.dropped = append(f.dropped, peer)
		}
	}
	return nil
}

// setLocal changes a local row (exp 0: gone) and tells the propagation.
func (f *fakeAdmission) setLocal(ep []byte, exp uint64) {
	f.mu.Lock()
	if exp == 0 {
		delete(f.local, string(ep))
	} else {
		f.local[string(ep)] = exp
	}
	fns := append(([]func([]byte, uint64))(nil), f.onLocal...)
	f.mu.Unlock()
	for _, fn := range fns {
		fn(ep, exp)
	}
}

func (f *fakeAdmission) calls() []appliedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]appliedCall(nil), f.applied...)
}

func (f *fakeAdmission) queued(peer string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.queue[peer])
}

// startH3 is start with relay admission: the kernel's admission (adm), the
// routes /fed/v4/peer-admit and /fed/v4/peer-ban mounted beside /fed/v3/ as
// cmd/anet-hub mounts them, and the propagation's timings shortened.
func (h *testHub) startH3(cfg Config, adm PeerAdmission) *Service {
	h.t.Helper()
	svc, err := New(h.dir, cfg, h.id)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = svc.Close() })
	h.k = newFakeKernel()
	svc.SetKernel(h.k)
	if adm != nil {
		svc.SetPeerAdmission(adm)
	}
	svc.h3.testAdmitTimings = func(p *admitPropagator) {
		p.batchDelay, p.retryMax = 50*time.Millisecond, 100*time.Millisecond
	}
	mux := http.NewServeMux()
	mux.Handle("/hub/identity", h.id.Handler())
	mux.Handle("/fed/", svc.Handler())
	mux.Handle("POST /fed/v4/peer-admit", svc.PeerAdmitHandler())
	mux.Handle("POST /fed/v4/peer-ban", svc.PeerBanHandler())
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { wire3.Refuse(w, wire3.ReasonNotFound) }))
	h.mu.Lock()
	h.svc, h.h = svc, wire3.Contract(mux)
	h.mu.Unlock()
	return svc
}

// fedV4 is a request to h signed as from for action, declaring wire 4.
func (h *testHub) fedV4(from *testHub, action, path string, body []byte) *http.Request {
	req := h.signedReq(from.id, action, http.MethodPost, path, body, 0, nil)
	req.Header.Set(wire3.Header, "4")
	return req
}

const (
	goldenHubAID  = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"
	goldenPeerAID = "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
	goldenEP      = "44dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504"
)

func unhexT(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// goldenVector checks a signed request of Appendix A as the hub verifies
// it: relayauth's preimage of the vector's members and the signature of
// the vector's signer.
func goldenVector(t *testing.T, action, path, bodyHex, preimage, sigHex string) []byte {
	t.Helper()
	seed := sha256.Sum256([]byte("anet-golden/v017/FEDADMIT-1/peer-hub"))
	key := ed25519.NewKeyFromSeed(seed[:])
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != "9f5b233ff0972195e518042affeb65933b398847625bcfc0e5dfaed4462d3dbb" {
		t.Fatal("signer key")
	}
	body := unhexT(t, bodyHex)
	pre := relayauth.PreimageV2(action, goldenPeerAID, goldenHubAID, 1767225600000, http.MethodPost, path, body)
	if string(pre) != preimage {
		t.Fatalf("preimage %s", pre)
	}
	if hex.EncodeToString(ed25519.Sign(key, pre)) != sigHex {
		t.Fatal("signature")
	}
	return body
}

// FEDADMIT-1: the vector's body, signed by a peer, is a delta of one row
// stored under the caller's origin.
func TestFedPeerAdmitVectorFEDADMIT1(t *testing.T) {
	body := goldenVector(t, relayauth.ActionFedPeerAdmit, "/fed/v4/peer-admit",
		"7b226974656d73223a5b7b22656e64706f696e74223a22524e314f6f503649397763534c597a5666726a70744b4e4a7749735672304b336f544e4f55433736315151222c22657870223a313736373833303430303030307d5d7d",
		"anet-relay/v2/fed_peer_admit/bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y/bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/Xy9sNcs7QKtvIAT8T3ciwOQZQr9NUkZy0HiDF19LVRk",
		"aeb45d734ccdda6c09a6675b07a0837a23d9917c45aed338f9f9e647d784d74e1a1eae275355308a498e508dcc66981e4a6d8e758209ceec0ce4e4268f9ab003")
	a, b := newTestHub(t), newTestHub(t)
	adm := newFakeAdmission()
	b.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer()}}, adm)
	code, out, _ := do(t, b.fedV4(a, relayauth.ActionFedPeerAdmit, "/fed/v4/peer-admit", body))
	if code != 200 || strings.TrimSpace(string(out)) != `{"stored":1}` {
		t.Fatalf("%d %s", code, out)
	}
	calls := adm.calls()
	if len(calls) != 1 || calls[0].source != a.id.AID || len(calls[0].endpoints) != 1 ||
		hex.EncodeToString(calls[0].endpoints[0]) != goldenEP || calls[0].exps[0] != 1767830400000 || calls[0].fullID != nil {
		t.Fatalf("applied %+v", calls)
	}
}

// FEDBAN-1: the vector's body is stored as an advisory report and nothing
// else (N-1).
func TestFedPeerBanVectorFEDBAN1(t *testing.T) {
	body := goldenVector(t, relayauth.ActionFedPeerBan, "/fed/v4/peer-ban",
		"7b226974656d73223a5b7b22656e64706f696e74223a22524e314f6f503649397763534c597a5666726a70744b4e4a7749735672304b336f544e4f55433736315151222c22756e74696c223a313736393831373630303030307d5d7d",
		"anet-relay/v2/fed_peer_ban/bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y/bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/OD6FTJ9PFFHA7IMLDkgzBDyHWgfgqQJW1u_oE7UhXD0",
		"161aa26236013bd393f1e95bab52641e0f550688ee19e2d46bfdfaefa1d6ea0548fa457dea0d157e60e9e3307469597d7a48b33950ac6ec02b02b07ac3e71203")
	a, b := newTestHub(t), newTestHub(t)
	adm := newFakeAdmission()
	b.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer()}}, adm)
	code, out, _ := do(t, b.fedV4(a, relayauth.ActionFedPeerBan, "/fed/v4/peer-ban", body))
	if code != 200 || strings.TrimSpace(string(out)) != `{"stored":1}` {
		t.Fatalf("%d %s", code, out)
	}
	adm.mu.Lock()
	defer adm.mu.Unlock()
	if len(adm.reports) != 1 || adm.reports[0].source != a.id.AID || hex.EncodeToString(adm.reports[0].endpoints[0]) != goldenEP ||
		adm.reports[0].untils[0] != 1769817600000 || len(adm.applied) != 0 {
		t.Fatalf("reports %+v, applied %+v", adm.reports, adm.applied)
	}
}

func TestFedPeerAdmitRefusals(t *testing.T) {
	a, b, stranger := newTestHub(t), newTestHub(t), newTestHub(t)
	adm := newFakeAdmission()
	b.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer()}}, adm)
	ep := wire3.EncodeB64URL(unhexT(t, goldenEP))
	send := func(from *testHub, body string) (int, string) {
		code, out, _ := do(t, b.fedV4(from, relayauth.ActionFedPeerAdmit, "/fed/v4/peer-admit", []byte(body)))
		return code, reasonOf(out)
	}
	many := make([]string, 1001)
	for i := range many {
		many[i] = `{"endpoint":"` + ep + `","exp":1}`
	}
	small := wire3.EncodeB64URL(append([]byte{1}, make([]byte, 31)...))
	for name, c := range map[string]struct {
		from   *testHub
		body   string
		code   int
		reason string
	}{
		"not a peer":            {stranger, `{"items":[{"endpoint":"` + ep + `","exp":1}]}`, 403, "not_peer"},
		"no items":              {a, `{"items":[]}`, 400, "bad_request"},
		"1001 items":            {a, `{"items":[` + strings.Join(many, ",") + `]}`, 400, "bad_request"},
		"no exp":                {a, `{"items":[{"endpoint":"` + ep + `"}]}`, 400, "bad_request"},
		"a short endpoint":      {a, `{"items":[{"endpoint":"AAAA","exp":1}]}`, 400, "bad_request"},
		"a small-order item":    {a, `{"items":[{"endpoint":"` + small + `","exp":1}]}`, 400, "bad_request"},
		"an unknown member":     {a, `{"items":[{"endpoint":"` + ep + `","exp":1,"aid":"x"}]}`, 400, "bad_request"},
		"a 15-byte set id":      {a, `{"items":[{"endpoint":"` + ep + `","exp":1}],"full":{"id":"AAAAAAAAAAAAAAAAAAAA","last":true}}`, 400, "bad_request"},
		"a set without last":    {a, `{"items":[{"endpoint":"` + ep + `","exp":1}],"full":{"id":"AAAAAAAAAAAAAAAAAAAAAA"}}`, 400, "bad_request"},
		"a ban item on /admit":  {a, `{"items":[{"endpoint":"` + ep + `","until":1}]}`, 400, "bad_request"},
		"a complete set's part": {a, `{"items":[{"endpoint":"` + ep + `","exp":1}],"full":{"id":"AAAAAAAAAAAAAAAAAAAAAA","last":false}}`, 200, ""},
		// Review L-2: one item per endpoint and request.
		"an endpoint twice": {a, `{"items":[{"endpoint":"` + ep + `","exp":0},{"endpoint":"` + ep + `","exp":1}]}`, 400, "bad_request"},
	} {
		if code, reason := send(c.from, c.body); code != c.code || reason != c.reason {
			t.Errorf("%s: %d %s, want %d %s", name, code, reason, c.code, c.reason)
		}
	}
	adm.mu.Lock()
	adm.overLimit = true
	adm.mu.Unlock()
	if code, reason := send(a, `{"items":[{"endpoint":"`+ep+`","exp":1}]}`); code != 429 || reason != "source_rate" {
		t.Fatalf("over the source bound: %d %s", code, reason)
	}
	// Wire 3 is refused on the wire-4 route.
	req := b.signedReq(a.id, relayauth.ActionFedPeerAdmit, http.MethodPost, "/fed/v4/peer-admit", []byte(`{"items":[]}`), 0, nil)
	if code, _, _ := do(t, req); code == 200 || code == 400 {
		t.Fatalf("a wire-3 request: %d", code)
	}
	// Without the kernel's admission, every request is refused.
	c := newTestHub(t)
	c.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer()}}, nil)
	code, out, _ := do(t, c.fedV4(a, relayauth.ActionFedPeerAdmit, "/fed/v4/peer-admit", []byte(`{"items":[{"endpoint":"`+ep+`","exp":1}]}`)))
	if code != 403 || reasonOf(out) != "not_peer" {
		t.Fatalf("without admission: %d %s", code, out)
	}
}

// waitFor polls cond for up to d.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !cond() {
		if time.Since(start) > d {
			t.Fatalf("%s: not within %v", what, d)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return time.Since(start)
}

func endpointN(n byte) []byte {
	seed := sha256.Sum256([]byte{n})
	return ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
}

// The sending side (4.3.3): a complete set at start, deltas within the
// batch delay, withdrawals a peer did not accept queued and delivered when
// it is back, the queue cleared by what the peer accepted, and an empty
// set that still deletes every row of the origin.
func TestAdmissionPropagation(t *testing.T) {
	a, b := newTestHub(t), newTestHub(t)
	admA, admB := newFakeAdmission(), newFakeAdmission()
	admA.local[string(endpointN(1))] = 1_900_000_000_000
	b.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer()}}, admB)
	svcA := a.startH3(Config{Delivery: "allowlist", Peers: []Peer{b.peer()}}, admA)
	ctx := testCtxF(t)
	svcA.StartAdmissionPropagation(ctx)

	// The complete set at start.
	waitFor(t, 5*time.Second, "the complete set", func() bool { return len(admB.calls()) >= 1 })
	first := admB.calls()[0]
	if first.source != a.id.AID || len(first.fullID) != 16 || !first.last || len(first.endpoints) != 1 ||
		!bytes.Equal(first.endpoints[0], endpointN(1)) || first.exps[0] != 1_900_000_000_000 {
		t.Fatalf("the first request %+v", first)
	}
	// A change arrives as a delta within the batch delay.
	admA.setLocal(endpointN(2), 1_900_000_003_600)
	took := waitFor(t, 2*time.Second, "the delta", func() bool { return len(admB.calls()) >= 2 })
	if d := admB.calls()[1]; d.fullID != nil || !bytes.Equal(d.endpoints[0], endpointN(2)) || d.exps[0] != 1_900_000_003_600 {
		t.Fatalf("the delta %+v", d)
	}
	t.Logf("delta after %v", took)

	// B is unreachable: the withdrawal is queued, then delivered.
	b.mu.Lock()
	saved := b.h
	b.h = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	b.mu.Unlock()
	admA.setLocal(endpointN(2), 0)
	waitFor(t, 3*time.Second, "the queued withdrawal", func() bool { return admA.queued(b.id.AID) == 1 })
	n := len(admB.calls())
	b.mu.Lock()
	b.h = saved
	b.mu.Unlock()
	waitFor(t, 3*time.Second, "the withdrawal after B returned", func() bool {
		for _, c := range admB.calls()[n:] {
			for i, ep := range c.endpoints {
				if bytes.Equal(ep, endpointN(2)) && c.exps[i] == 0 {
					return true
				}
			}
		}
		return false
	})
	waitFor(t, 2*time.Second, "the queue cleared", func() bool { return admA.queued(b.id.AID) == 0 })

	// A queued withdrawal of an endpoint admitted again since is cleared by
	// the delta that carries the new row, not sent after it.
	if err := admA.QueueAdmitWithdrawal(b.id.AID, endpointN(3)); err != nil {
		t.Fatal(err)
	}
	admA.setLocal(endpointN(3), 1_900_000_007_200)
	waitFor(t, 2*time.Second, "the re-admission", func() bool { return admA.queued(b.id.AID) == 0 })
	for _, c := range admB.calls() {
		for i, ep := range c.endpoints {
			if bytes.Equal(ep, endpointN(3)) && c.exps[i] == 0 {
				t.Fatal("the stale withdrawal was sent")
			}
		}
	}
}

// A hub with no active local row sends a complete set of one withdrawal of
// a fixed placeholder, so that the peer deletes every row of its origin.
func TestAdmissionEmptyCompleteSet(t *testing.T) {
	a, b := newTestHub(t), newTestHub(t)
	admA, admB := newFakeAdmission(), newFakeAdmission()
	b.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer()}}, admB)
	svcA := a.startH3(Config{Delivery: "allowlist", Peers: []Peer{b.peer()}}, admA)
	svcA.StartAdmissionPropagation(testCtxF(t))
	waitFor(t, 5*time.Second, "the complete set", func() bool { return len(admB.calls()) >= 1 })
	c := admB.calls()[0]
	if len(c.endpoints) != 1 || c.exps[0] != 0 || !c.last || len(c.fullID) != 16 || !bytes.Equal(c.endpoints[0], emptySetEndpoint[:]) {
		t.Fatalf("the empty set %+v", c)
	}
	// The placeholder is a valid endpoint ID whose secret is public.
	seed := sha256.Sum256([]byte("anet hub empty admission set"))
	if !bytes.Equal(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey), emptySetEndpoint[:]) {
		t.Fatal("placeholder")
	}
}

// A ban is reported to the hubs that propagated the endpoint.
func TestBanReportsAreSent(t *testing.T) {
	a, b := newTestHub(t), newTestHub(t)
	admA, admB := newFakeAdmission(), newFakeAdmission()
	b.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer()}}, admB)
	svcA := a.startH3(Config{Delivery: "allowlist", Peers: []Peer{b.peer()}}, admA)
	svcA.StartBanReports(testCtxF(t))
	admA.mu.Lock()
	fns := append(([]func([]byte, uint64, []string))(nil), admA.onBan...)
	admA.mu.Unlock()
	if len(fns) != 1 {
		t.Fatalf("%d ban hooks", len(fns))
	}
	fns[0](endpointN(5), 1_900_000_000_000, []string{b.id.AID})
	waitFor(t, 3*time.Second, "the report", func() bool {
		admB.mu.Lock()
		defer admB.mu.Unlock()
		return len(admB.reports) == 1
	})
	admB.mu.Lock()
	defer admB.mu.Unlock()
	if r := admB.reports[0]; r.source != a.id.AID || !bytes.Equal(r.endpoints[0], endpointN(5)) || r.untils[0] != 1_900_000_000_000 {
		t.Fatalf("report %+v", r)
	}
}

// A hub that is no longer a relay peer has its queue dropped and no worker.
func TestAdmissionPeerLeaves(t *testing.T) {
	old := peerSetEvery
	peerSetEvery = 50 * time.Millisecond
	defer func() { peerSetEvery = old }()
	a, b := newTestHub(t), newTestHub(t)
	admA, admB := newFakeAdmission(), newFakeAdmission()
	b.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer()}}, admB)
	svcA := a.startH3(Config{Delivery: "allowlist"}, admA)
	var mu sync.Mutex
	peers := []Peer{b.peer()}
	svcA.SetRelayPeers(func() []Peer { mu.Lock(); defer mu.Unlock(); return append([]Peer(nil), peers...) })
	if err := admA.QueueAdmitWithdrawal(b.id.AID, endpointN(9)); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.h = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	b.mu.Unlock()
	svcA.StartAdmissionPropagation(testCtxF(t))
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	peers = nil
	mu.Unlock()
	waitFor(t, 2*time.Second, "the queue of the hub that left", func() bool { return admA.queued(b.id.AID) == 0 })
	svcA.h3.propagator.mu.Lock()
	defer svcA.h3.propagator.mu.Unlock()
	if len(svcA.h3.propagator.workers) != 0 {
		t.Fatal("a worker for a hub that left")
	}
}

// testCtxF is a context that ends with the test.
func testCtxF(t *testing.T) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx
}

// A wire-4 request (/fed/v4/*) expects a wire-4 answer: that is no
// mismatch, while a wire-3 answer to it is one, as is a wire-4 answer to a
// wire-3 request.
func TestPeerWireOfWire4Requests(t *testing.T) {
	var answer atomic.Value
	answer.Store("4")
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(wire3.Header, answer.Load().(string))
		writeJSON(w, http.StatusOK, map[string]any{"stored": 1})
	}))
	defer peer.Close()
	h := newTestHub(t)
	svc := h.start(Config{Delivery: "allowlist", Peers: []Peer{{AID: "did:anet:peer", Endpoint: peer.URL}}}, nil)
	ask := func(declared string) error {
		req := mustReq(t, peer.URL+"/fed/v4/peer-admit")
		req.Header.Set(wire3.Header, declared)
		resp, err := svc.wire.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := ask("4"); err != nil || svc.PeerWireMismatches() != 0 {
		t.Fatalf("a wire-4 answer to a wire-4 request: %v, %d mismatches", err, svc.PeerWireMismatches())
	}
	answer.Store("3")
	if err := ask("4"); !errors.Is(err, ErrPeerWire) {
		t.Fatalf("a wire-3 answer to a wire-4 request: %v", err)
	}
}

// Review L-2: a peer's /fed/v4/peer-admit requests are bounded by a bucket
// of 200 requests refilled at 20 per second, which a complete set of
// 100,000 rows (100 requests) fits; past it the peer is refused
// rate_limited with a Retry-After, and another peer is not affected.
func TestFedPeerAdmitRate(t *testing.T) {
	a, c, b := newTestHub(t), newTestHub(t), newTestHub(t)
	adm := newFakeAdmission()
	b.startH3(Config{Delivery: "allowlist", Peers: []Peer{a.peer(), c.peer()}}, adm)
	body := []byte(`{"items":[{"endpoint":"` + wire3.EncodeB64URL(unhexT(t, goldenEP)) + `","exp":1}]}`)
	accepted := 0
	for i := 0; i < 400; i++ {
		code, out, h := do(t, b.fedV4(a, relayauth.ActionFedPeerAdmit, "/fed/v4/peer-admit", body))
		if code == 200 {
			accepted++
			continue
		}
		if code != 429 || reasonOf(out) != "rate_limited" || h.Get("Retry-After") == "" {
			t.Fatalf("request %d: %d %s", i, code, out)
		}
		break
	}
	if accepted < 200 || accepted >= 400 {
		t.Fatalf("accepted %d requests before the refusal, want at least the burst of 200 and a refusal", accepted)
	}
	if code, out, _ := do(t, b.fedV4(c, relayauth.ActionFedPeerAdmit, "/fed/v4/peer-admit", body)); code != 200 {
		t.Fatalf("another peer: %d %s", code, out)
	}
}

// Final check F-1: GET /v4/relays states a relay up only on a fresh record
// that says so: unexpired (3.4.3) and fetched within RecordServeMaxAge, the
// age past which /v4/hubs no longer serves a record (3.4.4).
func TestRosterRelaysNeedAFreshRecord(t *testing.T) {
	dir := t.TempDir()
	id, err := incept(dir)
	if err != nil {
		t.Fatal(err)
	}
	other, err := incept(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(dir, Config{Delivery: "allowlist", Witness: "off", RosterPeers: true}, id)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	key := bookKey("relays-fresh")
	if err := svc.EnableRoster(dir, []ed25519.PublicKey{pubOf(key)}, 0); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	clock := start
	svc.now = func() time.Time { return clock }
	issued := uint64(start.UnixMilli()) - 1000
	doc := map[string]any{"format": fedroster.RosterFormat, "seq": 1, "issued": issued, "expires": issued + 20*24*3600*1000,
		"next_key": "", "hubs": []map[string]any{
			{"aid": id.AID, "api": "https://hub0.example.org", "region": "cn-east", "roles": []string{fedroster.RoleMailbox}},
			{"aid": other.AID, "api": "https://hub1.example.org", "relay": "https://relay1.example.org:8443/", "qad_port": 7842,
				"region": "cn-east", "roles": []string{fedroster.RoleMailbox, fedroster.RoleRelay}},
		}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteIncoming(dir, fedroster.Signed{Bytes: raw, Sig: fedroster.SignRoster(key, raw)}); err != nil {
		t.Fatal(err)
	}
	if changed, err := svc.Roster().ImportIncoming(); err != nil || !changed {
		t.Fatalf("the roster: %v %v", changed, err)
	}
	hold := func(state string, exp, fetched time.Time) {
		svc.roster.mu.Lock()
		svc.roster.records[other.AID] = &heldRecord{rec: &fedroster.Record{AID: other.AID, Exp: uint64(exp.UnixMilli()),
			Relay: &fedroster.RecordRelay{URL: "https://relay1.example.org:8443/", QADPort: 7842, State: state}}, fetched: fetched}
		svc.roster.mu.Unlock()
	}
	stateNow := func() string {
		list := svc.RosterRelays()
		if len(list) != 1 || list[0].AID != other.AID || list[0].QADPort != 7842 {
			t.Fatalf("relays %+v", list)
		}
		return list[0].State
	}
	if got := stateNow(); got != fedroster.StateDown {
		t.Fatalf("without a record: %s", got)
	}
	hold(fedroster.StateUp, start.Add(6*time.Hour), start)
	if got := stateNow(); got != fedroster.StateUp {
		t.Fatalf("a fresh record that says up: %s", got)
	}
	clock = start.Add(RecordServeMaxAge - time.Second)
	if got := stateNow(); got != fedroster.StateUp {
		t.Fatalf("a record fetched within %v: %s", RecordServeMaxAge, got)
	}
	clock = start.Add(RecordServeMaxAge + time.Second)
	if got := stateNow(); got != fedroster.StateDown {
		t.Fatalf("a record fetched more than %v ago: %s", RecordServeMaxAge, got)
	}
	hold(fedroster.StateUp, clock.Add(-time.Millisecond), clock)
	if got := stateNow(); got != fedroster.StateDown {
		t.Fatalf("an expired record: %s", got)
	}
	hold(fedroster.StateDown, clock.Add(time.Hour), clock)
	if got := stateNow(); got != fedroster.StateDown {
		t.Fatalf("a fresh record that says down: %s", got)
	}
}
