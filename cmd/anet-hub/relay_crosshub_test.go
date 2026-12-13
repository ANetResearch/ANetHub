//go:build !no_federation

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
	"github.com/ANetResearch/ANetCore/peertoken"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/edge"
	"github.com/ANetResearch/ANetHub/internal/edge/edgetest"
	"github.com/ANetResearch/ANetHub/internal/hubid"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// crossHub is one hub of the two-hub test, wired as main wires it: the
// kernel, the modules from federation.json, relay admission.
type crossHub struct {
	dir  string
	id   *hubid.Identity
	ln   net.Listener
	url  string
	srv0 *aghub.Server
}

func newCrossHub(t *testing.T) *crossHub {
	t.Helper()
	dir := t.TempDir()
	id, err := hubid.LoadOrIncept(dir)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &crossHub{dir: dir, id: id, ln: ln, url: "http://" + ln.Addr().String()}
}

// federate writes federation.json naming peers.
func (h *crossHub) federate(t *testing.T, peers ...*crossHub) {
	t.Helper()
	type peer struct {
		AID      string `json:"aid"`
		Endpoint string `json:"endpoint"`
	}
	cfg := struct {
		Delivery  string `json:"delivery"`
		Discovery string `json:"discovery"`
		Witness   string `json:"witness"`
		Peers     []peer `json:"peers"`
	}{Delivery: "allowlist", Discovery: "off", Witness: "off"}
	for _, p := range peers {
		cfg.Peers = append(cfg.Peers, peer{p.id.AID, p.url})
	}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(h.dir, "federation.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// start opens the hub as main does: store, kernel, token secret, the
// admission table, the modules, and serves it.
func (h *crossHub) start(t *testing.T) {
	t.Helper()
	store, err := aghub.Open(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	store.SetHubKey(h.id.Ctrl)
	h.srv0 = aghub.NewServer(store)
	h.srv0.SetHubAID(h.id.AID)
	ctx, cancel := context.WithCancel(context.Background())
	f := defineFlags(flag.NewFlagSet("anet-hub", flag.ContinueOnError))
	*f.data = h.dir
	if err := startAdmission(ctx, f, h.srv0); err != nil {
		t.Fatal(err)
	}
	root := newRoot(h.id, h.srv0)
	_, closers, err := wireMounts(&hubDeps{data: h.dir, store: store, hubID: h.id, srv0: h.srv0, root: root})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.srv0.SyncPeerBans(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(hubHandler(root))
	ts.Listener.Close()
	ts.Listener = h.ln
	ts.Start()
	t.Cleanup(func() {
		cancel()
		ts.Close()
		for _, c := range closers {
			_ = c()
		}
		store.Close()
	})
}

// tokens obtains n tokens at h for a newly registered agent, as a node
// does (POST /v4/peer/tokens, relayauth peer_token).
func (h *crossHub) tokens(t *testing.T, n int) []peertoken.Token {
	t.Helper()
	c, err := identitytest.Agent()
	if err != nil {
		t.Fatal(err)
	}
	kel, err := identity.MarshalKEL(c.KEL())
	if err != nil {
		t.Fatal(err)
	}
	store, err := aghub.Open(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutAgent(c.AID(), "relay-node", nil, kel); err != nil {
		t.Fatal(err)
	}
	store.Close()
	keys, err := h.srv0.TokenKeys(time.Now())
	if err != nil || len(keys) == 0 {
		t.Fatalf("token keys %v %v", keys, err)
	}
	req, blinded, err := peertoken.NewRequest(h.id.AID, keys[0].KID, keys[0].Pub, n, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := peertoken.IssueBody(keys[0].KID, blinded)
	hr, _ := http.NewRequest(http.MethodPost, h.url+"/v4/peer/tokens", bytes.NewReader(body))
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set(wire3.Header, "4")
	ts := uint64(time.Now().UnixMilli())
	sig, seq := c.Sign(relayauth.PreimageV2(relayauth.ActionPeerToken, c.AID(), h.id.AID, ts, http.MethodPost, "/v4/peer/tokens", body))
	hr.Header.Set(relayauth.HeaderAID, c.AID())
	hr.Header.Set(relayauth.HeaderTS, strconv.FormatUint(ts, 10))
	hr.Header.Set(relayauth.HeaderSeq, strconv.FormatUint(seq, 10))
	hr.Header.Set(relayauth.HeaderSig, relayauth.EncodeSig(sig))
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("tokens: %d %s", resp.StatusCode, raw)
	}
	var ans aghub.PeerTokensResponse
	if err := json.Unmarshal(raw, &ans); err != nil {
		t.Fatal(err)
	}
	ev := make([][]byte, len(ans.Evaluated))
	for i, e := range ans.Evaluated {
		ev[i], _ = wire3.DecodeB64URL("evaluated", e)
	}
	proof, _ := wire3.DecodeB64URL("proof", ans.Proof)
	toks, err := req.Finalize(ans.KID, ev, proof)
	if err != nil {
		t.Fatal(err)
	}
	return toks
}

// anon posts body to path at h, without identity headers.
func (h *crossHub) anon(t *testing.T, path string, body []byte) (int, []byte) {
	t.Helper()
	hr, _ := http.NewRequest(http.MethodPost, h.url+path, bytes.NewReader(body))
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set(wire3.Header, "4")
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// An endpoint admitted at hub A reaches hub B's relay within 2 seconds
// (10.2 H3), and its withdrawal at A ends its session at B. Both hubs are
// wired as main wires them, from federation.json.
func TestRelayAdmissionReachesAnotherHubsRelay(t *testing.T) {
	a, b := newCrossHub(t), newCrossHub(t)
	a.federate(t, b)
	b.federate(t, a)
	a.start(t)
	b.start(t)

	// Hub B's edge listener with its relay.
	ca, err := edgetest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile, err := ca.WriteLeaf(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := edge.LoadCerts(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayURL := "https://" + ln.Addr().String() + "/"
	e, err := edge.New(edge.Config{Certs: certs, RelayURL: relayURL, AdmittedUntil: b.srv0.PeerAdmittedUntil})
	if err != nil {
		t.Fatal(err)
	}
	b.srv0.SetRelayDisconnect(e.Disconnect)
	if err := e.Serve(ln); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = e.Shutdown(ctx)
	}()
	tlsConf := edgetest.Options{TLS: &tls.Config{RootCAs: ca.Pool()}}

	_, key, _ := ed25519.GenerateKey(rand.Reader)
	ep := key.Public().(ed25519.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := edgetest.Dial(ctx, relayURL, key, tlsConf); err == nil {
		t.Fatal("B's relay admitted the endpoint before any admission")
	}
	// Let the hubs exchange their first complete sets.
	time.Sleep(time.Second)

	tok := a.tokens(t, 1)[0]
	ts := uint64(time.Now().UnixMilli())
	pop, err := peertoken.SignAdmit(key, a.id.AID, ts, tok.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	code, raw := a.anon(t, "/v4/peer/admit", peertoken.AdmitBody(ep, ts, tok, pop))
	if code != 200 {
		t.Fatalf("admission at A: %d %s", code, raw)
	}
	admitted := time.Now()
	var c *edgetest.Client
	for {
		dctx, dcancel := context.WithTimeout(ctx, time.Second)
		c, err = edgetest.Dial(dctx, relayURL, key, tlsConf)
		dcancel()
		if err == nil {
			break
		}
		if time.Since(admitted) > 2*time.Second {
			t.Fatalf("B's relay does not admit the endpoint 2 s after its admission at A: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	defer c.Close()
	t.Logf("B's relay admitted the endpoint %v after its admission at A", time.Since(admitted).Round(time.Millisecond))

	// The withdrawal at A ends the session at B.
	ts = uint64(time.Now().UnixMilli())
	wpop, err := peertoken.SignWithdraw(key, a.id.AID, ts)
	if err != nil {
		t.Fatal(err)
	}
	if code, raw := a.anon(t, "/v4/peer/withdraw", peertoken.WithdrawBody(ep, ts, wpop)); code != 200 {
		t.Fatalf("withdrawal at A: %d %s", code, raw)
	}
	withdrawn := time.Now()
	select {
	case <-c.Ended():
		t.Logf("B ended the session %v after the withdrawal at A", time.Since(withdrawn).Round(time.Millisecond))
	case <-time.After(3 * time.Second):
		t.Fatal("B's relay session lives 3 s after the withdrawal at A")
	}
	if b.srv0.PeerAdmitted(ep) {
		t.Fatal("B still admits the withdrawn endpoint")
	}

	// A second endpoint, admitted at A, banned by B's operator: B ends its
	// session within 2 s and refuses it, and A receives an advisory report
	// that changes nothing at A.
	_, key2, _ := ed25519.GenerateKey(rand.Reader)
	ep2 := key2.Public().(ed25519.PublicKey)
	tok2 := a.tokens(t, 1)[0]
	ts = uint64(time.Now().UnixMilli())
	pop2, _ := peertoken.SignAdmit(key2, a.id.AID, ts, tok2.Nonce)
	if code, raw := a.anon(t, "/v4/peer/admit", peertoken.AdmitBody(ep2, ts, tok2, pop2)); code != 200 {
		t.Fatalf("second admission at A: %d %s", code, raw)
	}
	var c2 *edgetest.Client
	deadline := time.Now().Add(2 * time.Second)
	for c2 == nil {
		dctx, dcancel := context.WithTimeout(ctx, time.Second)
		c2, _ = edgetest.Dial(dctx, relayURL, key2, tlsConf)
		dcancel()
		if c2 == nil {
			if time.Now().After(deadline) {
				t.Fatal("B's relay does not admit the second endpoint")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	defer c2.Close()
	op, err := aghub.Open(b.dir) // the operator's anet-hub peer ban, beside the running hub
	if err != nil {
		t.Fatal(err)
	}
	banned := time.Now()
	if err := op.BanEndpoint(ep2, time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	op.Close()
	select {
	case <-c2.Ended():
		t.Logf("B ended the banned endpoint's session %v after the ban was written", time.Since(banned).Round(time.Millisecond))
	case <-time.After(3 * time.Second):
		t.Fatal("the banned endpoint's session lives 3 s after the ban")
	}
	if _, err := edgetest.Dial(ctx, relayURL, key2, tlsConf); err == nil {
		t.Fatal("B admitted the banned endpoint again")
	}
	storeA, err := aghub.Open(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer storeA.Close()
	for {
		reports, err := storeA.BanReports(time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(reports) == 1 && reports[0].ReportedBy == b.id.AID && bytes.Equal(reports[0].Endpoint, ep2) {
			break
		}
		if time.Since(banned) > 5*time.Second {
			t.Fatalf("A holds no report of B's ban: %+v", reports)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !a.srv0.PeerAdmitted(ep2) {
		t.Fatal("B's report changed A's admission")
	}
}
