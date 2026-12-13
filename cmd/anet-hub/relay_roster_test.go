//go:build !no_federation

package main

// Relay admission over a roster (connectivity v2, 3.4 and 4.3.3; review
// M-4): three hubs wired as main wires them, in roster mode, under a test
// federation key that exists only in this test file (no build of the binary
// carries it; internal/fedkeys compiles no test key). The roster names each
// hub https://hubN.test; a transport maps those hosts to the hubs' local
// listeners.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/peertoken"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/edge/edgetest"
	"github.com/ANetResearch/ANetHub/internal/federation"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// rosterTestKey is the federation key of this test: the seed is SHA-256 of a
// test label.
func rosterTestKey() ed25519.PrivateKey {
	s := sha256.Sum256([]byte("anet-hub-test/federation/relay-roster"))
	return ed25519.NewKeyFromSeed(s[:])
}

// rosterHosts maps the roster's hosts (hubN.test) to local listeners.
type rosterHosts struct{ m sync.Map }

func (h *rosterHosts) RoundTrip(req *http.Request) (*http.Response, error) {
	v, ok := h.m.Load(req.URL.Hostname())
	if !ok {
		return nil, fmt.Errorf("no test hub at %s", req.URL.Host)
	}
	r2 := req.Clone(req.Context())
	r2.URL.Scheme, r2.URL.Host = "http", v.(string)
	return http.DefaultTransport.RoundTrip(r2)
}

// rosterDoc is a roster document of this test.
type rosterDoc struct {
	Format  string           `json:"format"`
	Seq     uint64           `json:"seq"`
	Issued  uint64           `json:"issued"`
	Expires uint64           `json:"expires"`
	Hubs    []map[string]any `json:"hubs"`
	NextKey string           `json:"next_key"`
}

// An endpoint admitted at hub A reaches the relay of hub B, the roster's one
// relay, within 2 s; hub C, a mailbox hub without a relay, receives no
// admission; each hub's record lists its token keys and reaches the other
// hubs; GET /v4/relays lists B's relay as up; and a withdrawal at A ends the
// session at B.
func TestRelayAdmissionOverTheRoster(t *testing.T) {
	key := rosterTestKey()
	saved := rosterCompiledKeys
	rosterCompiledKeys = func() []ed25519.PublicKey { return []ed25519.PublicKey{key.Public().(ed25519.PublicKey)} }
	hosts := &rosterHosts{}
	var fedMu sync.Mutex
	feds := map[string]*federation.Service{}
	federationWiredForTest = func(data string, fed *federation.Service) {
		fed.SetPeerTransportForTest(hosts)
		fedMu.Lock()
		feds[data] = fed
		fedMu.Unlock()
	}
	t.Cleanup(func() { rosterCompiledKeys, federationWiredForTest = saved, nil })

	hubs := []*crossHub{newCrossHub(t), newCrossHub(t), newCrossHub(t)}
	a, b, c := hubs[0], hubs[1], hubs[2]
	for i, h := range hubs {
		hosts.m.Store(fmt.Sprintf("hub%d.test", i), h.ln.Addr().String())
	}
	// B's edge listener: its port is the roster's relay URL's.
	eln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	edgeAddr := eln.Addr().String()
	_, port, _ := net.SplitHostPort(edgeAddr)
	eln.Close()
	relayURL := "https://relay1.test:" + port + "/"

	// The roster: three mailbox hubs, B also a relay.
	now := uint64(time.Now().UnixMilli())
	doc := rosterDoc{Format: "anet-roster/1", Seq: 1, Issued: now - 1000, Expires: now + 20*24*3600*1000}
	for i, h := range hubs {
		e := map[string]any{"aid": h.id.AID, "api": fmt.Sprintf("https://hub%d.test", i), "region": "cn-east",
			"roles": []string{fedroster.RoleMailbox}}
		if h == b {
			e["relay"], e["qad_port"], e["roles"] = relayURL, 7842, []string{fedroster.RoleMailbox, fedroster.RoleRelay}
		}
		doc.Hubs = append(doc.Hubs, e)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fedroster.ParseRoster(raw); err != nil {
		t.Fatalf("the test roster: %v", err)
	}
	signed := fedroster.Signed{Bytes: raw, Sig: fedroster.SignRoster(key, raw)}
	for _, h := range hubs {
		// Roster mode, and the roster held before the hub starts, as
		// anet-hub roster publish leaves it.
		if err := os.WriteFile(filepath.Join(h.dir, "federation.json"),
			[]byte(`{"delivery":"allowlist","discovery":"off","witness":"off","peers":"roster"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		book, err := federation.OpenRosterBook(h.dir, rosterCompiledKeys(), 0, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if err := federation.WriteIncoming(h.dir, signed); err != nil {
			t.Fatal(err)
		}
		if changed, err := book.ImportIncoming(); err != nil || !changed {
			t.Fatalf("the roster was not taken: %v %v", changed, err)
		}
	}
	for _, h := range hubs {
		h.start(t)
	}
	fedOf := func(h *crossHub) *federation.Service {
		fedMu.Lock()
		defer fedMu.Unlock()
		return feds[h.dir]
	}
	for _, h := range hubs {
		if _, ok := fedOf(h).UsableRoster(); !ok {
			t.Fatal("a hub holds no usable roster")
		}
	}
	// Only B runs a relay: A and C propagate to B alone.
	for _, h := range []*crossHub{a, c} {
		peers := fedOf(h).RosterRelayPeers()
		if len(peers) != 1 || peers[0].AID != b.id.AID {
			t.Fatalf("relay peers %+v, want B only", peers)
		}
	}

	// B's edge listener, started from the flags as main starts it.
	ca, err := edgetest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile, err := ca.WriteLeaf(t.TempDir(), 2)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	e, err := startEdge(ctx, edgeTestFlags(t, "--data", b.dir, "--edge-listen", edgeAddr, "--relay-url", relayURL,
		"--edge-cert", certFile, "--edge-key", keyFile), b.srv0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = e.Shutdown(sctx)
	}()

	// The records: each hub's lists its token keys, and the others hold it.
	for _, h := range hubs {
		fedOf(h).FetchRecordsOnce(ctx)
	}
	for _, h := range hubs {
		want, err := h.srv0.TokenKeys(time.Now())
		if err != nil || len(want) == 0 {
			t.Fatalf("token keys %v %v", want, err)
		}
		for _, o := range hubs {
			if o == h {
				continue
			}
			rec, ok := fedOf(o).PeerRecord(h.id.AID)
			if !ok {
				t.Fatalf("a hub holds no record of another")
			}
			if len(rec.Tokens) == 0 || !bytes.Equal(rec.TokenKey(want[0].KID), want[0].Pub) {
				t.Fatalf("the record's token keys %+v, want kid %d", rec.Tokens, want[0].KID)
			}
			if h == b && (rec.Relay == nil || rec.Relay.State != fedroster.StateUp || rec.Relay.URL != relayURL) {
				t.Fatalf("B's record states its relay as %+v", rec.Relay)
			}
		}
	}
	// GET /v4/relays at A (B's state from B's record) and at B (its own).
	for _, h := range []*crossHub{a, b, c} {
		req, _ := http.NewRequest(http.MethodGet, h.url+"/v4/relays", nil)
		req.Header.Set(wire3.Header, "4")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var list aghub.RelaysResponse
		err = json.NewDecoder(resp.Body).Decode(&list)
		resp.Body.Close()
		if err != nil || len(list.Relays) != 1 || list.Relays[0].Hub != b.id.AID || list.Relays[0].URL != relayURL ||
			list.Relays[0].State != fedroster.StateUp || list.Relays[0].QADPort != 7842 {
			t.Fatalf("GET /v4/relays: %+v %v", list, err)
		}
	}

	// An endpoint admitted at A reaches B's relay. The client dials the
	// edge's address and signs for the roster's relay URL.
	_, ek, _ := ed25519.GenerateKey(rand.Reader)
	ep := ek.Public().(ed25519.PublicKey)
	dialURL := "https://" + edgeAddr + "/"
	opts := edgetest.Options{TLS: &tls.Config{RootCAs: ca.Pool()}, SignFor: relayURL}
	if _, err := edgetest.Dial(ctx, dialURL, ek, opts); err == nil {
		t.Fatal("B's relay admitted the endpoint before any admission")
	}
	time.Sleep(time.Second) // the first complete sets
	tok := a.tokens(t, 1)[0]
	ts := uint64(time.Now().UnixMilli())
	pop, err := peertoken.SignAdmit(ek, a.id.AID, ts, tok.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	if code, raw := a.anon(t, "/v4/peer/admit", peertoken.AdmitBody(ep, ts, tok, pop)); code != 200 {
		t.Fatalf("admission at A: %d %s", code, raw)
	}
	admitted := time.Now()
	var client *edgetest.Client
	for {
		dctx, dcancel := context.WithTimeout(ctx, time.Second)
		client, err = edgetest.Dial(dctx, dialURL, ek, opts)
		dcancel()
		if err == nil {
			break
		}
		if time.Since(admitted) > 2*time.Second {
			t.Fatalf("B's relay does not admit the endpoint 2 s after its admission at A: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	defer client.Close()
	t.Logf("B's relay admitted the endpoint %v after its admission at A, over the roster", time.Since(admitted).Round(time.Millisecond))
	time.Sleep(700 * time.Millisecond) // more than a batch delay
	if c.srv0.PeerAdmitted(ep) {
		t.Fatal("C, which runs no relay, received the admission")
	}

	// The withdrawal at A ends the session at B.
	ts = uint64(time.Now().UnixMilli())
	wpop, err := peertoken.SignWithdraw(ek, a.id.AID, ts)
	if err != nil {
		t.Fatal(err)
	}
	if code, raw := a.anon(t, "/v4/peer/withdraw", peertoken.WithdrawBody(ep, ts, wpop)); code != 200 {
		t.Fatalf("withdrawal at A: %d %s", code, raw)
	}
	withdrawn := time.Now()
	select {
	case <-client.Ended():
		t.Logf("B ended the session %v after the withdrawal at A", time.Since(withdrawn).Round(time.Millisecond))
	case <-time.After(3 * time.Second):
		t.Fatal("B's relay session lives 3 s after the withdrawal at A")
	}
	if b.srv0.PeerAdmitted(ep) {
		t.Fatal("B still admits the withdrawn endpoint")
	}
}
