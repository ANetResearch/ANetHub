package aghub

// The relay admission fixture (connectivity v2, 4.3.2; work package H3): a
// hub on a frozen clock with the hub AID and the token master secret of
// Appendix A, agents that obtain tokens, endpoints that redeem and
// withdraw them, and a record of the relay sessions the hub ended.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/peertoken"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The inputs of Appendix A that the H3 vectors share.
const (
	goldenHubAID    = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"
	goldenMasterHex = "2a4c2f0b2c905cff32372dc4854784e6633cf59e080659d7c36ada0aa0a70716"
	// goldenTS is TOKEN-1's ts: the first millisecond of week 2922.
	goldenTS       = 1767225600000
	goldenKID      = 2922
	goldenEndpoint = "anet-golden/v017/PEERCRED-1/endpoint"
)

// labelKey is the Ed25519 key of a label of Appendix A: the seed is the
// SHA-256 of the label.
func labelKey(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(s[:])
}

func goldenMaster(t testing.TB) []byte {
	b, err := hex.DecodeString(goldenMasterHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// admitHub is a relayHub with the golden hub AID and token master secret,
// whose ended relay sessions are recorded.
type admitHub struct {
	*relayHub
	master []byte
	dmu    sync.Mutex
	ended  [][]byte
	ipSeq  int
}

func newAdmitHub(t testing.TB, at time.Time) *admitHub {
	t.Helper()
	h := newRelayHub(t)
	h.hubAID = goldenHubAID
	h.now = at
	a := &admitHub{relayHub: h, master: goldenMaster(t)}
	a.restart()
	return a
}

// restart is a new hub process on the same database: the admission table
// is read again, the withdrawal cache is empty and the process start is
// the clock's now.
func (a *admitHub) restart() {
	a.t.Helper()
	a.relayHub.restart()
	a.srv.SetPeerTokenMaster(a.master)
	if err := a.srv.LoadPeerAdmissions(); err != nil {
		a.t.Fatal(err)
	}
	a.srv.SetRelayDisconnect(func(ep []byte) bool {
		a.dmu.Lock()
		a.ended = append(a.ended, append([]byte(nil), ep...))
		a.dmu.Unlock()
		return true
	})
}

// endedFor is how many times the hub ended the relay session of ep.
func (a *admitHub) endedFor(ep []byte) int {
	a.dmu.Lock()
	defer a.dmu.Unlock()
	n := 0
	for _, e := range a.ended {
		if bytes.Equal(e, ep) {
			n++
		}
	}
	return n
}

// nextIP is a client address no other request of the test used, so that
// the per-address rate of the anonymous routes stays out of the way.
func (a *admitHub) nextIP() string {
	a.ipSeq++
	return fmt.Sprintf("198.51.%d.%d", a.ipSeq/250, a.ipSeq%250+1)
}

// issueRaw sends POST /v4/peer/tokens signed by agent with body.
func (a *admitHub) issueRaw(agent *relayAgent, body []byte) *httptest.ResponseRecorder {
	req := a.signed(agent.c, relayauth.ActionPeerToken, http.MethodPost, "/v4/peer/tokens", body)
	req.Header.Set(wireVersionHeader, strconv.Itoa(wire3.Version4))
	return a.serve(req, a.nextIP())
}

// tokens obtains n tokens of the current week for agent, as a node does.
func (a *admitHub) tokens(agent *relayAgent, n int) []peertoken.Token {
	a.t.Helper()
	kid := peertoken.KID(uint64(a.clock().UnixMilli()))
	keys, err := a.srv.TokenKeys(a.clock())
	if err != nil || len(keys) == 0 || keys[0].KID != kid {
		a.t.Fatalf("token keys %v %v", keys, err)
	}
	req, blinded, err := peertoken.NewRequest(a.hubAID, kid, keys[0].Pub, n, rand.Reader)
	if err != nil {
		a.t.Fatal(err)
	}
	rec := a.issueRaw(agent, peertoken.IssueBody(kid, blinded))
	if rec.Code != http.StatusOK {
		a.t.Fatalf("issuance: %d %s", rec.Code, rec.Body)
	}
	var ans PeerTokensResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil {
		a.t.Fatal(err)
	}
	ev := make([][]byte, len(ans.Evaluated))
	for i, e := range ans.Evaluated {
		ev[i] = unb64(a.t, e)
	}
	toks, err := req.Finalize(ans.KID, ev, unb64(a.t, ans.Proof))
	if err != nil {
		a.t.Fatal(err)
	}
	return toks
}

// admitAt redeems tok for the endpoint of key, signed at ts, from ip ("" for
// a new address).
func (a *admitHub) admitAt(key ed25519.PrivateKey, tok peertoken.Token, ts uint64, ip string) *httptest.ResponseRecorder {
	a.t.Helper()
	pop, err := peertoken.SignAdmit(key, a.hubAID, ts, tok.Nonce)
	if err != nil {
		a.t.Fatal(err)
	}
	return a.anon("/v4/peer/admit", peertoken.AdmitBody(key.Public().(ed25519.PublicKey), ts, tok, pop), ip)
}

// admit redeems tok now.
func (a *admitHub) admit(key ed25519.PrivateKey, tok peertoken.Token) *httptest.ResponseRecorder {
	return a.admitAt(key, tok, a.nowMS(), "")
}

// withdrawAt withdraws the endpoint of key, signed at ts.
func (a *admitHub) withdrawAt(key ed25519.PrivateKey, ts uint64) *httptest.ResponseRecorder {
	a.t.Helper()
	pop, err := peertoken.SignWithdraw(key, a.hubAID, ts)
	if err != nil {
		a.t.Fatal(err)
	}
	return a.anon("/v4/peer/withdraw", peertoken.WithdrawBody(key.Public().(ed25519.PublicKey), ts, pop), "")
}

// anon sends an anonymous wire-4 POST of body to path from ip.
func (a *admitHub) anon(path string, body []byte, ip string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "http://hub.test"+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(wireVersionHeader, strconv.Itoa(wire3.Version4))
	if ip == "" {
		ip = a.nextIP()
	}
	return a.serve(req, ip)
}

// newEndpoint is a fresh endpoint key.
func newEndpoint(t testing.TB) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pubOf(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }

func unb64(t testing.TB, s string) []byte {
	t.Helper()
	b, err := wire3.DecodeB64URL("value", s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// expectRefusal checks a refusal's status and reason.
func refusedWith(t testing.TB, what string, rec *httptest.ResponseRecorder, status int, reason wire3.Reason) {
	t.Helper()
	var r struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &r)
	if rec.Code != status || r.Reason != string(reason) {
		t.Fatalf("%s: %d %s, want %d %s", what, rec.Code, rec.Body, status, reason)
	}
}

// admitAnswer decodes a 200 answer of /v4/peer/admit.
func admitAnswer(t testing.TB, what string, rec *httptest.ResponseRecorder) PeerAdmitResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", what, rec.Code, rec.Body)
	}
	var out PeerAdmitResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// weekStart is the first millisecond of week kid.
func weekStart(kid uint64) time.Time { return time.UnixMilli(int64(kid * peertoken.WeekMillis)) }
