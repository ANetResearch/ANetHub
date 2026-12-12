package aghub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/hubid"
)

// The relay attack of review SR-1, between two test hubs.
//
// Identity I lives at hub A. Hub B is malicious: when I's node connects to
// B's push endpoint, B opens its own connection to A's, takes A's hello and
// hands the node a hello with A's nonce, then forwards the node's sub to A.
// Before the fix the node signed whatever hub AID and nonce hello carried,
// and A accepted the relayed sub: B received I's mail and could delete it by
// acking. Now the node signs only for the hub AID it pinned for the URL it
// dialled and for the authority of that URL, and A takes a sub only for its
// own authorities and its own AID. Every variant must fail at A, and the
// node's real subscription at A must neither move nor stop.

// newHubIdentity is a hub identity of its own, not the test hubs' shared one.
func newHubIdentity(t *testing.T) *hubid.Identity {
	t.Helper()
	c, err := identity.InceptHub(uint64(time.Now().UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	kel, err := identity.MarshalKEL(c.KEL())
	if err != nil {
		t.Fatal(err)
	}
	return &hubid.Identity{Ctrl: c, AID: c.AID(), KEL: kel}
}

// relayingHub is hub B's push endpoint run by its malicious operator: it
// relays A's hello to the node (with a hub AID of its choice) and forwards
// the node's first sub to A, rewritten by rewrite when set, and reports
// what A answered.
type relayingHub struct {
	srv     *httptest.Server
	answers chan map[string]any
}

func newRelayingHub(t *testing.T, a *pushHub, helloHub func(aHello map[string]any) string, rewrite func(sub map[string]any)) *relayingHub {
	t.Helper()
	rh := &relayingHub{answers: make(chan map[string]any, 4)}
	rh.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		node, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{aghub.PushSubprotocol}})
		if err != nil {
			return
		}
		defer node.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		up, _, err := websocket.Dial(ctx, a.wsURL(aghub.PushPath), &websocket.DialOptions{
			Subprotocols: []string{aghub.PushSubprotocol}, HTTPHeader: http.Header{"X-Anet-Wire": {"4"}}})
		if err != nil {
			return
		}
		defer up.CloseNow()
		_, raw, err := up.Read(ctx)
		if err != nil {
			return
		}
		var hello map[string]any
		if json.Unmarshal(raw, &hello) != nil {
			return
		}
		hello["hub"] = helloHub(hello)
		raw, _ = json.Marshal(hello)
		if node.Write(ctx, websocket.MessageText, raw) != nil {
			return
		}
		_, raw, err = node.Read(ctx)
		if err != nil {
			return
		}
		var sub map[string]any
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		if dec.Decode(&sub) != nil {
			return
		}
		if rewrite != nil {
			rewrite(sub)
		}
		raw, _ = json.Marshal(sub)
		if up.Write(ctx, websocket.MessageText, raw) != nil {
			return
		}
		for {
			_, raw, err := up.Read(ctx)
			if err != nil {
				return
			}
			var f map[string]any
			_ = json.Unmarshal(raw, &f)
			rh.answers <- f
		}
	}))
	t.Cleanup(rh.srv.Close)
	return rh
}

// node is a test node that dials a hub's push URL and signs one sub for
// identity c. careful nodes refuse a hello whose hub is not the pinned AID
// (3.1.3); careless ones sign for whatever hello names. It returns what it
// signed, or "" when it refused to sign.
func nodeSignsAt(t *testing.T, pushURL, pinned string, c *identity.Controller, careful bool) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, pushURL, &websocket.DialOptions{Subprotocols: []string{aghub.PushSubprotocol},
		HTTPHeader: http.Header{"X-Anet-Wire": {"4"}}})
	if err != nil {
		t.Fatalf("dialling %s: %v", pushURL, err)
	}
	defer ws.CloseNow()
	_, raw, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var hello struct {
		Hub, Nonce string
	}
	if err := json.Unmarshal(raw, &hello); err != nil {
		t.Fatal(err)
	}
	hubAID := hello.Hub
	if careful {
		if hello.Hub != pinned {
			// 3.1.3: close 4400, count push-hello-mismatch, sign nothing.
			_ = ws.Close(4400, "")
			return ""
		}
		hubAID = pinned
	}
	nonce, err := base64.RawURLEncoding.DecodeString(hello.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	authority := strings.TrimPrefix(strings.TrimPrefix(pushURL, "ws://"), "wss://")
	authority = authority[:strings.IndexByte(authority, '/')]
	ts := uint64(signingNow().UnixMilli())
	sig, seq := c.Sign(pushPreimage(t, c.AID(), hubAID, ts, nonce, authority))
	sub, _ := json.Marshal(map[string]any{"t": "sub", "aid": c.AID(), "seq": seq, "ts": ts,
		"authority": authority, "sig": relayauth.EncodeSig(sig), "after": 0})
	if err := ws.Write(ctx, websocket.MessageText, sub); err != nil {
		t.Fatal(err)
	}
	return authority
}

func TestPushRelayAttackFailsBetweenTwoHubs(t *testing.T) {
	a := newPushHubAs(t, newHubIdentity(t), fastChannels)
	b := newPushHubAs(t, newHubIdentity(t), fastChannels)
	if a.aid == b.aid {
		t.Fatal("the two hubs share an AID")
	}
	victim := a.agent(t, "victim")

	// The victim's node is subscribed at A, as it should be.
	real := a.dialPush(t)
	real.subscribe(victim, 0)

	for _, tc := range []struct {
		name     string
		careful  bool
		helloHub func(aHello map[string]any) string
		rewrite  func(sub map[string]any)
		want     string
	}{
		{name: "careless node signs A's AID for B's authority", helloHub: func(h map[string]any) string { return h["hub"].(string) },
			want: "bad_authority"},
		{name: "careless node, B rewrites the authority to A's", helloHub: func(h map[string]any) string { return h["hub"].(string) },
			rewrite: func(s map[string]any) { s["authority"] = a.authority }, want: "unauthorized"},
		{name: "careful node signs B's pinned AID; B forwards it", careful: true, helloHub: func(map[string]any) string { return b.aid },
			want: "bad_authority"},
		{name: "careful node signs B's pinned AID; B rewrites the authority", careful: true,
			helloHub: func(map[string]any) string { return b.aid },
			rewrite:  func(s map[string]any) { s["authority"] = a.authority }, want: "unauthorized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rh := newRelayingHub(t, a, tc.helloHub, tc.rewrite)
			url := "ws" + strings.TrimPrefix(rh.srv.URL, "http") + aghub.PushPath
			// B's push URL is the relaying endpoint: the node pinned B's
			// AID for it, as a roster or join would.
			if signed := nodeSignsAt(t, url, b.aid, victim, tc.careful); signed == "" {
				t.Fatal("the node signed nothing")
			}
			select {
			case f := <-rh.answers:
				if f["t"] != "sub_err" || f["reason"] != tc.want {
					t.Fatalf("A answered the relayed sub with %v, want sub_err %s", f, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("A did not answer the relayed sub")
			}
		})
	}

	// A node that compares hello's hub with the AID it pinned signs
	// nothing for a hello that names A at B's URL.
	rh := newRelayingHub(t, a, func(h map[string]any) string { return h["hub"].(string) }, nil)
	url := "ws" + strings.TrimPrefix(rh.srv.URL, "http") + aghub.PushPath
	if signed := nodeSignsAt(t, url, b.aid, victim, true); signed != "" {
		t.Fatal("a careful node signed a sub for a hello naming another hub than the one it pinned")
	}

	// The real subscription neither moved nor stopped: new mail reaches it.
	q := a.queue(t, victim, uniqueCT(32))
	m := real.expect("mail")
	if m.items()[0].num("id") != q.ID {
		t.Fatalf("the real subscription got %v", m)
	}
	if a.s.PushRegistryCountForTest() != 1 {
		t.Fatalf("A holds %d subscriptions, want the real one", a.s.PushRegistryCountForTest())
	}
}

// Appendix A, PUSH-1: the sub preimage and signature, bit for bit.
func TestPushVectorPUSH1(t *testing.T) {
	seed := sha256.Sum256([]byte("anet-golden/v017/PUSH-1/agent"))
	key := ed25519.NewKeyFromSeed(seed[:])
	if got := hex.EncodeToString(key.Public().(ed25519.PublicKey)); got != "ded518b7dc65d3b9c5e2aefd02e5f184426cfa98e88b3b9be118f5e3f7530a6e" {
		t.Fatalf("public key %s", got)
	}
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	if base64.RawURLEncoding.EncodeToString(nonce) != "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" {
		t.Fatal("nonce")
	}
	const (
		agent = "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay"
		hub   = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"
	)
	pre := pushPreimage(t, agent, hub, 1767225600000, nonce, "hub.agentnetwork.org.cn:8443")
	const wantPre = "anet-relay/v2/push/bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay/bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/U048_b358hr2OhFEY0XWv3Pqmb8uTd0dEgk4QIukhfw"
	if string(pre) != wantPre {
		t.Fatalf("preimage\n%s\nwant\n%s", pre, wantPre)
	}
	sig := ed25519.Sign(key, pre)
	if got := hex.EncodeToString(sig); got != "fba9181e1372710f0969f8d7ff3b2e9ded3bbdc3e02db4aec7b9a897964ff427ff33a6840d85b4bbbe5d34c6c200172717573965622cacb5755f5e6109e5b20e" {
		t.Fatalf("signature %s", got)
	}
	if relayauth.EncodeSig(sig) != "-6kYHhNycQ8JafjX_zsune07vcPgLbSux7mol5ZP9Cf_M6aEDYW0u75dNMbCABcnF1c5ZWIsrLV1X15hCeWyDg" {
		t.Fatal("sig member")
	}
	body := append(append(append([]byte{}, nonce...), 0), "hub.agentnetwork.org.cn:8443"...)
	if hex.EncodeToString(body) != "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f006875622e6167656e746e6574776f726b2e6f72672e636e3a38343433" {
		t.Fatal("body")
	}
}

// The authority of a URL (3.1.3): lowercase host, and :port unless 443.
func TestPushAuthority(t *testing.T) {
	for raw, want := range map[string]string{
		"wss://Hub.AgentNetwork.org.cn/v4/push":      "hub.agentnetwork.org.cn",
		"wss://hub.agentnetwork.org.cn:8443/v4/push": "hub.agentnetwork.org.cn:8443",
		"https://hub.example.org":                    "hub.example.org",
		"https://hub.example.org:443/":               "hub.example.org",
		"http://127.0.0.1:8088":                      "127.0.0.1:8088",
		"http://hub.example.org":                     "hub.example.org:80",
		"wss://[2001:DB8::1]:8443/":                  "[2001:db8::1]:8443",
	} {
		if got, err := aghub.AuthorityForTest(raw); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"wss:///x", "ftp://host/", "wss://host:0/", "wss://host:65536/", "wss://host:08443/"} {
		if got, err := aghub.AuthorityForTest(raw); err == nil {
			t.Errorf("%s: %q, want an error", raw, got)
		}
	}
	h := newPushHub(t, fastChannels)
	if err := h.s.SetRelayURL("https://Relay.Example.org:8443/"); err != nil {
		t.Fatal(err)
	}
	got := h.s.PushAuthorities()
	if len(got) != 2 || got[0] != h.authority || got[1] != "relay.example.org:8443" {
		t.Fatalf("authorities %v", got)
	}
	h.s.SetRosterAuthorities(func() []string { return []string{"hub.example.org", "relay.example.org:8443"} })
	if got := h.s.PushAuthorities(); len(got) != 3 {
		t.Fatalf("authorities with the roster's %v", got)
	}
	for _, bad := range []string{"http://relay.example.org:8443/", "https://u@relay/", "https://relay/?q=1", "relay:8443"} {
		if h.s.SetRelayURL(bad) == nil {
			t.Errorf("relay URL %q taken", bad)
		}
	}
}
