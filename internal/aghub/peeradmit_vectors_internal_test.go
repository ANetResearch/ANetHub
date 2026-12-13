package aghub

// Appendix A vectors of relay admission (connectivity v2, 4.3.2): TOKEN-1,
// PEERADMIT-1 and PEERWITHDRAW-1 against the hub's handlers.

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/group"
	"github.com/cloudflare/circl/oprf"
	"github.com/cloudflare/circl/zk/dleq"

	"github.com/ANetResearch/ANetCore/peertoken"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TOKEN-1: the key of week 2922 from the master secret, the next week's key,
// and the issuance answer to the vector's request body: the evaluated
// element bit for bit, a proof that verifies, and the vector's token output
// when the client finalises with the vector's blind.
func TestPeerTokenVectorTOKEN1(t *testing.T) {
	const (
		pk       = "30cbc66749f337c167df32c949b714a0423048dc793fe9132e079a4937794a4e"
		pkNext   = "fa6ba2c6e602858802cb004d07220e402f5dcea7dc0d5fcf14a2b77e0b69bf42"
		nonceHex = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
		blind    = "bf2f0ad285be647569d62453bcfb81d71a5d963709bd441ab9857fecc3bd9501"
		blinded  = "667a2918b44f400b10575e4d51307d381156b2bf1b76be2250033ba938d8845f"
		evB64    = "qp5dRxHddYPSYyO3egsfNKfhHY3nnrlnIYHNb_PGmgE"
		out      = "ec2098a7060349c2d00eb7f7b5eb41c1b6ea2bd507fbd1fb5be55f1d815b17db0cddab65716add02eb9c05b19ed4c57aa21acc6d82ec92712a5240f620e7a204"
		bodyHex  = "7b226b6964223a323932322c22626c696e646564223a5b225a6e6f70474c5250514173515631354e555442394f424657737238626472346955414d3771546a59684638225d7d"
		preimage = "anet-relay/v2/peer_token/bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay/bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/AGZD3nvLB334BQ7FjzOLTbONZ1E5mcEwcsosLu6HXbI"
		sigHex   = "0cdfea027f22a067e387388e6c76a5953d7f6d033eb79d55da0744e7af658457a8a5127fefb3e312c515a5ad4744b1f706f6a791bd8ab73abad721f10a705402"
	)
	if peertoken.KID(goldenTS) != goldenKID {
		t.Fatalf("KID(%d) = %d", goldenTS, peertoken.KID(goldenTS))
	}
	a := newAdmitHub(t, time.UnixMilli(goldenTS))
	keys, err := a.srv.TokenKeys(a.clock())
	if err != nil || len(keys) != 1 || keys[0].KID != goldenKID || hex.EncodeToString(keys[0].Pub) != pk {
		t.Fatalf("token keys at the start of the week: %+v %v", keys, err)
	}
	// From 48 hours before the next week begins, the record lists its key too.
	a.advance(5*24*time.Hour - time.Millisecond)
	if keys, _ := a.srv.TokenKeys(a.clock()); len(keys) != 1 {
		t.Fatalf("a millisecond before the 48 hours: %+v", keys)
	}
	a.advance(time.Millisecond)
	keys, err = a.srv.TokenKeys(a.clock())
	if err != nil || len(keys) != 2 || keys[1].KID != goldenKID+1 || hex.EncodeToString(keys[1].Pub) != pkNext {
		t.Fatalf("token keys 48 hours before the next week: %+v %v", keys, err)
	}
	a.advance(-(5 * 24 * time.Hour))

	// The request the vector signs: its preimage and signature.
	body := unhex(t, bodyHex)
	agentKey := labelKey("anet-golden/v017/PUSH-1/agent")
	pre := relayauth.PreimageV2(relayauth.ActionPeerToken, "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay",
		goldenHubAID, goldenTS, http.MethodPost, "/v4/peer/tokens", body)
	if string(pre) != preimage || hex.EncodeToString(ed25519.Sign(agentKey, pre)) != sigHex {
		t.Fatalf("issuance preimage %s", pre)
	}
	// The same body from an agent registered here.
	rec := a.issueRaw(a.bareAgent(), body)
	if rec.Code != http.StatusOK {
		t.Fatalf("issuance: %d %s", rec.Code, rec.Body)
	}
	var ans PeerTokensResponse
	if err := wire3.DecodeStrict(rec.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	if ans.KID != goldenKID || len(ans.Evaluated) != 1 || ans.Evaluated[0] != evB64 {
		t.Fatalf("answer %s", rec.Body)
	}
	ev, proof := unb64(t, ans.Evaluated[0]), unb64(t, ans.Proof)
	if got := strings.TrimSpace(rec.Body.String()); got != string(peertoken.IssueAnswerBody(goldenKID, [][]byte{ev}, proof)) {
		t.Fatalf("the answer is not the registry's encoding: %s", got)
	}
	pub, err := peertoken.ParsePublicKey(unhex(t, pk))
	if err != nil {
		t.Fatal(err)
	}
	b := group.Ristretto255.NewScalar()
	if err := b.UnmarshalBinary(unhex(t, blind)); err != nil {
		t.Fatal(err)
	}
	client := oprf.NewVerifiableClient(oprf.SuiteRistretto255, pub)
	fin, req, err := client.DeterministicBlind([][]byte{peertoken.Input(unhex(t, nonceHex))}, []oprf.Blind{b})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := req.Elements[0].MarshalBinaryCompress(); hex.EncodeToString(got) != blinded {
		t.Fatalf("blinded %x", got)
	}
	e, err := peertoken.DecodeElement(ev)
	if err != nil {
		t.Fatal(err)
	}
	var p dleq.Proof
	if err := p.UnmarshalBinary(group.Ristretto255, proof); err != nil {
		t.Fatal(err)
	}
	outs, err := client.Finalize(fin, &oprf.Evaluation{Elements: []oprf.Evaluated{e}, Proof: &p})
	if err != nil || len(outs) != 1 || hex.EncodeToString(outs[0]) != out {
		t.Fatalf("finalize: %v %x", err, outs)
	}
	if stored, err := a.store.tokenPub(goldenKID); err != nil || hex.EncodeToString(stored) != pk {
		t.Fatalf("peer_token_pub of week %d: %x %v", goldenKID, stored, err)
	}
}

// The PEERADMIT-1 body, sent as the vector prints it.
const (
	peerAdmit1TS      = 1767229200000
	peerAdmit1Body    = `{"endpoint":"RN1OoP6I9wcSLYzVfrjptKNJwIsVr0K3oTNOUC761QQ","ts":1767229200000,"kid":2922,"nonce":"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8","out":"7CCYpwYDScLQDrf3tetBwbbqK9UH-9H7W-VfHYFbF9sM3atlcWrdAuucBbGe1MV6ohrMbYLsknEqUkD2IOeiBA","pop":"GvQ4XcDK_ISL9RU4qeblV-SK4lEzlF4KPV9OfQ-eIawHrkKX-c6It2d9lxLch5vdysXF1ATuyjD5RMELTrXcAg"}`
	peerWithdraw1TS   = 1767229260000
	peerWithdraw1Body = `{"endpoint":"RN1OoP6I9wcSLYzVfrjptKNJwIsVr0K3oTNOUC761QQ","ts":1767229260000,"pop":"IlL638oB4YveRN25zGwLtzJeXtH8p_GOf4p_oq1Pf2okD2pXCRYv3UBeWJ58OkEy6aMeg3qWlp2QrGFx9IqJBQ"}`
	// peerAdmit1Exp is ts + 7 days, already on the hour.
	peerAdmit1Exp = 1767834000000
)

// PEERADMIT-1: the vector's redemption is admitted with exp on the hour,
// once; a repeat with the same endpoint is answered again with the same
// exp (N-6); the same token for another endpoint is spent.
func TestPeerAdmitVectorPEERADMIT1(t *testing.T) {
	a := newAdmitHub(t, time.UnixMilli(peerAdmit1TS))
	key := labelKey(goldenEndpoint)
	ep := pubOf(key)
	if hex.EncodeToString(ep) != "44dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504" {
		t.Fatalf("endpoint %x", ep)
	}
	nonce := unhex(t, "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
	msg, err := peertoken.AdmitMessage(goldenHubAID, peerAdmit1TS, ep, nonce)
	if err != nil || hex.EncodeToString(msg) != "616e65742d706565722d61646d69742f310062616679726569636733706165756f326e74346e3537356164676e6f76747232793761697a7469373634336678686b367a626d696161613771377900313736373232393230303030300044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f" {
		t.Fatalf("admission message %x %v", msg, err)
	}
	// The hub published the key of week 2922 when it issued the token.
	if _, err := a.srv.TokenKeys(a.clock()); err != nil {
		t.Fatal(err)
	}
	if a.srv.PeerAdmitted(ep) {
		t.Fatal("admitted before the redemption")
	}
	rec := a.anon("/v4/peer/admit", []byte(peerAdmit1Body), "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"admitted":true,"exp":1767834000000}` {
		t.Fatalf("redemption: %d %s", rec.Code, rec.Body)
	}
	if !a.srv.PeerAdmitted(ep) {
		t.Fatal("not admitted after the redemption")
	}
	var origin string
	var exp int64
	var fullSet []byte
	if err := a.store.db.QueryRow(`SELECT origin, exp, full_set FROM peer_admit WHERE endpoint=?`, ep).Scan(&origin, &exp, &fullSet); err != nil ||
		origin != OriginLocal || exp != peerAdmit1Exp || fullSet != nil {
		t.Fatalf("row %q %d %x %v", origin, exp, fullSet, err)
	}
	// A repeat, minutes later: the same exp, not a new one.
	a.advance(3 * time.Minute)
	if got := admitAnswer(t, "repeat", a.anon("/v4/peer/admit", []byte(peerAdmit1Body), "")); got.Exp != peerAdmit1Exp || !got.Admitted {
		t.Fatalf("repeat answered %+v", got)
	}
	// The token for another endpoint: spent.
	tok := peertoken.Token{Hub: goldenHubAID, KID: goldenKID, Nonce: nonce,
		Out: unhex(t, "ec2098a7060349c2d00eb7f7b5eb41c1b6ea2bd507fbd1fb5be55f1d815b17db0cddab65716add02eb9c05b19ed4c57aa21acc6d82ec92712a5240f620e7a204")}
	refusedWith(t, "the token for another endpoint", a.admit(newEndpoint(t), tok), http.StatusConflict, wire3.ReasonTokenSpent)
	var spent int
	if err := a.store.db.QueryRow(`SELECT count(*) FROM peer_token_spent WHERE kid=? AND nonce=? AND endpoint=?`, goldenKID, nonce, ep).Scan(&spent); err != nil || spent != 1 {
		t.Fatalf("peer_token_spent %d %v", spent, err)
	}
}

// PEERWITHDRAW-1: the vector's withdrawal deletes the local row and ends
// the relay session; the same body again is refused by the cache of used
// proofs, and after a restart by the rule that a withdrawal signed before
// the process started is refused (N-4).
func TestPeerWithdrawVectorPEERWITHDRAW1(t *testing.T) {
	a := newAdmitHub(t, time.UnixMilli(peerAdmit1TS))
	key := labelKey(goldenEndpoint)
	ep := pubOf(key)
	msg, err := peertoken.WithdrawMessage(goldenHubAID, peerWithdraw1TS, ep)
	if err != nil || hex.EncodeToString(msg) != "616e65742d706565722d77697468647261772f310062616679726569636733706165756f326e74346e3537356164676e6f76747232793761697a7469373634336678686b367a626d696161613771377900313736373232393236303030300044dd4ea0fe88f707122d8cd57eb8e9b4a349c08b15af42b7a1334e502efad504" {
		t.Fatalf("withdrawal message %x %v", msg, err)
	}
	if _, err := a.srv.TokenKeys(a.clock()); err != nil {
		t.Fatal(err)
	}
	admitAnswer(t, "PEERADMIT-1", a.anon("/v4/peer/admit", []byte(peerAdmit1Body), ""))
	a.advance(time.Minute)
	rec := a.anon("/v4/peer/withdraw", []byte(peerWithdraw1Body), "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"admitted":false}` {
		t.Fatalf("withdrawal: %d %s", rec.Code, rec.Body)
	}
	if a.srv.PeerAdmitted(ep) || a.endedFor(ep) != 1 {
		t.Fatalf("after the withdrawal: admitted %v, sessions ended %d", a.srv.PeerAdmitted(ep), a.endedFor(ep))
	}
	var n int
	if err := a.store.db.QueryRow(`SELECT count(*) FROM peer_admit WHERE endpoint=?`, ep).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows left %d %v", n, err)
	}
	refusedWith(t, "the withdrawal again", a.anon("/v4/peer/withdraw", []byte(peerWithdraw1Body), ""), http.StatusUnauthorized, wire3.ReasonTSStale)
	// A new process a second later: the cache is empty, and the start rule
	// refuses the replay.
	a.advance(time.Second)
	a.restart()
	refusedWith(t, "the withdrawal after a restart", a.anon("/v4/peer/withdraw", []byte(peerWithdraw1Body), ""), http.StatusUnauthorized, wire3.ReasonTSStale)
	// A proof under another key: pop_invalid.
	other := newEndpoint(t)
	pop, _ := peertoken.SignWithdraw(other, goldenHubAID, a.nowMS())
	refusedWith(t, "a proof by another key", a.anon("/v4/peer/withdraw", peertoken.WithdrawBody(ep, a.nowMS(), pop), ""),
		http.StatusForbidden, wire3.ReasonPopInvalid)
	// A fresh withdrawal is answered (there is nothing left to withdraw).
	if rec := a.withdrawAt(key, a.nowMS()); rec.Code != http.StatusOK {
		t.Fatalf("a fresh withdrawal: %d %s", rec.Code, rec.Body)
	}
}
