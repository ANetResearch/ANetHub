package aghub

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/federation"
)

// Appendix A vectors of package H2, as connectivity v2 prints them. The keys
// derive from their labels (seed = SHA-256 of the label), as gen_v017.py
// derives them.

func vectorKey(label string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(s[:])
}

func unhexT(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	vecHubAID  = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"
	vecHub2AID = "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"
)

// HUBREC-1: the record this hub signs has exactly the vector's bytes for
// the vector's content (member order, compact JSON, push URLs from the
// roster entry with the relay authority first), its signature is the
// vector's, and fedroster parses it.
func TestVectorHUBREC1(t *testing.T) {
	const doc = `{"format":"anet-hub-record/1","aid":"bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y","seq":7,"ts":1767225600000,"exp":1767232800000,"wire":[3,4],"api":"https://hub.agentnetwork.org.cn","push":["wss://hub.agentnetwork.org.cn:8443/v4/push","wss://hub.agentnetwork.org.cn/v4/push"],"relay":{"url":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,"state":"up"},"mailbox":{"register":"open","standby":"open"},"tokens":[{"kid":2922,"pub":"MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"},{"kid":2923,"pub":"-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"}]}`
	const sigHex = "09e7ad1340d06828c62c8c1f5de5d9ac58691fd6bde18cce9869c68b0afe8e1b6268a05f98bad14bf258d459aa87c19c4977ceaf9f225367f283427db3ec2309"
	key := vectorKey("anet-golden/v017/HUBREC-1/hub")
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != "f5bbc9cf98377a274040748ee5b9a3a2e439eb8e5e38be0295572e3a5fbc3b9e" {
		t.Fatal("the HUBREC-1 key does not derive from its label")
	}
	if h := sha256.Sum256([]byte(doc)); hex.EncodeToString(h[:]) != "c6b018cbc2c647b9bd11714b2649b9ae5eb5431871193750915c4ca7822a1341" {
		t.Fatalf("HUBREC-1 hash %x", h)
	}
	entry := &fedroster.Hub{AID: vecHubAID, API: "https://hub.agentnetwork.org.cn", Relay: "https://hub.agentnetwork.org.cn:8443/", QADPort: 7842}
	rec := recordJSON{Format: fedroster.RecordFormat, AID: vecHubAID, Seq: 7, TS: 1767225600000, Exp: 1767232800000,
		Wire: []uint64{3, 4}, API: entry.API, Push: RecordPushURLs(entry),
		Relay:   &recordRelayJSON{URL: entry.Relay, QADPort: entry.QADPort, State: fedroster.StateUp},
		Mailbox: recordMailboxJSON{Register: fedroster.MailboxOpen, Standby: fedroster.MailboxOpen},
		Tokens: []recordTokenKeyJSON{{KID: 2922, Pub: "MMvGZ0nzN8Fn3zLJSbcUoEIwSNx5P-kTLgeaSTd5Sk4"},
			{KID: 2923, Pub: "-muixuYChYgCywBNByIOQC9dzqfcDV_PFKK3fgtpv0I"}}}
	raw, err := marshalRecord(rec)
	if err != nil || string(raw) != doc {
		t.Fatalf("the hub's record bytes differ from HUBREC-1:\n%s\n%v", raw, err)
	}
	if sig := ed25519.Sign(key, fedroster.RecordMessage(raw)); hex.EncodeToString(sig) != sigHex {
		t.Fatalf("HUBREC-1 signature %x", sig)
	}
	if hex.EncodeToString(fedroster.RecordMessage(raw)) != "616e65742d6875622d7265636f72642f3100c6b018cbc2c647b9bd11714b2649b9ae5eb5431871193750915c4ca7822a1341" {
		t.Fatal("HUBREC-1 signed message")
	}
	if _, err := fedroster.ParseRecord(raw); err != nil {
		t.Fatalf("HUBREC-1 does not parse: %v", err)
	}
}

// STANDBY-1 and FEDSTANDBY-1: the preimages the hub verifies a standby
// registration and a standby bucket request under (relayauth v2, as
// verifyV2 and authPeer build them) are the vectors', and the vectors'
// signatures verify under them.
func TestVectorSTANDBY1AndFEDSTANDBY1(t *testing.T) {
	for _, v := range []struct {
		id, label, action, aid, hubAID, path, body, preimage, sig string
	}{
		{"STANDBY-1", "anet-golden/v017/PUSH-1/agent", relayauth.ActionStandby,
			"bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay", vecHub2AID, standbyRouteRegister,
			`{"aid":"bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay","kel":"oA","keys":"oA","notice":"oA","prev_seq":0}`,
			"anet-relay/v2/standby/bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay/bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y/1767225600000/u_lCQY9chhIZ2mINQ5pDR4gxQshiV9MBS2Ppfjex6U4",
			"92d9b1bf31af9f37079fac74af5e0fe71c9880f4d697c06e7085b8b84465ae75064266b8b2996f84ecfbf18d06a879d195248e2f01b174be55aab4f4ff7c0e04"},
		{"FEDSTANDBY-1", "anet-golden/v017/FEDADMIT-1/peer-hub", relayauth.ActionFedStandbyBucket,
			vecHub2AID, vecHubAID, "/fed/v4/standby:bucket", `{"prefix":"8A","bits":4}`,
			"anet-relay/v2/fed_standby_bucket/bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y/bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y/1767225600000/9VrEBnWOgTLr1WsB4hgqxs4IHlQxHGtXHCznRQ6PDjY",
			"1e285ce938ba7c10c8d1557991be78610fd0746c19aff44685fa451b9fa718f7b8c94e4d15add5735a9173cc2a4a81932026d368c6c475fde7db5e413b2c7d01"},
	} {
		pre := relayauth.PreimageV2(v.action, v.aid, v.hubAID, 1767225600000, "POST", v.path, []byte(v.body))
		if string(pre) != v.preimage {
			t.Fatalf("%s preimage %s", v.id, pre)
		}
		key := vectorKey(v.label)
		sig := unhexT(t, v.sig)
		if !ed25519.Verify(key.Public().(ed25519.PublicKey), pre, sig) || hex.EncodeToString(ed25519.Sign(key, pre)) != v.sig {
			t.Fatalf("%s signature", v.id)
		}
	}
	if federation.StandbyPath != "/fed/v4/standby:bucket" {
		t.Fatal("the federation module mounts the standby bucket elsewhere")
	}
}
