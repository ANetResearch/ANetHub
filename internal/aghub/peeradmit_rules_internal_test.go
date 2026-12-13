package aghub

// The rows of 8.1 for relay admission tokens, redemption, withdrawal, the
// access decision, bans and reports (connectivity v2, 4.3.2, 4.3.3; work
// package H3).

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/identity/identitytest"
	"github.com/ANetResearch/ANetCore/peertoken"
	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// blindedBody is an issuance body of n fresh blinded elements for week kid.
func (a *admitHub) blindedBody(kid uint64, n int) []byte {
	a.t.Helper()
	keys, err := a.srv.TokenKeys(a.clock())
	if err != nil || len(keys) == 0 {
		a.t.Fatalf("token keys %v %v", keys, err)
	}
	_, blinded, err := peertoken.NewRequest(a.hubAID, keys[0].KID, keys[0].Pub, n, rand.Reader)
	if err != nil {
		a.t.Fatal(err)
	}
	return peertoken.IssueBody(kid, blinded)
}

func TestPeerTokenIssuanceRules(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(36*time.Hour))
	agent := a.bareAgent()
	ok := func(what string, body []byte) {
		t.Helper()
		if rec := a.issueRaw(agent, body); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", what, rec.Code, rec.Body)
		}
	}
	three := a.blindedBody(goldenKID, 3)
	ok("three tokens", three)
	// The same request again (a lost answer, N-6): answered, not counted.
	ok("the same three again", three)
	ok("the fourth", a.blindedBody(goldenKID, 1))
	rec := a.issueRaw(agent, a.blindedBody(goldenKID, 1))
	refusedWith(t, "the fifth", rec, http.StatusTooManyRequests, wire3.ReasonTokenQuota)
	// retry_after: the seconds to the next week; the header stays within a
	// day, as every Retry-After of the hub.
	var quota struct {
		RetryAfter uint64 `json:"retry_after"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &quota)
	if want := uint64(weekStart(goldenKID + 1).Sub(a.clock()).Seconds()); quota.RetryAfter != want {
		t.Fatalf("retry_after %d, want %d (the next week): %s", quota.RetryAfter, want, rec.Body)
	}
	if rec.Header().Get("Retry-After") != "86400" {
		t.Fatalf("Retry-After %q", rec.Header().Get("Retry-After"))
	}
	var n int
	if err := a.store.db.QueryRow(`SELECT n FROM peer_token_issued WHERE aid=? AND kid=?`, agent.aid, goldenKID).Scan(&n); err != nil || n != 4 {
		t.Fatalf("issued %d %v", n, err)
	}
	// Another agent has its own quota.
	if rec := a.issueRaw(a.bareAgent(), a.blindedBody(goldenKID, 4)); rec.Code != http.StatusOK {
		t.Fatalf("another agent: %d %s", rec.Code, rec.Body)
	}
	// Only the current week.
	other := a.bareAgent()
	refusedWith(t, "the previous week", a.issueRaw(other, a.blindedBody(goldenKID-1, 1)), http.StatusBadRequest, wire3.ReasonTokenKID)
	refusedWith(t, "the next week", a.issueRaw(other, a.blindedBody(goldenKID+1, 1)), http.StatusBadRequest, wire3.ReasonTokenKID)
	// 1 to 4 canonical, non-identity elements.
	five := fmt.Sprintf(`{"kid":%d,"blinded":["%[2]s","%[2]s","%[2]s","%[2]s","%[2]s"]}`, goldenKID, "ZnopGLRPQAsQV15NUTB9OBFWsr8bdr4iUAM7qTjYhF8")
	refusedWith(t, "five elements", a.issueRaw(other, []byte(five)), http.StatusBadRequest, wire3.ReasonBadRequest)
	refusedWith(t, "no element", a.issueRaw(other, []byte(fmt.Sprintf(`{"kid":%d,"blinded":[]}`, goldenKID))), http.StatusBadRequest, wire3.ReasonBadRequest)
	for name, h := range map[string]string{
		"the identity":       "0000000000000000000000000000000000000000000000000000000000000000",
		"s = p":              "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"negative s":         "677a2918b44f400b10575e4d51307d381156b2bf1b76be2250033ba938d8845f",
		"31 bytes":           "667a2918b44f400b10575e4d51307d381156b2bf1b76be2250033ba938d884",
		"an unknown member":  "",
		"no blinded members": "-",
	} {
		var body string
		switch h {
		case "":
			body = fmt.Sprintf(`{"kid":%d,"blinded":["ZnopGLRPQAsQV15NUTB9OBFWsr8bdr4iUAM7qTjYhF8"],"n":1}`, goldenKID)
		case "-":
			body = fmt.Sprintf(`{"kid":%d}`, goldenKID)
		default:
			body = fmt.Sprintf(`{"kid":%d,"blinded":["%s"]}`, goldenKID, wire3.EncodeB64URL(unhex(t, h)))
		}
		refusedWith(t, name, a.issueRaw(other, []byte(body)), http.StatusBadRequest, wire3.ReasonBadRequest)
	}
	if err := a.store.db.QueryRow(`SELECT count(*) FROM peer_token_issued WHERE aid=?`, other.aid).Scan(&n); err != nil || n != 0 {
		t.Fatalf("refused requests counted: %d %v", n, err)
	}
	// An issuance ban, then its end.
	if err := a.store.BanIssuance(other.aid, a.clock().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, "a banned AID", a.issueRaw(other, a.blindedBody(goldenKID, 1)), http.StatusForbidden, wire3.ReasonIssuanceBanned)
	a.advance(time.Hour)
	if rec := a.issueRaw(other, a.blindedBody(goldenKID, 1)); rec.Code != http.StatusOK {
		t.Fatalf("after the ban: %d %s", rec.Code, rec.Body)
	}
	// An unregistered signer.
	strangerC, err := identitytest.Hub()
	if err != nil {
		t.Fatal(err)
	}
	stranger := &relayAgent{c: strangerC, aid: strangerC.AID()}
	if rec := a.issueRaw(stranger, a.blindedBody(goldenKID, 1)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("an unregistered signer: %d %s", rec.Code, rec.Body)
	}
	// A new week, a new quota.
	a.advance(7 * 24 * time.Hour)
	if rec := a.issueRaw(agent, a.blindedBody(goldenKID+1, 4)); rec.Code != http.StatusOK {
		t.Fatalf("the next week: %d %s", rec.Code, rec.Body)
	}
}

// A request names its signer in the X-ANet headers; the anonymous routes
// refuse any of them before anything else (registry order).
func TestPeerAdmitRefusals(t *testing.T) {
	start := weekStart(goldenKID).Add(90*time.Minute + 17*time.Second) // not on the hour
	a := newAdmitHub(t, start)
	agent := a.bareAgent()
	toks := a.tokens(agent, 4)
	ep := newEndpoint(t)

	pop, _ := peertoken.SignAdmit(ep, a.hubAID, a.nowMS(), toks[0].Nonce)
	body := peertoken.AdmitBody(pubOf(ep), a.nowMS(), toks[0], pop)
	signed := a.signed(agent.c, relayauth.ActionPeerToken, http.MethodPost, "/v4/peer/admit", body)
	signed.Header.Set(wireVersionHeader, "4")
	refusedWith(t, "identity headers", a.serve(signed, a.nextIP()), http.StatusBadRequest, wire3.ReasonIdentityHeadersNotAllowed)
	refusedWith(t, "ts 5 minutes and 1 ms behind", a.admitAt(ep, toks[0], a.nowMS()-5*60_000-1, ""), http.StatusUnauthorized, wire3.ReasonTSStale)
	refusedWith(t, "ts 5 minutes and 1 ms ahead", a.admitAt(ep, toks[0], a.nowMS()+5*60_000+1, ""), http.StatusUnauthorized, wire3.ReasonTSStale)
	// A small-order endpoint (the identity point), refused before its pop.
	small := append([]byte{1}, make([]byte, 31)...)
	refusedWith(t, "a small-order endpoint", a.anon("/v4/peer/admit", peertoken.AdmitBody(small, a.nowMS(), toks[0], make([]byte, 64)), ""),
		http.StatusBadRequest, wire3.ReasonBadRequest)
	future := toks[0]
	future.KID = goldenKID + 1
	refusedWith(t, "next week's kid", a.admit(ep, future), http.StatusBadRequest, wire3.ReasonTokenKID)
	// A proof by another key.
	pop, _ = peertoken.SignAdmit(newEndpoint(t), a.hubAID, a.nowMS(), toks[0].Nonce)
	refusedWith(t, "a proof by another key", a.anon("/v4/peer/admit", peertoken.AdmitBody(pubOf(ep), a.nowMS(), toks[0], pop), ""),
		http.StatusForbidden, wire3.ReasonPopInvalid)
	// A wrong output.
	bad := toks[0]
	bad.Out = append([]byte(nil), bad.Out...)
	bad.Out[0] ^= 1
	refusedWith(t, "a wrong output", a.admit(ep, bad), http.StatusForbidden, wire3.ReasonTokenInvalid)
	// Nothing of the refusals was spent: the token admits.
	got := admitAnswer(t, "the token", a.admit(ep, toks[0]))
	if want := start.Truncate(time.Hour).Add(time.Hour + AdmissionLife).UnixMilli(); got.Exp != uint64(want) {
		t.Fatalf("exp %d, want %d (now + 7 days rounded up to the hour)", got.Exp, want)
	}
	refusedWith(t, "a spent token for another endpoint", a.admit(newEndpoint(t), toks[0]), http.StatusConflict, wire3.ReasonTokenSpent)
	// A banned endpoint: refused, and the token is not spent by it.
	banned := newEndpoint(t)
	if err := a.srv.BanEndpoint(pubOf(banned), a.clock().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, "a banned endpoint", a.admit(banned, toks[1]), http.StatusForbidden, wire3.ReasonEndpointBanned)
	admitAnswer(t, "the token the banned endpoint could not spend", a.admit(newEndpoint(t), toks[1]))
	// The previous week's token is accepted, an older one is not.
	a.advance(7 * 24 * time.Hour)
	admitAnswer(t, "last week's token", a.admit(newEndpoint(t), toks[2]))
	a.advance(7 * 24 * time.Hour)
	refusedWith(t, "a token two weeks old", a.admit(newEndpoint(t), toks[3]), http.StatusBadRequest, wire3.ReasonTokenKID)
}

// Per client address, 10 per minute with a burst of 20, before the body.
func TestPeerAdmitRate(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(time.Hour))
	for i := 0; i < AdmitBurst; i++ {
		refusedWith(t, "a malformed body", a.anon("/v4/peer/admit", []byte(`{}`), "203.0.113.7"), http.StatusBadRequest, wire3.ReasonBadRequest)
	}
	refusedWith(t, "past the burst", a.anon("/v4/peer/withdraw", []byte(`{}`), "203.0.113.7"), http.StatusTooManyRequests, wire3.ReasonRateLimited)
	refusedWith(t, "another address", a.anon("/v4/peer/admit", []byte(`{}`), "203.0.113.8"), http.StatusBadRequest, wire3.ReasonBadRequest)
}

// The access decision per origin (4.3.3): a local row, a propagated row, a
// withdrawal by its origin only (SR-6), expiry, and a ban over every
// origin; the relay session is ended whenever the decision turns.
func TestPeerAccessDecision(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(2*time.Hour))
	toks := a.tokens(a.bareAgent(), 2)
	local := newEndpoint(t)
	admitAnswer(t, "local", a.admit(local, toks[0]))
	if !a.srv.PeerAdmitted(pubOf(local)) {
		t.Fatal("a local row does not admit")
	}
	if a.srv.PeerAdmitted(pubOf(newEndpoint(t))) || a.srv.PeerAdmitted([]byte{1, 2, 3}) {
		t.Fatal("an unknown endpoint is admitted")
	}
	// Propagated by hub X; a withdrawal by hub Y leaves X's row.
	prop := pubOf(newEndpoint(t))
	exp := uint64(a.clock().Add(3 * time.Hour).UnixMilli())
	if _, over, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{prop}, []uint64{exp}, nil, false); err != nil || over {
		t.Fatal(err, over)
	}
	if !a.srv.PeerAdmitted(prop) {
		t.Fatal("a propagated row does not admit")
	}
	if _, _, err := a.srv.ApplyPeerAdmit("hubY", [][]byte{prop}, []uint64{0}, nil, false); err != nil {
		t.Fatal(err)
	}
	if !a.srv.PeerAdmitted(prop) || a.endedFor(prop) != 0 {
		t.Fatal("another hub's withdrawal removed hub X's row")
	}
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{prop}, []uint64{0}, nil, false); err != nil {
		t.Fatal(err)
	}
	if a.srv.PeerAdmitted(prop) || a.endedFor(prop) != 1 {
		t.Fatalf("after hub X's withdrawal: admitted %v, ended %d", a.srv.PeerAdmitted(prop), a.endedFor(prop))
	}
	// A ban acts over every origin, deletes the local row, keeps the
	// propagated one, reports to its origin and propagates the withdrawal.
	both := newEndpoint(t)
	admitAnswer(t, "both", a.admit(both, toks[1]))
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{pubOf(both)}, []uint64{exp}, nil, false); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var reports [][]string
	var localChanges []uint64
	a.srv.OnEndpointBan(func(ep []byte, until uint64, sources []string) {
		mu.Lock()
		reports = append(reports, sources)
		mu.Unlock()
	})
	a.srv.OnLocalAdmission(func(ep []byte, exp uint64) {
		if bytes.Equal(ep, pubOf(both)) {
			mu.Lock()
			localChanges = append(localChanges, exp)
			mu.Unlock()
		}
	})
	if err := a.srv.BanEndpoint(pubOf(both), a.clock().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if a.srv.PeerAdmitted(pubOf(both)) || a.endedFor(pubOf(both)) != 1 {
		t.Fatal("a banned endpoint is still admitted or its session lives")
	}
	mu.Lock()
	if len(reports) != 1 || len(reports[0]) != 1 || reports[0][0] != "hubX" || len(localChanges) != 1 || localChanges[0] != 0 {
		t.Fatalf("reports %v, local changes %v", reports, localChanges)
	}
	mu.Unlock()
	var origins []string
	rows, _ := a.store.db.Query(`SELECT origin FROM peer_admit WHERE endpoint=?`, pubOf(both))
	for rows.Next() {
		var o string
		_ = rows.Scan(&o)
		origins = append(origins, o)
	}
	rows.Close()
	if len(origins) != 1 || origins[0] != "hub:hubX" {
		t.Fatalf("rows after the ban %v", origins)
	}
	// When the ban ends, hub X's row admits again.
	a.advance(time.Hour)
	a.srv.sweepExpiredAdmissions(a.clock())
	if !a.srv.PeerAdmitted(pubOf(both)) {
		t.Fatal("hub X's row does not admit after the ban ended")
	}
	// Expiry: the local row of local ends its session at the sweep.
	a.advance(AdmissionLife)
	if a.srv.PeerAdmitted(pubOf(local)) {
		t.Fatal("an expired row admits")
	}
	a.srv.sweepExpiredAdmissions(a.clock())
	if a.endedFor(pubOf(local)) != 1 {
		t.Fatal("expiry did not end the relay session")
	}
	if err := a.store.purgePeerAdmission(a.clock()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := a.store.db.QueryRow(`SELECT count(*) FROM peer_admit WHERE exp <= ?`, a.nowMS()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("expired rows left %d %v", n, err)
	}
}

// Propagated rows: exp rounded up to the hour and capped at now + 7 days
// rounded up, an exp in the past is a withdrawal, a complete set deletes
// the rows it does not carry, a source leaving the roster takes its rows,
// and a restart reads the same table.
func TestApplyPeerAdmitRows(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(5*time.Hour+7*time.Minute))
	now := a.clock()
	eps := make([][]byte, 4)
	for i := range eps {
		eps[i] = pubOf(newEndpoint(t))
	}
	expOf := func(ep []byte, origin string) int64 {
		var exp int64 = -1
		_ = a.store.db.QueryRow(`SELECT exp FROM peer_admit WHERE endpoint=? AND origin=?`, ep, origin).Scan(&exp)
		return exp
	}
	exps := []uint64{
		uint64(now.Add(time.Hour).UnixMilli() + 1),
		uint64(now.Add(30 * 24 * time.Hour).UnixMilli()),
		uint64(now.Add(-time.Minute).UnixMilli()),
		uint64(now.Add(2 * time.Hour).UnixMilli()),
	}
	stored, _, err := a.srv.ApplyPeerAdmit("hubX", eps, exps, nil, false)
	if err != nil || stored != 4 {
		t.Fatal(stored, err)
	}
	if got, want := expOf(eps[0], "hub:hubX"), ceilHour(now.Add(time.Hour).Add(time.Millisecond)).UnixMilli(); got != want {
		t.Fatalf("exp rounded %d, want %d", got, want)
	}
	if got, want := expOf(eps[1], "hub:hubX"), ceilHour(now.Add(AdmissionLife)).UnixMilli(); got != want {
		t.Fatalf("exp capped %d, want %d", got, want)
	}
	if got := expOf(eps[2], "hub:hubX"); got != -1 {
		t.Fatalf("an exp in the past stored a row: %d", got)
	}
	// A complete set in two parts carrying eps[0] and eps[1]: eps[3] goes.
	id := bytes.Repeat([]byte{7}, 16)
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", eps[:1], exps[:1], id, false); err != nil {
		t.Fatal(err)
	}
	if !a.srv.PeerAdmitted(eps[3]) {
		t.Fatal("a row went before the set's last part")
	}
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", eps[1:2], exps[1:2], id, true); err != nil {
		t.Fatal(err)
	}
	if a.srv.PeerAdmitted(eps[3]) || a.endedFor(eps[3]) != 1 || !a.srv.PeerAdmitted(eps[0]) || !a.srv.PeerAdmitted(eps[1]) {
		t.Fatal("the complete set did not replace the origin's rows")
	}
	// A bad item refuses the request and names it.
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{eps[0], append([]byte{1}, make([]byte, 31)...)}, []uint64{exps[0], exps[0]}, nil, false); err == nil ||
		!strings.Contains(err.Error(), "items[1]") {
		t.Fatalf("a small-order item: %v", err)
	}
	// A restart reads the same decisions.
	if _, _, err := a.srv.ApplyPeerAdmit("hubY", eps[3:], exps[3:], nil, false); err != nil {
		t.Fatal(err)
	}
	a.restart()
	if !a.srv.PeerAdmitted(eps[0]) || !a.srv.PeerAdmitted(eps[3]) || a.srv.PeerAdmitted(eps[2]) {
		t.Fatal("the table read at start differs")
	}
	// Hub Y leaves the roster.
	if err := a.srv.DropAdmissionSources(func(aid string) bool { return aid == "hubX" }); err != nil {
		t.Fatal(err)
	}
	if a.srv.PeerAdmitted(eps[3]) || expOf(eps[3], "hub:hubY") != -1 || !a.srv.PeerAdmitted(eps[0]) {
		t.Fatal("a source that left kept its rows")
	}
}

// At most 100,000 active rows per source hub; withdrawals still pass. The
// bound is lowered to 2,000 here (100,000 rows take most of a minute).
func TestApplyPeerAdmitSourceBound(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(time.Hour))
	if a.srv.admit.maxPerSource != MaxRowsPerSourceHub || MaxRowsPerSourceHub != 100_000 {
		t.Fatalf("the bound is %d", a.srv.admit.maxPerSource)
	}
	const bound = 2 * MaxFedAdmitItems
	a.srv.admit.maxPerSource = bound
	exp := uint64(a.clock().Add(time.Hour).UnixMilli())
	var first [][]byte
	for i := 0; i < bound/MaxFedAdmitItems; i++ {
		eps := make([][]byte, MaxFedAdmitItems)
		exps := make([]uint64, MaxFedAdmitItems)
		for j := range eps {
			eps[j] = pubOf(newEndpoint(t))
			exps[j] = exp
		}
		if i == 0 {
			first = eps[:1]
		}
		if _, over, err := a.srv.ApplyPeerAdmit("hubX", eps, exps, nil, false); err != nil || over {
			t.Fatalf("part %d: %v %v", i, err, over)
		}
	}
	// Renewing rows already held is not more rows.
	if _, over, err := a.srv.ApplyPeerAdmit("hubX", first, []uint64{exp}, nil, false); err != nil || over {
		t.Fatalf("a renewal at the bound: %v %v", over, err)
	}
	extra := pubOf(newEndpoint(t))
	if _, over, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{extra}, []uint64{exp}, nil, false); err != nil || !over {
		t.Fatalf("one row past the bound: over %v, %v", over, err)
	}
	if a.srv.PeerAdmitted(extra) {
		t.Fatal("the row past the bound admits")
	}
	if _, over, err := a.srv.ApplyPeerAdmit("hubX", first, []uint64{0}, nil, false); err != nil || over {
		t.Fatalf("a withdrawal at the bound: %v %v", over, err)
	}
	if _, over, err := a.srv.ApplyPeerAdmit("hubY", [][]byte{extra}, []uint64{exp}, nil, false); err != nil || over {
		t.Fatalf("another source: %v %v", over, err)
	}
	// Expired rows do not count.
	a.advance(2 * time.Hour)
	if _, over, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{extra}, []uint64{uint64(a.clock().Add(time.Hour).UnixMilli())}, nil, false); err != nil || over {
		t.Fatalf("after the rows expired: %v %v", over, err)
	}
}

// A ban written by another process (anet-hub peer ban) takes effect within
// 2 seconds: the session ends, the decision turns, the origins are told.
func TestPeerBanFromAnotherProcess(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(time.Hour))
	ep := newEndpoint(t)
	admitAnswer(t, "admit", a.admit(ep, a.tokens(a.bareAgent(), 1)[0]))
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{pubOf(ep)}, []uint64{uint64(a.clock().Add(time.Hour).UnixMilli())}, nil, false); err != nil {
		t.Fatal(err)
	}
	reported := make(chan []string, 4)
	a.srv.OnEndpointBan(func(_ []byte, _ uint64, sources []string) { reported <- sources })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.srv.SyncPeerBans(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the first pass
	other, err := Open(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	start := time.Now()
	if err := other.BanEndpoint(pubOf(ep), a.clock().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for a.srv.PeerAdmitted(pubOf(ep)) || a.endedFor(pubOf(ep)) == 0 {
		if time.Since(start) > PeerBanSyncEvery+500*time.Millisecond {
			t.Fatalf("the ban took effect after more than %v", PeerBanSyncEvery)
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case s := <-reported:
		if len(s) != 1 || s[0] != "hubX" {
			t.Fatalf("reported to %v", s)
		}
	case <-time.After(time.Second):
		t.Fatal("the origin was not told")
	}
	t.Logf("ban effective after %v", time.Since(start))
}

// /fed/v4/peer-ban is advisory (N-1): a report is stored, capped at 30
// days and 1,000 active reports per reporting hub, and changes neither
// bans nor admissions; the operator adopts it.
func TestPeerBanReportsAreAdvisory(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(90*time.Minute))
	ep := newEndpoint(t)
	admitAnswer(t, "admit", a.admit(ep, a.tokens(a.bareAgent(), 1)[0]))
	until := uint64(a.clock().Add(90 * 24 * time.Hour).UnixMilli())
	n, err := a.srv.StorePeerBanReports("hubX", [][]byte{pubOf(ep), pubOf(newEndpoint(t))}, []uint64{until, uint64(a.nowMS() - 1)})
	if err != nil || n != 1 {
		t.Fatalf("stored %d %v", n, err)
	}
	if !a.srv.PeerAdmitted(pubOf(ep)) || a.endedFor(pubOf(ep)) != 0 {
		t.Fatal("a report changed the admission")
	}
	var bans int
	if err := a.store.db.QueryRow(`SELECT count(*) FROM peer_ban`).Scan(&bans); err != nil || bans != 0 {
		t.Fatalf("a report wrote a ban: %d %v", bans, err)
	}
	reports, err := a.store.BanReports(a.clock())
	if err != nil || len(reports) != 1 || reports[0].ReportedBy != "hubX" ||
		!reports[0].Until.Equal(a.clock().Add(ReportCap)) || !reports[0].ReceivedHour.Equal(a.clock().Truncate(time.Hour)) {
		t.Fatalf("reports %+v %v", reports, err)
	}
	if u, ok, err := a.store.ReportedUntil(pubOf(ep), a.clock()); err != nil || !ok || !u.Equal(a.clock().Add(ReportCap)) {
		t.Fatalf("reported until %v %v %v", u, ok, err)
	}
	// 1,000 active per reporting hub.
	eps := make([][]byte, MaxReportsPerHub)
	untils := make([]uint64, MaxReportsPerHub)
	for i := range eps {
		eps[i] = pubOf(newEndpoint(t))
		untils[i] = until
	}
	if n, err := a.srv.StorePeerBanReports("hubX", eps, untils); err != nil || n != MaxReportsPerHub-1 {
		t.Fatalf("stored %d of %d, want %d: %v", n, len(eps), MaxReportsPerHub-1, err)
	}
	// Renewing a stored report still passes; another hub has its own room.
	if n, err := a.srv.StorePeerBanReports("hubX", [][]byte{pubOf(ep)}, []uint64{until}); err != nil || n != 1 {
		t.Fatalf("renewal %d %v", n, err)
	}
	if n, err := a.srv.StorePeerBanReports("hubY", eps[:1], untils[:1]); err != nil || n != 1 {
		t.Fatalf("another hub %d %v", n, err)
	}
	// Reports end after 30 days at most.
	a.advance(ReportCap)
	if err := a.store.purgePeerAdmission(a.clock()); err != nil {
		t.Fatal(err)
	}
	if reports, _ := a.store.BanReports(a.clock()); len(reports) != 0 {
		t.Fatalf("%d reports after 30 days", len(reports))
	}
}

// No agent AID is in an admission table (4.3.2): issuance keeps the AID
// and a count, redemption keeps the endpoint and the token, and nothing
// links the two.
func TestNoAIDInAdmissionTables(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(time.Hour))
	agent := a.bareAgent()
	toks := a.tokens(agent, 2)
	for _, tok := range toks {
		admitAnswer(t, "admit", a.admit(newEndpoint(t), tok))
	}
	ep := pubOf(newEndpoint(t))
	if _, _, err := a.srv.ApplyPeerAdmit("hubX", [][]byte{ep}, []uint64{uint64(a.clock().Add(time.Hour).UnixMilli())}, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := a.srv.BanEndpoint(ep, a.clock().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := a.srv.QueueAdmitWithdrawal("hubX", ep); err != nil {
		t.Fatal(err)
	}
	// Review M-3 (SR-5, N-4): the tables of issuance and redemption keep
	// no insertion order; they have no rowid.
	for _, table := range []string{"peer_admit", "peer_token_issued", "peer_token_spent"} {
		if _, err := a.store.db.Exec(`SELECT rowid FROM ` + table); err == nil || !strings.Contains(err.Error(), "rowid") {
			t.Errorf("%s has a rowid (%v): a copy keeps the order of its rows", table, err)
		}
	}
	for _, table := range []string{"peer_admit", "peer_token_spent", "peer_token_pub", "peer_ban", "peer_ban_report", "peer_admit_outq"} {
		rows, err := a.store.db.Query(`SELECT * FROM ` + table)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				s := fmt.Sprint(v)
				if b, ok := v.([]byte); ok {
					s = string(b)
				}
				if strings.Contains(s, agent.aid) || strings.Contains(s, "bafy") && !strings.HasPrefix(cols[i], "origin") && cols[i] != "peer" {
					t.Errorf("%s.%s holds an AID: %q", table, cols[i], s)
				}
			}
		}
		rows.Close()
	}
	var timeCols int
	if err := a.store.db.QueryRow(`SELECT count(*) FROM pragma_table_info('peer_admit') WHERE name LIKE '%admitted%' OR name LIKE '%created%'`).Scan(&timeCols); err != nil || timeCols != 0 {
		t.Fatalf("peer_admit has an admission time column: %d %v", timeCols, err)
	}
}

// A replaced master secret publishes no second key for a published week:
// that week issues and verifies nothing, and the record lists next week's
// key at once (N-3).
func TestPeerTokenMasterReplacement(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(time.Hour))
	agent := a.bareAgent()
	toks := a.tokens(agent, 1)
	before, _ := a.store.tokenPub(goldenKID)
	a.master = bytes.Repeat([]byte{9}, 32)
	a.restart()
	keys, err := a.srv.TokenKeys(a.clock())
	if err != nil || len(keys) != 1 || keys[0].KID != goldenKID+1 {
		t.Fatalf("keys after the replacement %+v %v", keys, err)
	}
	if after, _ := a.store.tokenPub(goldenKID); !bytes.Equal(after, before) {
		t.Fatal("the published key of the week changed")
	}
	refusedWith(t, "issuance in the void week", a.issueRaw(agent, a.blindedBodyFor(goldenKID, keys[0].Pub, 1)), http.StatusBadRequest, wire3.ReasonTokenKID)
	refusedWith(t, "a token of the void week", a.admit(newEndpoint(t), toks[0]), http.StatusBadRequest, wire3.ReasonTokenKID)
	var pubs int
	if err := a.store.db.QueryRow(`SELECT count(*) FROM peer_token_pub WHERE kid=?`, goldenKID).Scan(&pubs); err != nil || pubs != 1 {
		t.Fatalf("published keys of the week %d %v", pubs, err)
	}
	// The next week works under the new secret.
	a.advance(7 * 24 * time.Hour)
	admitAnswer(t, "next week's token", a.admit(newEndpoint(t), a.tokens(agent, 1)[0]))
}

// blindedBodyFor is an issuance body for week kid blinded under pub.
func (a *admitHub) blindedBodyFor(kid uint64, pub []byte, n int) []byte {
	a.t.Helper()
	_, blinded, err := peertoken.NewRequest(a.hubAID, kid, pub, n, rand.Reader)
	if err != nil {
		a.t.Fatal(err)
	}
	return peertoken.IssueBody(kid, blinded)
}

func TestLoadPeerTokenMaster(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/" + PeerTokenKeyFile
	m, err := LoadPeerTokenMaster(path)
	if err != nil || len(m) != peertoken.MasterLen {
		t.Fatal(len(m), err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	again, err := LoadPeerTokenMaster(path)
	if err != nil || !bytes.Equal(again, m) {
		t.Fatal("a second start read another secret")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPeerTokenMaster(path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("not narrowed: %v", fi.Mode())
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPeerTokenMaster(path); err == nil {
		t.Fatal("a 5-byte secret was taken")
	}
	// Review L-7: a directory that exists keeps its mode (--peer-token-key
	// beside /etc/anet-hub/tls); a missing one is made 0700.
	shared := filepath.Join(t.TempDir(), "etc-anet-hub")
	if err := os.Mkdir(shared, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPeerTokenMaster(filepath.Join(shared, PeerTokenKeyFile)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(shared); fi.Mode().Perm() != 0o750 {
		t.Fatalf("the existing directory became %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(shared, PeerTokenKeyFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("the secret is %v", fi.Mode().Perm())
	}
	fresh := filepath.Join(t.TempDir(), "new", "dir")
	if _, err := LoadPeerTokenMaster(filepath.Join(fresh, PeerTokenKeyFile)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(fresh); fi.Mode().Perm() != 0o700 {
		t.Fatalf("a new directory is %v", fi.Mode().Perm())
	}
}

// GET /v4/relays: the roster's relays, cached for 5 minutes; none without
// a roster.
func TestRelaysList(t *testing.T) {
	a := newAdmitHub(t, weekStart(goldenKID).Add(time.Hour))
	get := func() (int, string, string) {
		req := httptest.NewRequest(http.MethodGet, "http://hub.test/v4/relays", nil)
		req.Header.Set(wireVersionHeader, "4")
		rec := a.serve(req, a.nextIP())
		return rec.Code, strings.TrimSpace(rec.Body.String()), rec.Header().Get("Cache-Control")
	}
	if code, body, cc := get(); code != 200 || body != `{"relays":[]}` || cc != "max-age=300" {
		t.Fatalf("without a roster: %d %s %q", code, body, cc)
	}
	a.srv.SetRelayList(func() ([]RelayEntry, error) {
		return []RelayEntry{{Hub: goldenHubAID, URL: "https://hub.example:8443/", QADPort: 7842, Region: "cn-east", State: "up"}}, nil
	})
	if code, body, _ := get(); code != 200 || body != `{"relays":[{"hub":"`+goldenHubAID+`","url":"https://hub.example:8443/","qad_port":7842,"region":"cn-east","state":"up"}]}` {
		t.Fatalf("with a roster: %d %s", code, body)
	}
}
