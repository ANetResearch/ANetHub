package aghub

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/identity/identitytest"
	"github.com/ANetResearch/ANetCore/relayauth"
	"github.com/ANetResearch/ANetCore/seal"

	"github.com/ANetResearch/ANetHub/internal/hubid"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Standby mailboxes (connectivity v2, 3.3.6): hub h is the witness, hub s
// the standby, both in one roster.

// standbyPair is a rosterNet of three hubs (h, s, o) holding one roster.
func standbyNet(t *testing.T) (*rosterNet, *rosterNode, *rosterNode, *rosterNode) {
	t.Helper()
	net := newRosterNet(t, 3)
	h, s, o := net.nodes[0], net.nodes[1], net.nodes[2]
	r := net.signRoster(1, testFedKey("one"), nil, h, s, o)
	for _, nd := range net.nodes {
		nd.publish(t, r)
	}
	return net, h, s, o
}

// standbyIP hands out a client address per request, so that the address
// buckets of the route stay out of the checks under test.
var standbyIP = func() func() string {
	var n int
	return func() string { n++; return fmt.Sprintf("198.51.%d.%d", 100+n/250, 1+n%250) }
}()

// standbyReq is a POST /v4/mailbox/standby to nd signed by signer (an
// identity.Signer: a controller or a snapshot of a retired key) as aid.
func (nd *rosterNode) standbyReq(aid string, signer identity.Signer, body []byte, wire int) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "http://hub.test"+standbyRouteRegister, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(wire3.Header, strconv.Itoa(wire))
	ts := relaySignTS()
	sig, seq := signer.Sign(relayauth.PreimageV2(relayauth.ActionStandby, aid, nd.hubAID, ts, req.Method, req.URL.RequestURI(), body))
	req.Header.Set(relayauth.HeaderAID, aid)
	req.Header.Set(relayauth.HeaderTS, strconv.FormatUint(ts, 10))
	req.Header.Set(relayauth.HeaderSeq, strconv.FormatUint(seq, 10))
	req.Header.Set(relayauth.HeaderSig, relayauth.EncodeSig(sig))
	return req
}

// rootServe runs req against nd's whole handler from the client ip.
func (nd *rosterNode) rootServe(req *http.Request, ip string) *httptest.ResponseRecorder {
	req.RemoteAddr = "127.0.0.1:4000"
	req.Header.Set("X-Real-IP", ip)
	rec := httptest.NewRecorder()
	nd.mu.Lock()
	root := nd.root
	nd.mu.Unlock()
	root.ServeHTTP(rec, req)
	return rec
}

// signedAt is a request to nd signed by c for action, declaring wire.
func (nd *rosterNode) signedAt(c *identity.Controller, action, method, path string, body []byte, wire int) *http.Request {
	req := nd.signed(c, action, method, path, body)
	req.Header.Set(wire3.Header, strconv.Itoa(wire))
	return req
}

type standbyBody struct {
	AID     string  `json:"aid"`
	KEL     string  `json:"kel"`
	Keys    string  `json:"keys"`
	Notice  string  `json:"notice"`
	PrevSeq *uint64 `json:"prev_seq,omitempty"`
}

// standbyJSON is the body of a registration of a with kel, its key set as
// home holds it, notice and prev.
func standbyJSON(t testing.TB, home *rosterNode, a *relayAgent, kel []identity.SignedEvent, notice []byte, prev uint64) []byte {
	t.Helper()
	k, err := identity.MarshalKEL(kel)
	if err != nil {
		t.Fatal(err)
	}
	keys, _, _, err := home.store.LocalKeys(a.aid)
	if err != nil || keys == nil {
		t.Fatalf("no key set of %s at the home: %v", a.aid, err)
	}
	b, _ := json.Marshal(standbyBody{AID: a.aid, KEL: b64u(k), Keys: b64u(keys), Notice: b64u(notice), PrevSeq: &prev})
	return b
}

// register registers a's standby at s, as its node does.
func (s *rosterNode) registerStandby(t testing.TB, home *rosterNode, a *relayAgent) map[string]any {
	t.Helper()
	body := standbyJSON(t, home, a, a.c.KEL(), home.noticeOf(a), s.storedKeySeq(a.aid))
	rec := s.rootServe(s.standbyReq(a.aid, a.c, body, 4), standbyIP())
	if rec.Code != http.StatusOK {
		t.Fatalf("standby registration: %d %s", rec.Code, rec.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

func (nd *rosterNode) storedKeySeq(aid string) uint64 {
	var seq uint64
	_ = nd.store.db.QueryRow(`SELECT seq FROM agent_keys WHERE aid=?`, aid).Scan(&seq)
	return seq
}

// TestStandbyChecks walks checks 1 to 7 and 4a of POST /v4/mailbox/standby:
// each refusal with its status and code, then the registration and its
// coarse row.
func TestStandbyChecks(t *testing.T) {
	_, h, s, _ := standbyNet(t)
	a := h.witnessedAgent()
	notice := h.noticeOf(a)
	good := standbyJSON(t, h, a, a.c.KEL(), notice, 0)

	// A hub outside the roster, and an agent that names it as its witness
	// (a self-designated witness).
	outsider, err := hubid.LoadOrIncept(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	selfNamed, err := NewAgentWitnessedBy(outsider.AID, h.clock().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	selfAgent := &relayAgent{c: selfNamed, aid: selfNamed.AID()}
	h.store.PutAgent(selfAgent.aid, "n", nil, standbyKELOf(t, selfNamed))
	h.publish1(selfAgent)
	outsiderNotice := signNoticeAs(t, outsider.Ctrl, selfNamed, h.clock())
	// An agent witnessed by s itself.
	ownAgent, err := NewAgentWitnessedBy(s.hubAID, s.clock().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	// A notice about a, signed by a hub that is not its witness.
	forged := signNoticeAs(t, outsider.Ctrl, a.c, h.clock())
	// A notice of a's witness, 7 hours old.
	stale := signNoticeAs(t, h.hubID.Ctrl, a.c, h.clock().Add(-7*time.Hour))
	// Another agent's KEL.
	b := h.witnessedAgent()

	for _, tc := range []struct {
		name   string
		req    func() *http.Request
		status int
		reason string
	}{
		{"wire 3", func() *http.Request { return s.standbyReq(a.aid, a.c, good, 3) }, http.StatusUpgradeRequired, "wire_too_old"},
		{"aid other than the signer", func() *http.Request {
			return s.standbyReq(b.aid, b.c, good, 4)
		}, http.StatusUnauthorized, "unauthorized"},
		{"KEL that does not decode", func() *http.Request {
			var v standbyBody
			_ = json.Unmarshal(good, &v)
			v.KEL = "AAAA"
			raw, _ := json.Marshal(v)
			return s.standbyReq(a.aid, a.c, raw, 4)
		}, http.StatusBadRequest, "kel_invalid"},
		{"KEL of another identity", func() *http.Request {
			return s.standbyReq(a.aid, a.c, standbyJSON(t, h, a, b.c.KEL(), notice, 0), 4)
		}, http.StatusBadRequest, "kel_invalid"},
		{"signature by another key", func() *http.Request {
			req := s.standbyReq(a.aid, b.c, good, 4)
			return req
		}, http.StatusUnauthorized, "unauthorized"},
		{"witness is this hub", func() *http.Request {
			oa := &relayAgent{c: ownAgent, aid: ownAgent.AID()}
			raw, _ := json.Marshal(standbyBody{AID: oa.aid, KEL: b64u(standbyKELOf(t, ownAgent)), Keys: "oA", Notice: "oA", PrevSeq: u64p(0)})
			return s.standbyReq(oa.aid, ownAgent, raw, 4)
		}, http.StatusConflict, "standby_is_witness"},
		{"self-designated witness outside the roster", func() *http.Request {
			return s.standbyReq(selfAgent.aid, selfNamed, standbyJSON(t, h, selfAgent, selfNamed.KEL(), outsiderNotice, 0), 4)
		}, http.StatusForbidden, "standby_witness_not_member"},
		{"notice not signed by the witness", func() *http.Request {
			return s.standbyReq(a.aid, a.c, standbyJSON(t, h, a, a.c.KEL(), forged, 0), 4)
		}, http.StatusForbidden, "standby_notice_invalid"},
		{"notice older than 6 hours", func() *http.Request {
			return s.standbyReq(a.aid, a.c, standbyJSON(t, h, a, a.c.KEL(), stale, 0), 4)
		}, http.StatusForbidden, "standby_notice_invalid"},
		{"notice that is not one", func() *http.Request {
			return s.standbyReq(a.aid, a.c, standbyJSON(t, h, a, a.c.KEL(), []byte("no notice"), 0), 4)
		}, http.StatusForbidden, "standby_notice_invalid"},
	} {
		rec := s.rootServe(tc.req(), standbyIP())
		if rec.Code != tc.status || reasonOf(rec) != tc.reason {
			t.Errorf("%s: %d %s, want %d %s", tc.name, rec.Code, rec.Body, tc.status, tc.reason)
		}
		if n, _ := s.store.StandbyCount(); n != 0 {
			t.Fatalf("%s: a refusal wrote a row", tc.name)
		}
	}

	// 7. The registration: the row holds the notice's hour and days only.
	rec := s.rootServe(s.standbyReq(a.aid, a.c, good, 4), standbyIP())
	if rec.Code != http.StatusOK {
		t.Fatalf("registration: %d %s", rec.Code, rec.Body)
	}
	var ans StandbyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ans); err != nil || ans.Status != "standby" || ans.Witness != h.hubAID {
		t.Fatalf("answer %s", rec.Body)
	}
	row, ok, err := s.store.Standby(a.aid)
	if err != nil || !ok {
		t.Fatalf("no row: %v", err)
	}
	body, _, _ := identity.DecodeNotice(notice)
	hour := int64(body.ObservedAt / 3_600_000)
	if row.NoticeHour != hour || row.ExpDay != hour/24+30 || row.CreatedDay != utcDay(s.clock()) || row.Witness != h.hubAID ||
		ans.Exp != (hour/24+31)*86_400_000 {
		t.Fatalf("row %+v, answer exp %d", row, ans.Exp)
	}
	// 6. A key set that does not follow the stored one.
	newer, _ := mintKeySetFor(t, a, uint64(s.clock().UnixMilli()))
	var v standbyBody
	_ = json.Unmarshal(good, &v)
	v.Keys, v.PrevSeq = b64u(newer), u64p(1)
	raw, _ := json.Marshal(v)
	if rec := s.rootServe(s.standbyReq(a.aid, a.c, raw, 4), standbyIP()); rec.Code != http.StatusConflict || reasonOf(rec) != "keys_rollback" {
		t.Fatalf("a key set after another one: %d %s", rec.Code, rec.Body)
	}
	// A repeated request is idempotent.
	if rec := s.rootServe(s.standbyReq(a.aid, a.c, standbyJSON(t, h, a, a.c.KEL(), notice, s.storedKeySeq(a.aid)), 4), standbyIP()); rec.Code != http.StatusOK {
		t.Fatalf("the repeated registration: %d %s", rec.Code, rec.Body)
	}

	// The retired-key KEL prefix (SR-2): a holder of the key a rotated
	// away from signs a registration with the KEL as it was; the witness's
	// notice is about the new tip, so 4a refuses it.
	c := h.witnessedAgent()
	retired := c.c.Snapshot()
	prefix := c.c.KEL()
	if err := identitytest.Rotate(c.c, uint64(h.clock().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.PushKEL(c.aid, c.c.KEL()); err != nil {
		t.Fatal(err)
	}
	h.publish1(c)
	rec = s.rootServe(s.standbyReq(c.aid, retired, standbyJSON(t, h, c, prefix, h.noticeOf(c), 0), 4), standbyIP())
	if rec.Code != http.StatusForbidden || reasonOf(rec) != "standby_notice_invalid" {
		t.Fatalf("the retired-key prefix: %d %s", rec.Code, rec.Body)
	}
	// kel_rollback: c registers with its current KEL, then the prefix.
	s.registerStandby(t, h, c)
	rec = s.rootServe(s.standbyReq(c.aid, retired, standbyJSON(t, h, c, prefix, h.noticeOf(c), s.storedKeySeq(c.aid)), 4), standbyIP())
	if rec.Code != http.StatusConflict || reasonOf(rec) != "kel_rollback" {
		t.Fatalf("a shorter KEL: %d %s", rec.Code, rec.Body)
	}
}

// Check 1 and 5: the client address bucket (30 a minute, burst 60) and the
// per-witness bucket (10 a second).
func TestStandbyRates(t *testing.T) {
	_, h, s, _ := standbyNet(t)
	// The buckets read a frozen clock: under -race the requests are slow
	// enough for a wall-clock bucket to refill between them (review L-8).
	frozen := time.Now()
	s.srv.h2.standbyLimits.setClock(func() time.Time { return frozen })
	ip := standbyIP()
	var last *httptest.ResponseRecorder
	for i := 0; i < StandbyBurst+1; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://hub.test"+standbyRouteRegister, nil)
		req.Header.Set(wire3.Header, "4")
		last = s.rootServe(req, ip)
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("request %d from one address: %d %s", StandbyBurst+1, last.Code, last.Body)
	}
	var reqs []*http.Request
	for i := 0; i < standbyWitnessBurst+1; i++ {
		a := h.witnessedAgent()
		body := standbyJSON(t, h, a, a.c.KEL(), h.noticeOf(a), 0)
		reqs = append(reqs, s.standbyReq(a.aid, a.c, body, 4))
	}
	var codes []int
	for _, req := range reqs {
		codes = append(codes, s.rootServe(req, standbyIP()).Code)
	}
	if codes[len(codes)-1] != http.StatusTooManyRequests {
		t.Fatalf("registrations of one witness within a second: %v", codes)
	}
}

// The effects of a standby row: poll (without notice), ack, keys and revoke
// pass authRegistered; a stale row keeps poll open and closes keys; no
// session; the quota; standby:leave; a KEL push; the janitor; and the push
// channel is told of every change (StandbyChanged, through the lookup).
func TestStandbyEffects(t *testing.T) {
	_, h, s, _ := standbyNet(t)
	var changed []string
	testHookStandbyChanged = func(aid string) { changed = append(changed, aid) }
	t.Cleanup(func() { testHookStandbyChanged = nil })
	a := h.witnessedAgent()
	s.registerStandby(t, h, a)
	s.registerStandby(t, h, a) // the same key history: the push channel is not told
	if len(changed) != 1 || changed[0] != a.aid {
		t.Fatalf("StandbyChanged after a registration and a repeat: %v", changed)
	}

	poll := func() *httptest.ResponseRecorder {
		return s.rootServe(s.signedAt(a.c, relayauth.ActionPoll, http.MethodPost, "/relay/poll", []byte("{}"), 4), standbyIP())
	}
	rec := poll()
	var p RelayPollResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &p) != nil || p.KeyStateNoticeError != NoticeErrNotWitness || p.KeyStateNotice != "" {
		t.Fatalf("poll of a standby AID: %d %s", rec.Code, rec.Body)
	}
	keys := func() *httptest.ResponseRecorder {
		raw, kp := mintKeySetFor(t, a, uint64(s.clock().UnixMilli()))
		body, _ := json.Marshal(map[string]any{"keys": b64u(raw), "prev_seq": s.storedKeySeq(a.aid)})
		rec := s.rootServe(s.signedAt(a.c, relayauth.ActionKeys, http.MethodPost, "/agents/"+a.aid+"/keys", body, 4), standbyIP())
		if rec.Code == http.StatusOK {
			fixtureKIDs.Store(a.aid, kp)
		}
		return rec
	}
	if rec := keys(); rec.Code != http.StatusOK {
		t.Fatalf("keys of a standby AID: %d %s", rec.Code, rec.Body)
	}
	// No session.
	if _, rec := openSessionVia(t, s.h, s.hubAID, a.c); rec.Code == http.StatusOK {
		t.Fatalf("a standby AID opened a session: %s", rec.Body)
	}
	// Stale: the notice is 8 days old.
	if _, err := s.store.db.Exec(`UPDATE mailbox_standby SET notice_hour = notice_hour - 192 WHERE aid=?`, a.aid); err != nil {
		t.Fatal(err)
	}
	if rec := keys(); rec.Code != http.StatusForbidden || reasonOf(rec) != "standby_notice_stale" {
		t.Fatalf("keys of a stale standby: %d %s", rec.Code, rec.Body)
	}
	if rec := poll(); rec.Code != http.StatusOK {
		t.Fatalf("poll of a stale standby: %d %s", rec.Code, rec.Body)
	}

	// The quota: 500 rows.
	for i := 0; i < StandbyMailboxMessages; i++ {
		if _, err := s.store.QueueEnvelope(a.aid, envelope(t, a.aid, []byte(fmt.Sprintf("q-%d", i)))); err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
	}
	if _, err := s.store.QueueEnvelope(a.aid, envelope(t, a.aid, []byte("one too many"))); err == nil {
		t.Fatal("a standby mailbox took a 501st row")
	}

	// standby:leave deletes the row with its rows.
	leave := s.signedAt(a.c, relayauth.ActionStandbyLeave, http.MethodPost, standbyRouteLeave, []byte("{}"), 4)
	rec = s.rootServe(leave, standbyIP())
	var left StandbyLeaveResponse
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &left) != nil || left.Status != "left" || left.Pending != StandbyMailboxMessages {
		t.Fatalf("leave: %d %s", rec.Code, rec.Body)
	}
	if _, ok, _ := s.store.Standby(a.aid); ok || s.rows(a.aid) != 0 {
		t.Fatal("the row or its mailbox outlived standby:leave")
	}
	if len(changed) != 2 {
		t.Fatalf("StandbyChanged after leave: %v", changed)
	}
	if rec := poll(); rec.Code != http.StatusUnauthorized {
		t.Fatalf("poll after leave: %d %s", rec.Code, rec.Body)
	}

	// A KEL push extends the row's history; a dip deletes the row. Both
	// are answered unknown_aid, as a push for an AID without a row is
	// (3.3.5, review H-1).
	b := h.witnessedAgent()
	s.registerStandby(t, h, b)
	kelBefore, _, _ := s.store.StandbyKEL(b.aid)
	if err := identitytest.Rotate(b.c, uint64(s.clock().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if code := s.pushKEL(t, b.c); code != http.StatusNotFound {
		t.Fatalf("KEL push to a standby: %d", code)
	}
	kelAfter, ok, _ := s.store.StandbyKEL(b.aid)
	if !ok || bytes.Equal(kelBefore, kelAfter) || !bytes.Equal(kelAfter, standbyKELOf(t, b.c)) {
		t.Fatal("the KEL push did not extend the standby row")
	}
	if len(changed) != 4 || changed[3] != b.aid {
		t.Fatalf("StandbyChanged after a KEL push: %v", changed)
	}
	if err := identitytest.Deactivate(b.c, uint64(s.clock().Add(time.Second).UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if code := s.pushKEL(t, b.c); code != http.StatusNotFound {
		t.Fatalf("dip push to a standby: %d", code)
	}
	if _, ok, _ := s.store.Standby(b.aid); ok {
		t.Fatal("a deactivated standby kept its row")
	}

	// The janitor deletes a row at the end of its exp_day.
	c := h.witnessedAgent()
	s.registerStandby(t, h, c)
	if _, err := s.store.db.Exec(`UPDATE mailbox_standby SET exp_day = ? WHERE aid=?`, utcDay(s.clock())-1, c.aid); err != nil {
		t.Fatal(err)
	}
	if n, err := s.srv.PurgeExpiredStandby(s.clock()); err != nil || n != 1 {
		t.Fatalf("janitor: %d %v", n, err)
	}
	if _, ok, _ := s.store.Standby(c.aid); ok {
		t.Fatal("an expired standby row stayed")
	}
	if got := changed[len(changed)-1]; got != c.aid || len(changed) != 7 {
		t.Fatalf("StandbyChanged after the janitor: %v", changed)
	}
}

// pushKEL posts c's KEL to POST /agents/kel:push at nd.
func (nd *rosterNode) pushKEL(t testing.TB, c *identity.Controller) int {
	t.Helper()
	body, _ := json.Marshal(KELPushRequest{AID: c.AID(), KEL: b64u(standbyKELOf(t, c))})
	req := httptest.NewRequest(http.MethodPost, "http://hub.test"+KELPushPath, bytes.NewReader(body))
	req.Header.Set(wire3.Header, "3")
	rec := nd.rootServe(req, standbyIP())
	if rec.Code != http.StatusOK && reasonOf(rec) != string(wire3.ReasonUnknownAID) {
		t.Logf("kel:push: %s", rec.Body)
	}
	return rec.Code
}

// Failover with a cold origin cache (SR-10): the recipient's home h is
// down; the sender's hub o, which has never resolved the recipient, gets a
// kind-1 send naming the standby s as X-ANet-Home; o finds the mailbox key
// in s's standby bucket, verifies the entry as a directory entry, and
// forwards to s, which queues the row with src_hub = o.
func TestStandbyFailoverColdOriginCache(t *testing.T) {
	_, h, s, o := standbyNet(t)
	r := h.witnessedAgent()
	s.registerStandby(t, h, r)
	g := h.issue(r, seal.CapClassContact, time.Hour)
	h.setDown(true)

	env := withCap(t, envelope(t, r.aid, []byte("failover")), g)
	req := kind1Request(t, env)
	req.Header.Set(relayauth.HeaderHome, s.hubAID)
	rec := o.serve(req, relayClientIP)
	if rec.Code != http.StatusOK {
		t.Fatalf("send through o: %d %s", rec.Code, rec.Body)
	}
	ids := s.idsOf(r.aid)
	if len(ids) != 1 {
		t.Fatalf("%d rows at the standby", len(ids))
	}
	var src string
	if err := s.store.db.QueryRow(`SELECT src_hub FROM relay_message WHERE id=?`, ids[0]).Scan(&src); err != nil || src != o.hubAID {
		t.Fatalf("src_hub %q %v", src, err)
	}
	// A bucket entry that does not verify is not used: the standby
	// serves another identity's key set under r's hash.
	other := h.witnessedAgent()
	otherKeys, _, _, err := h.store.LocalKeys(other.aid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.db.Exec(`UPDATE agent_keys SET keyset=? WHERE aid=?`, otherKeys, r.aid); err != nil {
		t.Fatal(err)
	}
	cold := o
	cold.srv.fedState = newFedState()
	env2 := withCap(t, envelope(t, r.aid, []byte("forged entry")), h.issue(r, seal.CapClassContact, time.Hour))
	req2 := kind1Request(t, env2)
	req2.Header.Set(relayauth.HeaderHome, s.hubAID)
	if rec := cold.serve(req2, relayClientIP); rec.Code == http.StatusOK {
		t.Fatalf("a send went through on an entry that does not verify: %s", rec.Body)
	}
}

// ---- helpers ----

func standbyKELOf(t testing.TB, c *identity.Controller) []byte {
	t.Helper()
	b, err := identity.MarshalKEL(c.KEL())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func u64p(v uint64) *uint64 { return &v }

// signNoticeAs is a witness notice about c's tip, signed by the hub w,
// observed at at.
func signNoticeAs(t testing.TB, w *identity.Controller, c *identity.Controller, at time.Time) []byte {
	t.Helper()
	states, err := identity.Replay(c.KEL())
	if err != nil {
		t.Fatal(err)
	}
	tip := states[len(states)-1]
	n, err := identity.SignNotice(w, identity.NoticeBody{AID: c.AID(), Seq: tip.KeyStateSeq, Head: tip.LastEventID,
		ObservedAt: uint64(at.UnixMilli())})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// mintKeySetFor is a new key set of a, signed under its current key.
func mintKeySetFor(t testing.TB, a *relayAgent, now uint64) ([]byte, seal.EncKey) {
	t.Helper()
	kp, err := seal.GenerateKeyPair(seal.SuiteX25519, now-60_000, now-60_000+seal.MaxKeyValidityMS)
	if err != nil {
		t.Fatal(err)
	}
	set := &seal.EncKeySet{Type: seal.EncKeySetType, AID: a.aid, Seq: now + 7, Keys: []seal.EncKey{kp.Public}, IssuedAt: now, Mbox: a.mbox}
	signed, err := seal.SignEncKeySet(set, a.c.Sign)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw, kp.Public
}

// Review H-1 (3.3.5): nobody without a key of the identity learns whether a
// hub keeps a standby mailbox for an AID, or whether it is stale. Every
// route a standby AID can use answers a request that is unsigned, signed
// with zero bytes, or signed by another key exactly alike for an AID with a
// (stale) standby row and for one without: status and body, the AID aside.
func TestStandbyExistenceIsNotRevealed(t *testing.T) {
	_, h, s, _ := standbyNet(t)
	with := h.witnessedAgent()
	s.registerStandby(t, h, with)
	if _, err := s.store.db.Exec(`UPDATE mailbox_standby SET notice_hour = notice_hour - 192 WHERE aid=?`, with.aid); err != nil {
		t.Fatal(err)
	}
	without := h.witnessedAgent()
	other, err := NewAgentWitnessedBy(h.hubAID, h.clock().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	type signing int
	const (
		unsigned signing = iota
		zeroSig
		otherKey
	)
	request := func(aid string, how signing, action, path string, body []byte) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "http://hub.test"+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(wire3.Header, "4")
		if how == unsigned {
			return req
		}
		ts := relaySignTS()
		sig, seq := other.Sign(relayauth.PreimageV2(action, aid, s.hubAID, ts, req.Method, req.URL.RequestURI(), body))
		if how == zeroSig {
			sig, seq = make([]byte, 64), 1
		}
		req.Header.Set(relayauth.HeaderAID, aid)
		req.Header.Set(relayauth.HeaderTS, strconv.FormatUint(ts, 10))
		req.Header.Set(relayauth.HeaderSeq, strconv.FormatUint(seq, 10))
		req.Header.Set(relayauth.HeaderSig, relayauth.EncodeSig(sig))
		return req
	}
	answer := func(a *relayAgent, req *http.Request) string {
		rec := s.rootServe(req, standbyIP())
		return fmt.Sprintf("%d %s", rec.Code, bytes.ReplaceAll(rec.Body.Bytes(), []byte(a.aid), []byte("AID")))
	}
	routes := []struct{ action, path string }{
		{relayauth.ActionPoll, "/relay/poll"},
		{relayauth.ActionAck, "/relay/ack"},
		{relayauth.ActionRevoke, "/mailbox/revoke"},
		{relayauth.ActionKeys, "/agents/{aid}/keys"},
		{relayauth.ActionStandbyLeave, standbyRouteLeave},
	}
	for _, rt := range routes {
		for _, how := range []signing{unsigned, zeroSig, otherKey} {
			var got [2]string
			for i, a := range []*relayAgent{with, without} {
				path := strings.ReplaceAll(rt.path, "{aid}", a.aid)
				got[i] = answer(a, request(a.aid, how, rt.action, path, []byte(`{}`)))
			}
			if got[0] != got[1] {
				t.Errorf("%s (signing %d): with a row %q, without %q", rt.path, how, got[0], got[1])
			}
		}
	}
	// kel:push: a KEL that does not decode, the identity's own current KEL
	// (equal to the row's), another identity's KEL.
	for _, kel := range []func(a *relayAgent) string{
		func(*relayAgent) string { return "AAAA" },
		func(a *relayAgent) string { return b64u(standbyKELOf(t, a.c)) },
		func(*relayAgent) string { return b64u(standbyKELOf(t, other)) },
	} {
		var got [2]string
		for i, a := range []*relayAgent{with, without} {
			body, _ := json.Marshal(KELPushRequest{AID: a.aid, KEL: kel(a)})
			req := httptest.NewRequest(http.MethodPost, "http://hub.test"+KELPushPath, bytes.NewReader(body))
			req.Header.Set(wire3.Header, "4")
			got[i] = answer(a, req)
		}
		if got[0] != got[1] {
			t.Errorf("kel:push: with a row %q, without %q", got[0], got[1])
		}
	}
	// The push channel's sub, verified as the hub verifies it.
	nonce := bytes.Repeat([]byte{9}, 32)
	auth := s.name
	for _, how := range []signing{zeroSig, otherKey} {
		var got [2]string
		for i, a := range []*relayAgent{with, without} {
			ts := relaySignTS()
			pre, _ := relayauth.PushPreimage(a.aid, s.hubAID, ts, nonce, auth)
			sig, seq := other.Sign(pre)
			if how == zeroSig {
				sig, seq = make([]byte, 64), 1
			}
			sigText := relayauth.EncodeSig(sig)
			aid := a.aid
			_, ref := s.srv.verifySub(&subFrame{AID: &aid, Seq: &seq, TS: &ts, Authority: &auth, Sig: &sigText}, nonce, nil)
			if ref == nil {
				t.Fatal("a sub without the identity's key was accepted")
			}
			got[i] = string(ref.reason)
		}
		if got[0] != got[1] || got[0] != string(wire3.ReasonUnknownAID) {
			t.Errorf("sub (signing %d): with a row %q, without %q", how, got[0], got[1])
		}
	}
	// The identity itself still gets the reasons: its stale row refuses
	// keys standby_notice_stale only after its own signature verified.
	raw, _ := mintKeySetFor(t, with, uint64(s.clock().UnixMilli()))
	body, _ := json.Marshal(map[string]any{"keys": b64u(raw), "prev_seq": s.storedKeySeq(with.aid)})
	rec := s.rootServe(s.signedAt(with.c, relayauth.ActionKeys, http.MethodPost, "/agents/"+with.aid+"/keys", body, 4), standbyIP())
	if rec.Code != http.StatusForbidden || reasonOf(rec) != "standby_notice_stale" {
		t.Fatalf("keys of the stale standby, signed by the identity: %d %s", rec.Code, rec.Body)
	}
}

// Review M-1: a repeated registration of an existing row is charged to the
// AID's own bucket and not to its witness's, so one identity repeating its
// request cannot hold up the others of its witness; the rows of one witness
// are capped (standbyWitnessCap); the rows of a witness that leaves the
// roster are stale and deleted within 7 days (rev 5); and a hub the roster
// does not name a mailbox hub keeps no standby (review L-6).
func TestStandbyWitnessBounds(t *testing.T) {
	net, h, s, o := standbyNet(t)
	frozen := time.Now()
	s.srv.h2.standbyLimits.setClock(func() time.Time { return frozen })

	// One identity repeats its registration: its own bucket refuses it
	// after StandbyAIDBurst requests; the witness bucket still has room.
	a := h.witnessedAgent()
	body := func(x *relayAgent) []byte {
		return standbyJSON(t, h, x, x.c.KEL(), h.noticeOf(x), s.storedKeySeq(x.aid))
	}
	var codes []int
	for i := 0; i < StandbyAIDBurst+3; i++ {
		codes = append(codes, s.rootServe(s.standbyReq(a.aid, a.c, body(a), 4), standbyIP()).Code)
	}
	for i, c := range codes {
		want := http.StatusOK
		if i >= StandbyAIDBurst {
			want = http.StatusTooManyRequests
		}
		if c != want {
			t.Fatalf("repeated registrations of one AID: %v", codes)
		}
	}
	// The other identities of the witness: one token went to a's row.
	for i := 0; i < standbyWitnessBurst-1; i++ {
		x := h.witnessedAgent()
		if rec := s.rootServe(s.standbyReq(x.aid, x.c, body(x), 4), standbyIP()); rec.Code != http.StatusOK {
			t.Fatalf("registration %d of another identity of the witness: %d %s", i, rec.Code, rec.Body)
		}
	}

	// The row cap of one witness, lowered for the test.
	frozen = frozen.Add(time.Hour)
	standbyWitnessCapOf = func(*fedroster.Roster, string) int { return standbyWitnessBurst + 1 }
	t.Cleanup(func() { standbyWitnessCapOf = standbyWitnessCap })
	b := h.witnessedAgent()
	if rec := s.rootServe(s.standbyReq(b.aid, b.c, body(b), 4), standbyIP()); rec.Code != http.StatusOK {
		t.Fatalf("the last row within the witness cap: %d %s", rec.Code, rec.Body)
	}
	c := h.witnessedAgent()
	rec := s.rootServe(s.standbyReq(c.aid, c.c, body(c), 4), standbyIP())
	if rec.Code != http.StatusInsufficientStorage || reasonOf(rec) != string(wire3.ReasonStandbyFull) {
		t.Fatalf("a row past the witness cap: %d %s", rec.Code, rec.Body)
	}
	// A repeat of an existing row is not a new row; the identities of
	// another witness have their own cap.
	if rec := s.rootServe(s.standbyReq(b.aid, b.c, body(b), 4), standbyIP()); rec.Code != http.StatusOK {
		t.Fatalf("a repeat at the witness cap: %d %s", rec.Code, rec.Body)
	}
	d := o.witnessedAgent()
	if rec := s.rootServe(s.standbyReq(d.aid, d.c, standbyJSON(t, o, d, d.c.KEL(), o.noticeOf(d), 0), 4), standbyIP()); rec.Code != http.StatusOK {
		t.Fatalf("an identity of another witness: %d %s", rec.Code, rec.Body)
	}
	// The tally matches the table after these changes and a leave.
	rec = s.rootServe(s.signedAt(b.c, relayauth.ActionStandbyLeave, http.MethodPost, standbyRouteLeave, []byte("{}"), 4), standbyIP())
	if rec.Code != http.StatusOK {
		t.Fatalf("leave: %d %s", rec.Code, rec.Body)
	}
	s.checkStandbyTally(t)

	// h leaves the roster (rev 5): its identities' rows become stale at
	// once (keys refused, poll open), the janitor gives them at most 7
	// more days instead of deleting them, and deletes them after that;
	// o's rows keep their 30 days. A re-post after h returns refreshes a
	// row.
	keysOf := func(x *relayAgent) *httptest.ResponseRecorder {
		raw, _ := mintKeySetFor(t, x, uint64(s.clock().UnixMilli()))
		body, _ := json.Marshal(map[string]any{"keys": b64u(raw), "prev_seq": s.storedKeySeq(x.aid)})
		return s.rootServe(s.signedAt(x.c, relayauth.ActionKeys, http.MethodPost, "/agents/"+x.aid+"/keys", body, 4), standbyIP())
	}
	pollOf := func(x *relayAgent) *httptest.ResponseRecorder {
		return s.rootServe(s.signedAt(x.c, relayauth.ActionPoll, http.MethodPost, "/relay/poll", []byte("{}"), 4), standbyIP())
	}
	expOf := func(x *relayAgent) int64 {
		row, ok, err := s.store.Standby(x.aid)
		if err != nil || !ok {
			t.Fatalf("no standby row of %s: %v", x.aid, err)
		}
		return row.ExpDay
	}
	full := expOf(a)
	s.publish(t, net.signRoster(2, testFedKey("one"), nil, s, o))
	if rec := keysOf(a); rec.Code != http.StatusForbidden || reasonOf(rec) != string(wire3.ReasonStandbyNoticeStale) {
		t.Fatalf("keys of a standby whose witness left the roster: %d %s", rec.Code, rec.Body)
	}
	if rec := pollOf(a); rec.Code != http.StatusOK {
		t.Fatalf("poll of a standby whose witness left the roster: %d %s", rec.Code, rec.Body)
	}
	if rec := s.rootServe(s.standbyReq(a.aid, a.c, body(a), 4), standbyIP()); reasonOf(rec) != string(wire3.ReasonStandbyWitnessNotMember) {
		t.Fatalf("a re-post under a witness that left the roster: %d %s", rec.Code, rec.Body)
	}
	today := utcDay(s.clock())
	n, err := s.srv.PurgeExpiredStandby(s.clock())
	if err != nil || n != 0 {
		t.Fatalf("rows deleted at once after their witness left the roster: %d %v", n, err)
	}
	if got := expOf(a); got != today+StandbyWitnessGoneDays {
		t.Fatalf("exp_day of an orphaned row: %d, want %d", got, today+StandbyWitnessGoneDays)
	}
	dExp := expOf(d)
	if dExp <= today+StandbyWitnessGoneDays {
		t.Fatalf("exp_day of a row whose witness stayed: %d", dExp)
	}
	// h returns: the row is no longer stale, and a re-post sets exp_day
	// from its notice again.
	s.publish(t, net.signRoster(3, testFedKey("one"), nil, h, s, o))
	if rec := s.rootServe(s.standbyReq(a.aid, a.c, body(a), 4), standbyIP()); rec.Code != http.StatusOK {
		t.Fatalf("a re-post after the witness returned: %d %s", rec.Code, rec.Body)
	}
	if got := expOf(a); got != full {
		t.Fatalf("exp_day after the re-post: %d, want %d", got, full)
	}
	if rec := keysOf(a); rec.Code != http.StatusOK {
		t.Fatalf("keys after the witness returned: %d %s", rec.Code, rec.Body)
	}
	// h leaves again; 8 days later the janitor deletes its rows.
	s.publish(t, net.signRoster(4, testFedKey("one"), nil, s, o))
	if n, err := s.srv.PurgeExpiredStandby(s.clock()); err != nil || n != 0 {
		t.Fatalf("janitor right after the witness left again: %d %v", n, err)
	}
	later := s.clock().Add((StandbyWitnessGoneDays + 1) * 24 * time.Hour)
	n, err = s.srv.PurgeExpiredStandby(later)
	if err != nil || n != standbyWitnessBurst { // a and the nine others; b left
		t.Fatalf("rows deleted 8 days after their witness left the roster: %d %v", n, err)
	}
	if _, ok, _ := s.store.Standby(a.aid); ok {
		t.Fatal("a row of a removed witness outlived its 7 days")
	}
	if got := expOf(d); got != dExp {
		t.Fatalf("exp_day of a row whose witness stayed changed: %d, was %d", got, dExp)
	}
	s.checkStandbyTally(t)
	o.publish(t, net.signRoster(3, testFedKey("one"), nil, s))
	e := s.witnessedAgent()
	rec = o.rootServe(o.standbyReq(e.aid, e.c, standbyJSON(t, s, e, e.c.KEL(), s.noticeOf(e), 0), 4), standbyIP())
	if rec.Code != http.StatusInsufficientStorage || reasonOf(rec) != string(wire3.ReasonStandbyFull) {
		t.Fatalf("a standby at a hub the roster does not name: %d %s", rec.Code, rec.Body)
	}
}

// checkStandbyTally fails t unless nd's standby tally equals the table.
func (nd *rosterNode) checkStandbyTally(t *testing.T) {
	t.Helper()
	rows, err := nd.store.db.Query(`SELECT witness, COUNT(*), SUM(length(kel)) FROM mailbox_standby GROUP BY witness`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	want := map[string][2]int64{}
	for rows.Next() {
		var w string
		var n, b int64
		if err := rows.Scan(&w, &n, &b); err != nil {
			t.Fatal(err)
		}
		want[w] = [2]int64{n, b}
	}
	nd.store.mu.Lock()
	defer nd.store.mu.Unlock()
	tl := &nd.store.standbyTally
	if !tl.built {
		t.Fatal("the standby tally was never built")
	}
	got := map[string][2]int64{}
	for w, n := range tl.rows {
		got[w] = [2]int64{int64(n), tl.bytes[w]}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("standby tally %v, table %v", got, want)
	}
}

func TestStandbyWitnessCap(t *testing.T) {
	net := newRosterNet(t, 3)
	a, b, c := net.nodes[0], net.nodes[1], net.nodes[2]
	r, err := fedroster.ParseRoster(net.signRoster(1, testFedKey("one"), nil, a, b, c).Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if got := standbyWitnessCap(r, a.hubAID); got != MaxStandbyRows/2 {
		t.Fatalf("cap with two other mailbox hubs: %d", got)
	}
	if got := standbyWitnessCap(nil, a.hubAID); got != MaxStandbyRows {
		t.Fatalf("cap without a roster: %d", got)
	}
	var tl standbyTally
	tl.built, tl.rows, tl.bytes = true, map[string]int{}, map[string]int64{}
	tl.add("w", 2, 2*StandbyKELBytesPerRow)
	newRow := func(w string, n int64) standbyChange { return standbyChange{witness: w, kelBytes: n} }
	if tl.admits(newRow("w", 1), 2) || !tl.admits(newRow("v", 1), 2) {
		t.Fatal("row cap of a witness")
	}
	if tl.admits(newRow("v", 2*StandbyKELBytesPerRow+1), 2) {
		t.Fatal("byte budget of a witness")
	}
	// Review R-1: a longer key history of an existing row is charged too;
	// an equal or shorter one never is.
	grow := standbyChange{witness: "w", kelBytes: 100, had: true, oldWit: "w", oldBytes: 50}
	if tl.admits(grow, 2) {
		t.Fatal("growth past the witness's byte budget")
	}
	if !tl.admits(grow, 3) {
		t.Fatal("growth within the witness's byte budget")
	}
	if !tl.admits(standbyChange{witness: "w", kelBytes: 50, had: true, oldWit: "w", oldBytes: 50}, 2) {
		t.Fatal("a write that grows nothing")
	}
	tl.add("w", -2, -2*StandbyKELBytesPerRow)
	if len(tl.rows) != 0 || tl.totalRows != 0 || tl.totalBytes != 0 {
		t.Fatalf("tally after removal: %+v", tl)
	}
}

// Review R-1: every write that lengthens a row's key history is charged to
// its witness's byte budget, a registration (refused standby_full) and a
// key-history push (not taken, still answered unknown_aid) alike.
func TestStandbyKELGrowthBudget(t *testing.T) {
	_, h, s, _ := standbyNet(t)
	standbyWitnessCapOf = func(*fedroster.Roster, string) int { return 1 }
	t.Cleanup(func() { standbyWitnessCapOf = standbyWitnessCap })
	a := h.witnessedAgent()
	s.registerStandby(t, h, a)
	short, _, _ := s.store.StandbyKEL(a.aid)
	base := s.clock().UnixMilli()
	for i := 1; len(standbyKELOf(t, a.c)) <= StandbyKELBytesPerRow; i++ {
		if err := identitytest.Rotate(a.c, uint64(base+int64(i))); err != nil {
			t.Fatal(err)
		}
	}
	if code := h.pushKEL(t, a.c); code != http.StatusOK {
		t.Fatalf("KEL push to the home: %d", code)
	}
	h.publish1(a)
	body := standbyJSON(t, h, a, a.c.KEL(), h.noticeOf(a), s.storedKeySeq(a.aid))
	rec := s.rootServe(s.standbyReq(a.aid, a.c, body, 4), standbyIP())
	if rec.Code != http.StatusInsufficientStorage || reasonOf(rec) != string(wire3.ReasonStandbyFull) {
		t.Fatalf("a registration growing the history past the witness's budget: %d %s", rec.Code, rec.Body)
	}
	if code := s.pushKEL(t, a.c); code != http.StatusNotFound {
		t.Fatalf("a KEL push past the budget: %d", code)
	}
	if kel, _, _ := s.store.StandbyKEL(a.aid); !bytes.Equal(kel, short) {
		t.Fatal("a key history past the witness's budget was taken")
	}
	s.checkStandbyTally(t)
	// Within the budget the same push is taken.
	standbyWitnessCapOf = func(*fedroster.Roster, string) int { return 4 }
	if code := s.pushKEL(t, a.c); code != http.StatusNotFound {
		t.Fatalf("a KEL push within the budget: %d", code)
	}
	if kel, _, _ := s.store.StandbyKEL(a.aid); !bytes.Equal(kel, standbyKELOf(t, a.c)) {
		t.Fatal("a key history within the witness's budget was not taken")
	}
	s.checkStandbyTally(t)
}

// Review R-2: the signature check of a standby AID reads no row and decodes
// no key history, and makes exactly one Ed25519 verification, with a row
// and without; the row is read only after the signature verified.
func TestStandbySignatureCheckReadsNoRow(t *testing.T) {
	_, h, s, _ := standbyNet(t)
	with := h.witnessedAgent()
	s.registerStandby(t, h, with)
	without := h.witnessedAgent()
	pre := []byte("a preimage")
	bad := make([]byte, 64)
	if _, _, ok, err := s.srv.standbySigned(without.aid, 0, pre, bad); ok || err != nil {
		t.Fatalf("first check: %v %v", ok, err)
	}
	// Without the table, any read of a row would fail the check.
	if _, err := s.store.db.Exec(`ALTER TABLE mailbox_standby RENAME TO mailbox_standby_away`); err != nil {
		t.Fatal(err)
	}
	n := 0
	verifyEd25519 = func(pub ed25519.PublicKey, msg, sig []byte) bool { n++; return ed25519.Verify(pub, msg, sig) }
	t.Cleanup(func() { verifyEd25519 = ed25519.Verify })
	_, seq := with.c.Sign(pre)
	otherSig, _ := without.c.Sign(pre)
	for _, aid := range []string{with.aid, without.aid} {
		for _, c := range []struct {
			seq uint64
			sig []byte
		}{{seq, bad}, {seq, otherSig}, {seq + 1, bad}} {
			n = 0
			if _, _, ok, err := s.srv.standbySigned(aid, c.seq, pre, c.sig); ok || err != nil || n != 1 {
				t.Fatalf("a bad signature for %s at seq %d: ok %v, err %v, %d verifications", aid, c.seq, ok, err, n)
			}
		}
	}
	if _, err := s.store.db.Exec(`ALTER TABLE mailbox_standby_away RENAME TO mailbox_standby`); err != nil {
		t.Fatal(err)
	}
	sig, seq := with.c.Sign(pre)
	n = 0
	if row, kel, ok, err := s.srv.standbySigned(with.aid, seq, pre, sig); !ok || err != nil || row == nil || len(kel) == 0 || n != 1 {
		t.Fatalf("the identity's own signature: ok %v, err %v, %d verifications", ok, err, n)
	}
}

// A witness still in the roster that loses the role mailbox only closes
// registration under it: its rows are not stale and keep their exp_day,
// and run out through the age of their notice (rev 5; review re-check).
func TestStandbyWitnessRoleChange(t *testing.T) {
	_, h, s, o := standbyNet(t)
	a := h.witnessedAgent()
	s.registerStandby(t, h, a)
	before, _, _ := s.store.Standby(a.aid)
	now := uint64(time.Now().UnixMilli())
	doc := map[string]any{"format": "anet-roster/1", "seq": 2, "issued": now - 1000, "expires": now + 20*24*3600*1000, "next_key": ""}
	var hubs []rosterEntry
	for _, nd := range []*rosterNode{h, s, o} {
		roles := []string{fedroster.RoleMailbox}
		if nd == h {
			roles = []string{fedroster.RoleSeed}
		}
		hubs = append(hubs, rosterEntry{AID: nd.hubAID, API: nd.api, Region: "cn-east", Roles: roles})
	}
	doc["hubs"] = hubs
	raw, _ := json.Marshal(doc)
	key := testFedKey("one")
	s.publish(t, fedroster.Signed{Bytes: raw, Sig: fedroster.SignRoster(key, raw)})

	raw2, _ := mintKeySetFor(t, a, uint64(s.clock().UnixMilli()))
	body, _ := json.Marshal(map[string]any{"keys": b64u(raw2), "prev_seq": s.storedKeySeq(a.aid)})
	if rec := s.rootServe(s.signedAt(a.c, relayauth.ActionKeys, http.MethodPost, "/agents/"+a.aid+"/keys", body, 4), standbyIP()); rec.Code != http.StatusOK {
		t.Fatalf("keys of a standby whose witness lost the role mailbox: %d %s", rec.Code, rec.Body)
	}
	reg := standbyJSON(t, h, a, a.c.KEL(), h.noticeOf(a), s.storedKeySeq(a.aid))
	if rec := s.rootServe(s.standbyReq(a.aid, a.c, reg, 4), standbyIP()); reasonOf(rec) != string(wire3.ReasonStandbyWitnessNotMember) {
		t.Fatalf("a re-post under a witness without the role mailbox: %d %s", rec.Code, rec.Body)
	}
	if n, err := s.srv.PurgeExpiredStandby(s.clock()); err != nil || n != 0 {
		t.Fatalf("janitor: %d %v", n, err)
	}
	after, ok, _ := s.store.Standby(a.aid)
	if !ok || after.ExpDay != before.ExpDay {
		t.Fatalf("the row after its witness lost the role mailbox: %v %+v", ok, after)
	}
}
