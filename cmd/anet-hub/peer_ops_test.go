package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

func newEndpointID(t *testing.T) []byte {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// timeTexts are the {time} a sentence may show for now + d: the minute of
// the call and the next (the command reads the clock itself).
func timeTexts(d time.Duration) []string {
	c := &console{now: time.Now}
	now := time.Now()
	return []string{c.timeText(now.Add(d)), c.timeText(now.Add(d + time.Minute))}
}

func expectOneOf(t *testing.T, r cliResult, lang, key string, args map[string]string, times []string) {
	t.Helper()
	for _, tm := range times {
		a := map[string]string{"time": tm}
		for k, v := range args {
			a[k] = v
		}
		if r.code == 0 && r.stdout == sentenceOf(lang, key, a) && r.stderr == "" {
			return
		}
	}
	t.Errorf("got exit %d, stdout %q, stderr %q; want %s at one of %v", r.code, r.stdout, r.stderr, key, times)
}

// bannedAtStart reports whether a hub process started now on dir refuses
// endpoint at its relay although another hub propagated it.
func bannedAtStart(t *testing.T, dir string, endpoint []byte) bool {
	t.Helper()
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := aghub.NewServer(store)
	if err := srv.LoadPeerAdmissions(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.ApplyPeerAdmit("hubX", [][]byte{endpoint}, []uint64{uint64(time.Now().Add(time.Hour).UnixMilli())}, nil, false); err != nil {
		t.Fatal(err)
	}
	return !srv.PeerAdmitted(endpoint)
}

// anet-hub peer ban, peer reports, peer ban --from-report and peer
// ban-issuance (4.3.2).
func TestPeerSubcommands(t *testing.T) {
	for _, lang := range []string{"en", "zh"} {
		t.Run(lang, func(t *testing.T) {
			dir := hubDir(t)
			ep := newEndpointID(t)
			b64 := wire3.EncodeB64URL(ep)
			expectOneOf(t, cli(t, lang, "-data", dir, "peer", "ban", b64), lang, "peer.banned",
				map[string]string{"value": b64}, timeTexts(30*24*time.Hour))
			if !bannedAtStart(t, dir, ep) {
				t.Fatal("the ban is not in the database")
			}
			ep2 := newEndpointID(t)
			b642 := wire3.EncodeB64URL(ep2)
			expectOneOf(t, cli(t, lang, "-data", dir, "peer", "ban", b642, "--for", "12h"), lang, "peer.banned",
				map[string]string{"value": b642}, timeTexts(12*time.Hour))

			// Not an endpoint ID; usage errors.
			small := wire3.EncodeB64URL(append([]byte{1}, make([]byte, 31)...))
			for _, bad := range []string{"AAAA", small, "not base64url!"} {
				expectErr(t, cli(t, lang, "-data", dir, "peer", "ban", bad), 1, sentenceOf(lang, "peer.bad_endpoint", map[string]string{"value": bad}))
			}
			for _, args := range [][]string{
				{"peer"}, {"peer", "unban", b64}, {"peer", "ban"}, {"peer", "ban", b64, b642},
				{"peer", "ban", b64, "--for", "0d"}, {"peer", "ban", b64, "--for", "400d"}, {"peer", "ban", b64, "--for", "soon"},
				{"peer", "ban", "--from-report", b64, b642}, {"peer", "reports", "extra"}, {"peer", "ban-issuance"},
			} {
				if r := cli(t, lang, append([]string{"-data", dir}, args...)...); r.code != 2 || !strings.HasPrefix(r.stderr, "usage: ") {
					t.Errorf("%v: exit %d, %q", args, r.code, r.stderr)
				}
			}

			// Reports: none, then one from another hub, adopted.
			expectOut(t, cli(t, lang, "-data", dir, "peer", "reports"), sentenceOf(lang, "peer.reports_none", nil))
			ep3 := newEndpointID(t)
			b643 := wire3.EncodeB64URL(ep3)
			expectErr(t, cli(t, lang, "-data", dir, "peer", "ban", "--from-report", b643), 1, sentenceOf(lang, "peer.no_report", map[string]string{"value": b643}))
			store, err := aghub.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			srv := aghub.NewServer(store)
			reportedUntil := time.Now().Add(10 * 24 * time.Hour)
			if n, err := srv.StorePeerBanReports("bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y", [][]byte{ep3}, []uint64{uint64(reportedUntil.UnixMilli())}); err != nil || n != 1 {
				t.Fatal(n, err)
			}
			store.Close()
			expectOneOf(t, cli(t, lang, "-data", dir, "peer", "reports"), lang, "peer.report",
				map[string]string{"value": b643, "peer": "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"}, timeTexts(10*24*time.Hour))
			r := cli(t, lang, "-data", dir, "peer", "reports", "--json")
			var reports []peerReportJSON
			if err := json.Unmarshal([]byte(r.stdout), &reports); err != nil || len(reports) != 1 || reports[0].Endpoint != b643 ||
				reports[0].Until != reportedUntil.UnixMilli() || reports[0].ReceivedHour%3_600_000 != 0 {
				t.Fatalf("--json: %s %v", r.stdout, err)
			}
			if bannedAtStart(t, dir, ep3) {
				t.Fatal("a report banned the endpoint")
			}
			expectOneOf(t, cli(t, lang, "-data", dir, "peer", "ban", "--from-report", b643), lang, "peer.banned",
				map[string]string{"value": b643}, timeTexts(10*24*time.Hour))
			if !bannedAtStart(t, dir, ep3) {
				t.Fatal("the adopted report is not a ban")
			}

			// Issuance bans.
			_, aid := newAID(t)
			expectOneOf(t, cli(t, lang, "-data", dir, "peer", "ban-issuance", aid, "--for", "30d"), lang, "peer.issuance_banned",
				map[string]string{"aid": aid}, timeTexts(30*24*time.Hour))
			expectErr(t, cli(t, lang, "-data", dir, "peer", "ban-issuance", "bafy-not"), 1, sentenceOf(lang, "peer.bad_aid", map[string]string{"value": "bafy-not"}))
		})
	}
}

// dashedEndpointID is an endpoint ID whose base64url begins with "-" (one in
// 64 does).
func dashedEndpointID(t *testing.T) ([]byte, string) {
	for {
		ep := newEndpointID(t)
		if b := wire3.EncodeB64URL(ep); strings.HasPrefix(b, "-") {
			if _, ok := parseEndpoint(b); ok {
				return ep, b
			}
		}
	}
}

// Review L-6: an endpoint ID that begins with "-" is an endpoint, not a
// flag, before or after --for, after "--", and as the value of
// --from-report.
func TestPeerBanEndpointWithLeadingDash(t *testing.T) {
	dir := hubDir(t)
	for i, args := range [][]string{
		{"peer", "ban", "%s"},
		{"peer", "ban", "%s", "--for", "12h"},
		{"peer", "ban", "--for", "12h", "%s"},
		{"peer", "ban", "--", "%s"},
	} {
		ep, b64 := dashedEndpointID(t)
		full := []string{"-data", dir}
		for _, a := range args {
			full = append(full, strings.ReplaceAll(a, "%s", b64))
		}
		d := 30 * 24 * time.Hour
		if strings.Contains(strings.Join(args, " "), "12h") {
			d = 12 * time.Hour
		}
		expectOneOf(t, cli(t, "en", full...), "en", "peer.banned", map[string]string{"value": b64}, timeTexts(d))
		if !bannedAtStart(t, dir, ep) {
			t.Fatalf("case %d: the ban is not in the database", i)
		}
	}
	ep, b64 := dashedEndpointID(t)
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(5 * 24 * time.Hour)
	if _, err := aghub.NewServer(store).StorePeerBanReports("bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y", [][]byte{ep}, []uint64{uint64(until.UnixMilli())}); err != nil {
		t.Fatal(err)
	}
	store.Close()
	expectOneOf(t, cli(t, "en", "-data", dir, "peer", "ban", "--from-report", b64), "en", "peer.banned",
		map[string]string{"value": b64}, timeTexts(5*24*time.Hour))
	_, other := dashedEndpointID(t)
	if r := cli(t, "en", "-data", dir, "peer", "ban", "--from-report", b64, other); r.code != 2 {
		t.Errorf("--from-report with a second endpoint: exit %d", r.code)
	}
}
