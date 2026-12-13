package main

// The relay admission subcommands (connectivity v2, 4.3.2; work package H3):
//
//	anet-hub peer ban <endpoint> [--for 30d]
//	anet-hub peer ban --from-report <endpoint> [--for <duration>]
//	anet-hub peer reports [--json]
//	anet-hub peer ban-issuance <AID> [--for 30d]
//
// <endpoint> is an endpoint ID in base64url (43 characters). Each runs
// beside a running hub: a ban is written to the database with the deletion
// of the endpoint's local admission, and the hub picks it up within two
// seconds (aghub.Server.SyncPeerBans): it ends the endpoint's relay session,
// propagates the withdrawal and reports the ban to the hubs that propagated
// the endpoint. A ban acts at this hub's relay only. An issuance ban is
// read at the AID's next token request.

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"strconv"
	"strings"
	"time"

	"github.com/ANetResearch/ANetCore/peertoken"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// defaultBanFor is the length of a ban when --for is not given (4.3.2
// writes the commands with --for 30d).
const defaultBanFor = 30 * 24 * time.Hour

// maxBanFor bounds --for.
const maxBanFor = 365 * 24 * time.Hour

// banDuration is a --for value: a whole number of days ("30d") or a Go
// duration ("12h", "90m"), more than zero and at most a year.
type banDuration struct {
	d   time.Duration
	set bool
}

func (b *banDuration) String() string { return b.d.String() }

func (b *banDuration) Set(s string) error {
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil {
			return err
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return err
		}
	}
	if d <= 0 || d > maxBanFor {
		return strconv.ErrRange
	}
	b.d, b.set = d, true
	return nil
}

func runPeer(c *console, data string, args []string) int {
	const use = "anet-hub peer ban <endpoint> [--for 30d] | peer ban --from-report <endpoint> [--for <duration>] | peer reports [--json] | peer ban-issuance <AID> [--for 30d]"
	if len(args) == 0 {
		return c.usage(use)
	}
	switch args[0] {
	case "ban":
		return runPeerBan(c, data, args[1:], use)
	case "reports":
		return runPeerReports(c, data, args[1:], use)
	case "ban-issuance":
		return runPeerBanIssuance(c, data, args[1:], use)
	}
	return c.usage(use)
}

// parseEndpoint reads an endpoint ID in base64url.
func parseEndpoint(s string) ([]byte, bool) {
	b, err := wire3.DecodeB64URLSize("endpoint", s, ed25519.PublicKeySize)
	if err != nil || peertoken.CheckEndpoint(b) != nil {
		return nil, false
	}
	return b, true
}

// endpointArgs takes out of args the endpoint IDs that begin with "-" (one
// in 64 does), which the flag parser would read as flags, and returns them
// apart. A flag's value is left in place, and so is everything after "--".
func endpointArgs(args []string, valued map[string]bool) (rest, endpoints []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(rest, args[i:]...), endpoints
		case valued[strings.TrimLeft(a, "-")] && !strings.Contains(a, "="):
			rest = append(rest, a)
			if i+1 < len(args) {
				i++
				rest = append(rest, args[i])
			}
			continue
		}
		if _, ok := parseEndpoint(a); ok && strings.HasPrefix(a, "-") {
			endpoints = append(endpoints, a)
			continue
		}
		rest = append(rest, a)
	}
	return rest, endpoints
}

func runPeerBan(c *console, data string, args []string, use string) int {
	fs, dataDir := newSubFlags("peer ban", data)
	var dur banDuration
	fs.Var(&dur, "for", "how long the ban lasts: days (30d) or a duration (12h)")
	fromReport := fs.String("from-report", "", "adopt the reports of this endpoint")
	args, dashed := endpointArgs(args, map[string]bool{"for": true, "from-report": true, "data": true})
	pos, err := parseArgs(fs, args)
	if err != nil {
		return c.usage(use)
	}
	pos = append(dashed, pos...)
	raw := *fromReport
	switch {
	case raw != "" && len(pos) != 0, raw == "" && len(pos) != 1:
		return c.usage(use)
	case raw == "":
		raw = pos[0]
	}
	endpoint, ok := parseEndpoint(raw)
	if !ok {
		return c.say("peer.bad_endpoint", map[string]string{"value": raw})
	}
	store, code := openHubData(c, *dataDir)
	if store == nil {
		return code
	}
	defer store.Close()
	now := c.now()
	until := now.Add(defaultBanFor)
	if dur.set {
		until = now.Add(dur.d)
	}
	if *fromReport != "" && !dur.set {
		reported, ok, err := store.ReportedUntil(endpoint, now)
		if err != nil {
			return c.fail(err)
		}
		if !ok {
			return c.say("peer.no_report", map[string]string{"value": raw})
		}
		until = reported
	}
	if err := store.BanEndpoint(endpoint, until); err != nil {
		return c.fail(err)
	}
	return c.say("peer.banned", map[string]string{"value": raw, "time": c.timeText(until)})
}

// peerReportJSON is one line of anet-hub peer reports --json.
type peerReportJSON struct {
	Endpoint     string `json:"endpoint"`
	ReportedBy   string `json:"reported_by"`
	Until        int64  `json:"until"`
	ReceivedHour int64  `json:"received_hour"`
}

func runPeerReports(c *console, data string, args []string, use string) int {
	fs, dataDir := newSubFlags("peer reports", data)
	asJSON := fs.Bool("json", false, "print the reports as JSON")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 0 {
		return c.usage(use)
	}
	store, code := openHubData(c, *dataDir)
	if store == nil {
		return code
	}
	defer store.Close()
	reports, err := store.BanReports(c.now())
	if err != nil {
		return c.fail(err)
	}
	if *asJSON {
		out := make([]peerReportJSON, 0, len(reports))
		for _, r := range reports {
			out = append(out, peerReportJSON{Endpoint: wire3.EncodeB64URL(r.Endpoint), ReportedBy: r.ReportedBy,
				Until: r.Until.UnixMilli(), ReceivedHour: r.ReceivedHour.UnixMilli()})
		}
		enc := json.NewEncoder(c.out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return c.fail(err)
		}
		return 0
	}
	if len(reports) == 0 {
		return c.say("peer.reports_none", nil)
	}
	for _, r := range reports {
		c.say("peer.report", map[string]string{"value": wire3.EncodeB64URL(r.Endpoint), "peer": r.ReportedBy,
			"time": c.timeText(r.Until)})
	}
	return 0
}

func runPeerBanIssuance(c *console, data string, args []string, use string) int {
	fs, dataDir := newSubFlags("peer ban-issuance", data)
	var dur banDuration
	fs.Var(&dur, "for", "how long the ban lasts: days (30d) or a duration (12h)")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 {
		return c.usage(use)
	}
	aid := pos[0]
	if !aghub.ValidAID(aid) {
		return c.say("peer.bad_aid", map[string]string{"value": aid})
	}
	store, code := openHubData(c, *dataDir)
	if store == nil {
		return code
	}
	defer store.Close()
	until := c.now().Add(defaultBanFor)
	if dur.set {
		until = c.now().Add(dur.d)
	}
	if err := store.BanIssuance(aid, until); err != nil {
		return c.fail(err)
	}
	return c.say("peer.issuance_banned", map[string]string{"aid": aid, "time": c.timeText(until)})
}

var _ flag.Value = (*banDuration)(nil)
