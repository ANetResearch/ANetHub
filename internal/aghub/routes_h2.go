package aghub

import (
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
)

// Hub wire 4, package H2 (connectivity v2, 3.3.6, 3.4): the hub record,
// /v4/hubs and the standby mailboxes. This file holds the state they add to
// the Server and the routes they add to the API mux; the record is
// records.go, the standby mailboxes standby.go, the standby buckets of the
// federation side standbybucket.go. The roster itself lives in the
// federation module (internal/federation/roster.go, gossip.go), which the
// kernel reaches through the HubDirectory seam only (K207).

// h2State is what package H2 keeps in a Server.
type h2State struct {
	hubDir        HubDirectory
	records       recordState
	standbyLimits standbyLimits
	// standbyBucketLimiter bounds /fed/v4/standby:bucket per peer hub.
	standbyBucketLimiter *rateLimiter
}

func newH2State() h2State {
	return h2State{standbyLimits: newStandbyLimits(),
		standbyBucketLimiter: newRateLimiter(DirBucketPerMinute/60.0, DirBucketBurst)}
}

// routesH2 adds the routes of package H2 to the API mux.
func (s *Server) routesH2(mux *http.ServeMux) {
	mux.HandleFunc("GET /v4/hubs", s.hHubs)
	mux.HandleFunc("GET /v4/hub/record", s.hHubRecord)
	mux.HandleFunc("POST "+standbyRouteRegister, s.hStandby)
	mux.HandleFunc("POST "+standbyRouteLeave, s.hStandbyLeave)
}

// initH2 wires what package H2 needs from the rest of the kernel: the push
// channel's lookup of standby mailboxes, and the removal of a standby row
// when the AID registers here and is later deregistered (its registration
// owned the mailbox meanwhile; an old standby row must not come back).
func (s *Server) initH2() {
	s.h2 = newH2State()
	s.SetStandbyMailboxes(s.store.StandbyKEL)
	s.chans.standbyCheck = func(aid string, seq uint64, pre, sig []byte) ([]byte, bool, error) {
		row, _, ok, err := s.standbySigned(aid, seq, pre, sig)
		if err != nil || !ok {
			return nil, false, err
		}
		return row.KEL, true, nil
	}
	s.store.OnDeregistered(func(aid string) {
		if err := s.store.dropStandbyRow(aid); err != nil {
			log.Printf("hub: dropping the standby row of a deregistered agent: %v", err)
		}
	})
}

// SetHubDirectory wires the federation module's roster: /v4/hubs, the hub
// record, the roster seq of a push hello and this hub's roster authorities.
// Call it before serving.
func (s *Server) SetHubDirectory(d HubDirectory) {
	s.h2.hubDir = d
	if d == nil {
		return
	}
	s.SetRosterSeq(d.RosterSeq)
	s.SetRosterAuthorities(d.RosterAuthorities)
}

// rosterHealthz is what /healthz states of the roster: its seq, and its
// warnings joined with "; " when there are any. Nothing without a roster
// seam.
func (s *Server) rosterHealthz() map[string]string {
	d := s.h2.hubDir
	if d == nil {
		return nil
	}
	seq, warnings := d.RosterSeq(), d.RosterWarnings()
	if seq == 0 && len(warnings) == 0 {
		return nil
	}
	out := map[string]string{"roster_seq": strconv.FormatUint(seq, 10)}
	if len(warnings) > 0 {
		out["roster_warnings"] = strings.Join(warnings, "; ")
	}
	return out
}

// SetRecordTokens installs the token keys this hub's record lists (4.3.2,
// package H3): the current week's {kid, pub} and, from at least 24 hours
// before it begins, the next week's. A hub with none publishes no record.
func (s *Server) SetRecordTokens(f func(now time.Time) []fedroster.TokenKey) { s.h2.records.tokens = f }

// SetRelayState installs the state of this hub's relay as its record states
// it (package H3); without it the record says "down".
func (s *Server) SetRelayState(f func() string) { s.h2.records.relayState = f }
