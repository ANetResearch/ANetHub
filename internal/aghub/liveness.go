package aghub

import (
	"database/sql"
	"fmt"
	"sync"
	"time"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Whether an agent is still collecting its mail.
//
// `anet hub-leave` made moving clean. It did nothing for dying, and the
// hole is the same one: a node whose machine was shut down, whose process
// was killed, whose operator wandered off, stays in the directory and
// stays deliverable-to. Work addressed to it is accepted, queued, and
// waits for a poll that is never coming. Nothing errors. The requester
// waits.
//
// The signal is collecting mail: a poll, a long poll or a push
// subscription. Not the registration, which is a claim made
// once and never re-examined; not a heartbeat endpoint, which is a second
// thing that can be true while the first is false. A node that collects
// its mail is a node that will do the work — that is the only liveness
// this hub actually cares about, and it is already happening, so nothing
// new has to be built for a node to prove it.
//
// What this deliberately does NOT do is delete anything. A network hiccup
// is not a deregistration, and a hub that evicted agents for going quiet
// would turn every outage into a mass unregistration — with every agent's
// reviews and balance orphaned behind it. Quiet is a fact that gets
// reported, not a sentence that gets carried out. Leaving stays the
// agent's own signed act.

// SeenEvery is the period of the liveness writes of an AID that collects
// its mail by push subscription or long poll (connectivity v2, 3.1.8 and
// 3.1.9, rev 5): one write at the subscription or the first long poll, then
// one at the first keep-alive tick (or long poll) of each new UTC hour, at
// most one per UTC hour. A node on the push channel costs this hub no
// database write per poll, because it makes none.
const SeenEvery = time.Hour

// QuietAfter is how long after the UTC hour of its last collection an agent
// is reported as quiet.
//
// SeenEvery and a margin: a subscribed node's liveness is written in every
// UTC hour, at the first keep-alive tick of the hour, so an agent that keeps
// its subscription never reads as quiet between two writes. Quiet is judged
// on the last collection truncated to its UTC hour, the value that is
// published, so the moment the flag changes says nothing finer than the hour
// (SSR-H18; connectivity v2, 3.1.9, rev 5). A node that polls (the ANet Card,
// at most every three minutes) is written at every poll. Short enough that a
// requester finds out before waiting all day for an answer.
const QuietAfter = SeenEvery + 10*time.Minute

// AbandonedAfter is how long before an agent stops being listed by
// default.
//
// Thirty days, and the gap between this and QuietAfter is the point.
// Quiet is worth telling a caller about; absent for a month is worth
// keeping out of a directory people browse. Still not deleted — the row,
// the reviews and the balance stay, so an operator who comes back after a
// long holiday finds their agent where they left it and one poll away
// from being listed again.
const AbandonedAfter = 30 * 24 * time.Hour

// SeenPolling records that an agent collected its mail by a short poll
// (POST /relay/poll without wait_ms), at every poll.
//
// Best-effort on purpose: a failure here must never fail the poll. The
// agent is doing exactly the right thing and refusing to hand over its
// mail because we could not write a timestamp would be an absurd trade.
func (s *Store) SeenPolling(aid string) {
	now := time.Now()
	s.writeSeen(aid, now)
	s.seen.wrote(aid, now)
}

// SeenSubscribed records that an agent collects its mail by a push
// subscription or a long poll (POST /relay/poll with wait_ms): written at
// most once per UTC hour per AID (connectivity v2, 3.1.8, 3.1.9, rev 5). The
// push channel calls it at every accepted sub and at every keep-alive tick
// of a subscription; only the first call in each UTC hour writes. Liveness
// is stored and published only to the hour (SSR-H18). It reports whether it
// wrote.
func (s *Store) SeenSubscribed(aid string) bool {
	now := time.Now()
	if !s.seen.due(aid, now) {
		return false
	}
	s.writeSeen(aid, now)
	return true
}

// writeSeen writes aid's last_seen_at, best effort, truncated to the UTC
// hour: no finer time of a collection, and so of a node's connection, is
// stored (SSR-H18).
func (s *Store) writeSeen(aid string, now time.Time) {
	if _, err := s.db.Exec(
		`UPDATE agent SET last_seen_at=? WHERE aid=?`,
		now.UTC().Truncate(time.Hour).Format(time.RFC3339), aid); err != nil {
		// Not logged: a broken column would produce a line per poll per
		// agent. The symptom an operator would see is every agent
		// reported quiet, which is loud enough.
		_ = err
	}
}

// seenThrottle is the UTC hour in which this process last wrote each AID's
// liveness. It is only memory: after a restart the first subscription of
// each AID writes. An entry of an earlier hour is useless (the next call
// writes anyway) and is dropped by the sweep, so the map holds at most the
// AIDs that collected mail in the current hour.
type seenThrottle struct {
	mu    sync.Mutex
	at    map[string]time.Time
	swept time.Time
}

func newSeenThrottle() *seenThrottle { return &seenThrottle{at: map[string]time.Time{}} }

// due reports whether aid's liveness is to be written at now (not yet in
// now's UTC hour), and if so records the hour as written.
func (t *seenThrottle) due(aid string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	h := now.UTC().Truncate(SeenEvery)
	if last, ok := t.at[aid]; ok && last.Equal(h) {
		return false
	}
	t.at[aid] = h
	return true
}

// wrote records a write of aid's liveness at now.
func (t *seenThrottle) wrote(aid string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)
	t.at[aid] = now.UTC().Truncate(SeenEvery)
}

func (t *seenThrottle) sweepLocked(now time.Time) {
	if now.Sub(t.swept) < 10*time.Minute {
		return
	}
	t.swept = now
	h := now.UTC().Truncate(SeenEvery)
	for aid, at := range t.at {
		if !at.Equal(h) {
			delete(t.at, aid)
		}
	}
}

// Liveness is what this hub knows about an agent still being there.
//
// It is published in every listing, so it says no more than a reader needs
// (sealed-sender SSR-H18): the hour of the last poll and whether the agent is
// quiet. A poll time to the second, or how long an agent has been quiet,
// would tell anyone watching the listing when each agent comes and goes.
type Liveness struct {
	// LastSeen is the hour (RFC3339, minutes and seconds zero, UTC) in
	// which it last collected its mail. Empty means never since this was
	// recorded — which includes every agent that registered before the
	// column existed, and is why empty must read as "unknown" rather than
	// "dead".
	LastSeen string `json:"last_seen,omitempty"`
	// Quiet is true when nothing has been collected for QuietAfter. It is
	// all a sender is told (/relay/send recipient_quiet): a yes or no, not
	// for how long, which would say more about the recipient than whether
	// to expect an answer soon (sealed-sender SSR-H18).
	Quiet bool `json:"quiet,omitempty"`
}

// LivenessOf reports whether an agent is still collecting.
func (s *Store) LivenessOf(aid string) (Liveness, error) {
	var seen sql.NullString
	err := s.db.QueryRow(`SELECT last_seen_at FROM agent WHERE aid=?`, aid).Scan(&seen)
	if err == sql.ErrNoRows {
		return Liveness{}, fmt.Errorf("hub: %s is not registered here", aid)
	}
	if err != nil {
		return Liveness{}, err
	}
	return livenessFrom(seen.String, time.Now()), nil
}

// livenessFrom is the arithmetic, separated so it can be tested without a
// database and without waiting an hour.
func livenessFrom(lastSeen string, now time.Time) Liveness {
	if lastSeen == "" {
		// Unknown, not dead. An agent that registered before this hub
		// recorded polls has no timestamp, and reporting it quiet would
		// be this hub asserting something it does not know.
		return Liveness{}
	}
	t, err := time.Parse(time.RFC3339Nano, lastSeen)
	if err != nil {
		// Not a time this hub wrote; it states nothing it cannot read.
		return Liveness{}
	}
	h := t.UTC().Truncate(time.Hour)
	return Liveness{LastSeen: h.Format(time.RFC3339), Quiet: now.Sub(h) > QuietAfter}
}

// toTheHour restates an RFC3339 time to the hour, UTC; "" for one that does
// not parse.
func toTheHour(stamp string) string {
	t, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return ""
	}
	return t.UTC().Truncate(time.Hour).Format(time.RFC3339)
}

// toTheDay restates an RFC3339 time to its UTC day (midnight, in RFC3339);
// "" for one that does not parse.
func toTheDay(stamp string) string {
	t, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return ""
	}
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
}

// b64url is b in base64url for a listing, "" for none.
func b64url(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return wire3.EncodeB64URL(b)
}

// SetLastSeenForTest backdates an agent's last poll.
//
// Exported for tests, which otherwise could only exercise the quiet and
// abandoned paths by waiting an hour and a month. Named so nobody
// mistakes it for something the hub does on its own.
func (s *Store) SetLastSeenForTest(aid string, when time.Time) error {
	_, err := s.db.Exec(`UPDATE agent SET last_seen_at=? WHERE aid=?`,
		when.UTC().Format(time.RFC3339Nano), aid)
	return err
}
