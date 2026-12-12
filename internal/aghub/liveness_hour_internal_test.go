package aghub

import (
	"testing"
	"time"
)

// Quiet is judged on the last collection truncated to its UTC hour, the
// value that is published, so the moment the flag changes says nothing
// finer than the hour (SSR-H18; connectivity v2, 3.1.9, rev 5).
func TestQuietIsJudgedOnTheHour(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tc := range []struct {
		seen, now string
		quiet     bool
	}{
		// Seen at 10:05 and at 10:55: the flag changes at 11:10 for both.
		{"2026-12-12T10:05:00Z", "2026-12-12T11:09:59Z", false},
		{"2026-12-12T10:05:00Z", "2026-12-12T11:10:01Z", true},
		{"2026-12-12T10:55:00Z", "2026-12-12T11:09:59Z", false},
		{"2026-12-12T10:55:00Z", "2026-12-12T11:10:01Z", true},
		// A subscribed node writes in each UTC hour: never quiet between.
		{"2026-12-12T10:00:00Z", "2026-12-12T10:59:59Z", false},
		// An older row stored to the nanosecond reads the same way.
		{"2026-12-12T10:59:59.999999999Z", "2026-12-12T11:10:01Z", true},
	} {
		l := livenessFrom(tc.seen, at(tc.now))
		if l.Quiet != tc.quiet || l.LastSeen != "2026-12-12T10:00:00Z" {
			t.Errorf("seen %s, now %s: %+v, want quiet %v at hour 10:00", tc.seen, tc.now, l, tc.quiet)
		}
	}
}

// The writes of a subscribed or long-polling AID: at most one per UTC hour,
// the first call of a new hour writes, whatever the time since the last.
func TestSeenThrottleUTCHours(t *testing.T) {
	th := newSeenThrottle()
	base := time.Date(2026, 12, 12, 10, 59, 0, 0, time.UTC)
	if !th.due("a", base) {
		t.Fatal("the first call did not write")
	}
	if th.due("a", base.Add(30*time.Second)) {
		t.Fatal("a second call in the same UTC hour wrote")
	}
	if !th.due("a", base.Add(61*time.Second)) {
		t.Fatal("the first call of the next UTC hour did not write")
	}
	if th.due("a", base.Add(59*time.Minute)) {
		t.Fatal("a call later in that hour wrote")
	}
	th.wrote("b", base)
	if th.due("b", base.Add(time.Second)) {
		t.Fatal("a call after a short poll's write in the same hour wrote")
	}
}

// The stored liveness is the UTC hour, not the instant (SSR-H18).
func TestLastSeenIsStoredToTheHour(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.PutAgent("bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay", "a", nil, []byte{1}); err != nil {
		t.Skip("cannot write a bare agent row:", err)
	}
	aid := "bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay"
	now := time.Date(2026, 12, 12, 10, 37, 12, 345, time.UTC)
	s.writeSeen(aid, now)
	var got string
	if err := s.db.QueryRow(`SELECT last_seen_at FROM agent WHERE aid=?`, aid).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "2026-12-12T10:00:00Z" {
		t.Fatalf("stored %q", got)
	}
}

// A subscribed AID (a keep-alive tick every 25 seconds, each calling the
// throttle) reads not quiet at every moment across three hours, and quiet
// 70 minutes after the hour of its last write once the ticks stop (rev 5,
// 8.1).
func TestSubscribedNeverQuietAcrossHours(t *testing.T) {
	th := newSeenThrottle()
	start := time.Date(2026, 12, 12, 10, 37, 12, 0, time.UTC)
	stored := ""
	now := start
	for ; now.Before(start.Add(3 * time.Hour)); now = now.Add(25 * time.Second) {
		if th.due("a", now) {
			stored = now.UTC().Truncate(time.Hour).Format(time.RFC3339)
		}
		if l := livenessFrom(stored, now); l.Quiet {
			t.Fatalf("quiet at %s with the last write at %s", now, stored)
		}
	}
	last, _ := time.Parse(time.RFC3339, stored)
	if livenessFrom(stored, last.Add(QuietAfter-time.Second)).Quiet || !livenessFrom(stored, last.Add(QuietAfter+time.Second)).Quiet {
		t.Fatalf("after the ticks stopped (last write %s)", stored)
	}
}
