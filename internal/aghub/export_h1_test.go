package aghub

import (
	"database/sql"
	"time"
)

// What the external tests of the push and watch channels may reach: their
// timings, shortened so a test of a deadline does not wait for it, and the
// bus's listeners. Nothing here exists outside tests.

// ChannelTimings are the timings of the channels a test may shorten. A
// zero field keeps its value.
type ChannelTimings struct {
	Heartbeat, Silence, Tick, SubDeadline, Coalesce, RedoEvery, NoticeEvery time.Duration
	WatchLife, WatchRecheck, WriteTimeout, NoticeReqEvery                   time.Duration
}

// SetChannelTimingsForTest replaces the timings of s's channels. Call it
// before the first connection.
func (s *Server) SetChannelTimingsForTest(t ChannelTimings) {
	c := &s.chans.cfg
	for _, f := range []struct {
		dst *time.Duration
		v   time.Duration
	}{{&c.heartbeat, t.Heartbeat}, {&c.silence, t.Silence}, {&c.tick, t.Tick}, {&c.subDeadline, t.SubDeadline},
		{&c.coalesce, t.Coalesce}, {&c.redoEvery, t.RedoEvery}, {&c.noticeEvery, t.NoticeEvery},
		{&c.watchLife, t.WatchLife}, {&c.watchRecheck, t.WatchRecheck}, {&c.writeTimeout, t.WriteTimeout},
		{&c.noticeReqEvery, t.NoticeReqEvery}} {
		if f.v > 0 {
			*f.dst = f.v
		}
	}
}

// BusListenersForTest counts the AIDs and rids the store's bus listens to.
func (s *Store) BusListenersForTest() (aids, rids int) { return s.bus.listeners() }

// PushRegistryCountForTest is the number of AIDs subscribed at s.
func (s *Server) PushRegistryCountForTest() int { return s.chans.push.count() }

// SeenThrottleForTest forgets when aid's liveness was last written.
func (s *Store) SeenThrottleForgetForTest(aid string) {
	s.seen.mu.Lock()
	delete(s.seen.at, aid)
	s.seen.mu.Unlock()
}

// AuthorityForTest is Authority of a URL string.
func AuthorityForTest(raw string) (string, error) { return authorityOfURL(raw) }

// DAckExpForTest is the exp (unix ms) of the stored confirmation of
// handle, or 0 when none is stored.
func (s *Store) DAckExpForTest(handle []byte) (int64, error) {
	var exp int64
	err := s.db.QueryRow(`SELECT exp FROM relay_dack WHERE handle=?`, handle).Scan(&exp)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return exp, err
}

// AgeNoticeForTest makes the cached witness notice of aid d older, so that
// the notice refresher signs a new one.
func (s *Store) AgeNoticeForTest(aid string, d time.Duration) error {
	_, err := s.db.Exec(`UPDATE notice_cache SET observed_at = observed_at - ? WHERE aid = ?`, d.Milliseconds(), aid)
	return err
}

// SetAgentKELForTest replaces the stored key history of aid without the
// hooks a registration runs.
func (s *Store) SetAgentKELForTest(aid string, kel []byte) error {
	_, err := s.db.Exec(`UPDATE agent SET kel=? WHERE aid=?`, kel, aid)
	return err
}

// LiveChannelsForTest is the number of push and watch connections served.
func (s *Server) LiveChannelsForTest() int {
	s.chans.liveMu.Lock()
	defer s.chans.liveMu.Unlock()
	return len(s.chans.live)
}

// ExpireDAckForTest ends the stored confirmation of handle now, as its
// expiry would.
func (s *Store) ExpireDAckForTest(handle []byte) error {
	_, err := s.db.Exec(`UPDATE relay_dack SET exp=1 WHERE handle=?`, handle)
	return err
}

// DAckViaExpForTest is the exp (unix ms) of the copy kept of via's dack for
// handle, or 0 when none is kept.
func (s *Store) DAckViaExpForTest(handle []byte, via string) (int64, error) {
	var exp int64
	err := s.db.QueryRow(`SELECT exp FROM relay_dack_via WHERE handle=? AND via_hub=?`, handle, via).Scan(&exp)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return exp, err
}

// DAckViaRowsForTest is the number of copies kept of via's dacks ("" for
// every peer).
func (s *Store) DAckViaRowsForTest(via string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM relay_dack_via WHERE ?='' OR via_hub=?`, via, via).Scan(&n)
	return n, err
}

// AgeDAckViaForTest moves every kept copy d closer to its end, as if d had
// passed.
func (s *Store) AgeDAckViaForTest(d time.Duration) error {
	_, err := s.db.Exec(`UPDATE relay_dack_via SET exp = exp - ?`, d.Milliseconds())
	return err
}

// FailDAckViaSavesForTest makes every insert into relay_dack_via fail
// (fail true) or succeed again.
func (s *Store) FailDAckViaSavesForTest(fail bool) error {
	q := `DROP TRIGGER IF EXISTS fail_dack_via`
	if fail {
		q = `CREATE TRIGGER fail_dack_via BEFORE INSERT ON relay_dack_via BEGIN SELECT RAISE(ABORT, 'test'); END`
	}
	_, err := s.db.Exec(q)
	return err
}
