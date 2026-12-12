package aghub

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/identity/identitytest"
)

// What the push channel logs of a store error carries no AID (DLV-W-17).
func TestRedactAIDs(t *testing.T) {
	c, err := identitytest.Agent()
	if err != nil {
		t.Fatal(err)
	}
	aid := c.AID()
	for _, msg := range []string{
		"mailbox of " + aid + " is gone",
		"agent " + aid + ": locked",
		"(" + aid + ")",
		aid + "," + aid,
	} {
		got := redactAIDs(errors.New(msg))
		if strings.Contains(got, aid) || !strings.Contains(got, "<aid>") {
			t.Errorf("%q logged as %q", msg, got)
		}
	}
	if redactAIDs(nil) != "" || redactAIDs(errors.New("database is locked")) != "database is locked" {
		t.Error("an error without an AID changed")
	}
}

// The frame bucket refills at 20 frames a second plus 5 per subscribed
// identity, at most 200 (H1 re-check R-2).
func TestPushFrameRateScalesWithSubs(t *testing.T) {
	for subs, want := range map[int]float64{0: 20, 1: 25, 4: 40, 36: 200, 1000: 200} {
		if got := pushFrameRate(subs); got != want {
			t.Errorf("%d subscriptions: %v frames a second, want %v", subs, got, want)
		}
	}
	c := &pushConn{subs: map[string]*pushSub{}}
	for i := 0; i < 8; i++ {
		c.subs[string(rune('a'+i))] = &pushSub{}
	}
	start := time.Now()
	c.frameTokensAt = start
	taken := 0
	for c.takeFrameToken(start.Add(time.Second)) {
		taken++
	}
	if taken != 60 {
		t.Fatalf("%d frames in the second after an empty bucket with 8 subscriptions, want 60", taken)
	}
}
