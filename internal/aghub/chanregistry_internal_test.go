package aghub

import (
	"slices"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetCore/wire"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The channels against the registry (ANetCore v0.17.1, rev 5): every
// reason the upgrade of /v4/push and /v4/watch answers is one the route
// declares (a non-GET is 404 not_found before any check, as the route's
// note states).
func TestChannelRoutesAgainstTheRegistry(t *testing.T) {
	reg, err := wire.Load()
	if err != nil {
		t.Fatal(err)
	}
	upgrade := []wire3.Reason{wire3.ReasonWireTooOld, wire3.ReasonWireTooNew, wire3.ReasonBadRequest,
		wire3.ReasonRateLimited, wire3.ReasonOverloaded}
	for path, extra := range map[string][]wire3.Reason{
		PushPath:  nil,
		WatchPath: {wire3.ReasonIdentityHeadersNotAllowed},
	} {
		e := reg.Endpoint("GET", path)
		if e == nil {
			t.Fatalf("the registry has no GET %s", path)
		}
		for _, r := range append(slices.Clone(upgrade), extra...) {
			if !slices.Contains(e.Reasons, string(r)) {
				t.Errorf("GET %s answers %s, which the registry does not declare (%v)", path, r, e.Reasons)
			}
		}
		if !strings.Contains(e.Note, "404 not_found") {
			t.Errorf("GET %s: the registry's note does not state the 404 for another method", path)
		}
	}
}

// The tables no backup holds are the registry's (storage, hub "backup"
// never list), and relay_dack_via is among the hub tables (3.2, rev 5).
func TestRestoreClearsWhatTheRegistryNeverBacksUp(t *testing.T) {
	reg, err := wire.Load()
	if err != nil {
		t.Fatal(err)
	}
	var never []string
	listed := false
	for _, tb := range reg.Storage {
		if tb.Where != "hub" {
			continue
		}
		if tb.Table == "backup" {
			for _, n := range tb.Never {
				if !strings.Contains(n, "/") { // keys/review_tag.key is a file
					never = append(never, n)
				}
			}
		}
		for _, c := range tb.Columns {
			if strings.HasPrefix(c, "relay_dack_via(") {
				listed = true
			}
		}
	}
	ours := slices.Clone(restoreCleared)
	slices.Sort(never)
	slices.Sort(ours)
	if !slices.Equal(never, ours) {
		t.Errorf("Restore empties %v; the registry never backs up %v", ours, never)
	}
	if !listed {
		t.Error("the registry's hub tables do not list relay_dack_via")
	}
}
