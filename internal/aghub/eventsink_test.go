//go:build unix

package aghub_test

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

// Connectivity v2, 3.1.9: the mailbox event sink. After a row is queued
// the hub sends {"aid":"<AID>"} to the Unix datagram socket, without
// waiting; a sink nobody reads, or that is full, drops the event and counts
// it.

func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "h1sink")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "events.sock")
}

func TestMailboxEventSink(t *testing.T) {
	h := newPushHub(t, fastChannels)
	bob := h.agent(t, "bob")
	path := shortSocketPath(t)
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	h.s.SetMailboxEvents(path)
	h.queue(t, bob, uniqueCT(16))
	_ = ln.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	n, err := ln.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(buf[:n]); got != `{"aid":"`+bob.AID()+`"}` {
		t.Fatalf("event %q", got)
	}
	if c := h.s.ChannelCounters(); c["events_sent"] != 1 || c["events_dropped"] != 0 {
		t.Fatalf("counters %v", c)
	}
	// Nobody reads: the event is dropped and the send is not held up.
	ln.Close()
	_ = os.Remove(path)
	start := time.Now()
	h.queue(t, bob, uniqueCT(16))
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("queueing took %s with no reader", d)
	}
	if c := h.s.ChannelCounters(); c["events_dropped"] != 1 {
		t.Fatalf("counters without a reader %v", c)
	}
}

func TestParseEventSinkURL(t *testing.T) {
	if p, err := aghub.ParseEventSinkURL("unix:///run/anet-hub/events.sock"); err != nil || p != "/run/anet-hub/events.sock" {
		t.Fatalf("%q %v", p, err)
	}
	for _, bad := range []string{"", "/run/x.sock", "unix://run/x.sock", "unix:relative", "http:///run/x.sock",
		"unix:///run/../x.sock", "unix:///run/x.sock?q=1", "unix:///" + strings.Repeat("a", 120)} {
		if p, err := aghub.ParseEventSinkURL(bad); err == nil {
			t.Errorf("%q taken as %q", bad, p)
		}
	}
}
