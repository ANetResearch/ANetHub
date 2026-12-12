package aghub

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// The mailbox event sink for anet-push (connectivity v2, 3.1.9; the v2 hook
// of anet-ios docs/design/harness/18-push-and-continuation.md 5.2).
//
// With anet-hub --mailbox-events unix:///run/anet-hub/events.sock, after
// every committed enqueue the hub sends one SOCK_DGRAM datagram to that
// socket holding exactly the bytes {"aid":"<AID>"}: no other member, no
// newline. anet-push, on the same host, maps the AID to the device tokens
// registered with it and sends a content-free wake.
//
// The send never waits and never fails a send: it is made non-blocking
// (MSG_DONTWAIT) to whatever listens at the path, and a datagram nobody
// receives (no listener, a full socket buffer, any error) is dropped and
// counted. Nothing is logged. The socket and its permissions (mode 0660,
// group anet-push) are the listener's.

// eventSink is the configured sink and its counters.
type eventSink struct {
	path    string
	send    func(path string, msg []byte) error
	sent    atomic.Int64
	dropped atomic.Int64
}

// errNoEventSocket is the send of a platform without Unix datagram sockets.
var errNoEventSocket = errors.New("hub: this platform has no Unix datagram sockets")

// ParseEventSinkURL reads --mailbox-events: unix:// and an absolute path.
func ParseEventSinkURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "unix" || u.Host != "" || u.User != nil || u.RawQuery != "" ||
		u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("the mailbox event sink is unix:// followed by an absolute socket path, such as unix:///run/anet-hub/events.sock")
	}
	p := u.Path
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsRune(p, 0) {
		return "", errors.New("the mailbox event sink path must be absolute and clean")
	}
	// sun_path holds at most 107 bytes and a terminating zero on Linux.
	if len(p) > 107 {
		return "", errors.New("the mailbox event sink path is longer than a Unix socket path may be (107 bytes)")
	}
	return p, nil
}

// SetMailboxEvents installs the event sink at the socket path (see
// ParseEventSinkURL); "" removes it. Call it before serving.
func (s *Server) SetMailboxEvents(path string) {
	if path == "" {
		s.store.bus.setSink(nil)
		s.sink = nil
		return
	}
	sink := &eventSink{path: path, send: sendDatagram}
	s.sink = sink
	s.store.bus.setSink(sink.notify)
}

// eventSinkBody is the one datagram of an enqueue for aid.
func eventSinkBody(aid string) []byte {
	b := make([]byte, 0, len(aid)+10)
	b = append(b, `{"aid":"`...)
	b = append(b, aid...)
	return append(b, `"}`...)
}

// notify sends the datagram of an enqueue for aid, or counts it dropped.
// An AID is base32 lowercase (ValidAID), so it needs no JSON escaping.
func (e *eventSink) notify(aid string) {
	if !ValidAID(aid) {
		e.dropped.Add(1)
		return
	}
	if err := e.send(e.path, eventSinkBody(aid)); err != nil {
		e.dropped.Add(1)
		return
	}
	e.sent.Add(1)
}
