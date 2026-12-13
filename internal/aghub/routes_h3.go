package aghub

import (
	"net/http"
	"sync/atomic"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Hub wire 4, package H3 (connectivity v2, 4.3): relay admission. This file
// holds the routes it adds to the API mux; token issuance is tokens.go, the
// admission table, redemption, withdrawal, bans and propagation are
// peeradmit.go. The relay itself, QAD and the edge TLS listener on 8443 are
// package internal/edge; the federation routes /fed/v4/peer-admit and
// /fed/v4/peer-ban are internal/federation.
func (s *Server) routesH3(mux *http.ServeMux) {
	mux.HandleFunc("POST /v4/peer/tokens", s.hPeerTokens)
	mux.HandleFunc("POST /v4/peer/admit", s.hPeerAdmit)
	mux.HandleFunc("POST /v4/peer/withdraw", s.hPeerWithdraw)
	mux.HandleFunc("GET /v4/relays", s.hRelays)
}

// RelayEntry is one relay of GET /v4/relays (3.4.4): a roster hub with the
// role relay, its relay URL and QAD port as the roster states them, its
// region, and the state its record reports.
type RelayEntry struct {
	Hub     string `json:"hub"`
	URL     string `json:"url"`
	QADPort uint64 `json:"qad_port,omitempty"`
	Region  string `json:"region"`
	State   string `json:"state"`
}

// RelaysResponse is the answer of GET /v4/relays.
type RelaysResponse struct {
	Relays []RelayEntry `json:"relays"`
}

// relayListUnset is the list without a roster: no relay.
var relayListUnset = func() ([]RelayEntry, error) { return nil, nil }

// relayLister holds the function that lists the roster's relays.
type relayLister struct {
	f atomic.Pointer[func() ([]RelayEntry, error)]
}

// SetRelayList installs the roster's relays for GET /v4/relays (the roster
// and the records are package H2's): f lists every roster hub with the role
// relay, with the state from its newest record. Without it the list is
// empty.
func (s *Server) SetRelayList(f func() ([]RelayEntry, error)) { s.admit.relays.f.Store(&f) }

// hRelays serves GET /v4/relays (3.4.4): a convenience view of the relays of
// /v4/hubs, anonymous, cacheable for 5 minutes like /v4/hubs.
func (s *Server) hRelays(w http.ResponseWriter, _ *http.Request) {
	list := relayListUnset
	if f := s.admit.relays.f.Load(); f != nil {
		list = *f
	}
	relays, err := list()
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	if relays == nil {
		relays = []RelayEntry{}
	}
	w.Header().Set("Cache-Control", "max-age=300")
	writeJSON(w, http.StatusOK, RelaysResponse{Relays: relays})
}
