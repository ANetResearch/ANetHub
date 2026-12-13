//go:build !no_federation

package main

import (
	"context"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/federation"
)

// wireRelayAdmission wires relay admission between hubs (connectivity v2,
// 4.3.3; package H3): the routes /fed/v4/peer-admit and /fed/v4/peer-ban,
// the propagation of this hub's local admissions to the relay peers, and the
// advisory reports of its bans, until ctx ends. It also joins relay admission
// to package H2's roster and record (review M-4): the record lists this
// hub's token keys, admissions go to the roster hubs that run a relay, and
// GET /v4/relays lists the roster's relays.
func wireRelayAdmission(ctx context.Context, d *hubDeps, fed *federation.Service) {
	d.srv0.SetRecordTokens(d.srv0.RecordTokenKeys)
	// The record's relay state follows the edge listener, which starts
	// later (startEdge, SetEdgeState); installed here, before the hub
	// serves, since SetRelayState is not safe while it serves.
	d.srv0.SetRelayState(d.srv0.LocalRelayState)
	fed.SetRelayPeers(fed.RosterRelayPeers)
	d.srv0.SetRelayList(func() ([]aghub.RelayEntry, error) { return relayList(d.srv0, fed, d.hubID.AID), nil })
	fed.SetPeerAdmission(d.srv0)
	d.root.Handle("POST /fed/v4/peer-admit", fed.PeerAdmitHandler())
	d.root.Handle("POST /fed/v4/peer-ban", fed.PeerBanHandler())
	fed.StartAdmissionPropagation(ctx)
	fed.StartBanReports(ctx)
}

// relayList is GET /v4/relays: the roster's relays with the state of each
// one's newest record, and this hub's own state from its edge listener.
func relayList(srv *aghub.Server, fed *federation.Service, self string) []aghub.RelayEntry {
	hubs := fed.RosterRelays()
	out := make([]aghub.RelayEntry, 0, len(hubs))
	for _, h := range hubs {
		state := h.State
		if h.AID == self {
			state = srv.LocalRelayState()
		}
		out = append(out, aghub.RelayEntry{Hub: h.AID, URL: h.URL, QADPort: uint64(h.QADPort), Region: h.Region, State: state})
	}
	return out
}
