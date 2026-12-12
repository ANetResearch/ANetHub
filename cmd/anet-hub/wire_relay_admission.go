//go:build !no_federation

package main

import (
	"context"

	"github.com/ANetResearch/ANetHub/internal/federation"
)

// wireRelayAdmission wires relay admission between hubs (connectivity v2,
// 4.3.3; package H3): the routes /fed/v4/peer-admit and /fed/v4/peer-ban,
// the propagation of this hub's local admissions to the relay peers, and the
// advisory reports of its bans, until ctx ends.
func wireRelayAdmission(ctx context.Context, d *hubDeps, fed *federation.Service) {
	fed.SetPeerAdmission(d.srv0)
	d.root.Handle("POST /fed/v4/peer-admit", fed.PeerAdmitHandler())
	d.root.Handle("POST /fed/v4/peer-ban", fed.PeerBanHandler())
	fed.StartAdmissionPropagation(ctx)
	fed.StartBanReports(ctx)
}
