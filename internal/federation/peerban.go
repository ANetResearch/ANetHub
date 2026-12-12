package federation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// Advisory ban reports between hubs (connectivity v2, 4.3.3; N-1; work
// package H3): POST /fed/v4/peer-ban. A hub that bans an endpoint at its
// relay tells each hub from which it holds a propagated row for that
// endpoint. The receiving hub only stores the report (peer_ban_report) and
// counts it; it changes neither its bans nor its admissions, and its
// operator adopts a report with anet-hub peer ban --from-report. No member
// can ban, withdraw or disconnect an endpoint at another hub.

// FedPeerBanRequest is the body of POST /fed/v4/peer-ban.
type FedPeerBanRequest struct {
	Items []FedPeerBanItem `json:"items"`
}

// FedPeerBanItem is one reported ban.
type FedPeerBanItem struct {
	Endpoint *string `json:"endpoint"`
	Until    *uint64 `json:"until"`
}

// banReportTries is how often a report is sent before it is given up (a
// report is advisory; the reporting hub's own ban already protects its
// relay).
const banReportTries = 4

// PeerBanHandler serves POST /fed/v4/peer-ban (4.3.3): authPeer for
// fed_peer_ban, then a strict body of 1 to 1,000 items, each a valid
// endpoint ID and an until in ms. It answers {"stored": n}.
func (s *Service) PeerBanHandler() http.Handler {
	return s.holdBodies(http.HandlerFunc(s.hPeerBan))
}

func (s *Service) hPeerBan(w http.ResponseWriter, r *http.Request) {
	peer, body, ok := s.authPeer(w, r, relayauth.ActionFedPeerBan, s.h3.admission != nil, fedAdmitBodyLimit, nil)
	if !ok {
		return
	}
	var req FedPeerBanRequest
	if err := wire3.DecodeStrict(body, &req); err != nil {
		wire3.RefuseDecode(w, err)
		return
	}
	if len(req.Items) < 1 || len(req.Items) > fedAdmitMaxItems {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "items holds 1 to 1000 reports."})
		return
	}
	endpoints := make([][]byte, len(req.Items))
	untils := make([]uint64, len(req.Items))
	for i, it := range req.Items {
		member := "items[" + strconv.Itoa(i) + "]"
		if it.Endpoint == nil || it.Until == nil {
			wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: member + " needs endpoint and until."})
			return
		}
		ep, err := wire3.DecodeB64URLSize(member+".endpoint", *it.Endpoint, ed25519.PublicKeySize)
		if err != nil {
			wire3.RefuseDecode(w, err)
			return
		}
		endpoints[i], untils[i] = ep, *it.Until
	}
	stored, err := s.h3.admission.StorePeerBanReports(peer.AID, endpoints, untils)
	switch {
	case err != nil && strings.Contains(err.Error(), "items["):
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest, Error: "An item names a value that is not an endpoint ID."})
		return
	case err != nil:
		wire3.Internal(w, err)
		return
	}
	writeFedJSON(w, FedStoredResponse{Stored: uint64(stored)})
}

// StartBanReports makes every ban that takes effect at this hub send an
// advisory report to the hubs that propagated the banned endpoint, until ctx
// ends. Each report is tried banReportTries times with the reconnect
// backoff, then given up. Call it once, after SetPeerAdmission.
func (s *Service) StartBanReports(ctx context.Context) {
	if s.h3.admission == nil {
		return
	}
	s.h3.admission.OnEndpointBan(func(endpoint []byte, until uint64, sources []string) {
		ep := append([]byte(nil), endpoint...)
		for _, aid := range sources {
			go s.sendBanReport(ctx, aid, ep, until)
		}
	})
}

// sendBanReport sends one report to the hub aid, if it is a peer.
func (s *Service) sendBanReport(ctx context.Context, aid string, endpoint []byte, until uint64) {
	e := wire3.EncodeB64URL(endpoint)
	body, err := json.Marshal(FedPeerBanRequest{Items: []FedPeerBanItem{{Endpoint: &e, Until: &until}}})
	if err != nil {
		return
	}
	wait := time.Second
	for try := 1; try <= banReportTries; try++ {
		peer := s.peer(aid)
		if peer == nil {
			for _, p := range s.relayPeers() {
				if p.AID == aid {
					peer = &p
					break
				}
			}
		}
		if peer == nil {
			return
		}
		err = s.postWire4(ctx, *peer, relayauth.ActionFedPeerBan, "/fed/v4/peer-ban", body)
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(jitter(wait)):
		}
		wait = min(2*wait, time.Minute)
	}
	log.Printf("hub: relay admission: a ban report to %s was not accepted: %v", aid, err)
}
