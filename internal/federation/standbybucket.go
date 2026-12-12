package federation

// POST /fed/v4/standby:bucket (connectivity v2, 3.3.6, SR-10): a roster
// peer hub asks for one bucket of this hub's standby mailboxes, under the
// rules of /fed/v3/directory:bucket. The kernel answers it
// (aghub.Server.ServeStandbyBucket); this module authenticates the peer
// (relayauth fed_standby_bucket, roster peers only) and makes the requests
// of this hub's own resolutions (StandbyBucket).

import (
	"context"
	"net/http"
	"strings"

	"github.com/ANetResearch/ANetCore/relayauth"
)

// StandbyPath is the route.
const StandbyPath = "/fed/v4/standby:bucket"

// standbyKernel is the kernel's side of the route, which a kernel that
// keeps standby mailboxes offers.
type standbyKernel interface {
	ServeStandbyBucket(w http.ResponseWriter, peer string, body []byte)
}

// hStandbyBucket serves POST /fed/v4/standby:bucket.
func (s *Service) hStandbyBucket(w http.ResponseWriter, r *http.Request) {
	k, served := s.kernel.(standbyKernel)
	peer, body, ok := s.authPeer(w, r, relayauth.ActionFedStandbyBucket, served && s.cfg.RosterPeers && s.roster != nil, bucketBodyLimit, nil)
	if ok {
		k.ServeStandbyBucket(w, peer.AID, body)
	}
}

// StandbyBucket asks the roster peer peerAID for one standby bucket with
// POST /fed/v4/standby:bucket, body being the JSON request of
// /directory:bucket, signed for fed_standby_bucket. The response is the
// caller's to read and close.
func (s *Service) StandbyBucket(ctx context.Context, peerAID string, body []byte) (*http.Response, error) {
	p := s.deliveryPeer(peerAID)
	if p == nil || !s.cfg.RosterPeers {
		return nil, errNotADeliveryPeer(peerAID)
	}
	ctx, cancel := context.WithTimeout(ctx, bucketTimeout)
	resp, err := s.signer.Do(ctx, p.AID, relayauth.ActionFedStandbyBucket, Request{Method: http.MethodPost, Header: wire4Header(),
		URL: strings.TrimSuffix(p.Endpoint, "/") + StandbyPath, ContentType: "application/json", Body: body})
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = cancelOnClose{resp.Body, cancel}
	return resp, nil
}
