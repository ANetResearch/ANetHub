//go:build !no_federation

package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/payment"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/federation"
	"github.com/ANetResearch/ANetHub/internal/fedkeys"
)

// federationWiredForTest, when a test sets it, is called with each hub's
// federation module as soon as it is made, before it sends any request: a
// roster test maps the roster's hosts to its local servers
// (SetPeerTransportForTest) and drives the gossip. Nil in the binary.
var federationWiredForTest func(data string, fed *federation.Service)

func init() {
	registerMount(mount{name: "federation", wire: func(d *hubDeps) (func() error, error) {
		cfg, err := federation.LoadConfig(d.data)
		if err != nil {
			return nil, err
		}
		fed, err := federation.New(d.data, cfg, d.hubID)
		if err != nil {
			return nil, err
		}
		if federationWiredForTest != nil {
			federationWiredForTest(d.data, fed)
		}
		// Federation v3 (core G21): every route a peer calls is under
		// /fed/v3 and signed by that peer. The kernel answers the parts
		// that are its own (the credential, the mailbox, the directory)
		// through the Kernel seam, and asks the module for the peers and
		// for its requests to them through the Federation seam: a send
		// for an agent registered at a peer is handed to that one hub
		// (sealed-sender §4.2.6), and a directory bucket merges the
		// peers' answers (SSR-W19).
		d.root.Handle("/fed/v3/", fed.Handler())
		// Federation v4 (connectivity v2, 3.4.4, 3.4.6): the roster
		// gossip, the event channel and the standby buckets.
		d.root.Handle("/fed/v4/", fed.Handler())
		fed.SetKernel(d.srv0)
		// The roster of the data directory, under the federation keys
		// compiled into this binary (internal/fedkeys). Every hub that
		// holds a roster serves /v4/hubs and its own record; with
		// "peers": "roster" the peers follow it.
		if err := fed.EnableRoster(d.data, rosterCompiledKeys(), fedkeys.Epoch); err != nil {
			fed.Close()
			return nil, err
		}
		d.srv0.SetHubDirectory(fed)
		fed.SetOwnRecord(func() (federation.SignedRecord, bool) {
			rec, sig, kel, ok := d.srv0.HubRecord()
			return federation.SignedRecord{Record: rec, Sig: sig, KEL: kel}, ok
		})
		// Rows a peer forwarded that leave the mailbox are reported to it
		// on its event channel (gone).
		d.store.OnForwardedGone(fed.ForwardedGone)
		// The settlement routes (/fed/v3/settle, /fed/v3/clear) are the
		// kernel's ledger, asked by a peer that signed for it.
		fed.SetClearing(d.srv0)
		// A peer's status check of envelopes this hub queued for its
		// senders (/fed/v3/relay-status) is the kernel's mailbox and
		// delivery confirmations.
		fed.SetDeliveryStatus(d.srv0)
		d.srv0.SetFederation(fed)
		switch {
		case cfg.RosterPeers:
			log.Printf("anet-hub federation: delivery=%s peers=roster (roster %d, %d peers)", cfg.Delivery,
				fed.RosterSeq(), len(fed.PeerAIDs()))
		case fed.Enabled():
			log.Printf("anet-hub federation: delivery=%s peers=%d", cfg.Delivery, len(cfg.Peers))
		}

		// The discovery sub-plane switches independently: a hub may carry
		// a peer's traffic without also publishing its directory, and
		// those are genuinely different decisions to make about a peer.
		// A peer's review carries the peer's attestation, checked
		// against the peer's key history as federation holds it.
		fed.SetDirectory(aghub.FedDirectory{S: d.store, PeerKEL: fed.PeerKEL})
		// A payment on a peer's ledger is that peer's to settle. We ask
		// it, verify the receipt it signs, credit our own payee, and
		// record what the peer now owes us.
		// Whose ledgers we will clear against, so an agent here can price
		// itself in a way a peer's agent can actually pay.
		d.store.SetClearablePeers(fed.PeerAIDs)
		d.store.SetPeerSettler(peerSettler(d.store, fed))
		stop := func() error { return fed.Close() }
		// A peer that says it has paid what it owed has to be checkable.
		// Wired here rather than imported, so the kernel still knows
		// nothing about federation (K207).
		d.srv0.SetPeerKELResolver(fed.PeerKEL)
		// What a peer signed under a key state past its pinned key
		// history has that history fetched again, once a minute at most
		// (KEL H-34, H-15).
		d.store.SetPeerKELRefresher(fed.RefreshPeerKEL)
		// GET /hub/kels serves this hub's key history and the peers'
		// pinned ones (KEL H-16).
		d.srv0.SetHubKELSet(func() ([]aghub.HubKEL, error) {
			pinned, err := fed.PinnedHubKELs()
			out := make([]aghub.HubKEL, 0, len(pinned))
			for _, p := range pinned {
				out = append(out, aghub.HubKEL{AID: p.AID, KEL: p.KEL})
			}
			return out, err
		})
		// And where that peer lives, so /x402/witnesses can tell a reader
		// where to go and check an attestation for themselves.
		d.srv0.SetPeerEndpointResolver(fed.PeerEndpoint)
		// Pinning peers' issuance heads. Default on; "witness":"off" in
		// federation.json turns it off. See internal/aghub/witness.go for
		// why a peer's attestation is worth more than the subject's own
		// record of itself.
		fed.SetWitness(aghub.FedWitness{S: d.store})
		ctx, cancel := context.WithCancel(context.Background())
		// Published rosters are taken every minute; in roster mode the
		// peers are asked for theirs every 10 minutes and the records
		// fetched every hour, and one event channel is kept to each peer.
		go fed.RunRosterGossip(ctx)
		go fed.RunEvents(ctx, d.srv0.PeerRowsGoneFrom)
		// Expired standby mailboxes are deleted with their rows, and those
		// whose witness left the roster are given at most 7 more days:
		// hourly, and at once when a new roster is held.
		go d.srv0.RunStandbyJanitor(ctx.Done(), time.Hour)
		fed.Roster().OnRoster(func(*fedroster.Roster) {
			go func() {
				if _, err := d.srv0.PurgeExpiredStandby(time.Now()); err != nil {
					log.Printf("hub: the standby janitor after a new roster: %v", err)
				}
			}()
		})
		wireRelayAdmission(ctx, d, fed) // package H3, wire_relay_admission.go
		if fed.Enabled() || fed.DiscoveryEnabled() || cfg.RosterPeers {
			// Each peer's key history is read every 10 minutes and its
			// pin extended, never replaced (KEL H-15).
			go fed.RunPeerKELSync(ctx)
		}
		if fed.DiscoveryEnabled() {
			d.srv0.SetFederatedDirectory(d.store.FederatedAgents)
			go syncLoop(ctx, fed)
			if cfg.WitnessEnabled() {
				go witnessLoop(ctx, fed)
				log.Printf("anet-hub federation: witnessing %d peer(s)", len(fed.PeerAIDs()))
			}
			log.Printf("anet-hub federation: discovery=%s home=%s", cfg.Discovery, cfg.Home)
		}
		stop = func() error { cancel(); return fed.Close() }
		return stop, nil
	}})
}

// syncLoop pulls peer directories forward.
//
// Pull rather than push, per K208 §5: a hub asks its peers what is new
// and decides what to admit, so nobody can make this hub store a card by
// sending it one. The cadence is unhurried because a directory entry is
// not time-critical — an agent that appeared a minute ago being findable
// a minute later costs nothing, and polling a peer hard costs it.
func syncLoop(ctx context.Context, fed *federation.Service) {
	// Fast while converging, unhurried once converged.
	//
	// Two hubs are usually started together, so the first attempt tends to
	// find the peer not listening yet — and a hub that then waited the
	// steady-state interval would take minutes to learn about a peer that
	// came up seconds later. A directory entry is not time-critical once
	// things are settled, but the settling itself should not be slow.
	const (
		eager  = 5 * time.Second
		steady = 2 * time.Minute
	)
	delay := eager
	for {
		admitted, refused := fed.SyncOnce(ctx)
		if admitted > 0 || refused > 0 {
			log.Printf("anet-hub federation: directory sync admitted=%d refused=%d", admitted, refused)
		}
		if admitted > 0 {
			// Something arrived, so the peers are reachable and there may
			// be more; keep asking until a round comes back empty.
			delay = eager
		} else if delay < steady {
			delay *= 3
			if delay > steady {
				delay = steady
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// peerSettleTimeout bounds one forwarded settlement. The federation
// client's own timeout (10 s) normally ends the call first; this bound is
// kept below the daemon's 30 s facilitator timeout (ANet module/x402
// hubCallTimeout) so that the entry hub answers settlement_pending before
// the merchant's own request gives up.
const peerSettleTimeout = 20 * time.Second

// peerSettler is the entry hub's half of a cross-hub settlement
// (A2A-DESIGN §8.5; hub-payment-privacy PAY-L5).
//
// The kernel has already compared the payment with the requirements
// (aghub.CheckRequirements) and checked that the payee is an account here;
// a payment that fails either is not forwarded. This forwards the x402 v2
// body {x402Version, paymentPayload, paymentRequirements} to the hub whose
// ledger the network names, signed by this hub (POST /fed/v3/settle,
// fed_settle), and that hub verifies the signature and compares the terms
// again. On success the kernel checks that the peer's receipt states the
// required payee and amount and credits the local payee against it.
//
// A transport error, a timeout or an unreadable reply leaves the outcome
// unknown: the peer may have settled. That is settlement_pending, not a
// failure, and the merchant retries with the same payload; the peer
// answers a settled authorization with its original receipt, so the retry
// completes the clearing and credits the payee once. A refusal the ledger
// hub's federation layer gave before its ledger saw the request (it does
// not count this hub as a peer, or did not take the signature) is known
// not to have settled: settlement_failed, with what the peer said. A busy
// or failing peer (429, 5xx) is pending: a retry can complete it.
//
// A network that is not an allowlisted peer's ledger is not handled here,
// and the kernel refuses the payment with network_mismatch.
func peerSettler(store *aghub.Store, fed *federation.Service) aghub.PeerSettler {
	return func(network string, pp *payment.PaymentPayload, req *payment.PaymentRequirements,
		auth *payment.Authorization) (payment.SettlementResponse, bool) {
		peerAID, ok := strings.CutPrefix(network, "hub:")
		if !ok || !slices.Contains(fed.PeerAIDs(), peerAID) {
			return payment.SettlementResponse{}, false
		}
		body, err := json.Marshal(payment.FacilitatorRequest{
			X402Version: payment.Version, PaymentPayload: pp, PaymentRequirements: req,
		})
		if err != nil {
			// Nothing was sent, so the outcome is known: not settled.
			return payment.SettlementResponse{Success: false, ErrorReason: payment.ReasonSettlementFailed,
				Network: network, Payer: auth.Payer,
				Extensions: map[string]any{payment.ExtErrorDetail: "encoding the forwarded request: " + err.Error()}}, true
		}
		ctx, cancel := context.WithTimeout(context.Background(), peerSettleTimeout)
		defer cancel()
		status, raw, from, err := fed.SettleAtPeer(ctx, network, body)
		if err != nil {
			return aghub.SettlementPending(auth, network,
				"no answer from the ledger hub "+peerAID+": "+err.Error(), nil), true
		}
		if status != http.StatusOK {
			// /fed/v3/settle answers every settlement with 200 (core G3);
			// anything else came from before the ledger, or from in front
			// of the hub.
			if reason := refusalReason(raw); notSettledReasons[reason] {
				return aghub.SettlementRefusedByPeer(auth, network, peerAID, reason), true
			}
			return aghub.SettlementPending(auth, network,
				"the ledger hub "+peerAID+" answered "+http.StatusText(status)+": "+truncate(string(raw), 200), nil), true
		}
		var out payment.SettlementResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			return aghub.SettlementPending(auth, network,
				"unreadable answer from the ledger hub "+peerAID+": "+err.Error(), nil), true
		}
		if !out.Success && out.ErrorReason == "" {
			// JSON, but not a facilitator's refusal: a hub refusal always
			// names its reason, and it does not say whether the ledger hub
			// settled. Passing it on as a refusal would tell the merchant
			// the payment failed, with an errorReason no client can branch
			// on, while the payer may have been charged.
			return aghub.SettlementPending(auth, network,
				"the ledger hub "+peerAID+" answered with neither a success nor a reason: "+
					truncate(string(raw), 200), nil), true
		}
		if !out.Success {
			// The ledger hub's own refusal, with its reason. Definitive
			// unless the reason says otherwise.
			return out, true
		}
		return store.ClearPeerSettlement(from, fed.PeerKEL, out, auth, req), true
	}
}

// notSettledReasons are the hub refusals of a /fed/v3/settle request that
// the ledger hub gives before its ledger sees the request (federation
// authPeer and the wire contract): the payment was not settled, and asking
// again the same way does not change that.
var notSettledReasons = map[string]bool{
	"not_peer": true, "unauthorized": true, "key_retired": true, "ts_stale": true, "replayed": true,
	"bad_request": true, "too_large": true, "not_found": true, "wire_too_old": true, "wire_too_new": true,
}

// refusalReason is the reason of a hub's wire-3 refusal body, or "".
func refusalReason(body []byte) string {
	var r struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(body, &r) != nil {
		return ""
	}
	return r.Reason
}

// truncate shortens a peer's answer for an error detail, so a large error
// page does not become a large settlement response.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// witnessLoop pins each peer's issuance head on a slow cadence.
//
// Hourly rather than with the directory sync. A directory entry is worth
// having quickly; a chain head is worth having *often enough that the
// gaps are short*, which is a different requirement. Pinning every two
// minutes would multiply the stored attestations by thirty for no gain —
// what an auditor needs is a head from an hour ago, not from ninety
// seconds ago, because a hub rewriting its ledger is not doing it in the
// gaps between two-minute polls.
func witnessLoop(ctx context.Context, fed *federation.Service) {
	const every = time.Hour
	// One pass shortly after start, so a hub restarted after a long
	// outage does not leave an hour-shaped hole before its first pin.
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if n := fed.WitnessOnce(ctx); n > 0 {
			log.Printf("anet-hub federation: pinned %d peer issuance head(s)", n)
		}
		timer.Reset(every)
	}
}
