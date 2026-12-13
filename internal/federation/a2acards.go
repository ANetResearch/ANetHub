package federation

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"

	"github.com/ANetResearch/ANetCore/relayauth"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// The A2A card stream: GET /fed/v3/cards (A2A-DESIGN §10.6; core §2.12.2,
// relayauth fed_cards).
//
// The stream carries the agents' signed A2A AgentCards that passed
// admission on their home hub (§10.3), each with the KEL it verifies
// against, the agent's encryption key set (§3.9) and, when the home hub
// holds one, the witness notice of the KEL's tip (key_state_notice); and a
// withdrawal for every card the home hub stopped publishing. It is the only
// card stream: the ADP card stream (/fed/v1/cards) went with the signed ADP
// card, and the v0.2 /fed/v2/cards with the unsigned requests.
//
// It is served to the peers of the discovery sub-plane only, each request
// signed (authPeer). The cards are statements their agents chose to
// publish; the signature is what makes the stream a peer relationship
// rather than a public feed, as every other /fed/v3 route is.
//
// Each entry names its format, and the pulling hub dispatches admission on
// it. The format is the publishing hub's statement about the entry, not
// part of anything an agent signed, so an agent cannot make its card read
// as a withdrawal. An entry in a format this build does not know is
// skipped and the cursor moves past it: a peer that starts publishing a new
// format must not stall the stream of a hub that has not been upgraded to
// read it.

// Formats of a /fed/v3/cards entry.
const (
	// FormatA2ACard: card is the agent's signed A2A AgentCard as the bytes
	// it registered, kel its KEL, keys its encryption key set (optional),
	// key_state_notice the witness notice of the KEL's tip (optional).
	FormatA2ACard = "a2a-card/1"
	// FormatWithdrawal: the home hub has stopped publishing the agent's
	// card (the agent left, narrowed its visibility, or its card stopped
	// verifying). card is {"action":"withdraw","agent_id":...,"reason":...,
	// "at":...}; there is no kel, keys or notice. An extension of §10.6,
	// which names only a2a-card/1: without it a peer past the card's
	// cursor keeps publishing an agent its home hub no longer publishes.
	FormatWithdrawal = "withdrawal/1"
)

// FedA2ACardView is one entry of the A2A card stream as the kernel hands
// it over and receives it. KEL is identity.MarshalKEL; Keys is the
// seal.SignedEncKeySet encoding, or nil; Notice is the NoticeWire of the
// KEL's tip, or nil.
type FedA2ACardView struct {
	Format string
	Card   []byte
	KEL    []byte
	Keys   []byte
	Notice []byte
	Home   string
	FedSeq int64
}

// FedA2ACardEntry is one /fed/v3/cards entry on the wire. The binary
// values are base64url without padding (core G2, CORE-E5).
type FedA2ACardEntry struct {
	Format         string          `json:"format"`
	Card           json.RawMessage `json:"card"`
	KEL            string          `json:"kel,omitempty"`
	Keys           string          `json:"keys,omitempty"`
	KeyStateNotice string          `json:"key_state_notice,omitempty"`
	Home           string          `json:"home"`
	FedSeq         int64           `json:"fed_seq"`
}

// FedA2ACardPage is the GET /fed/v3/cards response. Cursor is the fed_seq
// to ask after next.
type FedA2ACardPage struct {
	Cursor int64             `json:"cursor"`
	Cards  []FedA2ACardEntry `json:"cards"`
}

// A2A card stream paging. An A2A card may be 64 KiB and a KEL as large, so
// a page is bounded by bytes as well as by entries: a page the pulling hub
// cannot read in full is a page it asks for again, for ever.
const (
	a2aCardsPageEntries = 100
	a2aCardsPageBytes   = 4 << 20
	a2aCardsReadLimit   = 16 << 20
)

// hA2ACards serves GET /fed/v3/cards?cursor=<c>.
func (s *Service) hA2ACards(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authPeer(w, r, relayauth.ActionFedCards, s.DiscoveryEnabled() && s.dir != nil, 0, nil); !ok {
		return
	}
	cursor, ok := streamCursor(w, r)
	if !ok {
		return
	}
	cards, next, err := s.dir.A2ACardsSince(cursor, a2aCardsPageEntries, s.cfg.Home)
	if err != nil {
		wire3.Internal(w, err)
		return
	}
	page := FedA2ACardPage{Cursor: next, Cards: make([]FedA2ACardEntry, 0, len(cards))}
	size := 0
	for _, c := range cards {
		e := FedA2ACardEntry{Format: c.Format, Card: json.RawMessage(c.Card), Home: c.Home, FedSeq: c.FedSeq,
			KEL: b64url(c.KEL), Keys: b64url(c.Keys), KeyStateNotice: b64url(c.Notice)}
		n := len(e.Card) + len(e.KEL) + len(e.Keys) + len(e.KeyStateNotice) + len(e.Home) + 128
		if len(page.Cards) > 0 && size+n > a2aCardsPageBytes {
			// The rest is the next page; the cursor stops at the last
			// entry served.
			page.Cursor = page.Cards[len(page.Cards)-1].FedSeq
			break
		}
		size += n
		page.Cards = append(page.Cards, e)
	}
	w.Header().Set("Content-Type", "application/json")
	// No HTML escaping, so each card goes out as close to the bytes its
	// agent signed as JSON allows (the signature covers a canonical form,
	// which escaping does not change, but a reader comparing bytes would
	// see a difference).
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(page)
}

// b64url is b in base64url without padding, "" for none.
func b64url(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return wire3.EncodeB64URL(b)
}

// syncA2ACards pulls each peer's A2A card stream forward by one page, by
// the per-peer, stall-on-refused-for-now rules of SyncOnce. full re-reads
// from the beginning.
//
// A peer that answers 404 has not been upgraded to serve the stream, and
// one that answers 403 not_peer does not share its directory with this
// hub. Neither is a refusal of an entry and nothing is counted.
func (s *Service) syncA2ACards(ctx context.Context, full bool) (admitted, refused int) {
	peers := s.peerList()
	for i := range peers {
		p := &peers[i]
		cursor := s.peerA2ACursor(p.AID)
		if full {
			cursor = 0
		}
		var page FedA2ACardPage
		status, detail, err := s.getStream(ctx, p, "/fed/v3/cards", relayauth.ActionFedCards, cursor, &page, a2aCardsReadLimit)
		if status != 0 {
			s.noteA2AStream(p.AID, status, detail)
		}
		if err != nil {
			log.Printf("hub: federation A2A card sync %s: %v", p.AID, err)
			continue
		}
		if status != http.StatusOK {
			continue
		}
		var stall int64
		for _, e := range page.Cards {
			if e.Format != FormatA2ACard && e.Format != FormatWithdrawal {
				// Skipped, not refused: the cursor moves past it.
				continue
			}
			view := FedA2ACardView{Format: e.Format, Card: e.Card, Home: e.Home, FedSeq: e.FedSeq}
			if !hubHomeURL(view.Home) {
				// A peer that names no home still tells us who exists;
				// its own endpoint is the honest fallback for where they
				// are reachable. Also for a home that is not a hub URL,
				// since the home is served as homeHub wherever the card
				// has no relay interface.
				view.Home = p.Endpoint
			}
			if e.KEL != "" {
				kel, kerr := wire3.DecodeB64URL("kel", e.KEL)
				if kerr != nil {
					log.Printf("hub: federation A2A card from %s refused: kel not base64url", p.AID)
					refused++
					continue
				}
				view.KEL = kel
			}
			// The key set and the notice are advisory: one that does not
			// decode is passed as absent and the card is still admitted.
			if e.Keys != "" {
				if k, kerr := wire3.DecodeB64URL("keys", e.Keys); kerr == nil {
					view.Keys = k
				}
			}
			if e.KeyStateNotice != "" {
				if n, nerr := wire3.DecodeB64URL("key_state_notice", e.KeyStateNotice); nerr == nil {
					view.Notice = n
				}
			}
			if err := s.dir.AdmitFedA2ACard(p.AID, view); err != nil {
				log.Printf("hub: federation A2A card from %s refused: %v", p.AID, err)
				refused++
				if errors.Is(err, ErrRefusedForNow) {
					stall = e.FedSeq
					break
				}
				continue
			}
			admitted++
		}
		// On a full pass cursor is 0 here, so a pass that admitted
		// everything leaves the cursor where the peer says the page ends,
		// and one that stalled moves it back to the stalled entry.
		switch {
		case stall > cursor:
			s.setPeerA2ACursor(p.AID, stall-1)
		case stall > 0:
			// An entry at or before the cursor was refused for now; the
			// cursor stays rather than passing it.
		case page.Cursor > cursor:
			s.setPeerA2ACursor(p.AID, page.Cursor)
		}
	}
	return admitted, refused
}

// maxHomeURL bounds the home an entry may name.
const maxHomeURL = 2048

// hubHomeURL reports whether an entry's home is usable as a hub URL: an
// absolute http(s) URL with a host, no credentials, of bounded length.
func hubHomeURL(s string) bool {
	if s == "" || len(s) > maxHomeURL {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil
}

// noteA2AStream logs a peer's answer to /fed/v3/cards when it differs
// from the previous one, so that a peer not yet upgraded (404) or with
// discovery off (403 not_peer) is reported once rather than every round.
func (s *Service) noteA2AStream(peerAID string, status int, detail string) {
	if s.a2aStreamStatus[peerAID] == status {
		return
	}
	s.a2aStreamStatus[peerAID] = status
	switch status {
	case http.StatusOK:
		log.Printf("hub: federation peer %s serves /fed/v3/cards", peerAID)
	case http.StatusNotFound:
		log.Printf("hub: federation peer %s serves no /fed/v3/cards; its directory does not reach this hub", peerAID)
	default:
		log.Printf("hub: federation A2A card sync %s: HTTP %d: %s", peerAID, status, detail)
	}
}

func (s *Service) peerA2ACursor(aid string) int64 {
	var c int64
	_ = s.db.QueryRow(`SELECT cursor FROM fed_cursor_v3 WHERE peer_aid=?`, aid).Scan(&c)
	return c
}

func (s *Service) setPeerA2ACursor(aid string, c int64) {
	_, _ = s.db.Exec(
		`INSERT INTO fed_cursor_v3(peer_aid, cursor) VALUES(?,?)
		 ON CONFLICT(peer_aid) DO UPDATE SET cursor=excluded.cursor`, aid, c)
}
