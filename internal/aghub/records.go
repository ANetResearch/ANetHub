package aghub

// The hub record (connectivity v2, 3.4.3, 3.4.4): this hub's own record,
// signed with its current KEL key, and the anonymous routes GET /v4/hubs and
// GET /v4/hub/record. The roster, the chain and the peers' records come from
// the federation module through the HubDirectory seam (K207: the kernel
// does not import the module).
//
// A record states what the roster does not fix: the wire versions, the push
// URLs (within the roster's hosts, SR-1), the relay state, whether the hub
// takes registrations and standby mailboxes, and the token keys of the
// current and the next week (4.3.2; the relay admission package installs
// them, SetRecordTokens). It is re-signed every hour, and at once when what
// it states changes; seq rises with every signing and is kept in hub_meta,
// so it never goes back after a restart.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
	"github.com/ANetResearch/ANetCore/identity"

	"github.com/ANetResearch/ANetHub/internal/wire3"
)

// HubDirectory is the federation module's roster as the kernel asks it.
type HubDirectory interface {
	// HubsAnswer is the body of GET /v4/hubs (since nil: no chain); ok is
	// false when the hub holds no roster.
	HubsAnswer(since *uint64) ([]byte, bool)
	// UsableRoster is the held roster while it is usable (unexpired or
	// within its 7 days of grace, 3.4.2); ok is false otherwise.
	UsableRoster() (*fedroster.Roster, bool)
	// RosterSeq is the seq of the held roster, 0 for none (push hello).
	RosterSeq() uint64
	// RosterAuthorities are this hub's authorities by the roster (3.1.3).
	RosterAuthorities() []string
	// RosterWarnings are the roster's warnings for /healthz: expiry, and
	// "roster key transition missed" (3.4.2).
	RosterWarnings() []string
}

// RecordEvery is how often the record is signed again.
const RecordEvery = time.Hour

// recordSeqKey is the hub_meta key of the last record seq.
const recordSeqKey = "hub_record_seq"

// recordState is this hub's record as last signed.
type recordState struct {
	tokens     func(now time.Time) []fedroster.TokenKey
	relayState func() string

	mu     sync.Mutex
	body   []byte // what the record states, without seq, ts and exp
	signed fedroster.Signed
	at     time.Time
}

// recordJSON is the record in the member order of Appendix A, HUBREC-1.
type recordJSON struct {
	Format  string               `json:"format"`
	AID     string               `json:"aid"`
	Seq     uint64               `json:"seq"`
	TS      uint64               `json:"ts"`
	Exp     uint64               `json:"exp"`
	Wire    []uint64             `json:"wire"`
	API     string               `json:"api"`
	Push    []string             `json:"push"`
	Relay   *recordRelayJSON     `json:"relay,omitempty"`
	Mailbox recordMailboxJSON    `json:"mailbox"`
	Tokens  []recordTokenKeyJSON `json:"tokens"`
}

type recordRelayJSON struct {
	URL     string `json:"url"`
	QADPort uint16 `json:"qad_port,omitempty"`
	State   string `json:"state"`
}

type recordMailboxJSON struct {
	Register string `json:"register"`
	Standby  string `json:"standby"`
}

type recordTokenKeyJSON struct {
	KID uint64 `json:"kid"`
	Pub string `json:"pub"`
}

// RecordPushURLs are the push URLs of a roster entry, in preference order
// (3.1.2): the relay listener's authority first, then the API host through
// nginx; each wss:// with /v4/push, within the roster's hosts (SR-1).
func RecordPushURLs(h *fedroster.Hub) []string {
	var out []string
	if h.Relay != "" {
		if a := urlAuthority(h.Relay); a != "" {
			out = append(out, "wss://"+a+PushPath)
		}
	}
	if a := urlAuthority(h.API); a != "" && !slices.Contains(out, "wss://"+a+PushPath) {
		out = append(out, "wss://"+a+PushPath)
	}
	return out
}

// urlAuthority is the lowercase host of an https URL, with ":port" unless
// the port is 443.
func urlAuthority(raw string) string {
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok {
		return ""
	}
	host, _, _ := strings.Cut(rest, "/")
	return strings.TrimSuffix(strings.ToLower(host), ":443")
}

// recordContent is what this hub's record states now, without seq, ts and
// exp, or false when it can state none: no roster that lists it, no hub
// key, or no token key.
func (s *Server) recordContent(now time.Time) (recordJSON, bool) {
	if s.h2.hubDir == nil || s.store.hubKey == nil || s.h2.records.tokens == nil {
		return recordJSON{}, false
	}
	r, ok := s.h2.hubDir.UsableRoster()
	if !ok {
		return recordJSON{}, false
	}
	h := r.Hub(s.hubAID)
	if h == nil {
		return recordJSON{}, false
	}
	keys := s.h2.records.tokens(now)
	if len(keys) == 0 || len(keys) > fedroster.MaxTokenKeys {
		return recordJSON{}, false
	}
	rec := recordJSON{Format: fedroster.RecordFormat, AID: s.hubAID, Wire: []uint64{WireVersion, WireVersion4},
		API: h.API, Push: RecordPushURLs(h),
		Mailbox: recordMailboxJSON{Register: fedroster.MailboxShut, Standby: fedroster.MailboxShut}}
	if h.Has(fedroster.RoleMailbox) {
		rec.Mailbox = recordMailboxJSON{Register: fedroster.MailboxOpen, Standby: fedroster.MailboxOpen}
	}
	if h.Relay != "" {
		state := fedroster.StateDown
		if s.h2.records.relayState != nil && s.h2.records.relayState() == fedroster.StateUp {
			state = fedroster.StateUp
		}
		rec.Relay = &recordRelayJSON{URL: h.Relay, QADPort: h.QADPort, State: state}
	}
	if n, err := s.store.StandbyCount(); err != nil || n >= MaxStandbyRows {
		rec.Mailbox.Standby = fedroster.MailboxShut
	}
	for _, k := range keys {
		rec.Tokens = append(rec.Tokens, recordTokenKeyJSON{KID: k.KID, Pub: wire3.EncodeB64URL(k.Pub)})
	}
	return rec, true
}

// HubRecord is this hub's record, its signature and its KEL, signed again
// when the last one is an hour old or what it states changed. ok is false
// when the hub can state no record (recordContent).
func (s *Server) HubRecord() (record, sig, kel []byte, ok bool) {
	now := s.store.now()
	content, ok := s.recordContent(now)
	if !ok {
		return nil, nil, nil, false
	}
	body, err := json.Marshal(content)
	if err != nil {
		return nil, nil, nil, false
	}
	s.h2.records.mu.Lock()
	defer s.h2.records.mu.Unlock()
	if s.h2.records.signed.Bytes == nil || !bytes.Equal(body, s.h2.records.body) || now.Sub(s.h2.records.at) >= RecordEvery {
		signed, err := s.signRecord(content, now)
		if err != nil {
			log.Printf("hub: signing the hub record: %v", err)
			if s.h2.records.signed.Bytes == nil {
				return nil, nil, nil, false
			}
		} else {
			s.h2.records.body, s.h2.records.signed, s.h2.records.at = body, signed, now
		}
	}
	kelBlob, err := identity.MarshalKEL(s.store.hubKey.KEL())
	if err != nil {
		return nil, nil, nil, false
	}
	return s.h2.records.signed.Bytes, s.h2.records.signed.Sig, kelBlob, true
}

// signRecord gives content the next seq, ts = now and exp = ts + 6 h, and
// signs it. The caller holds records.mu.
func (s *Server) signRecord(content recordJSON, now time.Time) (fedroster.Signed, error) {
	seq := uint64(0)
	if v, ok, err := s.store.Meta(recordSeqKey); err != nil {
		return fedroster.Signed{}, err
	} else if ok {
		if seq, err = strconv.ParseUint(v, 10, 64); err != nil {
			return fedroster.Signed{}, fmt.Errorf("hub_meta %s: %w", recordSeqKey, err)
		}
	}
	seq++
	if err := s.store.SetMeta(recordSeqKey, strconv.FormatUint(seq, 10)); err != nil {
		return fedroster.Signed{}, err
	}
	content.Seq = seq
	content.TS = uint64(now.UnixMilli())
	content.Exp = content.TS + fedroster.MaxRecordLifetime
	raw, err := marshalRecord(content)
	if err != nil {
		return fedroster.Signed{}, err
	}
	if _, err := fedroster.ParseRecord(raw); err != nil {
		return fedroster.Signed{}, err
	}
	return fedroster.Signed{Bytes: raw, Sig: fedroster.SignRecord(s.store.hubKey, raw)}, nil
}

// marshalRecord is the record's exact bytes: compact JSON, no HTML escaping.
func marshalRecord(r recordJSON) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// hHubRecord serves GET /v4/hub/record: {record, sig, kel} of this hub.
func (s *Server) hHubRecord(w http.ResponseWriter, _ *http.Request) {
	rec, sig, kel, ok := s.HubRecord()
	if !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonNotFound,
			Error: "This hub publishes no hub record: it is not in a roster it holds, or it has no token key yet."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"record": wire3.EncodeB64URL(rec), "sig": wire3.EncodeB64URL(sig),
		"kel": wire3.EncodeB64URL(kel)})
}

// hHubs serves GET /v4/hubs[?since=<seq>] (anonymous side, every roster
// hub; 3.4.4), with Cache-Control: max-age=300.
func (s *Server) hHubs(w http.ResponseWriter, r *http.Request) {
	since, ok := parseSinceQuery(r)
	if !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonBadRequest,
			Error: "The query member \"since\" is the seq of the roster you hold, a non-negative integer; send it once, or not at all."})
		return
	}
	if s.h2.hubDir == nil {
		wire3.Refuse(w, wire3.ReasonNotFound)
		return
	}
	raw, ok := s.h2.hubDir.HubsAnswer(since)
	if !ok {
		wire3.Write(w, wire3.Refusal{Reason: wire3.ReasonNotFound, Error: "This hub holds no federation roster."})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// parseSinceQuery reads since: absent is nil, else a uint in canonical
// decimal given once.
func parseSinceQuery(r *http.Request) (*uint64, bool) {
	vs, present := r.URL.Query()["since"]
	if !present {
		return nil, true
	}
	if len(vs) != 1 {
		return nil, false
	}
	n, err := strconv.ParseUint(vs[0], 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != vs[0] {
		return nil, false
	}
	return &n, true
}
