package federation

// The roster at the hub (connectivity v2, 3.4.2, 3.4.6; rev 3 N-11, rev 4
// F-1): the federation key state, the roster this hub holds and serves, and
// the rosters that introduced each key transition, which /v4/hubs?since=
// serves as its chain.
//
// What is persisted, in the hub's data directory:
//
//   - roster-state.json: the key state (current key, held seq, key epoch),
//     the held roster (exactly the bytes the owner signed) with its
//     signature, and the introducing rosters of the completed key
//     transitions, in one file written at once, so that a crash never
//     leaves a state without its roster (review L-2);
//   - roster.json and roster.json.sig: a copy of the held roster for the
//     operator, in the form anet-hub roster sign writes; the hub never
//     reads it.
//
// Every write goes to a temporary file that is renamed over the old one,
// with mode 0600. The federation private key is never here: a hub only
// verifies.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"

	"github.com/ANetResearch/ANetHub/internal/hubid"
)

// The files of the roster in the data directory.
const (
	RosterFile      = "roster.json"
	RosterSigFile   = "roster.json.sig"
	RosterStateFile = "roster-state.json"
)

// TransitionMissed is the health warning of a hub that was served a roster
// or chain it cannot follow: one signed by a void next_key, or by a key it
// does not hold (3.4.2, rev 4). The remedy is a binary of a higher key epoch.
const TransitionMissed = "roster key transition missed"

// rosterState is roster-state.json.
type rosterState struct {
	Current string `json:"current"` // base64url federation public key; "" for none
	Seq     uint64 `json:"seq"`
	Epoch   uint64 `json:"epoch"`
	// Held is the held roster with its signature; nil for none.
	Held *signedJSON `json:"held,omitempty"`
	// Chain is the introducing roster of each completed key transition,
	// oldest first: for each transition the introducing roster with the
	// highest seq this hub held (rev 4, rule 6).
	Chain []signedJSON `json:"chain"`
}

// signedJSON is a roster with its signature, both base64url, as /v4/hubs
// carries them.
type signedJSON struct {
	Roster string `json:"roster"`
	Sig    string `json:"sig"`
}

var b64 = base64.RawURLEncoding.Strict()

// RosterBook is the hub's roster state. Its methods are safe for concurrent
// use.
type RosterBook struct {
	dir      string
	compiled []ed25519.PublicKey
	now      func() time.Time

	mu    sync.RWMutex
	state fedroster.KeyState
	chain []fedroster.Signed // introducing rosters of completed transitions, by seq
	// floor is the seq the state file names: while no roster is held (one
	// that no longer verified at start), no roster of a lower seq is
	// accepted.
	floor uint64
	// missed is set when the last roster or chain refused for a key this
	// hub cannot follow came in; cleared when a roster is accepted.
	missed bool
	// listeners are told of every newly held roster.
	listeners []func(*fedroster.Roster)
}

// OpenRosterBook loads the roster state of the data directory dir.
// compiled are the federation keys of this binary (fedkeys.Keys) and epoch
// its key epoch (fedkeys.Epoch): a persisted state of a lower epoch is
// discarded together with the held roster (3.4.2, rule 7). A held roster
// that no longer verifies under the persisted state is dropped with a log
// line by the caller's next refresh; a state file that does not decode
// stops the start.
func OpenRosterBook(dir string, compiled []ed25519.PublicKey, epoch uint64, now func() time.Time) (*RosterBook, error) {
	if now == nil {
		now = time.Now
	}
	if len(compiled) > fedroster.MaxCompiledKeys {
		return nil, fmt.Errorf("federation: %d compiled federation keys, at most %d", len(compiled), fedroster.MaxCompiledKeys)
	}
	b := &RosterBook{dir: dir, compiled: compiled, now: now}
	loaded, err := loadRosterState(dir)
	if err != nil {
		return nil, err
	}
	b.state = fedroster.StartKeyState(loaded.ks, epoch)
	b.chain, b.floor = loaded.chain, loaded.seq
	if b.state.Epoch != loaded.ks.Epoch {
		// The binary's epoch is higher: the key state and the held roster
		// go, and the chain and the seq with them (rule 7).
		b.chain, b.floor = nil, 0
		if err := b.persistLocked(); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// belowFloor reports whether signed is older than the seq the state file
// names, for a key state that holds no roster: such a hub lost its roster
// (it no longer verified), not its rollback protection (review L-2).
func belowFloor(ks fedroster.KeyState, floor uint64, signed fedroster.Signed) error {
	if ks.Held != nil || floor == 0 {
		return nil
	}
	if r, err := fedroster.ParseRoster(signed.Bytes); err == nil && r.Seq < floor {
		return fmt.Errorf("%w: seq %d is below the seq %d of the key state", fedroster.ErrRosterRollback, r.Seq, floor)
	}
	return nil
}

// loadedState is what loadRosterState read.
type loadedState struct {
	ks    fedroster.KeyState
	chain []fedroster.Signed
	seq   uint64 // the held seq the file names
}

// loadRosterState reads roster-state.json. A missing state file is a hub
// without state. A held roster that does not verify under the state's key,
// or whose seq is not the state's, is not held (the state's key and seq
// stay); a state file of hub 0.4.0 before review L-2 names its roster in
// roster.json and roster.json.sig, which are read then.
func loadRosterState(dir string) (loadedState, error) {
	var out loadedState
	raw, err := os.ReadFile(filepath.Join(dir, RosterStateFile))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("federation: %s: %w", RosterStateFile, err)
	}
	var st rosterState
	if err := json.Unmarshal(raw, &st); err != nil {
		return out, fmt.Errorf("federation: %s: %w", RosterStateFile, err)
	}
	out.ks.Epoch, out.seq = st.Epoch, st.Seq
	if st.Current != "" {
		k, err := b64.DecodeString(st.Current)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return out, fmt.Errorf("federation: %s: current is not a federation public key", RosterStateFile)
		}
		out.ks.Current = ed25519.PublicKey(k)
	}
	for i, c := range st.Chain {
		d, err := decodeSigned(c)
		if err != nil {
			return out, fmt.Errorf("federation: %s: chain element %d: %w", RosterStateFile, i, err)
		}
		out.chain = append(out.chain, d)
	}
	if out.ks.Current == nil {
		return out, nil
	}
	var held fedroster.Signed
	if st.Held != nil {
		if held, err = decodeSigned(*st.Held); err != nil {
			return out, fmt.Errorf("federation: %s: held: %w", RosterStateFile, err)
		}
	} else {
		held, err = ReadRosterFiles(dir)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return out, nil
		case err != nil:
			return out, err
		}
	}
	r, err := fedroster.ParseRoster(held.Bytes)
	if err != nil || r.Seq != st.Seq || !fedroster.VerifyRosterSig(out.ks.Current, held.Bytes, held.Sig) {
		// Not the roster the state names: the state's key and seq stay,
		// the roster is fetched again.
		return out, nil
	}
	out.ks.Held, out.ks.HeldSig = r, held.Sig
	return out, nil
}

// ReadRosterFiles reads roster.json and roster.json.sig from dir: the bytes
// exactly as stored, and the signature from its base64url text.
func ReadRosterFiles(dir string) (fedroster.Signed, error) {
	return readSignedFiles(filepath.Join(dir, RosterFile), filepath.Join(dir, RosterSigFile))
}

func readSignedFiles(docPath, sigPath string) (fedroster.Signed, error) {
	doc, err := os.ReadFile(docPath)
	if err != nil {
		return fedroster.Signed{}, err
	}
	if len(doc) > fedroster.MaxRosterBytes {
		return fedroster.Signed{}, fmt.Errorf("federation: %s is larger than %d bytes", docPath, fedroster.MaxRosterBytes)
	}
	sigText, err := os.ReadFile(sigPath)
	if err != nil {
		return fedroster.Signed{}, err
	}
	sig, err := DecodeSigText(sigText)
	if err != nil {
		return fedroster.Signed{}, fmt.Errorf("federation: %s: %w", sigPath, err)
	}
	return fedroster.Signed{Bytes: doc, Sig: sig}, nil
}

// DecodeSigText decodes the text of a .sig file: one base64url Ed25519
// signature without padding, optionally followed by a newline.
func DecodeSigText(b []byte) ([]byte, error) {
	s := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	sig, err := b64.DecodeString(s)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("not one base64url Ed25519 signature")
	}
	return sig, nil
}

// EncodeSigText is the text of a .sig file for sig.
func EncodeSigText(sig []byte) []byte { return []byte(b64.EncodeToString(sig) + "\n") }

func decodeSigned(c signedJSON) (fedroster.Signed, error) {
	doc, err := b64.DecodeString(c.Roster)
	if err != nil || len(doc) > fedroster.MaxRosterBytes {
		return fedroster.Signed{}, errors.New("roster is not base64url of at most 64 KiB")
	}
	sig, err := b64.DecodeString(c.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fedroster.Signed{}, errors.New("sig is not a base64url Ed25519 signature")
	}
	return fedroster.Signed{Bytes: doc, Sig: sig}, nil
}

func encodeSigned(d fedroster.Signed) signedJSON {
	return signedJSON{Roster: b64.EncodeToString(d.Bytes), Sig: b64.EncodeToString(d.Sig)}
}

// persistLocked writes the roster files and the state. The caller holds mu
// for writing (or is the constructor).
func (b *RosterBook) persistLocked() error {
	st := rosterState{Epoch: b.state.Epoch, Seq: b.floor}
	if b.state.Current != nil {
		st.Current = b64.EncodeToString(b.state.Current)
	}
	if b.state.Held != nil {
		st.Seq = b.state.Held.Seq
		h := encodeSigned(fedroster.Signed{Bytes: b.state.Held.Raw, Sig: b.state.HeldSig})
		st.Held = &h
	}
	for _, c := range b.chain {
		st.Chain = append(st.Chain, encodeSigned(c))
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := hubid.WriteFileAtomic(filepath.Join(b.dir, RosterStateFile), append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("federation: write %s: %w", RosterStateFile, err)
	}
	if b.state.Held != nil {
		// The operator's copy; the state file above is what counts.
		err1 := hubid.WriteFileAtomic(filepath.Join(b.dir, RosterSigFile), EncodeSigText(b.state.HeldSig), 0o600)
		err2 := hubid.WriteFileAtomic(filepath.Join(b.dir, RosterFile), b.state.Held.Raw, 0o600)
		if err := errors.Join(err1, err2); err != nil {
			log.Printf("hub: federation: writing the copy of the held roster: %v", err)
		}
	}
	return nil
}

// nowMS is the book's clock in unix ms.
func (b *RosterBook) nowMS() uint64 { return uint64(b.now().UnixMilli()) }

// Accept verifies roster, after the chain of key-changing rosters (oldest
// first), against the key state (fedroster.KeyState.Accept) and, when it is
// newer than the held roster, holds it: the files and the state are
// written, the introducing rosters of the transitions it completes are
// kept for the chain, and the listeners are told. changed is false for the
// roster already held. A refusal for a void key or a key this hub does not
// hold sets the TransitionMissed warning (rev 4).
func (b *RosterBook) Accept(roster fedroster.Signed, chain []fedroster.Signed) (changed bool, err error) {
	b.mu.Lock()
	prev := b.state
	if err := belowFloor(prev, b.floor, roster); err != nil {
		b.mu.Unlock()
		return false, err
	}
	next, err := prev.Accept(roster, chain, b.compiled, b.nowMS())
	if err != nil {
		if errors.Is(err, fedroster.ErrRosterKeyVoid) || errors.Is(err, fedroster.ErrRosterSignature) && !errors.Is(err, fedroster.ErrRosterRollback) {
			// A roster this hub cannot follow under its key state. A
			// roster that is merely older (rollback) or expired says
			// nothing about the key.
			if r, perr := fedroster.ParseRoster(roster.Bytes); perr == nil && (prev.Held == nil || r.Seq > prev.Held.Seq) {
				b.missed = true
			}
		}
		b.mu.Unlock()
		return false, err
	}
	b.missed = false
	if prev.Held != nil && next.Held.Seq == prev.Held.Seq {
		b.mu.Unlock()
		return false, nil
	}
	// The transitions this acceptance completes: every chain element
	// introduced the key that signs the element after it (rule 3), and a
	// change of the current key without a chain was introduced by the
	// roster held before.
	for _, c := range chain {
		b.keepIntroducing(c)
	}
	if len(chain) == 0 && prev.Current != nil && !prev.Current.Equal(next.Current) && prev.Held != nil {
		b.keepIntroducing(fedroster.Signed{Bytes: prev.Held.Raw, Sig: prev.HeldSig})
	}
	b.state = next
	if err := b.persistLocked(); err != nil {
		b.state = prev
		b.mu.Unlock()
		return false, err
	}
	held := b.state.Held
	listeners := append([]func(*fedroster.Roster){}, b.listeners...)
	b.mu.Unlock()
	for _, f := range listeners {
		f(held)
	}
	return true, nil
}

// keepIntroducing adds the introducing roster d to the chain, replacing one
// of the same key transition (same next_key) with a lower seq. The caller
// holds mu for writing.
func (b *RosterBook) keepIntroducing(d fedroster.Signed) {
	r, err := fedroster.ParseRoster(d.Bytes)
	if err != nil || r.NextKey == nil {
		return
	}
	for i, c := range b.chain {
		cr, err := fedroster.ParseRoster(c.Bytes)
		if err != nil {
			continue
		}
		if cr.NextKey.Equal(r.NextKey) {
			if r.Seq > cr.Seq {
				b.chain[i] = d
			}
			return
		}
	}
	b.chain = append(b.chain, d)
	sort.Slice(b.chain, func(i, j int) bool { return rosterSeq(b.chain[i]) < rosterSeq(b.chain[j]) })
}

func rosterSeq(d fedroster.Signed) uint64 {
	r, err := fedroster.ParseRoster(d.Bytes)
	if err != nil {
		return 0
	}
	return r.Seq
}

// OnRoster registers f to be called with every roster this hub newly holds.
func (b *RosterBook) OnRoster(f func(*fedroster.Roster)) {
	b.mu.Lock()
	b.listeners = append(b.listeners, f)
	b.mu.Unlock()
}

// Held is the roster this hub holds and its signature; ok is false when it
// holds none.
func (b *RosterBook) Held() (r *fedroster.Roster, d fedroster.Signed, ok bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.state.Held == nil {
		return nil, fedroster.Signed{}, false
	}
	return b.state.Held, fedroster.Signed{Bytes: b.state.Held.Raw, Sig: b.state.HeldSig}, true
}

// Usable is the held roster while it is usable at now: unexpired, or within
// the 7 days of grace after its expires (3.4.2, Expiry). After the grace
// automatic federation stops: no peers, no standby registration.
func (b *RosterBook) Usable() (*fedroster.Roster, bool) {
	r, _, ok := b.Held()
	if !ok || !r.Usable(b.nowMS()) {
		return nil, false
	}
	return r, true
}

// Seq is the seq of the held roster, 0 for none (the roster_seq of a push
// hello, 3.1.4).
func (b *RosterBook) Seq() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.state.Held == nil {
		return 0
	}
	return b.state.Held.Seq
}

// KeyState is a copy of the federation key state.
func (b *RosterBook) KeyState() fedroster.KeyState {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.state
}

// Chain is what /v4/hubs?since=<since> carries as chain: the introducing
// rosters of the key transitions after the roster of seq since, at most
// fedroster.MaxChain, oldest first. A party that holds the introducing
// roster itself (seq equal to since) gets it too; verifying an identical
// roster changes nothing.
func (b *RosterBook) Chain(since uint64) []fedroster.Signed {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []fedroster.Signed
	for _, c := range b.chain {
		if rosterSeq(c) >= since {
			out = append(out, c)
		}
		if len(out) == fedroster.MaxChain {
			break
		}
	}
	return out
}

// Health is what /healthz reports of the roster (3.4.2, 9.3 item 5): the
// held roster's seq and expiry, a warning from 14 days before its expires,
// whether it is expired (and past its grace), and TransitionMissed.
type Health struct {
	Seq      uint64   `json:"seq"`
	Expires  uint64   `json:"expires,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Health reports the roster's state now.
func (b *RosterBook) Health() Health {
	b.mu.RLock()
	defer b.mu.RUnlock()
	now := b.nowMS()
	var h Health
	if r := b.state.Held; r != nil {
		h.Seq, h.Expires = r.Seq, r.Expires
		switch {
		case !r.Usable(now):
			h.Warnings = append(h.Warnings, "roster expired beyond its grace: automatic federation stopped")
		case r.Expired(now):
			h.Warnings = append(h.Warnings, "roster expired: held within its 7-day grace")
		case r.Warn(now):
			days := (r.Expires - now) / uint64(24*time.Hour/time.Millisecond)
			h.Warnings = append(h.Warnings, fmt.Sprintf("roster expires in %d days: re-sign it", days))
		}
	}
	if b.missed {
		h.Warnings = append(h.Warnings, TransitionMissed)
	}
	return h
}

// The incoming pair: a roster that anet-hub roster publish handed to the
// hub, which the hub takes (ImportIncoming) at its start and every minute
// while it runs. Only the hub process writes the roster state.
const (
	IncomingFile    = "roster-incoming.json"
	IncomingSigFile = "roster-incoming.json.sig"
)

// CheckPublishable verifies signed against the key state of the data
// directory dir as the hub would (without a chain), in memory, and returns
// the roster. Nothing is written.
func CheckPublishable(dir string, compiled []ed25519.PublicKey, epoch uint64, signed fedroster.Signed) (*fedroster.Roster, error) {
	loaded, err := loadRosterState(dir)
	if err != nil {
		return nil, err
	}
	ks := fedroster.StartKeyState(loaded.ks, epoch)
	if ks.Epoch == loaded.ks.Epoch {
		if err := belowFloor(ks, loaded.seq, signed); err != nil {
			return nil, err
		}
	}
	next, err := ks.Accept(signed, nil, compiled, uint64(time.Now().UnixMilli()))
	if err != nil {
		return nil, err
	}
	return next.Held, nil
}

// WriteIncoming puts signed into the data directory dir as the incoming
// pair, the signature first so that a hub never finds a roster without it.
func WriteIncoming(dir string, signed fedroster.Signed) error {
	if err := hubid.WriteFileAtomic(filepath.Join(dir, IncomingSigFile), EncodeSigText(signed.Sig), 0o600); err != nil {
		return err
	}
	return hubid.WriteFileAtomic(filepath.Join(dir, IncomingFile), signed.Bytes, 0o600)
}

// ImportIncoming takes the incoming pair, if there is one: it is accepted
// as a roster served by the owner (Accept) and removed whether or not it
// was accepted, since a roster refused now stays refused. It reports
// whether the held roster changed.
func (b *RosterBook) ImportIncoming() (bool, error) {
	signed, err := readSignedFiles(filepath.Join(b.dir, IncomingFile), filepath.Join(b.dir, IncomingSigFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	defer func() {
		os.Remove(filepath.Join(b.dir, IncomingFile))
		os.Remove(filepath.Join(b.dir, IncomingSigFile))
	}()
	if err != nil {
		return false, err
	}
	return b.Accept(signed, nil)
}

// RosterPeerEndpoint is the api URL the roster held in dir gives the hub
// aid, "" when there is no held roster or it does not list aid. It reads
// the files only (anet-hub clear, a separate process from the hub).
func RosterPeerEndpoint(dir, aid string) (string, error) {
	loaded, err := loadRosterState(dir)
	if err != nil || loaded.ks.Held == nil {
		return "", err
	}
	if h := loaded.ks.Held.Hub(aid); h != nil {
		return h.API, nil
	}
	return "", nil
}
