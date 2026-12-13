package federation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"
)

// Unit tests of RosterBook (review L-8): rollback, promotion of a next key,
// a void next key, the single state file across a restart and a crash, and
// the key epoch reset.

const bookHubAID = "bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y"

func bookKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("anet-hub-test/rosterbook/" + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// bookRoster is a roster of seq issued at issued (unix ms) for 20 days,
// naming next as its next_key, signed by key.
func bookRoster(t *testing.T, seq, issued uint64, key ed25519.PrivateKey, next ed25519.PublicKey) fedroster.Signed {
	t.Helper()
	doc := map[string]any{"format": fedroster.RosterFormat, "seq": seq, "issued": issued,
		"expires": issued + 20*24*3600*1000, "next_key": "",
		"hubs": []map[string]any{{"aid": bookHubAID, "api": "https://hub.example.org", "region": "cn-east",
			"roles": []string{fedroster.RoleMailbox}}}}
	if next != nil {
		doc["next_key"] = base64.RawURLEncoding.EncodeToString(next)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fedroster.ParseRoster(raw); err != nil {
		t.Fatalf("test roster: %v", err)
	}
	return fedroster.Signed{Bytes: raw, Sig: fedroster.SignRoster(key, raw)}
}

// bookClock is a settable clock.
type bookClock struct{ t time.Time }

func (c *bookClock) now() time.Time { return c.t }

func openBook(t *testing.T, dir string, compiled []ed25519.PublicKey, epoch uint64, c *bookClock) *RosterBook {
	t.Helper()
	b, err := OpenRosterBook(dir, compiled, epoch, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRosterBookRollbackAndRestart(t *testing.T) {
	dir := t.TempDir()
	k1 := bookKey("one")
	c := &bookClock{t: time.Now()}
	ms := uint64(c.t.UnixMilli())
	b := openBook(t, dir, []ed25519.PublicKey{pubOf(k1)}, 0, c)
	for _, seq := range []uint64{1, 3} {
		if changed, err := b.Accept(bookRoster(t, seq, ms, k1, nil), nil); err != nil || !changed {
			t.Fatalf("roster %d: %v %v", seq, changed, err)
		}
	}
	if _, err := b.Accept(bookRoster(t, 2, ms, k1, nil), nil); !errors.Is(err, fedroster.ErrRosterRollback) {
		t.Fatalf("an older roster: %v", err)
	}
	// The state file alone carries the held roster: the operator's copy
	// may be missing.
	os.Remove(filepath.Join(dir, RosterFile))
	os.Remove(filepath.Join(dir, RosterSigFile))
	b = openBook(t, dir, []ed25519.PublicKey{pubOf(k1)}, 0, c)
	if b.Seq() != 3 {
		t.Fatalf("held seq after a restart: %d", b.Seq())
	}
	// A held roster that no longer verifies is dropped at start, but its
	// seq still bounds what is accepted.
	raw, _ := os.ReadFile(filepath.Join(dir, RosterStateFile))
	var st rosterState
	if err := json.Unmarshal(raw, &st); err != nil || st.Held == nil {
		t.Fatalf("the state file holds no roster: %v", err)
	}
	st.Held.Sig = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	raw, _ = json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, RosterStateFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	b = openBook(t, dir, []ed25519.PublicKey{pubOf(k1)}, 0, c)
	if _, _, ok := b.Held(); ok {
		t.Fatal("a held roster with a bad signature was loaded")
	}
	if _, err := b.Accept(bookRoster(t, 2, ms, k1, nil), nil); !errors.Is(err, fedroster.ErrRosterRollback) {
		t.Fatalf("a roster below the state's seq, with no roster held: %v", err)
	}
	if changed, err := b.Accept(bookRoster(t, 4, ms, k1, nil), nil); err != nil || !changed || b.Seq() != 4 {
		t.Fatalf("a newer roster after the loss: %v %v %d", changed, err, b.Seq())
	}
}

func TestRosterBookNextKey(t *testing.T) {
	dir := t.TempDir()
	k1, k2, k3 := bookKey("one"), bookKey("two"), bookKey("three")
	c := &bookClock{t: time.Now()}
	ms := uint64(c.t.UnixMilli())
	b := openBook(t, dir, []ed25519.PublicKey{pubOf(k1)}, 0, c)
	if _, err := b.Accept(bookRoster(t, 1, ms, k1, pubOf(k2)), nil); err != nil {
		t.Fatal(err)
	}
	// k2 is pending: a roster signed by it promotes it, and k1 is never
	// accepted again; the introducing roster is kept for the chain.
	if changed, err := b.Accept(bookRoster(t, 2, ms, k2, nil), nil); err != nil || !changed {
		t.Fatalf("promotion: %v %v", changed, err)
	}
	if !b.KeyState().Current.Equal(pubOf(k2)) || len(b.Chain(0)) != 1 {
		t.Fatalf("after promotion: current %x, chain %d", b.KeyState().Current, len(b.Chain(0)))
	}
	if _, err := b.Accept(bookRoster(t, 3, ms, k1, nil), nil); err == nil {
		t.Fatal("a roster signed by the retired key was accepted")
	}
	// k3 named and left to go void: 20 days of expiry plus 7 of grace.
	if _, err := b.Accept(bookRoster(t, 4, ms, k2, pubOf(k3)), nil); err != nil {
		t.Fatal(err)
	}
	c.t = c.t.Add(28 * 24 * time.Hour)
	if _, err := b.Accept(bookRoster(t, 5, uint64(c.t.UnixMilli()), k3, nil), nil); !errors.Is(err, fedroster.ErrRosterKeyVoid) {
		t.Fatalf("a roster signed by a void next key: %v", err)
	}
	if !slices.Contains(b.Health().Warnings, TransitionMissed) {
		t.Fatalf("no %q warning: %v", TransitionMissed, b.Health().Warnings)
	}
	// The state survives a restart with the promoted key and the chain.
	b = openBook(t, dir, []ed25519.PublicKey{pubOf(k1)}, 0, c)
	if !b.KeyState().Current.Equal(pubOf(k2)) || b.Seq() != 4 || len(b.Chain(0)) != 1 {
		t.Fatalf("after a restart: seq %d, chain %d", b.Seq(), len(b.Chain(0)))
	}
}

func TestRosterBookEpochReset(t *testing.T) {
	dir := t.TempDir()
	k1, k2 := bookKey("one"), bookKey("two")
	c := &bookClock{t: time.Now()}
	ms := uint64(c.t.UnixMilli())
	b := openBook(t, dir, []ed25519.PublicKey{pubOf(k1)}, 0, c)
	if _, err := b.Accept(bookRoster(t, 7, ms, k1, nil), nil); err != nil {
		t.Fatal(err)
	}
	// A binary of a higher epoch compiles k2: the state, the held roster
	// and its seq go, and a roster of any seq under k2 is taken.
	b = openBook(t, dir, []ed25519.PublicKey{pubOf(k2)}, 1, c)
	if _, _, ok := b.Held(); ok || b.KeyState().Epoch != 1 {
		t.Fatalf("after the epoch reset: held %v, epoch %d", ok, b.KeyState().Epoch)
	}
	if changed, err := b.Accept(bookRoster(t, 1, ms, k2, nil), nil); err != nil || !changed {
		t.Fatalf("a roster under the new compiled key: %v %v", changed, err)
	}
	// The same binary epoch again keeps the state.
	b = openBook(t, dir, []ed25519.PublicKey{pubOf(k2)}, 1, c)
	if b.Seq() != 1 {
		t.Fatalf("held seq after a restart at the same epoch: %d", b.Seq())
	}
}
