package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ANetResearch/ANetCore/fedroster"

	"github.com/ANetResearch/ANetHub/internal/aghub"
	"github.com/ANetResearch/ANetHub/internal/federation"
)

// ROSTER-1 (connectivity v2, Appendix A): the document, its signing key and
// its signature.
const (
	roster1Doc = `{"format":"anet-roster/1","seq":1,"issued":1767225600000,"expires":1769817600000,"hubs":[{"aid":"bafyreicg3paeuo2nt4n575adgnovtr2y7aizti7643fxhk6zbmiaaa7q7y","api":"https://hub.agentnetwork.org.cn","relay":"https://hub.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-east","roles":["mailbox","relay","seed"]},{"aid":"bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y","api":"https://hub2.agentnetwork.org.cn","relay":"https://hub2.agentnetwork.org.cn:8443/","qad_port":7842,"region":"cn-north","roles":["mailbox","relay","seed"]}],"next_key":""}`
	roster1Pub = "b5c0fd402014ad591befe179fed4e027b4a26539a6b2a64b21c8dc5a5dc11d57"
	roster1Sig = "8e8fa1dacbdc4e2b8f4a66a3a63e4ddc8a62dc4fb9bb76b77353185afed96422b7185b1fbf52d08f2e149e6bc3bef030d1a037a30e864cad5266e6820065270f"
)

func roster1Key() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("anet-golden/v017/ROSTER-1/federation"))
	return ed25519.NewKeyFromSeed(seed[:])
}

// rosterCLI runs anet-hub roster with args in English.
func rosterCLI(t *testing.T, term terminal, args ...string) cliResult {
	t.Helper()
	return idCLI(t, "en", term, append([]string{"roster"}, args...)...)
}

func TestRosterKeygenWritesMode0600AndRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "federation.key")
	res := rosterCLI(t, nil, "keygen", "--out", key)
	if res.code != 0 {
		t.Fatalf("keygen: %d %s", res.code, res.stderr)
	}
	st, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("the key file has mode %o, want 0600", st.Mode().Perm())
	}
	seed, _ := os.ReadFile(key)
	if len(seed) != ed25519.SeedSize {
		t.Fatalf("the key file holds %d bytes, want the 32-byte seed", len(seed))
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	if !strings.Contains(res.stdout, base64.RawURLEncoding.EncodeToString(pub)) || !strings.Contains(res.stdout, hex.EncodeToString(sum[:])) {
		t.Errorf("keygen does not print the public key and its fingerprint: %s", res.stdout)
	}
	// A second keygen to the same file is refused, and the key stays.
	res = rosterCLI(t, nil, "keygen", "--out", key)
	if res.code != 1 || !strings.Contains(res.stderr, "already exists") {
		t.Fatalf("keygen over an existing file: %d %q", res.code, res.stderr)
	}
	if again, _ := os.ReadFile(key); !bytes.Equal(again, seed) {
		t.Error("keygen changed an existing key file")
	}
}

// Review M-3: the backup written by keygen --backup is restored by
// roster restore-backup to the same key: the passphrase only from the
// terminal, the key file 0600 and never over an existing file, the seed in
// no output; a wrong passphrase, a damaged file and other scrypt
// parameters write nothing.
func TestRosterRestoreBackupRoundTrip(t *testing.T) {
	old := backupScryptN
	backupScryptN = 1 << 10 // the production cost is N = 2^20 (1 GiB)
	defer func() { backupScryptN = old }()
	dir := t.TempDir()
	key, enc := filepath.Join(dir, "federation.key"), filepath.Join(dir, "federation.key.enc")
	pass := []byte("correct horse battery")
	if res := rosterCLI(t, typing(pass, pass), "keygen", "--out", key, "--backup", enc); res.code != 0 {
		t.Fatalf("keygen --backup: %d %s", res.code, res.stderr)
	}
	seed, _ := os.ReadFile(key)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	restored := filepath.Join(dir, "restored.key")
	res := rosterCLI(t, typing(pass), "restore-backup", "--from", enc, "--out", restored)
	if res.code != 0 {
		t.Fatalf("restore-backup: %d %s", res.code, res.stderr)
	}
	got, err := os.ReadFile(restored)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("the restored key differs from the generated one: %v", err)
	}
	if st, _ := os.Stat(restored); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("the restored key has mode %o", st.Mode().Perm())
	}
	if !strings.Contains(res.stdout, base64.RawURLEncoding.EncodeToString(pub)) {
		t.Errorf("restore-backup does not print the public key: %s", res.stdout)
	}
	for _, enc := range []string{hex.EncodeToString(seed), base64.RawURLEncoding.EncodeToString(seed), base64.StdEncoding.EncodeToString(seed)} {
		if strings.Contains(res.stdout+res.stderr, enc) {
			t.Fatal("restore-backup printed the seed")
		}
	}
	// The restored key signs as the generated one: sign and verify a roster.
	rosterFile := filepath.Join(dir, "roster.json")
	os.WriteFile(rosterFile, []byte(roster1Doc), 0o644)
	if res := rosterCLI(t, nil, "sign", "--key", restored, rosterFile); res.code != 0 {
		t.Fatalf("sign with the restored key: %d %s", res.code, res.stderr)
	}
	if res := rosterCLI(t, nil, "verify", "--pub", base64.RawURLEncoding.EncodeToString(pub), rosterFile, rosterFile+".sig"); res.code != 0 {
		t.Fatalf("verify under the generated key: %d %s", res.code, res.stderr)
	}
	// Never over an existing file; a wrong passphrase writes nothing.
	if res := rosterCLI(t, typing(pass), "restore-backup", "--from", enc, "--out", restored); res.code != 1 || !strings.Contains(res.stderr, "already exists") {
		t.Fatalf("restore-backup over an existing file: %d %s", res.code, res.stderr)
	}
	wrong := filepath.Join(dir, "wrong.key")
	if res := rosterCLI(t, typing([]byte("not the passphrase")), "restore-backup", "--from", enc, "--out", wrong); res.code != 1 || !strings.Contains(res.stderr, "passphrase") {
		t.Fatalf("restore-backup with a wrong passphrase: %d %s", res.code, res.stderr)
	}
	if _, err := os.Stat(wrong); err == nil {
		t.Fatal("a wrong passphrase wrote a key file")
	}
	// Without a terminal nothing is read or written.
	if res := rosterCLI(t, nil, "restore-backup", "--from", enc, "--out", wrong); res.code == 0 {
		t.Fatal("restore-backup without a terminal succeeded")
	}
	// A file asking for other scrypt parameters, or naming another public
	// key, is refused before any derivation under them.
	raw, _ := os.ReadFile(enc)
	for name, edit := range map[string]func(map[string]any){
		"n":   func(m map[string]any) { m["n"] = float64(1 << 30) },
		"r":   func(m map[string]any) { m["r"] = float64(1 << 20) },
		"pub": func(m map[string]any) { m["pub"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) },
	} {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		edit(m)
		bad, _ := json.Marshal(m)
		badFile := filepath.Join(dir, "bad-"+name+".enc")
		os.WriteFile(badFile, bad, 0o600)
		out := filepath.Join(dir, "bad-"+name+".key")
		if res := rosterCLI(t, typing(pass), "restore-backup", "--from", badFile, "--out", out); res.code != 1 || !strings.Contains(res.stderr, "not an intact backup") {
			t.Fatalf("restore-backup of a file with %s changed: %d %s", name, res.code, res.stderr)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("a damaged backup (%s) wrote a key file", name)
		}
	}
}

func TestRosterKeygenBackupOpensWithThePassphrase(t *testing.T) {
	old := backupScryptN
	backupScryptN = 1 << 10 // the production cost is N = 2^20 (1 GiB)
	defer func() { backupScryptN = old }()
	dir := t.TempDir()
	key, enc := filepath.Join(dir, "federation.key"), filepath.Join(dir, "federation.key.enc")
	pass := []byte("correct horse battery")
	res := rosterCLI(t, typing(pass, pass), "keygen", "--out", key, "--backup", enc)
	if res.code != 0 {
		t.Fatalf("keygen --backup: %d %s", res.code, res.stderr)
	}
	raw, err := os.ReadFile(enc)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(enc); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("the backup has mode %o", st.Mode().Perm())
	}
	seed, _ := os.ReadFile(key)
	got, err := openFedKeyBackup(raw, pass)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("the backup does not open to the key: %v", err)
	}
	if _, err := openFedKeyBackup(raw, []byte("wrong passphrase!")); err == nil {
		t.Error("the backup opens under another passphrase")
	}
	if bytes.Contains(raw, seed) {
		t.Error("the backup holds the seed in clear")
	}
	// Without a terminal nothing is written.
	key2 := filepath.Join(dir, "k2")
	if res := rosterCLI(t, nil, "keygen", "--out", key2, "--backup", filepath.Join(dir, "k2.enc")); res.code == 0 {
		t.Fatal("keygen --backup without a terminal succeeded")
	}
	if _, err := os.Stat(key2); err == nil {
		t.Error("a key was written although its backup was not")
	}
}

// ROSTER-1 verified: sign writes the vector's signature, verify accepts it,
// and the hub's key state accepts the pair.
func TestRosterSignAndVerifyROSTER1(t *testing.T) {
	key := roster1Key()
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != roster1Pub {
		t.Fatal("the ROSTER-1 key does not derive from its label")
	}
	if h := sha256.Sum256([]byte(roster1Doc)); hex.EncodeToString(h[:]) != "39b18d7e3fc04e155c1be609ec6fe72ab911ee4824193d23a27b95f98d04b64e" {
		t.Fatalf("ROSTER-1 hash %x", h)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "federation.key")
	if err := os.WriteFile(keyPath, key.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := filepath.Join(dir, "roster.json")
	if err := os.WriteFile(doc, []byte(roster1Doc), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := rosterCLI(t, nil, "sign", "--key", keyPath, doc); res.code != 0 {
		t.Fatalf("sign: %d %s", res.code, res.stderr)
	}
	sigText, _ := os.ReadFile(doc + ".sig")
	sig, err := federation.DecodeSigText(sigText)
	if err != nil || hex.EncodeToString(sig) != roster1Sig {
		t.Fatalf("sign wrote %x (%v), ROSTER-1 is %s", sig, err, roster1Sig)
	}
	pub := base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if res := rosterCLI(t, nil, "verify", "--pub", pub, doc, doc+".sig"); res.code != 0 || !strings.Contains(res.stdout, "roster 1") {
		t.Fatalf("verify: %d %s %s", res.code, res.stdout, res.stderr)
	}
	// Another key does not verify it.
	other := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if res := rosterCLI(t, nil, "verify", "--pub", other, doc, doc+".sig"); res.code != 1 {
		t.Fatalf("verify under another key: %d", res.code)
	}
	// A key file others can read is refused.
	if runtime.GOOS != "windows" {
		os.Chmod(keyPath, 0o644)
		if res := rosterCLI(t, nil, "sign", "--key", keyPath, doc); res.code != 1 || !strings.Contains(res.stderr, "0600") {
			t.Fatalf("sign with a readable key: %d %s", res.code, res.stderr)
		}
	}
	// The hub's key state takes the pair at the vector's time.
	ks := fedroster.KeyState{}
	if _, err := ks.Accept(fedroster.Signed{Bytes: []byte(roster1Doc), Sig: sig},
		nil, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, 1767225600000); err != nil {
		t.Fatalf("ROSTER-1 refused by the key state: %v", err)
	}
}

// roster next: seq + 1, new issued and expires, edits as given, and with
// --next-key the void date (rev 4).
func TestRosterNext(t *testing.T) {
	old := rosterNow
	rosterNow = func() time.Time { return time.UnixMilli(1767225600000 + 86_400_000) }
	defer func() { rosterNow = old }()
	dir := t.TempDir()
	from := filepath.Join(dir, "roster.json")
	os.WriteFile(from, []byte(roster1Doc), 0o644)
	out := filepath.Join(dir, "next.json")
	nk := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	next := base64.RawURLEncoding.EncodeToString(nk)
	add := `{"aid":"bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay","api":"https://hub3.example.org","region":"cn-south","roles":["mailbox"]}`
	res := rosterCLI(t, nil, "next", "--from", from, "--out", out, "--expires", "30d", "--next-key", next,
		"--remove", "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y", "--add", add)
	if res.code != 0 {
		t.Fatalf("next: %d %s", res.code, res.stderr)
	}
	raw, _ := os.ReadFile(out)
	r, err := fedroster.ParseRoster(raw)
	if err != nil {
		t.Fatal(err)
	}
	issued := uint64(1767225600000 + 86_400_000)
	if r.Seq != 2 || r.Issued != issued || r.Expires != issued+30*86_400_000 || len(r.Hubs) != 2 ||
		r.Hub("bafyreihnnooeomsi5widaw5oc2xiisivmuipzalyxxb7mybqwu4uj7ipay") == nil || !r.NextKey.Equal(nk) {
		t.Fatalf("next roster: %s", raw)
	}
	void := time.UnixMilli(int64(r.Expires + fedroster.ExpiryGrace)).UTC().Format("2006-01-02 15:04")
	if !strings.Contains(res.stdout, void) {
		t.Errorf("next --next-key does not print the void date %s: %s", void, res.stdout)
	}
	// A named next key is carried only on request (review L-10): without
	// a choice nothing is written; --keep-next-key keeps it, and "" drops
	// it.
	res = rosterCLI(t, nil, "next", "--from", out, "--out", out)
	if raw2, _ := os.ReadFile(out); res.code != 1 || !bytes.Equal(raw2, raw) || !strings.Contains(res.stderr, "--keep-next-key") {
		t.Fatalf("next without a choice about the next key: %d %s", res.code, res.stderr)
	}
	if res := rosterCLI(t, nil, "next", "--from", out, "--keep-next-key", "--next-key", ""); res.code == 0 {
		t.Fatal("next with --keep-next-key and --next-key was taken")
	}
	res = rosterCLI(t, nil, "next", "--from", out, "--out", out, "--keep-next-key")
	raw, _ = os.ReadFile(out)
	if r, _ := fedroster.ParseRoster(raw); res.code != 0 || r.Seq != 3 || !r.NextKey.Equal(nk) {
		t.Fatalf("next --keep-next-key: %d %s", res.code, raw)
	}
	res = rosterCLI(t, nil, "next", "--from", out, "--out", out, "--next-key", "")
	raw, _ = os.ReadFile(out)
	if r, _ := fedroster.ParseRoster(raw); res.code != 0 || r.NextKey != nil || strings.Contains(res.stdout, "void") {
		t.Fatalf("next --next-key \"\": %d %s %s", res.code, raw, res.stdout)
	}
	// More than 30 days, and an unknown hub to remove, are refused.
	if res := rosterCLI(t, nil, "next", "--from", out, "--expires", "31d"); res.code != 1 {
		t.Errorf("next --expires 31d: %d", res.code)
	}
	if res := rosterCLI(t, nil, "next", "--from", out, "--remove", "bafyreid2jrb5uddzp3kn4drg3xhthqrfuy3wirbvjlhnpdj5rq4jzm4x7y"); res.code != 1 {
		t.Errorf("next --remove of a hub not listed: %d", res.code)
	}
}

// roster publish checks the pair against the hub's key state and hands it
// to the hub; a roster the hub would refuse changes nothing.
func TestRosterPublish(t *testing.T) {
	fed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	old := rosterCompiledKeys
	rosterCompiledKeys = func() []ed25519.PublicKey { return []ed25519.PublicKey{fed.Public().(ed25519.PublicKey)} }
	defer func() { rosterCompiledKeys = old }()
	data := t.TempDir()
	s, err := aghub.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	now := uint64(time.Now().UnixMilli())
	doc := strings.Replace(strings.Replace(roster1Doc, `"issued":1767225600000`, `"issued":`+itoa(now), 1),
		`"expires":1769817600000`, `"expires":`+itoa(now+20*86_400_000), 1)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "roster.json"), []byte(doc), 0o644)
	os.WriteFile(filepath.Join(src, "roster.json.sig"), federation.EncodeSigText(fedroster.SignRoster(roster1Key(), []byte(doc))), 0o644)
	if res := rosterCLI(t, nil, "publish", "--data", data, src); res.code != 1 {
		t.Fatalf("publish of a roster signed by another key: %d %s", res.code, res.stdout)
	}
	if _, err := os.Stat(filepath.Join(data, federation.IncomingFile)); err == nil {
		t.Fatal("a refused roster was handed to the hub")
	}
	os.WriteFile(filepath.Join(src, "roster.json.sig"), federation.EncodeSigText(fedroster.SignRoster(fed, []byte(doc))), 0o644)
	if res := rosterCLI(t, nil, "publish", "--data", data, src); res.code != 0 {
		t.Fatalf("publish: %d %s", res.code, res.stderr)
	}
	book, err := federation.OpenRosterBook(data, rosterCompiledKeys(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := book.ImportIncoming(); err != nil || !changed || book.Seq() != 1 {
		t.Fatalf("the hub did not take the published roster: %v %v %d", changed, err, book.Seq())
	}
	if _, err := os.Stat(filepath.Join(data, federation.IncomingFile)); err == nil {
		t.Error("the incoming pair is still there after the hub took it")
	}
	held, _ := os.ReadFile(filepath.Join(data, federation.RosterFile))
	if string(held) != doc {
		t.Error("the hub does not hold the exact bytes that were signed")
	}
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }

// The owner tooling runs on the owner's Mac (D8): anet-hub builds for
// darwin-arm64 without cgo.
func TestOwnerToolingBuildsForDarwinArm64(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-build skipped in -short")
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(t.TempDir(), "anet-hub"), ".")
	cmd.Env = append(os.Environ(), "GOOS=darwin", "GOARCH=arm64", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("GOOS=darwin GOARCH=arm64 go build: %v\n%s", err, out)
	}
}

// Review L-10: publish writes the incoming pair for the hub's user. Run as
// that user it writes; as root for another user it hands the files over;
// as any other user it refuses, since the hub could not read them.
func TestRosterPublishOwnership(t *testing.T) {
	for _, c := range []struct {
		hub, euid      int
		known          bool
		refuse, handTo bool
	}{
		{hub: 501, euid: 501, known: true},
		{hub: 501, euid: 0, known: true, handTo: true},
		{hub: 501, euid: 502, known: true, refuse: true},
		{hub: 0, euid: 0, known: true},
		{hub: 501, euid: 502, known: false},
	} {
		refuse, handTo := incomingOwnership(c.hub, c.euid, c.known)
		if refuse != c.refuse || handTo != c.handTo {
			t.Errorf("hub.db of %d, run as %d (known %v): refuse %v, hand over %v", c.hub, c.euid, c.known, refuse, handTo)
		}
	}
}
