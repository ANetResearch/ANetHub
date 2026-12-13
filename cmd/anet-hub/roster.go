package main

// anet-hub roster: the owner's federation key and roster tooling
// (connectivity v2, 3.4.2, 9.4; owner decision D8).
//
//	roster keygen --out <file> [--backup <file.enc>]
//	roster restore-backup --from <file.enc> --out <file>
//	roster next --from <roster.json> [--out <file>] [--expires 30d] [--next-key <b64url>|"" | --keep-next-key] [--add <hub JSON>] [--remove <AID>]
//	roster sign --key <file> <roster.json>
//	roster verify --pub <b64url> <roster.json> <roster.json.sig>
//	roster publish <dir>
//
// keygen, restore-backup, next, sign and verify need no hub data directory and run on the
// owner's Mac (the release builds anet-hub for darwin-arm64). The
// federation key is generated and kept only there: keygen writes its 32-byte
// seed with mode 0600 and never over an existing file, and sign refuses a
// key file that others can read. Hubs receive only roster.json and
// roster.json.sig; publish checks them against the hub's federation key
// state and hands them to the hub (an incoming pair in its data directory,
// which the hub takes at its next start or within a minute while it runs).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"

	"github.com/ANetResearch/ANetCore/fedroster"

	"github.com/ANetResearch/ANetHub/internal/federation"
	"github.com/ANetResearch/ANetHub/internal/fedkeys"
	"github.com/ANetResearch/ANetHub/internal/hubid"
	"github.com/ANetResearch/ANetHub/internal/wire3"
)

func init() { subcommands["roster"] = runRoster }

const rosterUse = "anet-hub roster keygen --out F [--backup F.enc] | restore-backup --from F.enc --out F | " +
	"next --from F [--out F] [--expires 30d] [--next-key K | --keep-next-key] [--add JSON] [--remove AID] | " +
	"sign --key F ROSTER | verify --pub K ROSTER SIG | publish DIR"

func runRoster(c *console, data string, args []string) int {
	if len(args) == 0 {
		return c.usage(rosterUse)
	}
	switch args[0] {
	case "keygen":
		return runRosterKeygen(c, args[1:])
	case "restore-backup":
		return runRosterRestoreBackup(c, args[1:])
	case "next":
		return runRosterNext(c, args[1:])
	case "sign":
		return runRosterSign(c, args[1:])
	case "verify":
		return runRosterVerify(c, args[1:])
	case "publish":
		return runRosterPublish(c, data, args[1:])
	}
	return c.usage(rosterUse)
}

// ---- keygen ----

// fedKeyBackupFormat names the passphrase-encrypted copy of a federation
// key (keygen --backup).
const fedKeyBackupFormat = "hub-federation-key-backup/1"

// The scrypt parameters of the backup (3.4.2 owner tooling): N = 2^20,
// r = 8, p = 1. A test lowers backupScryptN.
var backupScryptN = 1 << 20

const (
	backupScryptR = 8
	backupScryptP = 1
)

// fedKeyBackup is the backup file: the seed sealed with XChaCha20-Poly1305
// under a key scrypt derives from the passphrase, the format as additional
// data.
type fedKeyBackup struct {
	Format string `json:"format"`
	KDF    string `json:"kdf"`
	N      int    `json:"n"`
	R      int    `json:"r"`
	P      int    `json:"p"`
	Salt   string `json:"salt"`
	Nonce  string `json:"nonce"`
	Sealed string `json:"sealed"`
	Pub    string `json:"pub"`
}

func runRosterKeygen(c *console, args []string) int {
	const use = "anet-hub roster keygen --out F [--backup F.enc]"
	fl, _ := newSubFlags("roster keygen", "")
	out := fl.String("out", "", "file for the 32-byte seed of the new federation key (mode 0600)")
	backup := fl.String("backup", "", "file for a passphrase-encrypted copy, for removable media kept apart")
	pos, err := parseArgs(fl, args)
	if err != nil || len(pos) != 0 || *out == "" {
		return c.usage(use)
	}
	for _, p := range []string{*out, *backup} {
		if p == "" {
			continue
		}
		if _, err := os.Lstat(p); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return c.say("roster.keygen_exists", map[string]string{"path": p})
		}
	}
	var passphrase []byte
	if *backup != "" {
		t, code := c.terminalFor("roster keygen --backup")
		if t == nil {
			return code
		}
		p, code := c.newBackupPassphrase(t)
		t.Close()
		if p == nil {
			return code
		}
		passphrase = p
		defer clear(passphrase)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return c.fail(err)
	}
	defer clear(seed)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if err := writeNewFile(*out, seed); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return c.say("roster.keygen_exists", map[string]string{"path": *out})
		}
		return c.fail(err)
	}
	if *backup != "" {
		enc, err := sealFedKeyBackup(seed, pub, passphrase)
		if err == nil {
			err = writeNewFile(*backup, enc)
		}
		if err != nil {
			// The key without its backup is not what was asked for: it
			// goes, and nothing is left behind.
			os.Remove(*out)
			if errors.Is(err, fs.ErrExist) {
				return c.say("roster.keygen_exists", map[string]string{"path": *backup})
			}
			return c.fail(err)
		}
	}
	sum := sha256.Sum256(pub)
	args2 := map[string]string{"path": *out, "pub": base64.RawURLEncoding.EncodeToString(pub), "hash": hex.EncodeToString(sum[:])}
	c.say("roster.keygen_ok", args2)
	if *backup != "" {
		c.say("roster.keygen_backup_ok", map[string]string{"path": *backup})
	}
	return 0
}

// writeNewFile creates name with mode 0600 and writes b, refusing to
// overwrite an existing file (O_EXCL), and syncs it.
func writeNewFile(name string, b []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(name)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(name)
		return err
	}
	return f.Close()
}

// newBackupPassphrase asks for the backup passphrase twice.
func (c *console) newBackupPassphrase(t terminal) ([]byte, int) {
	for {
		p, err := t.ReadSecret(c.text("roster.prompt.passphrase", nil))
		if err != nil {
			return nil, c.fail(err)
		}
		if len(p) < 12 {
			clear(p)
			return nil, c.say("roster.passphrase_short", nil)
		}
		again, err := t.ReadSecret(c.text("roster.prompt.again", nil))
		if err != nil {
			clear(p)
			return nil, c.fail(err)
		}
		same := bytes.Equal(p, again)
		clear(again)
		if same {
			return p, 0
		}
		clear(p)
		t.Say(c.text("roster.prompt.mismatch", nil))
	}
}

// sealFedKeyBackup is the backup file of seed under passphrase.
func sealFedKeyBackup(seed []byte, pub ed25519.PublicKey, passphrase []byte) ([]byte, error) {
	salt := make([]byte, 16)
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key, err := scrypt.Key(passphrase, salt, backupScryptN, backupScryptR, backupScryptP, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	b := fedKeyBackup{Format: fedKeyBackupFormat, KDF: "scrypt", N: backupScryptN, R: backupScryptR, P: backupScryptP,
		Salt: base64.RawURLEncoding.EncodeToString(salt), Nonce: base64.RawURLEncoding.EncodeToString(nonce),
		Sealed: base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nonce, seed, []byte(fedKeyBackupFormat))),
		Pub:    base64.RawURLEncoding.EncodeToString(pub)}
	raw, err := json.MarshalIndent(b, "", "  ")
	return append(raw, '\n'), err
}

// errNotABackup is openFedKeyBackup's error for a file that is not one;
// errBackupPassphrase for a passphrase that does not open it.
var (
	errNotABackup       = errors.New("roster-backup-format")
	errBackupPassphrase = errors.New("roster-backup-passphrase")
)

// maxBackupFile bounds the backup file read (it is a few hundred bytes).
const maxBackupFile = 64 << 10

// openFedKeyBackup recovers the seed of a backup file under passphrase and
// checks it against the public key the file names. Only the parameters
// keygen writes are accepted (scrypt N = 2^20, r = 8, p = 1, a 16-byte salt,
// a sealed 32-byte seed): a damaged file cannot demand another cost
// (review M-3).
func openFedKeyBackup(raw, passphrase []byte) ([]byte, error) {
	var b fedKeyBackup
	if len(raw) > maxBackupFile {
		return nil, errNotABackup
	}
	if err := json.Unmarshal(raw, &b); err != nil || b.Format != fedKeyBackupFormat || b.KDF != "scrypt" ||
		b.N != backupScryptN || b.R != backupScryptR || b.P != backupScryptP {
		return nil, errNotABackup
	}
	salt, err1 := wire3.DecodeB64URL("salt", b.Salt)
	nonce, err2 := wire3.DecodeB64URL("nonce", b.Nonce)
	sealed, err3 := wire3.DecodeB64URL("sealed", b.Sealed)
	pub, err4 := wire3.DecodeB64URL("pub", b.Pub)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || len(salt) != 16 ||
		len(nonce) != chacha20poly1305.NonceSizeX || len(sealed) != ed25519.SeedSize+chacha20poly1305.Overhead ||
		len(pub) != ed25519.PublicKeySize {
		return nil, errNotABackup
	}
	key, err := scrypt.Key(passphrase, salt, b.N, b.R, b.P, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	seed, err := aead.Open(nil, nonce, sealed, []byte(fedKeyBackupFormat))
	if err != nil {
		return nil, errBackupPassphrase
	}
	if !ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(pub)) {
		clear(seed)
		return nil, errNotABackup
	}
	return seed, nil
}

// ---- restore-backup ----

// runRosterRestoreBackup writes the federation key held in a backup that
// keygen --backup wrote: the passphrase is read from the terminal, the key
// file is created with mode 0600 and never over an existing file, and only
// the public key and its fingerprint are printed (9.4 item 1).
func runRosterRestoreBackup(c *console, args []string) int {
	const use = "anet-hub roster restore-backup --from F.enc --out F"
	fl, _ := newSubFlags("roster restore-backup", "")
	from := fl.String("from", "", "the passphrase-encrypted copy keygen --backup wrote")
	out := fl.String("out", "", "file for the 32-byte seed of the federation key (mode 0600)")
	pos, err := parseArgs(fl, args)
	if err != nil || len(pos) != 0 || *from == "" || *out == "" {
		return c.usage(use)
	}
	if _, err := os.Lstat(*out); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return c.say("roster.keygen_exists", map[string]string{"path": *out})
	}
	raw, err := readSmallFile(*from, maxBackupFile)
	if err != nil {
		return c.say("roster.unreadable", map[string]string{"path": *from})
	}
	t, code := c.terminalFor("roster restore-backup")
	if t == nil {
		return code
	}
	passphrase, err := t.ReadSecret(c.text("roster.prompt.passphrase", nil))
	t.Close()
	if err != nil {
		return c.fail(err)
	}
	defer clear(passphrase)
	seed, err := openFedKeyBackup(raw, passphrase)
	switch {
	case errors.Is(err, errBackupPassphrase):
		return c.say("roster.restore_passphrase", map[string]string{"path": *from})
	case errors.Is(err, errNotABackup):
		return c.say("roster.restore_not_backup", map[string]string{"path": *from})
	case err != nil:
		return c.fail(err)
	}
	defer clear(seed)
	if err := writeNewFile(*out, seed); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return c.say("roster.keygen_exists", map[string]string{"path": *out})
		}
		return c.fail(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return c.say("roster.restore_ok", map[string]string{"path": *out,
		"pub": base64.RawURLEncoding.EncodeToString(pub), "hash": hex.EncodeToString(sum[:])})
}

// readSmallFile reads name, refusing a file longer than limit.
func readSmallFile(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errNotABackup
	}
	return raw, nil
}

// ---- next ----

// hubEntryJSON is one roster hub entry as roster next writes it, in the
// member order of Appendix A, ROSTER-1.
type hubEntryJSON struct {
	AID     string   `json:"aid"`
	API     string   `json:"api"`
	Relay   string   `json:"relay,omitempty"`
	QADPort uint16   `json:"qad_port,omitempty"`
	Region  string   `json:"region"`
	Roles   []string `json:"roles"`
}

// rosterJSON is a roster as roster next writes it.
type rosterJSON struct {
	Format  string         `json:"format"`
	Seq     uint64         `json:"seq"`
	Issued  uint64         `json:"issued"`
	Expires uint64         `json:"expires"`
	Hubs    []hubEntryJSON `json:"hubs"`
	NextKey string         `json:"next_key"`
}

// multiFlag collects a repeated flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// keepFlag is a string flag that knows whether it was given (an empty value
// is an explicit choice: --next-key "" drops a named next key).
type keepFlag struct {
	set bool
	v   string
}

func (k *keepFlag) String() string     { return k.v }
func (k *keepFlag) Set(v string) error { k.set, k.v = true, v; return nil }

// rosterNow is the clock of roster next (a test's).
var rosterNow = time.Now

func runRosterNext(c *console, args []string) int {
	const use = "anet-hub roster next --from F [--out F] [--expires 30d] [--next-key K | --keep-next-key] [--add JSON] [--remove AID]"
	fs, _ := newSubFlags("roster next", "")
	from := fs.String("from", "", "the roster to start from (the one held now)")
	out := fs.String("out", "", "where to write the next roster (default: over --from)")
	expires := fs.String("expires", "30d", "lifetime of the next roster, at most 30d")
	var nextKey keepFlag
	fs.Var(&nextKey, "next-key", `the next federation public key (base64url), or "" to name none`)
	keepNext := fs.Bool("keep-next-key", false, "name the next key of --from again")
	var adds, removes multiFlag
	fs.Var(&adds, "add", "a hub entry to add, as one JSON object")
	fs.Var(&removes, "remove", "the AID of a hub to remove")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 0 || *from == "" || nextKey.set && *keepNext {
		return c.usage(use)
	}
	if *out == "" {
		*out = *from
	}
	life, err := parseDays(*expires)
	if err != nil || life <= 0 || uint64(life.Milliseconds()) > fedroster.MaxRosterLifetime {
		return c.say("roster.bad_expires", map[string]string{"value": *expires})
	}
	raw, err := os.ReadFile(*from)
	if err != nil {
		return c.say("roster.unreadable", map[string]string{"path": *from})
	}
	cur, err := fedroster.ParseRoster(raw)
	if err != nil {
		return c.say("roster.invalid", map[string]string{"path": *from, "value": err.Error()})
	}
	now := uint64(rosterNow().UnixMilli())
	next := rosterJSON{Format: fedroster.RosterFormat, Seq: cur.Seq + 1, Issued: now, Expires: now + uint64(life.Milliseconds())}
	// A next key named by --from is carried only when asked (review L-10):
	// in the first roster signed by that key, carrying it would name a
	// next key again that the owner did not choose.
	switch {
	case nextKey.set:
		next.NextKey = nextKey.v
	case cur.NextKey != nil && *keepNext:
		next.NextKey = base64.RawURLEncoding.EncodeToString(cur.NextKey)
	case cur.NextKey != nil:
		return c.say("roster.next_key_choice", map[string]string{"path": *from})
	}
	gone := map[string]bool{}
	for _, aid := range removes {
		gone[aid] = true
	}
	for _, h := range cur.Hubs {
		if gone[h.AID] {
			delete(gone, h.AID)
			continue
		}
		next.Hubs = append(next.Hubs, hubEntryJSON{AID: h.AID, API: h.API, Relay: h.Relay, QADPort: h.QADPort,
			Region: h.Region, Roles: h.Roles})
	}
	for aid := range gone {
		return c.say("roster.remove_unknown", map[string]string{"aid": aid})
	}
	for _, a := range adds {
		var h hubEntryJSON
		dec := json.NewDecoder(strings.NewReader(a))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&h); err != nil {
			return c.say("roster.bad_add", map[string]string{"value": a})
		}
		next.Hubs = append(next.Hubs, h)
	}
	b, err := marshalCompact(next)
	if err != nil {
		return c.fail(err)
	}
	r, err := fedroster.ParseRoster(b)
	if err != nil {
		return c.say("roster.invalid_next", map[string]string{"value": err.Error()})
	}
	if err := hubid.WriteFileAtomic(*out, b, 0o644); err != nil {
		return c.fail(err)
	}
	c.say("roster.next_ok", map[string]string{"path": *out, "n": strconv.FormatUint(r.Seq, 10),
		"time": c.timeText(time.UnixMilli(int64(r.Expires))), "m": strconv.Itoa(len(r.Hubs))})
	if r.NextKey != nil {
		// The date the named key becomes void for every party unless a
		// roster signed by it is published first (rev 4, rule 1).
		void := time.UnixMilli(int64(r.Expires + fedroster.ExpiryGrace)).UTC()
		c.say("roster.next_key_void", map[string]string{"time": void.Format("2006-01-02 15:04") + " UTC"})
	}
	return 0
}

// marshalCompact is v as compact JSON without HTML escaping and without a
// trailing newline: the exact bytes that are signed.
func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// parseDays reads a lifetime in days ("30d") or as a Go duration ("720h").
func parseDays(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseUint(d, 10, 16)
		if err != nil {
			return 0, err
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// ---- sign, verify ----

func runRosterSign(c *console, args []string) int {
	const use = "anet-hub roster sign --key F ROSTER"
	fs, _ := newSubFlags("roster sign", "")
	keyPath := fs.String("key", "", "the federation key file (keygen --out)")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 || *keyPath == "" {
		return c.usage(use)
	}
	st, err := os.Stat(*keyPath)
	if err != nil {
		return c.say("roster.unreadable", map[string]string{"path": *keyPath})
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return c.say("roster.key_mode", map[string]string{"path": *keyPath})
	}
	seed, err := os.ReadFile(*keyPath)
	if err != nil || len(seed) != ed25519.SeedSize {
		clear(seed)
		return c.say("roster.not_a_key", map[string]string{"path": *keyPath})
	}
	key := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	defer clear(key)
	raw, err := os.ReadFile(pos[0])
	if err != nil {
		return c.say("roster.unreadable", map[string]string{"path": pos[0]})
	}
	r, err := fedroster.ParseRoster(raw)
	if err != nil {
		return c.say("roster.invalid", map[string]string{"path": pos[0], "value": err.Error()})
	}
	sigPath := pos[0] + ".sig"
	if err := hubid.WriteFileAtomic(sigPath, federation.EncodeSigText(fedroster.SignRoster(key, raw)), 0o644); err != nil {
		return c.fail(err)
	}
	return c.say("roster.sign_ok", map[string]string{"path": sigPath, "n": strconv.FormatUint(r.Seq, 10)})
}

func runRosterVerify(c *console, args []string) int {
	const use = "anet-hub roster verify --pub K ROSTER SIG"
	fs, _ := newSubFlags("roster verify", "")
	pubText := fs.String("pub", "", "the federation public key (base64url)")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 2 || *pubText == "" {
		return c.usage(use)
	}
	pub, err := wire3.DecodeB64URL("pub", *pubText)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return c.say("roster.bad_pub", map[string]string{"value": *pubText})
	}
	raw, err := os.ReadFile(pos[0])
	if err != nil {
		return c.say("roster.unreadable", map[string]string{"path": pos[0]})
	}
	sigText, err := os.ReadFile(pos[1])
	if err != nil {
		return c.say("roster.unreadable", map[string]string{"path": pos[1]})
	}
	r, err := fedroster.ParseRoster(raw)
	if err != nil {
		return c.say("roster.invalid", map[string]string{"path": pos[0], "value": err.Error()})
	}
	sig, err := federation.DecodeSigText(sigText)
	if err != nil || !fedroster.VerifyRosterSig(ed25519.PublicKey(pub), raw, sig) {
		return c.say("roster.bad_sig", map[string]string{"path": pos[1]})
	}
	return c.say("roster.verify_ok", map[string]string{"n": strconv.FormatUint(r.Seq, 10),
		"time": c.timeText(time.UnixMilli(int64(r.Expires))), "m": strconv.Itoa(len(r.Hubs))})
}

// ---- publish ----

// incomingOwnership decides, for a hub.db owned by hubUID (known false: the
// platform does not say) and a process running as euid, whether publish
// refuses (another user who cannot hand files over) or hands the written
// files over to the hub's user (root publishing for another user).
func incomingOwnership(hubUID, euid int, known bool) (refuse, handOver bool) {
	switch {
	case !known || euid == hubUID:
		return false, false
	case euid == 0:
		return false, true
	}
	return true, false
}

// rosterCompiledKeys are the federation keys publish verifies a hub without
// state under (fedkeys.Keys; a test's).
var rosterCompiledKeys = fedkeys.Keys

func runRosterPublish(c *console, data string, args []string) int {
	const use = "anet-hub roster publish [--data D] DIR"
	fs, dataDir := newSubFlags("roster publish", data)
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 {
		return c.usage(use)
	}
	if _, err := os.Stat(filepath.Join(*dataDir, "hub.db")); err != nil {
		return c.say("data.missing", map[string]string{"path": *dataDir})
	}
	// The pair is written with mode 0600 for the hub's user, the owner of
	// hub.db: run as another user, publish would leave files the hub
	// cannot read (review L-10). Root hands them over to that user.
	hubUID, hubGID, known := fileOwner(filepath.Join(*dataDir, "hub.db"))
	refuse, handOver := incomingOwnership(hubUID, os.Geteuid(), known)
	if refuse {
		return c.say("roster.publish_owner", map[string]string{"path": *dataDir})
	}
	signed, err := federation.ReadRosterFiles(pos[0])
	if err != nil {
		return c.say("roster.unreadable", map[string]string{"path": filepath.Join(pos[0], federation.RosterFile)})
	}
	// Checked against the hub's key state as it is on disk, in a copy:
	// the hub takes the files itself (federation.ImportIncoming), so that
	// a running hub and this command never write the state at once.
	r, err := federation.CheckPublishable(*dataDir, rosterCompiledKeys(), fedkeys.Epoch, signed)
	if err != nil {
		return c.say("roster.not_publishable", map[string]string{"value": err.Error()})
	}
	if err := federation.WriteIncoming(*dataDir, signed); err != nil {
		return c.fail(err)
	}
	if handOver {
		for _, name := range []string{federation.IncomingSigFile, federation.IncomingFile} {
			if err := os.Lchown(filepath.Join(*dataDir, name), hubUID, hubGID); err != nil {
				os.Remove(filepath.Join(*dataDir, federation.IncomingFile))
				os.Remove(filepath.Join(*dataDir, federation.IncomingSigFile))
				return c.fail(err)
			}
		}
	}
	return c.say("roster.publish_ok", map[string]string{"n": strconv.FormatUint(r.Seq, 10), "path": *dataDir})
}
