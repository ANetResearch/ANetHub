//go:build linux

// Package deploy_test runs the operator scripts in this directory against
// fixture data directories.
//
// cleanup-content-v0.2.sh deletes production data once, irreversibly, and
// hub-db-roll.sh decides what the weekly backup keeps. Neither had ever run
// anywhere before these tests (05-hub H6): no host of the authors had the
// sqlite3 CLI, and nothing in CI ran them. Both scripts need it, so these
// tests are skipped where it is missing — unless ANET_HUB_SCRIPT_TESTS is
// "require", which CI sets after installing it, so that a skip there is a
// failure rather than a silent pass.
//
// The scripts are bash with GNU coreutils (stat -c, date -d, sed -i), as on
// the hub hosts; hence linux only.
package deploy_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

func needSQLite3(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("sqlite3"); err != nil {
		if os.Getenv("ANET_HUB_SCRIPT_TESTS") == "require" {
			t.Fatal("the sqlite3 CLI is not installed and ANET_HUB_SCRIPT_TESTS=require")
		}
		t.Skip("the sqlite3 CLI is not installed; the deploy scripts need it " +
			"(run these tests on a host that has it; CI installs it)")
	}
}

// runScript runs a script in this directory with extra environment. It has
// no controlling terminal (setsid), so a confirmation prompt fails instead
// of waiting for a person.
func runScript(t *testing.T, env []string, script string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	// systemctl is stubbed: the scripts ask whether the hub services run, and a test must not depend
	// on the answer on the machine it happens to run on. FAKE_SERVICES_ACTIVE=1 makes every unit active.
	stub := t.TempDir()
	if err := os.WriteFile(filepath.Join(stub, "systemctl"),
		[]byte("#!/bin/sh\n[ \"$FAKE_SERVICES_ACTIVE\" = 1 ] && exit 0\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd.Env = append(append(os.Environ(), "PATH="+stub+":"+os.Getenv("PATH")), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return string(out), 0
	case errors.As(err, &ee):
		return string(out), ee.ExitCode()
	}
	t.Fatalf("running %s: %v", script, err)
	return "", 0
}

func canary(t *testing.T, what string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return what + "-CANARY-" + hex.EncodeToString(b)
}

func execAll(t *testing.T, path string, stmts []string, args ...[]any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i, q := range stmts {
		var a []any
		if i < len(args) {
			a = args[i]
		}
		if _, err := db.Exec(q, a...); err != nil {
			t.Fatalf("%s: %v\n%s", filepath.Base(path), err, q)
		}
	}
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// snapshot hashes every file under the roots, so a dry run can be shown to
// have changed nothing.
func snapshot(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			out[p] = hex.EncodeToString(sum[:])
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// filesHolding lists the files under the roots whose bytes contain s.
func filesHolding(t *testing.T, s string, roots ...string) []string {
	t.Helper()
	var hits []string
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte(s)) {
				hits = append(hits, p)
			}
			return nil
		})
	}
	return hits
}

func queryInt(t *testing.T, path, q string) int {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatalf("%s: %s: %v", filepath.Base(path), q, err)
	}
	return n
}

// cleanupFixture is a hub host as a v0.1 hub and admin left it: every
// place §9 lists, each holding a canary, plus the old admin's ops
// credentials (05-hub H7).
type cleanupFixture struct {
	hub, admin, ssh, systemd string
	content                  string // task content, in every copy §9 lists
	secret                   string // the monitor token's value
	opsKey, otherKey         string
	namedKey, authorized     string
	envFile, dropIn, unit    string
}

func newCleanupFixture(t *testing.T) cleanupFixture {
	root := t.TempDir()
	f := cleanupFixture{
		hub: filepath.Join(root, "data"), admin: filepath.Join(root, "admin"),
		ssh: filepath.Join(root, "ssh"), systemd: filepath.Join(root, "systemd"),
		content: canary(t, "CONTENT"), secret: canary(t, "MONITOR"),
	}
	c := f.content
	execAll(t, filepath.Join(f.hub, "hub.db"), []string{
		`CREATE TABLE relay_message (id INTEGER PRIMARY KEY AUTOINCREMENT, to_aid TEXT NOT NULL,
		   from_aid TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL, interaction_id TEXT NOT NULL DEFAULT '',
		   payload BLOB NOT NULL, created_at TEXT NOT NULL, delivered_at TEXT)`,
		`INSERT INTO relay_message(to_aid,from_aid,kind,payload,created_at,delivered_at)
		   VALUES('bafyto','bafyfrom','delegate',?,'2026-09-01T10:00:00Z','2026-09-01T10:01:00Z'),
		         ('bafyto','bafyfrom','message',?,'2026-09-20T10:00:00Z',NULL)`,
		`CREATE TABLE review (interaction_id TEXT PRIMARY KEY, subject_aid TEXT NOT NULL,
		   reviewer_aid TEXT NOT NULL, rating INTEGER NOT NULL, comment TEXT NOT NULL DEFAULT '',
		   receipt_cid TEXT NOT NULL, goal TEXT NOT NULL DEFAULT '', deliverable TEXT NOT NULL DEFAULT '',
		   created_at INTEGER NOT NULL, stored_at TEXT NOT NULL)`,
		`INSERT INTO review VALUES('ix1','bafyp','bafyr',5,'fine','bafyrc',?,?,1,'2026-09-01')`,
		`CREATE TABLE review_blob (interaction_id TEXT PRIMARY KEY, receipt_raw BLOB NOT NULL,
		   review_raw BLOB NOT NULL, request_doc_raw BLOB NOT NULL, deliverable_raw BLOB NOT NULL)`,
		`INSERT INTO review_blob VALUES('ix1',x'01',x'02',?,?)`,
	}, nil, []any{[]byte("goal " + c), []byte("chat " + c)}, nil,
		[]any{"goal " + c, "deliverable " + c}, nil,
		[]any{[]byte("doc " + c), []byte("result " + c)})
	writeFile(t, filepath.Join(f.hub, "hub-backup-20260906.db"), "SQLite backup "+c, 0o600)
	// hub-db-roll.sh's temporary copy, left by a run that was killed.
	writeFile(t, filepath.Join(f.hub, ".hub-backup-20260913.tmp.db"), "relay rows "+c, 0o600)
	for _, s := range []string{"", "-wal", "-shm"} {
		writeFile(t, filepath.Join(f.hub, "taskboard.db"+s), "card "+c, 0o600)
	}
	writeFile(t, filepath.Join(f.hub, "guest_identity.kel"), "seed "+c, 0o600)
	// A file that looks like a copy: listed for the operator, not deleted.
	writeFile(t, filepath.Join(f.hub, "notes.old"), "operator notes", 0o600)

	oldManifest := `{"schema":"anet.agent/1","id":"%s","name":"A","tier":"official","aid":"bafya",
	  "runtime":{"host":"%s","ssh_user":"%s","workdir":"/srv/` + c + `","units":["a.service"]},
	  "monitor":{"url":"http://127.0.0.1:9101/","auth":"token"},"ops":{"allowed":["restart"]},
	  "datasets":{"harvest":true}}`
	man := func(id, host, user string) string {
		s := strings.Replace(oldManifest, "%s", id, 1)
		s = strings.Replace(s, "%s", host, 1)
		return strings.Replace(s, "%s", user, 1)
	}
	execAll(t, filepath.Join(f.admin, "admin.db"), []string{
		`CREATE TABLE session (source TEXT NOT NULL, session_id TEXT NOT NULL, goal TEXT NOT NULL DEFAULT '',
		   PRIMARY KEY(source, session_id))`,
		`INSERT INTO session VALUES('hub-relay','s1',?)`,
		`CREATE TABLE harvest_state (source TEXT PRIMARY KEY, cursor TEXT NOT NULL DEFAULT '')`,
		`INSERT INTO harvest_state VALUES('hub-relay','42')`,
		`CREATE TABLE official_agent (id TEXT PRIMARY KEY, manifest TEXT NOT NULL,
		   enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
		`INSERT INTO official_agent VALUES('echo-e',?,1,'t','t'),
		   ('plain','{"schema":"anet.agent/1","id":"plain","name":"P","tier":"official"}',1,'t','t')`,
	}, nil, []any{"goal " + c}, nil, nil, nil,
		[]any{man("echo-e", "host-e.example", "")})
	writeFile(t, filepath.Join(f.admin, "officials.json"),
		"["+man("tools", "host-d.example", "anet")+"]\n", 0o640)
	writeFile(t, filepath.Join(f.admin, "datasets", "hub-relay", "2026-09.jsonl"), `{"goal":"`+c+`"}`, 0o600)
	writeFile(t, filepath.Join(f.admin, "datasets", "a downstream consumer", "cards", "j1.json"), `{"prompt":"`+c+`"}`, 0o600)

	// The ops plane's ssh key, named with --ops-ssh-key, and another
	// default key that the script must leave alone.
	f.opsKey = filepath.Join(f.ssh, "id_ed25519")
	f.otherKey = filepath.Join(f.ssh, "id_rsa")
	writeFile(t, f.opsKey, "-----BEGIN OPENSSH PRIVATE KEY-----\nops\n", 0o600)
	writeFile(t, f.opsKey+".pub", "ssh-ed25519 AAAA ops\n", 0o644)
	writeFile(t, f.otherKey, "-----BEGIN OPENSSH PRIVATE KEY-----\nother\n", 0o600)
	// A key under a name of its own, which the account's ssh config
	// offers: the old ops plane ran ssh without -i, so this is as likely
	// the ops key as a default one. And files in the directory that are
	// not private keys, one of them named by mistake with --ops-ssh-key.
	f.namedKey = filepath.Join(f.ssh, "hub_ops")
	f.authorized = filepath.Join(f.ssh, "authorized_keys")
	writeFile(t, f.namedKey, "-----BEGIN RSA PRIVATE KEY-----\nnamed\n", 0o600)
	writeFile(t, filepath.Join(f.ssh, "config"), "Host host-d.example\n  IdentityFile ~/.ssh/hub_ops\n", 0o600)
	writeFile(t, filepath.Join(f.ssh, "known_hosts"), "host-e.example ssh-ed25519 AAAA\n", 0o644)
	writeFile(t, f.authorized, "ssh-ed25519 AAAA operator\n", 0o600)

	// The monitor token in each place systemd takes environment from.
	f.unit = filepath.Join(f.systemd, "anet-hub-admin.service")
	f.dropIn = filepath.Join(f.systemd, "anet-hub-admin.service.d", "override.conf")
	f.envFile = filepath.Join(root, "admin.env")
	writeFile(t, f.unit, "[Service]\nEnvironment=ADMIN_TOKEN=keep-this-admin-token\n"+
		"Environment=ADMIN_MONITOR_TOKEN="+f.secret+"\nExecStart=/bin/true\n", 0o644)
	writeFile(t, f.dropIn, "[Service]\nEnvironment=\"ADMIN_MONITOR_TOKEN="+f.secret+"\"\n"+
		"EnvironmentFile=-"+f.envFile+"\n"+
		"Environment=LOG_LEVEL=info ADMIN_MONITOR_TOKEN="+f.secret+"\n", 0o644)
	// A commented-out assignment still holds the value on disk.
	writeFile(t, f.envFile, "export ADMIN_MONITOR_TOKEN="+f.secret+"\nOTHER=1\n# ADMIN_MONITOR_TOKEN="+f.secret+"\n", 0o600)
	return f
}

func (f cleanupFixture) args(extra ...string) []string {
	return append([]string{"--hub-data", f.hub, "--admin-data", f.admin, "--ssh-dir", f.ssh,
		"--systemd-dir", f.systemd, "--ops-ssh-key", f.opsKey, "--ops-ssh-key", f.authorized}, extra...)
}

// The cleanup script on a v0.1 hub host. A dry run reports every item of
// the §9 list and the ops credentials, prints neither content nor the
// token, and changes no byte; --apply without a terminal or --yes refuses
// and changes nothing; --apply --yes leaves no copy of the content in
// either data directory (WAL included), strips the manifests, removes the
// monitor token where it stands alone and the named ssh key, and leaves
// everything it was not asked to touch.
func TestTheCleanupScriptReportsThenDeletesEveryListedCopy(t *testing.T) {
	needSQLite3(t)
	f := newCleanupFixture(t)
	roots := []string{f.hub, f.admin, f.ssh, f.systemd, f.envFile}
	before := snapshot(t, roots...)

	out, code := runScript(t, nil, "cleanup-content-v0.2.sh", f.args()...)
	if code != 0 {
		t.Fatalf("dry run: exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"mode: dry run",
		"[1] relay_message: not migrated; all 2 rows are wire-1 plaintext",
		"[3] review: goal/deliverable columns present (hub.db not yet migrated): 1 rows with content",
		"[3] review_blob: request_doc_raw/deliverable_raw present: 1 rows",
		"hub-backup-20260906.db", "[2] backup " + filepath.Join(f.hub, ".hub-backup-20260913.tmp.db"),
		"[4] " + filepath.Join(f.hub, "taskboard.db-wal"),
		"hub-relay: 1 files", "a downstream consumer: 1 files",
		"[6] admin.db session: 1 rows", "[6] admin.db harvest_state: 1 rows",
		"[7] admin.db official_agent: 1 manifests carry", "officials.json: 1 manifests carry",
		"[8] " + filepath.Join(f.hub, "guest_identity.kel"),
		// The ssh user defaults to root, as the old ops plane did.
		"root@host-e.example", "anet@host-d.example",
		"private key " + f.opsKey, "private key " + f.otherKey, "private key " + f.namedKey,
		"config names a key:   IdentityFile ~/.ssh/hub_ops",
		"--ops-ssh-key " + f.authorized + ": not a private key file; not deleted",
		f.unit + ": 1 line(s) name ADMIN_MONITOR_TOKEN", f.dropIn + ": 2 line(s)", f.envFile + ": 2 line(s)",
		"--apply removes the 1 that only set it", "--apply removes the 2 that only set it",
		"authorized_keys", "rotate ADMIN_TOKEN",
		filepath.Join(f.hub, "notes.old"),
		"nothing was deleted",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run output lacks %q", want)
		}
	}
	if strings.Contains(out, f.content) || strings.Contains(out, f.secret) {
		t.Errorf("the report printed content or the monitor token:\n%s", out)
	}
	for _, notKey := range []string{"known_hosts", "authorized_keys", "config", "id_ed25519.pub"} {
		if strings.Contains(out, "private key "+filepath.Join(f.ssh, notKey)+" ") {
			t.Errorf("the report calls %s a private key", notKey)
		}
	}
	assertUnchanged(t, "dry run", before, snapshot(t, roots...))

	out, code = runScript(t, nil, "cleanup-content-v0.2.sh", f.args("--apply")...)
	if code != 2 || !strings.Contains(out, "refusing to apply: no terminal") {
		t.Errorf("--apply without a terminal or --yes: exit %d, want 2 and a refusal\n%s", code, out)
	}
	assertUnchanged(t, "refused --apply", before, snapshot(t, roots...))

	out, code = runScript(t, nil, "cleanup-content-v0.2.sh", f.args("--apply", "--yes")...)
	if code != 0 {
		t.Fatalf("--apply --yes: exit %d\n%s", code, out)
	}
	if hits := filesHolding(t, f.content, f.hub, f.admin); len(hits) > 0 {
		t.Errorf("content survives the cleanup in %v\n%s", hits, out)
	}
	if strings.Contains(out, f.content) || strings.Contains(out, f.secret) {
		t.Errorf("the apply run printed content or the monitor token")
	}
	for _, gone := range []string{
		filepath.Join(f.hub, "hub-backup-20260906.db"), filepath.Join(f.hub, "taskboard.db"),
		filepath.Join(f.hub, "taskboard.db-wal"), filepath.Join(f.hub, "taskboard.db-shm"),
		filepath.Join(f.hub, "guest_identity.kel"), filepath.Join(f.admin, "datasets", "hub-relay"),
		f.opsKey, f.opsKey + ".pub",
	} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Errorf("%s still exists after --apply (%v)", gone, err)
		}
	}
	for _, kept := range []string{filepath.Join(f.hub, "notes.old"), f.otherKey, f.namedKey, f.authorized,
		filepath.Join(f.admin, "datasets")} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("%s was not the script's to delete: %v", kept, err)
		}
	}
	for _, wal := range []string{filepath.Join(f.hub, "hub.db-wal"), filepath.Join(f.admin, "admin.db-wal")} {
		if st, err := os.Stat(wal); err == nil && st.Size() != 0 {
			t.Errorf("%s holds %d bytes after the final checkpoint", wal, st.Size())
		}
	}
	hubdb, admindb := filepath.Join(f.hub, "hub.db"), filepath.Join(f.admin, "admin.db")
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM relay_message`: 0,
		`SELECT COUNT(*) FROM review`:        1, // the review stays, without its content
	} {
		if n := queryInt(t, hubdb, q); n != want {
			t.Errorf("hub.db %s = %d, want %d", q, n, want)
		}
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM session`:        0,
		`SELECT COUNT(*) FROM harvest_state`:  0,
		`SELECT COUNT(*) FROM official_agent`: 2,
		`SELECT COUNT(*) FROM official_agent WHERE json_type(manifest,'$.runtime') IS NOT NULL`: 0,
		`SELECT COUNT(*) FROM official_agent WHERE json_type(manifest,'$.monitor') IS NOT NULL`: 0,
	} {
		if n := queryInt(t, admindb, q); n != want {
			t.Errorf("admin.db %s = %d, want %d", q, n, want)
		}
	}
	var officials []map[string]any
	b, _ := os.ReadFile(filepath.Join(f.admin, "officials.json"))
	if err := json.Unmarshal(b, &officials); err != nil || len(officials) != 1 {
		t.Fatalf("officials.json after --apply: %v %q", err, b)
	}
	for _, k := range []string{"runtime", "monitor", "ops", "datasets"} {
		if _, ok := officials[0][k]; ok {
			t.Errorf("officials.json still has %q", k)
		}
	}
	if officials[0]["id"] != "tools" {
		t.Errorf("officials.json lost the registration itself: %v", officials[0])
	}
	if st, err := os.Stat(filepath.Join(f.admin, "officials.json")); err != nil || st.Mode().Perm() != 0o640 {
		t.Errorf("officials.json mode after the rewrite: %v %v, want 0640", st.Mode(), err)
	}

	// The monitor token: gone where a line only assigned it; the line that
	// also sets another variable is left and reported; ADMIN_TOKEN stays.
	unit, _ := os.ReadFile(f.unit)
	dropIn, _ := os.ReadFile(f.dropIn)
	env, _ := os.ReadFile(f.envFile)
	if strings.Contains(string(unit), "ADMIN_MONITOR_TOKEN") || strings.Contains(string(env), "ADMIN_MONITOR_TOKEN") {
		t.Errorf("a line that only set ADMIN_MONITOR_TOKEN survived:\n%s\n%s", unit, env)
	}
	if !strings.Contains(string(unit), "Environment=ADMIN_TOKEN=keep-this-admin-token") ||
		!strings.Contains(string(env), "OTHER=1") || !strings.Contains(string(dropIn), "EnvironmentFile=-") {
		t.Errorf("the edit removed lines that do not set the monitor token:\n%s\n%s\n%s", unit, dropIn, env)
	}
	if n := strings.Count(string(dropIn), "ADMIN_MONITOR_TOKEN"); n != 1 ||
		!strings.Contains(out, "remove ADMIN_MONITOR_TOKEN from them by hand") {
		t.Errorf("the shared line: %d left in the drop-in (want 1), and it must be reported\n%s", n, out)
	}
	if !strings.Contains(out, "systemctl daemon-reload") {
		t.Error("the apply run edited units without saying to reload systemd")
	}
}

func assertUnchanged(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	for p, h := range before {
		if after[p] != h {
			t.Errorf("%s changed %s", what, p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s created %s", what, p)
		}
	}
}

// On a hub.db a 0.2 hub migrated to wire 2, the script reports the record
// the migration left in hub_meta, and --relay-before cannot be used to
// delete wire-2 envelopes (05-hub H5). The database is the one that
// migration left (this release neither migrates nor opens it).
func TestTheCleanupScriptReportsWhatTheMigrationDropped(t *testing.T) {
	needSQLite3(t)
	dir := t.TempDir()
	execAll(t, filepath.Join(dir, "hub.db"), append(wire2RelayTables(),
		`INSERT INTO hub_meta(key, value) VALUES('relay_v2_migrated_at', '1790000000000'),
		   ('relay_v2_dropped_undelivered', '2'), ('relay_v2_dropped_delivered', '1')`,
	))
	out, code := runScript(t, nil, "cleanup-content-v0.2.sh", "--hub-data", dir, "--admin-data", t.TempDir(),
		"--ssh-dir", t.TempDir(), "--systemd-dir", t.TempDir(),
		"--relay-before", "9999999999999")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"migrated to wire 2 at", "dropped 2 undelivered and 1 delivered wire-1 rows",
		"nothing to delete", "--relay-before ignored"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q\n%s", want, out)
		}
	}
}

// A hub.db an earlier wire-2 build migrated, copying the undelivered wire-1
// rows, has no hub_meta record, and its rows look like any other. There
// --relay-before is the only thing that tells them from wire-2 envelopes:
// without it nothing is deleted, with it exactly the rows created before
// that instant are, and their bytes leave the file.
func TestTheCleanupScriptDeletesCopiedRowsOnlyBeforeTheGivenInstant(t *testing.T) {
	needSQLite3(t)
	dir := t.TempDir()
	copied, sealed := canary(t, "WIRE1"), canary(t, "SEALED")
	execAll(t, filepath.Join(dir, "hub.db"), append(wire2RelayTables(),
		`INSERT INTO relay_message(to_aid, size, created_at, payload) VALUES('bafya', 1, 1000, ?), ('bafya', 1, 3000, ?)`,
	), nil, nil, []any{[]byte(copied), []byte(sealed)})
	args := []string{"--hub-data", dir, "--admin-data", t.TempDir(), "--ssh-dir", t.TempDir(),
		"--systemd-dir", t.TempDir(), "--apply", "--yes"}
	hubdb := filepath.Join(dir, "hub.db")

	out, code := runScript(t, nil, "cleanup-content-v0.2.sh", args...)
	if code != 0 || !strings.Contains(out, "without a migration record") {
		t.Fatalf("without --relay-before: exit %d\n%s", code, out)
	}
	if n := queryInt(t, hubdb, `SELECT COUNT(*) FROM relay_message`); n != 2 {
		t.Fatalf("without --relay-before %d rows are left, want both", n)
	}

	out, code = runScript(t, nil, "cleanup-content-v0.2.sh", append(args, "--relay-before", "2000")...)
	if code != 0 || !strings.Contains(out, "[1] relay_message: 1 rows created before 2000") {
		t.Fatalf("--relay-before 2000: exit %d\n%s", code, out)
	}
	if n := queryInt(t, hubdb, `SELECT COUNT(*) FROM relay_message WHERE created_at = 3000`); n != 1 {
		t.Errorf("the envelope created after the instant is gone")
	}
	if n := queryInt(t, hubdb, `SELECT COUNT(*) FROM relay_message`); n != 1 {
		t.Errorf("%d rows left, want only the one created after the instant", n)
	}
	if hits := filesHolding(t, copied, dir); len(hits) != 0 {
		t.Errorf("the deleted row's payload is still in %v", hits)
	}
}

// hub-db-roll.sh on the weekly path: the backup has no relay row and no
// relay payload, keeps the rest, the WAL is truncated, the two newest
// backups are kept, and no temporary copy is left behind, including one an
// earlier, killed run left. The hub holds the database open while the
// script runs, as it does in production.
func TestTheWeeklyBackupHoldsNoRelayRows(t *testing.T) {
	needSQLite3(t)
	dir := t.TempDir()
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	payload := canary(t, "ENVELOPE")
	// The hub's own connection: rows written through it sit in hub.db-wal
	// until somebody checkpoints.
	hub, err := sql.Open("sqlite", filepath.Join(dir, "hub.db")+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	if _, err := hub.Exec(`INSERT INTO agent(aid, kel, registered_at) VALUES('bafyagent', x'00', '2026-09-01')`); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Exec(`INSERT INTO relay_message(rid, to_aid, env_digest, class, size, created_at, payload)
	                       VALUES(x'01', 'bafyagent', x'02', 2, ?, 1, ?)`,
		len(payload), []byte(payload)); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, "hub.db-wal")); err != nil || st.Size() == 0 {
		t.Fatalf("precondition: the rows should be in hub.db-wal (%v); the checkpoint assertion "+
			"would pass for the wrong reason", err)
	}
	// The temporary copy of a run killed before its EXIT trap: every relay
	// row, under a name no backup rotation looks at.
	writeFile(t, filepath.Join(dir, ".hub-backup-20200112.tmp.db"), "relay "+payload, 0o600)
	// Two earlier backups, both younger than 14 days; with today's the
	// oldest must go (the newest 2 are kept).
	for _, days := range []int{10, 7} {
		p := filepath.Join(dir, "hub-backup-"+time.Now().AddDate(0, 0, -days).Format("20060102")+".db")
		writeFile(t, p, "old backup", 0o600)
		old := time.Now().AddDate(0, 0, -days)
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}

	out, code := runScript(t, []string{"HUB_DATA_DIR=" + dir, "FORCE_WEEKLY=1"}, "hub-db-roll.sh")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	backup := filepath.Join(dir, "hub-backup-"+time.Now().Format("20060102")+".db")
	if n := queryInt(t, backup, `SELECT COUNT(*) FROM relay_message`); n != 0 {
		t.Errorf("the backup holds %d relay rows", n)
	}
	if n := queryInt(t, backup, `SELECT COUNT(*) FROM agent`); n != 1 {
		t.Errorf("the backup holds %d agent rows, want the 1 the hub has", n)
	}
	if hits := filesHolding(t, payload, dir); len(hits) != 1 || !strings.HasSuffix(hits[0], "hub.db") {
		t.Errorf("the relay payload is in %v; want it only in hub.db, where the hub keeps it until ack", hits)
	}
	if st, err := os.Stat(filepath.Join(dir, "hub.db-wal")); err == nil && st.Size() != 0 {
		t.Errorf("hub.db-wal holds %d bytes after the run's checkpoint", st.Size())
	}
	left, _ := filepath.Glob(filepath.Join(dir, "hub-backup-*.db"))
	newestOld := filepath.Join(dir, "hub-backup-"+time.Now().AddDate(0, 0, -7).Format("20060102")+".db")
	if len(left) != 2 || !containsPath(left, backup) || !containsPath(left, newestOld) {
		t.Errorf("backups after the run: %v, want today's and the newest old one", left)
	}
	if tmp, _ := filepath.Glob(filepath.Join(dir, ".hub-backup-*")); len(tmp) != 0 {
		t.Errorf("temporary copies left behind: %v", tmp)
	}
	logb, _ := os.ReadFile(filepath.Join(dir, "roll.log"))
	for _, want := range []string{"START", "relay_backlog=1", "removed a temporary copy left by an interrupted run",
		"weekly backup", "pruned old backup", "END"} {
		if !bytes.Contains(logb, []byte(want)) {
			t.Errorf("roll.log lacks %q:\n%s", want, logb)
		}
	}
}

// hub-db-roll.sh's weekly backup keeps what a restored hub must still know
// and leaves out what only matters while the hub runs (sealed-sender SSR-H1):
// it holds the revoked delivery credentials (cap_revocation) and the quotas
// the operator raised (quota_override), and no row of relay_message or
// relay_redelivery; the log says what it kept.
func TestTheWeeklyBackupKeepsRevocationsAndQuotas(t *testing.T) {
	needSQLite3(t)
	dir := t.TempDir()
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	owner := "bafyowner-" + canary(t, "OWNER")
	capID := bytes.Repeat([]byte{0xc5}, 16)
	if _, _, err := store.RevokeCaps(owner, [][]byte{capID, bytes.Repeat([]byte{0xc6}, 16)}); err != nil {
		t.Fatal(err)
	}
	msgs := int64(900)
	if _, err := store.SetQuota(owner, aghub.QuotaChange{NonContactMsgs: &msgs}); err != nil {
		t.Fatal(err)
	}
	store.Close()
	payload := canary(t, "ENVELOPE")
	digest := canary(t, "DIGEST")
	execAll(t, filepath.Join(dir, "hub.db"), []string{
		`INSERT INTO relay_message(rid, to_aid, env_digest, class, size, created_at, payload)
		   VALUES(x'01', 'bafyagent', x'02', 2, 1, 1, ?)`,
		`INSERT INTO relay_redelivery(env_digest, count, window_start) VALUES(?, 2, 1)`,
	}, []any{[]byte(payload)}, []any{[]byte(digest)})

	out, code := runScript(t, []string{"HUB_DATA_DIR=" + dir, "FORCE_WEEKLY=1"}, "hub-db-roll.sh")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	backup := filepath.Join(dir, "hub-backup-"+time.Now().Format("20060102")+".db")
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM cap_revocation`:                                                    2,
		`SELECT COUNT(*) FROM cap_revocation WHERE cap_id = x'c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5'`: 1,
		`SELECT COUNT(*) FROM quota_override WHERE non_contact_msgs = 900`:                       1,
		`SELECT COUNT(*) FROM relay_message`:                                                     0,
		`SELECT COUNT(*) FROM relay_redelivery`:                                                  0,
	} {
		if n := queryInt(t, backup, q); n != want {
			t.Errorf("the backup: %s = %d, want %d", q, n, want)
		}
	}
	for _, c := range []string{payload, digest} {
		if hits := filesHolding(t, c, backup); len(hits) != 0 {
			t.Errorf("the backup file holds an excluded row's bytes (%s)", c[:8])
		}
	}
	logb, _ := os.ReadFile(filepath.Join(dir, "roll.log"))
	for _, want := range []string{"rows of relay_message relay_redelivery dereg_event relay_dack notice_cache excluded", "kept 2 revocations, 1 raised quotas"} {
		if !bytes.Contains(logb, []byte(want)) {
			t.Errorf("roll.log lacks %q:\n%s", want, logb)
		}
	}
}

// hub-db-roll.sh's backup leaves out the tables that matter only to the
// running hub — dereg_event (PAY-O2), relay_message and relay_dack (the
// envelopes and the delivery confirmations waiting at the hub, p2p-receipts
// DLV-ST-5: a hub restored from it answers a status check unknown, and the
// sender sends again) and notice_cache (KEL) — and keeps the balance proofs
// of the last 14 days, liab_leaf and liab_meta
// (hub-payment-privacy §3.4: a restored hub still gives an account the
// proof of an epoch it was on). The backup is hub.db alone: the review tag
// key (keys/review_tag.key) is in no backup file (PAY-L1).
func TestTheBackupKeepsTheProofsAndLeavesOutTheRunningHubsTables(t *testing.T) {
	needSQLite3(t)
	dir := t.TempDir()
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	dereg, notice, dack, env := canary(t, "DEREG"), canary(t, "NOTICE"), canary(t, "DACK"), canary(t, "ENVELOPE")
	leaf, tagKey := canary(t, "LEAF"), canary(t, "TAGKEY")
	execAll(t, filepath.Join(dir, "hub.db"), []string{
		`INSERT INTO dereg_event(aid, at) VALUES(?, 1)`,
		`INSERT INTO notice_cache(aid, seq, head, observed_at, blob) VALUES(?, 1, 'h', 1, x'00')`,
		`INSERT INTO relay_dack(handle, dack, exp) VALUES(x'01', ?, 1)`,
		`INSERT INTO relay_message(rid, to_aid, env_digest, class, size, created_at, payload)
		   VALUES(x'02', 'bafyagent', x'03', 2, 1, 1, ?)`,
		`INSERT INTO liab_leaf(to_day, pos, aid, balance, salt) VALUES(20454, 0, ?, 7919, x'00')`,
		`INSERT INTO liab_meta(to_day, ledger_hw, leaves) VALUES(20454, 3, 16)`,
	}, []any{dereg}, []any{notice}, []any{[]byte(dack)}, []any{[]byte(env)}, []any{leaf}, nil)
	writeFile(t, filepath.Join(dir, "keys", "review_tag.key"), tagKey, 0o600)

	out, code := runScript(t, []string{"HUB_DATA_DIR=" + dir, "FORCE_WEEKLY=1"}, "hub-db-roll.sh")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	backup := filepath.Join(dir, "hub-backup-"+time.Now().Format("20060102")+".db")
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM dereg_event`:                                       0,
		`SELECT COUNT(*) FROM notice_cache`:                                      0,
		`SELECT COUNT(*) FROM relay_dack`:                                        0,
		`SELECT COUNT(*) FROM relay_message`:                                     0,
		`SELECT COUNT(*) FROM liab_leaf WHERE to_day = 20454 AND balance = 7919`: 1,
		`SELECT COUNT(*) FROM liab_meta WHERE to_day = 20454 AND leaves = 16`:    1,
	} {
		if n := queryInt(t, backup, q); n != want {
			t.Errorf("the backup: %s = %d, want %d", q, n, want)
		}
	}
	for _, c := range []string{dereg, notice, dack, env} {
		if hits := filesHolding(t, c, backup); len(hits) != 0 {
			t.Errorf("the backup holds an excluded row's bytes (%s)", c[:6])
		}
	}
	if hits := filesHolding(t, leaf, backup); len(hits) != 1 {
		t.Errorf("the backup does not hold the balance leaf")
	}
	// The tag key is in the data directory and in nothing the script wrote.
	if hits := filesHolding(t, tagKey, dir); len(hits) != 1 || !strings.HasSuffix(hits[0], filepath.Join("keys", "review_tag.key")) {
		t.Errorf("the review tag key's bytes are in %v; want them only in keys/review_tag.key", hits)
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "*backup*"))
	if len(backups) != 1 || backups[0] != backup {
		t.Errorf("the run left %v; want only %s", backups, backup)
	}
}

// TestBackupExcludesNoticeCache (KEL S-3, core §2.16): the weekly backup
// holds no witness notice this hub signed (notice_cache) — a hub restored
// from it signs afresh, once each agent is out of quarantine — and keeps the
// tables a restored hub needs: the quarantine's (restore_state,
// restore_released, kel_hwm) and the first verifications of payments
// (x402_first_verify). The kel_hwm file beside hub.db is in no backup. And
// the backup the script writes is one anet-hub restore takes: the hub opens
// on it in quarantine, holding its agents.
func TestBackupExcludesNoticeCache(t *testing.T) {
	needSQLite3(t)
	dir := t.TempDir()
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	notice := canary(t, "NOTICE")
	execAll(t, filepath.Join(dir, "hub.db"), []string{
		`INSERT INTO agent(aid, kel, registered_at) VALUES('bafyagent', x'00', '2026-09-01')`,
		`INSERT INTO notice_cache(aid, seq, head, observed_at, blob) VALUES('bafyagent', 1, 'h', 1, ?)`,
		`INSERT INTO x402_first_verify(auth_id, payer, key_state_seq, tip_at_first, first_verified_at, delete_after)
		   VALUES('bafyauth', 'bafyagent', 1, 1, 1, 2)`,
		`INSERT INTO restore_state(id, began_at, why, serving_since) VALUES(1, 1, 'restore', 2)`,
		`INSERT INTO restore_released(aid, released_at, how) VALUES('bafyagent', 3, 'current_key')`,
		`INSERT INTO kel_hwm(id, n) VALUES(1, 41) ON CONFLICT(id) DO UPDATE SET n = 41`,
	}, nil, []any{[]byte(notice)}, nil, nil, nil, nil)
	hwm, err := os.ReadFile(filepath.Join(dir, "kel_hwm"))
	if err != nil {
		t.Fatalf("no kel_hwm beside hub.db: %v", err)
	}

	out, code := runScript(t, []string{"HUB_DATA_DIR=" + dir, "FORCE_WEEKLY=1"}, "hub-db-roll.sh")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	backup := filepath.Join(dir, "hub-backup-"+time.Now().Format("20060102")+".db")
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM notice_cache`:                                 0,
		`SELECT COUNT(*) FROM x402_first_verify WHERE auth_id = 'bafyauth'`: 1,
		`SELECT COUNT(*) FROM restore_state`:                                1,
		`SELECT COUNT(*) FROM restore_released`:                             1,
		`SELECT n FROM kel_hwm WHERE id = 1`:                                41,
	} {
		if n := queryInt(t, backup, q); n != want {
			t.Errorf("the backup: %s = %d, want %d", q, n, want)
		}
	}
	if hits := filesHolding(t, notice, backup); len(hits) != 0 {
		t.Error("the backup holds the bytes of a witness notice")
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "kel_hwm")); !bytes.Equal(got, hwm) {
		t.Errorf("the run changed kel_hwm: %q, then %q", hwm, got)
	}

	// The backup restores, in quarantine, with its agent.
	restored := t.TempDir()
	if _, err := aghub.Restore(restored, backup, time.Now()); err != nil {
		t.Fatalf("anet-hub restore of the script's backup: %v", err)
	}
	st, err := aghub.Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if q, err := st.Quarantine(); err != nil || !q.Active || q.Held != 1 {
		t.Errorf("the restored hub: %+v (%v), want a quarantine holding its agent", q, err)
	}
}

// hub-db-roll.sh keeps a backup at most 14 days (hub-payment-privacy
// PAY-L1): every run, whatever the day, deletes the backups whose date is
// 14 days ago or earlier, and leaves younger ones and files whose name
// carries no date.
func TestABackupIsKeptAtMost14Days(t *testing.T) {
	needSQLite3(t)
	dir := t.TempDir()
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	name := func(days int) string {
		return filepath.Join(dir, "hub-backup-"+time.Now().AddDate(0, 0, -days).Format("20060102")+".db")
	}
	// The ones that must stay are the newest by time, so a Sunday's
	// rotation (keep the newest 2) does not take them either.
	for i, f := range []struct {
		path  string
		mtime time.Duration
	}{
		{name(30), -30 * 24 * time.Hour}, {name(14), -14 * 24 * time.Hour},
		{name(13), 2 * time.Hour}, {filepath.Join(dir, "hub-backup-manual.db"), 3 * time.Hour},
	} {
		writeFile(t, f.path, "backup "+strconv.Itoa(i), 0o600)
		at := time.Now().Add(f.mtime)
		if err := os.Chtimes(f.path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	out, code := runScript(t, []string{"HUB_DATA_DIR=" + dir}, "hub-db-roll.sh")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, gone := range []string{name(30), name(14)} {
		if _, err := os.Stat(gone); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still there", filepath.Base(gone))
		}
	}
	for _, kept := range []string{name(13), filepath.Join(dir, "hub-backup-manual.db")} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("%s: %v", filepath.Base(kept), err)
		}
	}
	logb, _ := os.ReadFile(filepath.Join(dir, "roll.log"))
	if n := bytes.Count(logb, []byte("pruned a backup 14 days old or older")); n != 2 {
		t.Errorf("roll.log names %d backups pruned for their age, want 2:\n%s", n, logb)
	}
}

// wire2RelayTables are the relay table and hub_meta of a 0.2 hub.db, for the
// tests of the 0.2 content cleanup.
func wire2RelayTables() []string {
	return []string{
		`CREATE TABLE relay_message (id INTEGER PRIMARY KEY AUTOINCREMENT, to_aid TEXT NOT NULL,
		   size INTEGER NOT NULL, created_at INTEGER NOT NULL, payload BLOB NOT NULL)`,
		`CREATE TABLE hub_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
	}
}

func containsPath(list []string, p string) bool {
	for _, s := range list {
		if s == p {
			return true
		}
	}
	return false
}

func TestTheCleanupScriptRefusesToApplyWhileAServiceRuns(t *testing.T) {
	needSQLite3(t)
	f := newCleanupFixture(t)
	out, code := runScript(t, []string{"FAKE_SERVICES_ACTIVE=1"}, "cleanup-content-v0.2.sh", f.args("--apply")...)
	if code == 0 || !strings.Contains(out, "is running") {
		t.Fatalf("exit %d, output %q; want a refusal naming the running service", code, out)
	}
}

// The weekly backup copies the relay admission token master secret beside
// it (connectivity v2, 9.3), mode 0600, and a copy goes when its backup
// goes.
func TestTheBackupCopiesTheTokenMasterSecret(t *testing.T) {
	needSQLite3(t)
	dir := t.TempDir()
	store, err := aghub.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	secret, err := aghub.LoadPeerTokenMaster(filepath.Join(dir, aghub.PeerTokenKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "peer-token-backup-"+time.Now().AddDate(0, 0, -20).Format("20060102")+".key")
	writeFile(t, old, "an old copy", 0o600)
	out, code := runScript(t, []string{"HUB_DATA_DIR=" + dir, "FORCE_WEEKLY=1"}, "hub-db-roll.sh")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	day := time.Now().Format("20060102")
	copyPath := filepath.Join(dir, "peer-token-backup-"+day+".key")
	b, err := os.ReadFile(copyPath)
	if err != nil || !bytes.Equal(b, secret) {
		t.Fatalf("the copy: %v", err)
	}
	if fi, _ := os.Stat(copyPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("the copy's mode is %v", fi.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "hub-backup-"+day+".db")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the copy of a backup that is gone stayed")
	}
	// The backup itself keeps the published token keys.
	db, err := sql.Open("sqlite", filepath.Join(dir, "hub-backup-"+day+".db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name IN ('peer_token_pub','peer_token_spent','peer_admit')`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("admission tables in the backup: %d %v", n, err)
	}
}

// The certbot deploy hook (connectivity v2, 9.3 item 2) copies the hub's
// lineage to the hub's TLS directory, mode 0640, and reloads a running
// hub; another lineage changes nothing; a missing file copies nothing.
func TestTheCertificateHookCopiesAndReloads(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "live", "hub.example")
	dest := filepath.Join(root, "etc", "anet-hub", "tls")
	writeFile(t, filepath.Join(live, "fullchain.pem"), "CHAIN-1", 0o644)
	writeFile(t, filepath.Join(live, "privkey.pem"), "KEY-1", 0o600)
	calls := filepath.Join(root, "systemctl.calls")
	stub := t.TempDir()
	writeFile(t, filepath.Join(stub, "systemctl"), "#!/bin/sh\necho \"$*\" >> "+calls+"\n[ \"$1\" = is-active ] && [ \"$FAKE_ACTIVE\" != 1 ] && exit 3\nexit 0\n", 0o755)
	group := strconv.Itoa(os.Getgid())
	env := []string{"PATH=" + stub + ":" + os.Getenv("PATH"), "ANET_HUB_TLS_HOST=hub.example", "ANET_HUB_TLS_LIVE=" + live,
		"ANET_HUB_TLS_DIR=" + dest, "ANET_HUB_TLS_OWNER=" + strconv.Itoa(os.Getuid()), "ANET_HUB_TLS_GROUP=" + group}
	run := func(extra ...string) (string, int) {
		cmd := exec.Command("sh", "anet-hub-tls")
		cmd.Env = append(append(os.Environ(), env...), extra...)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return string(out), ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(out), 0
	}
	if out, code := run("FAKE_ACTIVE=1"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for f, want := range map[string]string{"fullchain.pem": "CHAIN-1", "privkey.pem": "KEY-1"} {
		b, err := os.ReadFile(filepath.Join(dest, f))
		if err != nil || string(b) != want {
			t.Fatalf("%s: %q %v", f, b, err)
		}
		if fi, _ := os.Stat(filepath.Join(dest, f)); fi.Mode().Perm() != 0o640 {
			t.Fatalf("%s mode %v", f, fi.Mode().Perm())
		}
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o750 {
		t.Fatalf("directory mode %v", fi.Mode().Perm())
	}
	b, _ := os.ReadFile(calls)
	if string(b) != "is-active --quiet anet-hub\nreload anet-hub\n" {
		t.Fatalf("systemctl calls %q", b)
	}
	// Another lineage: nothing copied, nothing reloaded.
	writeFile(t, filepath.Join(live, "fullchain.pem"), "CHAIN-2", 0o644)
	if out, code := run("FAKE_ACTIVE=1", "RENEWED_LINEAGE="+filepath.Join(root, "live", "other.example")); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "fullchain.pem")); string(b) != "CHAIN-1" {
		t.Fatal("another lineage's renewal changed the hub's certificate")
	}
	// The hub's lineage, the hub stopped: copied, not reloaded.
	_ = os.Remove(calls)
	if out, code := run("RENEWED_LINEAGE=" + live + "/"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "fullchain.pem")); string(b) != "CHAIN-2" {
		t.Fatal("the renewal was not copied")
	}
	if b, _ := os.ReadFile(calls); string(b) != "is-active --quiet anet-hub\n" {
		t.Fatalf("a stopped hub: systemctl calls %q", b)
	}
	// A missing key: nothing copied, exit 1.
	if err := os.Remove(filepath.Join(live, "privkey.pem")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(live, "fullchain.pem"), "CHAIN-3", 0o644)
	if out, code := run(); code != 1 || !strings.Contains(out, "nothing was copied") {
		t.Fatalf("a missing key: exit %d: %s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "fullchain.pem")); string(b) != "CHAIN-2" {
		t.Fatal("a half renewal was copied")
	}
}
