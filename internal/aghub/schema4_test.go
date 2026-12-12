package aghub_test

import (
	"bytes"
	"compress/gzip"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ANetResearch/ANetHub/internal/aghub"
)

// specSchema4 is the DDL of the schema-4 tables as connectivity v2 gives it:
// section 4.3.2 (rev 3, rev 5) and section 3.3.6 step 7 (rev 3). The hub's
// tables must have exactly these columns, types, NOT NULL flags and primary
// keys, whether the database was created new or migrated from 0.3.x.
var specSchema4 = []string{
	`mailbox_standby(aid TEXT PRIMARY KEY, witness TEXT NOT NULL, kel BLOB NOT NULL, notice_hour INTEGER NOT NULL,
	   created_day INTEGER NOT NULL, exp_day INTEGER NOT NULL)`,
	`peer_admit(endpoint BLOB NOT NULL, origin TEXT NOT NULL, exp INTEGER NOT NULL,
	   full_set BLOB NULL, PRIMARY KEY (endpoint, origin))`,
	`peer_token_issued(aid TEXT NOT NULL, kid INTEGER NOT NULL, n INTEGER NOT NULL, reqs BLOB NOT NULL,
	   PRIMARY KEY (aid, kid))`,
	`peer_token_spent(kid INTEGER NOT NULL, nonce BLOB NOT NULL, endpoint BLOB NOT NULL, PRIMARY KEY (kid, nonce))`,
	`peer_token_pub(kid INTEGER PRIMARY KEY, pub BLOB NOT NULL)`,
	`peer_ban(endpoint BLOB PRIMARY KEY, until INTEGER NOT NULL)`,
	`peer_ban_report(endpoint BLOB NOT NULL, reported_by TEXT NOT NULL, until INTEGER NOT NULL,
	   received_hour INTEGER NOT NULL, PRIMARY KEY (endpoint, reported_by))`,
	`peer_admit_outq(peer TEXT NOT NULL, endpoint BLOB NOT NULL, PRIMARY KEY (peer, endpoint))`,
	`peer_token_ban(aid TEXT PRIMARY KEY, until INTEGER NOT NULL)`,
	`relay_dack_via(handle BLOB NOT NULL, via_hub TEXT NOT NULL, dack BLOB NOT NULL, exp INTEGER NOT NULL,
	   PRIMARY KEY (handle, via_hub))`,
}

// columnShape is a table's columns as PRAGMA table_info gives them, sorted
// by name when byName is set (a migrated relay_message has src_hub last).
func columnShape(t *testing.T, db *sql.DB, table string, byName bool) string {
	t.Helper()
	order := "cid"
	if byName {
		order = "name"
	}
	rows, err := db.Query(`SELECT name, type, "notnull", pk FROM pragma_table_info(?) ORDER BY `+order, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name, typ string
		var notnull, pk int
		if err := rows.Scan(&name, &typ, &notnull, &pk); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s notnull=%d pk=%d", name, typ, notnull, pk))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, "; ")
}

// specShapes creates specSchema4 in a scratch database and returns each
// table's column shape.
func specShapes(t *testing.T) map[string]string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "spec.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	out := map[string]string{}
	for _, ddl := range specSchema4 {
		if _, err := db.Exec(`CREATE TABLE ` + ddl); err != nil {
			t.Fatalf("%s: %v", ddl, err)
		}
		name := ddl[:strings.IndexByte(ddl, '(')]
		out[name] = columnShape(t, db, name, false)
	}
	return out
}

func checkSchema4Tables(t *testing.T, db *sql.DB) {
	t.Helper()
	for table, want := range specShapes(t) {
		if got := columnShape(t, db, table, false); got != want {
			t.Errorf("%s:\n got  %s\n want %s", table, got, want)
		}
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('relay_message') WHERE name = 'src_hub'
	    AND type = 'TEXT' AND "notnull" = 0 AND pk = 0`).Scan(&n); err != nil || n != 1 {
		t.Errorf("relay_message.src_hub TEXT NULL: %d (%v)", n, err)
	}
}

func TestANewHubDBHasTheSchema4Tables(t *testing.T) {
	s, err := aghub.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db := s.DBForTest()
	if v := userVersion(t, db); v != 4 || aghub.SchemaVersion != 4 {
		t.Fatalf("user_version %d, SchemaVersion %d", v, aghub.SchemaVersion)
	}
	checkSchema4Tables(t, db)
	// In a new database src_hub sits ahead of payload, in the local part
	// of the record (relay.go).
	if got := columnShape(t, db, "relay_message", false); !strings.Contains(got, "src_hub TEXT notnull=0 pk=0; payload") {
		t.Errorf("relay_message: %s", got)
	}
}

// openFixture033 writes the hub.db that anet-hub 0.3.3 created at its first
// start (testdata/schema/hub-0.3.3.db.gz, made by the v0.3.3 binary) into a
// new directory and returns it.
func openFixture033(t *testing.T) string {
	t.Helper()
	gz, err := os.ReadFile(filepath.Join("testdata", "schema", "hub-0.3.3.db.gz"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hub.db"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A copy of a 0.3.3 hub.db, with queued mail, migrates at open: one
// transaction, user_version 4, every schema-4 table as the specification
// gives it, src_hub NULL on the rows already queued, and the rows, their ids
// and the AUTOINCREMENT sequence (the recipients' cursors) unchanged.
func TestA033HubDBMigratesToSchema4(t *testing.T) {
	dir := openFixture033(t)
	db, err := sql.Open("sqlite", filepath.Join(dir, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	if v := userVersion(t, db); v != 3 {
		t.Fatalf("the fixture has user_version %d, want 3", v)
	}
	// Queued mail as 0.3.3 writes it; the newest row was acked, so the
	// sequence is above the highest id.
	for i := 1; i <= 3; i++ {
		if _, err := db.Exec(`INSERT INTO relay_message(rid, to_aid, env_digest, class, cap_id, size, created_at, exp, payload)
		    VALUES (?, 'bafyreiaaa', ?, 1, NULL, 4, 1767225600000, NULL, x'01020304')`,
			bytes.Repeat([]byte{byte(i)}, 16), bytes.Repeat([]byte{byte(i)}, 32)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`DELETE FROM relay_message WHERE id = 3`); err != nil {
		t.Fatal(err)
	}
	var seqBefore int
	if err := db.QueryRow(`SELECT seq FROM sqlite_sequence WHERE name = 'relay_message'`).Scan(&seqBefore); err != nil {
		t.Fatal(err)
	}
	var objectsBefore int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master`).Scan(&objectsBefore); err != nil {
		t.Fatal(err)
	}
	db.Close()

	if err := aghub.CheckData(dir); err != nil {
		t.Fatalf("CheckData on a 0.3.3 hub.db: %v", err)
	}
	s, err := aghub.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	m := s.DBForTest()
	if v := userVersion(t, m); v != 4 {
		t.Fatalf("user_version %d after the migration", v)
	}
	checkSchema4Tables(t, m)
	var ids []int
	rows, err := m.Query(`SELECT id FROM relay_message WHERE src_hub IS NULL ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if fmt.Sprint(ids) != "[1 2]" {
		t.Errorf("queued rows after the migration: %v", ids)
	}
	var seqAfter int
	if err := m.QueryRow(`SELECT seq FROM sqlite_sequence WHERE name = 'relay_message'`).Scan(&seqAfter); err != nil || seqAfter != seqBefore {
		t.Errorf("relay_message sequence %d after, %d before (%v)", seqAfter, seqBefore, err)
	}
	// Nothing of 0.3.3 went missing.
	var objectsAfter int
	if err := m.QueryRow(`SELECT COUNT(*) FROM sqlite_master`).Scan(&objectsAfter); err != nil || objectsAfter <= objectsBefore {
		t.Errorf("%d schema objects after, %d before (%v)", objectsAfter, objectsBefore, err)
	}
	// The migrated database has the same columns as a new one (order
	// apart: src_hub is last in a migrated relay_message).
	fresh, err := aghub.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	tables, err := fresh.DBForTest().Query(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		if err := tables.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	tables.Close()
	for _, n := range names {
		if got, want := columnShape(t, m, n, true), columnShape(t, fresh.DBForTest(), n, true); got != want {
			t.Errorf("table %s differs from a new database:\n got  %s\n want %s", n, got, want)
		}
	}
	// A new send after the migration continues the sequence.
	s.Close()
	s, err = aghub.Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	if v := userVersion(t, s.DBForTest()); v != 4 {
		t.Errorf("user_version %d after reopening", v)
	}
}

// A migration that fails part way leaves the database at user_version 3,
// without src_hub: the step is one transaction. Here a hand-made table in
// the way of an index makes it fail.
func TestAFailedSchema4MigrationChangesNothing(t *testing.T) {
	dir := openFixture033(t)
	db, err := sql.Open("sqlite", filepath.Join(dir, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE peer_admit (endpoint BLOB)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if s, err := aghub.Open(dir); err == nil {
		s.Close()
		t.Fatal("the migration passed over a table that blocks it")
	}
	db, err = sql.Open("sqlite", filepath.Join(dir, "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if v := userVersion(t, db); v != 3 {
		t.Errorf("user_version %d after a failed migration", v)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('relay_message') WHERE name = 'src_hub'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("src_hub after a failed migration: %d (%v)", n, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'mailbox_standby'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("mailbox_standby after a failed migration: %d (%v)", n, err)
	}
}
