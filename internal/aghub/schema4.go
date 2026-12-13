package aghub

// Schema 4: the hub.db of ANetHub 0.4.0 (connectivity v2, sections 3.3.6,
// 3.4.6, 4.3.2 and 9.2). This file is the only migration of the release
// (work-package rule 10.1): it holds every table the release adds, those of
// the standby mailboxes and the federation event channel (WP-H2) and those
// of relay admission and tokens (WP-H3), and the one step that turns a 0.3.x
// hub.db (user_version 3) into a 0.4.0 one.
//
// The migration is additive and runs in one transaction: one column on
// relay_message, new tables and their indexes, then user_version 4. Nothing
// existing is rewritten, copied or backfilled, so the AUTOINCREMENT sequence
// of relay_message (the recipients' cursors) and every queued row stay as
// they were. The operator takes a backup first (deploy/hub-db-roll.sh, 9.2);
// going back to 0.3.3 means restoring that backup.

import (
	"database/sql"
	"fmt"
)

// schemaVersionMigratable is the user_version of the hub.db this release
// converts at open: the 0.3.x schema (core CORE-V4), user_version 3.
const schemaVersionMigratable = 3

// relayMessageSrcHub is the column schema 4 adds to relay_message (3.4.6):
// the AID of the hub that forwarded the row by /fed/v3/forward, NULL for a
// local send. It names a hub, never a sender. A new database has it in
// relay_message's CREATE statement, ahead of payload (relay.go); a migrated
// one gets it at the end of the row, so code reads it by name only.
const relayMessageSrcHub = `ALTER TABLE relay_message ADD COLUMN src_hub TEXT NULL`

// schema4Tables are the tables schema 4 adds. The DDL of the admission and
// token tables is exactly that of section 4.3.2 (rev 3) and the standby
// table that of section 3.3.6 step 7 (rev 3). relay_dack_via (rev 5) is
// created by peer_dack.go, whose statements the migration also runs.
var schema4Tables = []string{
	// Standby mailboxes (3.3.6). Coarse times only (N-4): notice_hour is
	// the witness notice's observed_at in unix hours, created_day and
	// exp_day are UTC days since 1970-01-01. Written only by POST
	// /v4/mailbox/standby (never by sub, poll or a key-set publication).
	`CREATE TABLE IF NOT EXISTS mailbox_standby (
	   aid TEXT PRIMARY KEY,
	   witness TEXT NOT NULL,
	   kel BLOB NOT NULL,
	   notice_hour INTEGER NOT NULL,
	   created_day INTEGER NOT NULL,
	   exp_day INTEGER NOT NULL
	 )`,
	// Relay admission (4.3.2, 4.3.3; WP-H3). origin is 'local' or
	// 'hub:<AID>'; exp is on a full hour; full_set marks the complete set a
	// propagated row last arrived in (N-10). No AID, no admission time.
	// peer_admit, peer_token_issued and peer_token_spent are WITHOUT ROWID
	// (H3 review M-3, SR-5, N-4): rows are stored in key order, not in
	// insertion order, so a copy of the database keeps neither the order in
	// which AIDs drew tokens nor the order of redemptions.
	`CREATE TABLE IF NOT EXISTS peer_admit (
	   endpoint BLOB NOT NULL,
	   origin TEXT NOT NULL,
	   exp INTEGER NOT NULL,
	   full_set BLOB NULL,
	   PRIMARY KEY (endpoint, origin)
	 ) WITHOUT ROWID`,
	// Tokens issued per AID and week: the count and the concatenated
	// SHA-256 of the requests counted, at most 4 (N-6).
	`CREATE TABLE IF NOT EXISTS peer_token_issued (
	   aid TEXT NOT NULL,
	   kid INTEGER NOT NULL,
	   n INTEGER NOT NULL,
	   reqs BLOB NOT NULL,
	   PRIMARY KEY (aid, kid)
	 ) WITHOUT ROWID`,
	// Spent tokens, with the endpoint for an idempotent redemption (N-6).
	`CREATE TABLE IF NOT EXISTS peer_token_spent (
	   kid INTEGER NOT NULL,
	   nonce BLOB NOT NULL,
	   endpoint BLOB NOT NULL,
	   PRIMARY KEY (kid, nonce)
	 ) WITHOUT ROWID`,
	// Published token keys, never changed (N-3).
	`CREATE TABLE IF NOT EXISTS peer_token_pub (
	   kid INTEGER PRIMARY KEY,
	   pub BLOB NOT NULL
	 )`,
	`CREATE TABLE IF NOT EXISTS peer_ban (
	   endpoint BLOB PRIMARY KEY,
	   until INTEGER NOT NULL
	 )`,
	// Advisory ban reports from other hubs, never applied automatically
	// (N-1); received_hour is the hour of receipt.
	`CREATE TABLE IF NOT EXISTS peer_ban_report (
	   endpoint BLOB NOT NULL,
	   reported_by TEXT NOT NULL,
	   until INTEGER NOT NULL,
	   received_hour INTEGER NOT NULL,
	   PRIMARY KEY (endpoint, reported_by)
	 )`,
	// Federated withdrawals a peer hub has not accepted yet (N-10).
	`CREATE TABLE IF NOT EXISTS peer_admit_outq (
	   peer TEXT NOT NULL,
	   endpoint BLOB NOT NULL,
	   PRIMARY KEY (peer, endpoint)
	 )`,
	`CREATE TABLE IF NOT EXISTS peer_token_ban (
	   aid TEXT PRIMARY KEY,
	   until INTEGER NOT NULL
	 )`,
}

// schema4Indexes serve the janitor and the per-origin and per-witness
// queries of the schema-4 tables; they are created after schema4Tables.
var schema4Indexes = []string{
	// Deletion at the end of exp_day (3.3.6) and the count per witness.
	`CREATE INDEX IF NOT EXISTS idx_mailbox_standby_exp ON mailbox_standby(exp_day)`,
	`CREATE INDEX IF NOT EXISTS idx_mailbox_standby_witness ON mailbox_standby(witness)`,
	// Expired admissions; rows of one origin (complete sets, the 100,000
	// rows per source hub, a hub that left the roster).
	`CREATE INDEX IF NOT EXISTS idx_peer_admit_exp ON peer_admit(exp)`,
	`CREATE INDEX IF NOT EXISTS idx_peer_admit_origin ON peer_admit(origin, exp)`,
	// Issued rows below the previous week (spent rows are keyed by kid).
	`CREATE INDEX IF NOT EXISTS idx_peer_token_issued_kid ON peer_token_issued(kid)`,
	`CREATE INDEX IF NOT EXISTS idx_peer_ban_until ON peer_ban(until)`,
	// Reports older than 30 days; the 1,000 active reports per reporter.
	`CREATE INDEX IF NOT EXISTS idx_peer_ban_report_hour ON peer_ban_report(received_hour)`,
	`CREATE INDEX IF NOT EXISTS idx_peer_ban_report_by ON peer_ban_report(reported_by, until)`,
	`CREATE INDEX IF NOT EXISTS idx_peer_token_ban_until ON peer_token_ban(until)`,
}

// schema4 is what a new database gets beside the 0.3.x parts of schema:
// the tables and indexes above (relay_message carries src_hub in its own
// CREATE statement there).
func schema4() []string {
	out := make([]string, 0, len(schema4Tables)+len(schema4Indexes))
	out = append(out, schema4Tables...)
	return append(out, schema4Indexes...)
}

// migrateSchema4 turns a 0.3.x hub.db into schema 4 inside tx, the
// transaction createSchema holds: src_hub on relay_message (unless a
// partial earlier attempt left it; the whole step is one transaction, so
// only a database written by hand can have it), the new tables and
// indexes, relay_dack_via, and user_version 4. A failure leaves the
// database at user_version 3, as it was.
func migrateSchema4(tx *sql.Tx) error {
	has, err := txHasColumn(tx, "relay_message", "src_hub")
	if err != nil {
		return fmt.Errorf("hub: schema 4: %w", err)
	}
	if !has {
		if _, err := tx.Exec(relayMessageSrcHub); err != nil {
			return fmt.Errorf("hub: schema 4: relay_message.src_hub: %w", err)
		}
	}
	stmts := append(schema4(), dackViaTable, dackViaIndex, dackViaPeerIndex)
	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("hub: schema 4: %w", err)
		}
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, SchemaVersion)); err != nil {
		return fmt.Errorf("hub: schema 4: %w", err)
	}
	return nil
}

// txHasColumn reports whether table has column, read through tx.
func txHasColumn(tx *sql.Tx, table, column string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	return n > 0, err
}
