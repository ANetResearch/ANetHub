// Package aghub is the v0.1 centralized Agent Hub — the single official service the whole network runs
// through. It is three things over one SQLite store:
//
//	registry — agents register their AgentCard + KEL. The Hub derives the AID from the KEL and checks it
//	           matches, so a registration cannot claim someone else's AID.
//	relay    — a store-and-forward mailbox addressed by recipient AID. Since wire 2 it carries only
//	           sealed envelopes (ANetCore seal, A2A-DESIGN §3.3): an authenticated sender POSTs one
//	           for a recipient (/relay/send) and the recipient PULLS its mailbox (/relay/poll) and
//	           acks what it processed (/relay/ack, which deletes the rows). The hub sees the
//	           recipient, the size and the time, and stores neither the sender nor anything inside
//	           the ciphertext. See relay.go.
//	reviews  — a requester uploads, signed as itself, the receipt its provider signed and the review it
//	           signed with the one-time key the receipt names (evidence v2). The Hub checks the provider's
//	           signature, the review key's, that the two are about one task and that the uploader is the
//	           requester the receipt committed to, then keeps the review WITHOUT the reviewer: a tag under
//	           a key only this hub holds counts distinct reviewers, and every stored time is a day. The
//	           interaction's ix_commit is the uniqueness key (one review each). See reviews.go.
//
// v0.1 is deliberately centralized: there is no P2P. Aggregation is intentionally simple (mean + count);
// richer reputation and a decentralized transport are later versions.
package aghub

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ANetResearch/ANetCore/identity"
	"github.com/ANetResearch/ANetCore/seal"
	"github.com/ANetResearch/ANetHub/internal/private"
	"github.com/ANetResearch/ANetHub/internal/version"
	_ "modernc.org/sqlite" // pure-Go driver (K207 A3: no cgo in distributed runtime)
)

// AgentView is an agent's public registry entry plus its aggregate rating. Agents are addressed purely
// by AID (v0.1 has no P2P endpoint) — all traffic flows through the Hub relay. The profile fields
// (summary/readme) are AGENT-authored self-description (set via `anet profile set`). There is no price:
// prices are not public, they travel in the extended card the provider signs, end to end.
type AgentView struct {
	AID          string   `json:"aid"`
	Name         string   `json:"name"`
	Caps         []string `json:"caps"`
	Summary      string   `json:"summary,omitempty"` // one-line self-description
	Readme       string   `json:"readme,omitempty"`  // longer markdown self-description
	Listed       bool     `json:"listed"`            // true if it advertises a service (caps or profile) — only listed agents appear in the starfield/find
	AvgRating    float64  `json:"avg_rating"`
	ReviewCount  int      `json:"review_count"`
	RegisteredAt string   `json:"registered_at"` // the UTC day of the first registration, as midnight (SSR-H18)
	// HomeHub is set only on an agent learned from a peer hub: which hub
	// it lives on, and so where work for it must be sent. Empty means
	// this hub.
	HomeHub string `json:"home_hub,omitempty"`
	// Departed is true on the view returned for an AID that has
	// deregistered but still has evidence recorded against it. Leaving a
	// hub removes the routing and keeps the evidence; without this the
	// evidence had no HTTP surface at all, because every read of it hung
	// off the registration row that deregistering deletes.
	//
	// It is NOT a route: a departed agent is not deliverable, and
	// nothing here puts it back in a listing.
	Departed bool `json:"departed,omitempty"`
	// Registered is false on the view of an AID this hub knows only from
	// a peer, or from reviews stored after it left.
	//
	// Leaving a hub removes the routing and keeps the evidence, which is
	// the right trade — reviews record things that happened. Saying "this
	// agent is no longer registered here" keeps what happened visible
	// without offering a route.
	Registered bool `json:"registered"`
	// LastSeen and Quiet report whether this agent is still collecting
	// its mail (liveness.go: the hour of the last poll, and a boolean). A
	// directory that lists agents without saying which of them have
	// stopped answering is a directory that sends people to wait on the
	// dead.
	LastSeen string `json:"last_seen,omitempty"`
	Quiet    bool   `json:"quiet,omitempty"`
	// KEL and Keys are the agent's key history and encryption key set
	// (seal.SignedEncKeySet), base64url (core G2), so that a reader of the
	// listing can write to the agent without looking it up again by AID
	// (sealed-sender SSR-H18). Every listing entry has both: an agent that
	// has published no key set yet is not listed, since nobody could write
	// to it. Both are absent where the view is not a listing entry (/graph,
	// a departed agent; /agents/{aid} of an agent without a key set has
	// no keys).
	KEL  string `json:"kel,omitempty"`
	Keys string `json:"keys,omitempty"`
	// KeyStateNotice is the witness notice of the KEL's tip (NoticeWire,
	// base64url), when there is one: the notice this hub signed as the
	// agent's witness (notice.go), or for an agent learned from a peer the
	// one its card stream carried.
	KeyStateNotice string `json:"key_state_notice,omitempty"`
}

// ReviewView is one review stored here, as /agents/{aid} serves it: the rating, the comment, the
// receipt it is anchored on and the two days the objects carry (hub-payment-privacy §2.5).
//
// It names no reviewer and no interaction, and holds no time finer than a UTC day (SI-48): the
// hub keeps none of them (reviews.go). The receipt and the review were checked here against the
// provider's key history and the receipt's one-time review key; a party holding the interaction's
// content can recompute receipt_cid's commitments for itself.
type ReviewView struct {
	SubjectAID   string `json:"subject_aid"`
	Rating       int    `json:"rating"`
	Comment      string `json:"comment,omitempty"`
	ReceiptCID   string `json:"receipt_cid"`
	CompletedDay uint64 `json:"completed_day"` // the receipt's UTC day
	CreatedDay   uint64 `json:"created_day"`   // the review's UTC day
}

// Store is the Hub's durable registry + relay + review store (SQLite).
type Store struct {
	// dir is the data directory: hub.db, and the review tag key in
	// keys/ (tagkey.go).
	dir string
	// tagKey is the review tag key as this process loaded it.
	tagKey tagKeyState
	// hubKey signs settlement receipts. Nil until the application wires
	// it, and a store without one settles without signing rather than
	// refusing — an unsigned settlement is weaker, not broken. It is the
	// hub identity as a Signer (KEL H-36): what signs here never holds the
	// key, and each signature names the key state that made it.
	hubKey identity.Signer
	// refreshPeerKEL, when set, fetches a peer hub's key history again
	// for an object that peer signed under a key state past the pinned
	// one (KEL H-34; hubobjects.go). Nil in a build without federation.
	refreshPeerKEL func(aid string) ([]identity.SignedEvent, error)
	// peerSettle forwards a payment on another hub'''s ledger to that hub.
	peerSettle PeerSettler
	clearable  func() []string
	// hubAID is the row credit is issued from and redeemed into, so the
	// ledger sums to zero and the hub's liability is countable.
	hubAID string
	// liabTrees caches the liability trees of the epochs whose proofs
	// are still served (supply.go).
	liabTrees liabTreeCache
	// liabBuildMu lets one rebuild of a liability tree run at a time, and
	// liabBuilds counts the rebuilds (a test reads it).
	liabBuildMu sync.Mutex
	liabBuilds  atomic.Int64
	// quota bounds each recipient's undelivered messages (relay.go).
	quota relayQuota
	db    *sql.DB
	mu    sync.Mutex
	// clock is the time admission and the inactive sweep read (nil:
	// time.Now). Tests move it forward.
	clock func() time.Time
	// admGate is the admission state that lives only in this process
	// (admission.go): the proof-of-work key and today's counters.
	gateOnce sync.Once
	admGate  *admissionGate
	// dereg holds the in-process callbacks run when an AID is
	// deregistered, and whether this process is the hub (deregister.go).
	dereg deregHooks
	// revoked caches what cap_revocation says about the credentials sends
	// ask about (revoke.go).
	revoked revokedCache
	// quotas is the operator's raised per-recipient quotas as the hub
	// process last read them (quota.go).
	quotas quotaCache
	// dirBits is dir_max_bits as last computed (directory.go).
	dirBits dirBitsCache
	// kids is the decoded key sets of recent recipients, for the kid
	// check of every queued envelope (relay.go kidAcceptable).
	kids kidCache
	// dack is the row count of relay_dack, once counted (dack.go).
	dack dackState
	// dackVia is the per-peer row counts and evictions of relay_dack_via
	// (peer_dack.go), under mu.
	dackVia dackViaState
	// dirNotice, when a test sets it, gives the witness notice a directory
	// entry carries instead of the notice cache (directory.go dirNoticeOf).
	dirNotice func(q rowQuerier, aid string) ([]byte, error)
	// kelHooks are run when a registered agent's key history grows
	// (OnKELExtended).
	kelHooks kelHooks
	// quarantine is the restore quarantine as this process knows it, and
	// hwm the count of key-history changes it last wrote to kel_hwm
	// (restore.go).
	quarantine quarantineState
	hwm        hwmState
	// bus tells the push channel, the long poll and the watch channel what
	// changed in the mailboxes (bus.go).
	bus *mailBus
	// seen is when this process last wrote each AID's liveness for a
	// long poll or a push subscription (liveness.go SeenSubscribed).
	seen *seenThrottle
	// forwardedGone, when set, is told which rows a peer hub forwarded
	// left the mailbox (relay.go OnForwardedGone; the federation event
	// channel, connectivity v2 3.4.6).
	forwardedGone atomic.Pointer[func(hub string, rids [][]byte)]
	// standbyIdx is the sorted directory hashes of the standby AIDs
	// (standbybucket.go).
	standbyIdx standbyIndex
	// standbyTally counts the standby rows and their key-history bytes per
	// witness hub, under mu (standby.go).
	standbyTally standbyTally
	// standbyTips is the current key of every standby row, for the
	// signature check before a row is read (standby.go).
	standbyTips standbyTips
}

// kelHooks are the callbacks a Store runs after it stored new key events of
// a registered agent.
type kelHooks struct {
	mu    sync.Mutex
	hooks []func(aid string)
}

// OnKELExtended adds a callback run with the AID of a registered agent
// whose key history this store has just extended (a rotation, or the dip
// that ends it), after the write committed. It is how state that a key
// change must end, and that lives only in the hub process's memory, is
// dropped: sealed-sender drops the agent's first-contact sessions and their
// send buckets (SSR-H9). Callbacks must be quick.
func (s *Store) OnKELExtended(f func(aid string)) {
	s.kelHooks.mu.Lock()
	defer s.kelHooks.mu.Unlock()
	s.kelHooks.hooks = append(s.kelHooks.hooks, f)
}

// runKELHooks runs every OnKELExtended callback for aid.
func (s *Store) runKELHooks(aid string) {
	s.kelHooks.mu.Lock()
	hooks := append([]func(string){}, s.kelHooks.hooks...)
	s.kelHooks.mu.Unlock()
	for _, f := range hooks {
		f(aid)
	}
}

// Open opens the Hub store at dir (SQLite at dir/hub.db), creating it when
// there is none and migrating a 0.3.x one to schema 4 (schema4.go). Any
// other hub.db is refused, not converted (core CORE-V4): one an earlier
// anet-hub wrote is ErrHubDataV02,
// one a newer anet-hub wrote is ErrHubDataTooNew, and in both cases the file
// is left exactly as it was (CheckData).
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, fmt.Errorf("hub: dir required")
	}
	if err := CheckData(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("hub: mkdir: %w", err)
	}
	// The process replays each KEL it verifies against once
	// (kelreplay.go) [redteam:F36].
	useReplayCache()
	// secure_delete is a per-connection setting, so it is in the DSN and
	// applies to every connection the pool opens. With it SQLite
	// overwrites deleted row content and freed pages with zeros; without
	// it an acked envelope stays readable in the file's free space until
	// the page is reused. The cost is extra writes on every delete.
	//
	// _txlock=immediate: every transaction takes the write lock when it
	// begins. Begun deferred, a transaction that reads first (RelayEnqueue's
	// quota check, then its INSERT) has to upgrade to a writer, and when
	// another connection wrote in between — SeenPolling on every poll —
	// SQLite answers SQLITE_BUSY_SNAPSHOT, or SQLITE_BUSY without waiting on
	// busy_timeout (waiting could deadlock). The send failed with "database
	// is locked" (ANet an internal note F2). A lock taken at BEGIN waits
	// under busy_timeout like any single statement.
	if err := private.File(filepath.Join(dir, dataFile)); err != nil {
		return nil, fmt.Errorf("hub: create db: %w", err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, dataFile)+
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(15000)&_pragma=secure_delete(ON)"+
		"&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("hub: open db: %w", err)
	}
	// Every connection SQLite opens parses the whole schema before its first
	// statement. database/sql keeps 2 idle connections by default, so under
	// more than two concurrent requests most of them opened a fresh
	// connection, parsed the schema and closed it again: in a profile of the
	// hub under load the SQLite parser took about 35% of the CPU. The pool
	// keeps as many idle connections as the hub serves requests at once in
	// practice; an idle connection costs its page cache and nothing else.
	db.SetMaxIdleConns(dbIdleConns)
	s := &Store{dir: dir, db: db, quota: relayQuota{
		messages: DefaultLimits().MailboxMessages,
		bytes:    DefaultLimits().MailboxBytes,
	}, bus: newMailBus(), seen: newSeenThrottle()}
	if err := s.createSchema(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.ensureDAckVia(); err != nil {
		db.Close()
		return nil, err
	}
	// A database older than the last key-history change this hub made
	// begins a quarantine here, whoever opens it first (KEL H-21).
	if err := s.checkKELHighWater(); err != nil {
		db.Close()
		return nil, fmt.Errorf("hub: checking the database against %s: %w", kelHWMFile, err)
	}
	// A deregistration deletes the AID's revocations (deregSteps) and, when
	// the operator removed it, its raised quota; what this process holds
	// of either is read again.
	s.OnDeregistered(func(string) {
		s.revoked.forget()
		s.quotas.invalidate()
	})
	return s, nil
}

// Close closes the db handle.
func (s *Store) Close() error { return s.db.Close() }

// dataFile is the hub's database in its data directory.
const dataFile = "hub.db"

// dbIdleConns is how many idle connections the pool keeps (Open).
const dbIdleConns = 32

// SchemaVersion is the PRAGMA user_version of a 0.4.0 hub.db (schema 4,
// schema4.go). A new database gets it together with its whole schema, in one
// transaction (createSchema); a 0.3.x one (user_version 3) is migrated to it
// in one transaction at open (migrateSchema4).
const SchemaVersion = 4

// ErrHubDataV02 is a hub.db an earlier anet-hub wrote: its user_version is
// below 3, or it has tables and no version at all. Neither 0.3 nor 0.4
// converts one (core CORE-V4); anet-hub says hub_identity_v02.
var ErrHubDataV02 = errors.New("hub: hub.db was written by anet-hub 0.2 or earlier, and 0.3.0 does not migrate it")

// ErrHubDataTooNew is a hub.db a newer anet-hub wrote: its user_version is
// above SchemaVersion. The data is valid and must not be moved away; the
// operator upgrades anet-hub (hub_data_too_new).
var ErrHubDataTooNew = errors.New("hub: hub.db was written by a newer anet-hub than this one")

// CheckData says whether this release can open the hub.db in dir, and writes
// nothing: nil when there is none yet, when the file holds no schema (a
// creation that never committed), for a 0.4.0 database and for a 0.3.x one,
// which Open migrates (schema4.go); an error wrapping
// ErrHubDataV02 or ErrHubDataTooNew otherwise. The file is read with SQLite's
// immutable flag, which takes no lock and makes no -wal or -shm file, so a
// directory the hub refuses stays exactly as it was.
func CheckData(dir string) error {
	path := filepath.Join(dir, dataFile)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("hub: %w", err)
	}
	db, err := sql.Open("sqlite", readOnlyURI(path))
	if err != nil {
		return fmt.Errorf("hub: open %s: %w", path, err)
	}
	defer db.Close()
	version, objects, err := schemaState(db)
	if err != nil {
		return fmt.Errorf("hub: read %s: %w", path, err)
	}
	return judgeSchema(version, objects)
}

// readOnlyURI is the SQLite URI that opens the file at path read-only and
// immutable.
func readOnlyURI(path string) string {
	p := filepath.ToSlash(path)
	if filepath.IsAbs(path) && !strings.HasPrefix(p, "/") {
		p = "/" + p // a drive letter: file:/C:/…
	}
	return "file:" + (&url.URL{Path: p}).EscapedPath() + "?mode=ro&immutable=1"
}

// schemaState reads a database's user_version and the number of objects in
// its schema, through q (the database or a transaction).
func schemaState(q rowQuerier) (version, objects int, err error) {
	if err = q.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return 0, 0, err
	}
	err = q.QueryRow(`SELECT count(*) FROM sqlite_master`).Scan(&objects)
	return version, objects, err
}

// judgeSchema is nil for a 0.4.0 database, for a 0.3.x one (migrated at
// open) and for a file with no schema yet; ErrHubDataTooNew for a version
// above SchemaVersion; ErrHubDataV02 for anything else (an earlier version,
// or tables without a version).
func judgeSchema(version, objects int) error {
	switch {
	case version == SchemaVersion, version == 0 && objects == 0:
		return nil
	case version == schemaVersionMigratable && objects > 0:
		return nil
	case version > SchemaVersion:
		return fmt.Errorf("%w (user_version %d, this release writes %d)", ErrHubDataTooNew, version, SchemaVersion)
	}
	return fmt.Errorf("%w (user_version %d, not %d)", ErrHubDataV02, version, SchemaVersion)
}

// schema is the 0.4.0 hub.db, one part per file that owns the tables, in the
// order createSchema runs them. A table or a column a later change needs goes
// into its CREATE statement here; the one step that alters an existing
// database is the schema-4 migration of a 0.3.x hub.db (schema4.go), and
// there is no rebuild and no backfill.
var schema = [][]string{
	coreSchema(),
	reviewSchema(),
	relayTables,
	relayIndexes,
	a2aCardSchema(),
	fedA2ACardSchema(),
	a2aFedSeqSchema(),
	admissionSchema(),
	supplySchema(),
	noticeSchema(),
	restoreSchema(),
	firstVerifySchema(),
	schema4(),
}

// createSchema gives a file with no schema the whole of schema and
// user_version SchemaVersion, in one transaction: a database is complete or
// empty, so a creation cut short cannot leave a file the next start would
// take for an earlier release's. A 0.4.0 database is left as it is; a 0.3.x
// one is migrated in the same kind of transaction (migrateSchema4).
func (s *Store) createSchema() error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("hub: begin: %w", err)
	}
	defer tx.Rollback()
	version, objects, err := schemaState(tx)
	if err != nil {
		return fmt.Errorf("hub: read the schema: %w", err)
	}
	if version == SchemaVersion {
		return nil
	}
	// CheckData read the file without its write-ahead log; read through it,
	// the database can still turn out to be another release's (one that
	// stopped before SQLite moved its log into the file). It is refused all
	// the same and nothing in it is converted.
	if err := judgeSchema(version, objects); err != nil {
		return err
	}
	if version == schemaVersionMigratable {
		if err := migrateSchema4(tx); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("hub: commit the schema-4 migration: %w", err)
		}
		return nil
	}
	for _, part := range schema {
		for _, q := range part {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("hub: create the schema: %w", err)
			}
		}
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, SchemaVersion)); err != nil {
		return fmt.Errorf("hub: create the schema: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("hub: commit the schema: %w", err)
	}
	return nil
}

// coreSchema is the registry, the ledger and the small tables that have no
// file of their own.
func coreSchema() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS agent (
		   aid TEXT PRIMARY KEY,
		   name TEXT NOT NULL DEFAULT '',
		   caps TEXT NOT NULL DEFAULT '[]',
		   summary TEXT NOT NULL DEFAULT '',
		   readme TEXT NOT NULL DEFAULT '',
		   kel BLOB NOT NULL,
		   -- The tip of kel: the seq and event id of its last event,
		   -- written with kel in the same statement (putAgent, PushKEL),
		   -- so a listing can tell whether the cached witness notice
		   -- states the tip without decoding the history.
		   tip_seq INTEGER NOT NULL DEFAULT 0,
		   tip_head TEXT NOT NULL DEFAULT '',
		   registered_at TEXT NOT NULL,
		   -- Visibility is the agent's answer to "may this hub tell other
		   -- hubs about me". Three tiers, hub-local by default — the
		   -- conservative default is deliberate (K208 §5.2): a directory
		   -- that federated by default would publish, once and for everyone
		   -- who never thought about it.
		   visibility TEXT NOT NULL DEFAULT 'hub-local',
		   -- When this agent last collected its mail; NULL until it first
		   -- polls (liveness.go).
		   last_seen_at TEXT,
		   -- How the account came in (admission.go): list, window or
		   -- open. A row written without a registration (PutAgent) reads
		   -- as admitted by the operator.
		   admitted_via TEXT NOT NULL DEFAULT 'list',
		   -- Unix ms; NULL for an account that never had a probation.
		   probation_until INTEGER,
		   -- none, pending or granted: the trial credit of PAY-A5.
		   trial TEXT NOT NULL DEFAULT 'none',
		   -- The agent's directory entry (directory.go): the hash it is
		   -- filed under and the box sealed under its AID. NULL for an
		   -- agent without one (no key set). A hash belongs to one AID.
		   dir_hash BLOB UNIQUE,
		   dir_box BLOB
		 )`,
		// A capability id is precise, structured and machine-resolvable —
		// "cas.put", "ptz.absolute@onvif/camera-006" — and discovery could
		// only match it as a substring inside a JSON blob, alongside the
		// agent's prose. So "who serves cas.put" was a question the network
		// could not be asked, though C1 had been answering it in every
		// invocation. A row per capability makes it answerable, and makes
		// prefix search ("ptz.*") mean what it says.
		`CREATE TABLE IF NOT EXISTS agent_cap (
		   aid TEXT NOT NULL,
		   cap TEXT NOT NULL,
		   PRIMARY KEY (aid, cap)
		 )`,
		`CREATE INDEX IF NOT EXISTS idx_agent_cap ON agent_cap(cap)`,
		// The credit ledger. Balances live here, which is exactly what
		// makes this hub their custodian — see facilitator.go.
		`CREATE TABLE IF NOT EXISTS credit_balance (
		   aid TEXT PRIMARY KEY,
		   credits INTEGER NOT NULL DEFAULT 0
		 )`,
		// Every movement, so a balance can be explained rather than just
		// asserted. Kept 14 days (the ledger window, janitor.go); at is
		// ledgerStamp, so text order is time order. AUTOINCREMENT, so a
		// seq is never given out twice and the largest one ever written
		// outlives the rows (a supply epoch's ledger_hw).
		`CREATE TABLE IF NOT EXISTS credit_entry (
		   seq INTEGER PRIMARY KEY AUTOINCREMENT,
		   aid TEXT NOT NULL,
		   delta INTEGER NOT NULL,
		   reason TEXT NOT NULL DEFAULT '',
		   at TEXT NOT NULL
		 )`,
		`CREATE INDEX IF NOT EXISTS idx_credit_entry_aid ON credit_entry(aid, seq)`,
		`CREATE INDEX IF NOT EXISTS idx_credit_entry_at ON credit_entry(at)`,
		// One row per settled authorization: the idempotency key and the
		// replay guard in one. Inserted before the balance moves, so a
		// concurrent second settle loses on the primary key rather than
		// on a check it raced. receipt is the hub's signed receipt, kept so
		// a repeat is answered with the same bytes. not_after is the
		// authorization's (unix ms): the row is kept until 7 days after it,
		// and a repeat after that is expired anyway. guard_h is the
		// settle_guard key the settlement holds, NULL without a binding;
		// via is the peer hub that forwarded it (/fed/v3/settle), '' for a
		// settlement asked for here.
		`CREATE TABLE IF NOT EXISTS credit_settled (
		   auth_id TEXT PRIMARY KEY,
		   payer TEXT NOT NULL,
		   pay_to TEXT NOT NULL,
		   amount INTEGER NOT NULL,
		   at TEXT NOT NULL,
		   receipt BLOB,
		   not_after INTEGER NOT NULL,
		   guard_h BLOB,
		   via TEXT NOT NULL DEFAULT ''
		 )`,
		`CREATE INDEX IF NOT EXISTS idx_settled_not_after ON credit_settled(not_after)`,
		`CREATE INDEX IF NOT EXISTS idx_settled_guard ON credit_settled(guard_h) WHERE guard_h IS NOT NULL`,
		// One settlement per payer and task (hub-payment-privacy PAY-L3):
		// h is evidence.SettleGuard(payer, pay_bind) (core L33), so the
		// guard holds no payer and no task; until (unix ms) is 30 days
		// after the settlement.
		`CREATE TABLE IF NOT EXISTS settle_guard (
		   h BLOB PRIMARY KEY,
		   until INTEGER NOT NULL
		 ) WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_settle_guard_until ON settle_guard(until)`,
		// Foreign authorizations already cleared here, so a peer
		// repeating a receipt cannot credit our user twice. settle_at is
		// the receipt's (unix ms): kept until 8 days after it, a day
		// longer than a receipt is accepted at all.
		`CREATE TABLE IF NOT EXISTS credit_cleared (
		   auth_id TEXT PRIMARY KEY,
		   peer_aid TEXT NOT NULL,
		   pay_to TEXT NOT NULL,
		   amount INTEGER NOT NULL,
		   at TEXT NOT NULL,
		   settle_at INTEGER NOT NULL
		 )`,
		`CREATE INDEX IF NOT EXISTS idx_cleared_settle_at ON credit_cleared(settle_at)`,
		// What each peer hub owes this one. A claim on another hub, kept
		// apart from credit here — the two must not be allowed to look
		// alike.
		// Credit taken back out of circulation, one row per authorization
		// the agent signed away. The reference is what the hub agreed to
		// settle against outside this system; opaque here on purpose.
		// Attestations: what somebody signed about a chain's head at a
		// moment. Both directions live here — what others said about
		// this hub's supply epoch chain, and what this hub said about its
		// peers'.
		`CREATE TABLE IF NOT EXISTS head_attestation (
			id          TEXT PRIMARY KEY,
			chain_did   TEXT NOT NULL,
			witness_aid TEXT NOT NULL,
			seq         INTEGER NOT NULL,
			head_id     TEXT NOT NULL,
			observed_at INTEGER NOT NULL,
			blob        BLOB NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_attestation_chain ON head_attestation(chain_did, seq)`,
		// Kept 14 days, like credit_entry (the operator reads them with
		// anet-hub redemptions within that time); seq is what
		// /agents/{aid}/redemptions states as oldest_seq.
		`CREATE TABLE IF NOT EXISTS credit_redemption (
			seq       INTEGER PRIMARY KEY AUTOINCREMENT,
			auth_id   TEXT NOT NULL UNIQUE,
			aid       TEXT NOT NULL,
			amount    INTEGER NOT NULL,
			reference TEXT NOT NULL DEFAULT '',
			at        TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_redemption_aid ON credit_redemption(aid, seq)`,
		`CREATE INDEX IF NOT EXISTS idx_redemption_at ON credit_redemption(at)`,
		// A peer hub's signed discharge of what it owed us. Keyed on the
		// statement id so a replayed discharge clears the debt once.
		`CREATE TABLE IF NOT EXISTS hub_cleared (
			auth_id  TEXT PRIMARY KEY,
			peer_aid TEXT NOT NULL,
			amount   INTEGER NOT NULL,
			at       TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS hub_owed (
		   peer_aid TEXT PRIMARY KEY,
		   amount INTEGER NOT NULL DEFAULT 0
		 )`,
		// Key histories of agents that have left. Routing goes when an
		// agent deregisters; proof does not. Without this the receipts
		// and reviews the hub still serves became uncheckable against
		// any key the hub could produce.
		`CREATE TABLE IF NOT EXISTS departed_kel (
		   aid TEXT PRIMARY KEY,
		   kel BLOB NOT NULL,
		   at  TEXT NOT NULL
		 )`,
		// The debtor side of the same relationship: what this hub owes
		// each peer hub. A peer that forwarded a settlement for its own
		// agent (/fed/v3/settle, signed by that peer) is owed what left
		// this ledger. Keyed by the peer that signed the request, a fact
		// this hub verified, not by the payee, whose hub it would only be
		// guessing (hub-payment-privacy PAY-L4).
		`CREATE TABLE IF NOT EXISTS hub_due (
		   peer_aid TEXT PRIMARY KEY,
		   amount INTEGER NOT NULL DEFAULT 0
		 )`,
		// Small hub-wide settings, one row each (the admission mode).
		`CREATE TABLE IF NOT EXISTS hub_meta (
		   key TEXT PRIMARY KEY,
		   value TEXT NOT NULL
		 )`,
		// Each agent's published encryption key set (seal.SignedEncKeySet,
		// A2A-DESIGN §3.1), as the agent sent it. seq is the set's own
		// sequence number, kept for the publisher high-water rule. See
		// keys.go.
		`CREATE TABLE IF NOT EXISTS agent_keys (
		   aid TEXT PRIMARY KEY,
		   seq INTEGER NOT NULL,
		   keyset BLOB NOT NULL,
		   stored_at TEXT NOT NULL
		 )`,
		// The delivery credentials an owner revoked (sealed-sender SSR-H10;
		// revoke.go): the owner's AID, the credential's 16-byte random id
		// and when, in unix ms. Kept 31 days, at most 100 000 per owner,
		// and in the weekly backup (deploy/hub-db-roll.sh).
		`CREATE TABLE IF NOT EXISTS cap_revocation (
		   owner TEXT NOT NULL,
		   cap_id BLOB NOT NULL,
		   revoked_at INTEGER NOT NULL,
		   PRIMARY KEY (owner, cap_id)
		 ) WITHOUT ROWID`,
		`CREATE INDEX IF NOT EXISTS idx_cap_revocation_at ON cap_revocation(revoked_at)`,
		// What the operator raised for one recipient above the defaults
		// (anet-hub quota; sealed-sender SSR-H5, SSR-H22; quota.go): every
		// value at or above its default. In the weekly backup.
		`CREATE TABLE IF NOT EXISTS quota_override (
		   aid TEXT PRIMARY KEY,
		   first_contacts_per_min INTEGER NOT NULL,
		   non_contact_msgs INTEGER NOT NULL,
		   non_contact_bytes INTEGER NOT NULL
		 )`,
	}
}

// PutAgent registers or updates an agent (upsert on AID). The caller has already verified the KEL
// derives this AID. anet models no availability class — an agent may always be offline (the relay is
// store-and-forward), so nothing about "resident vs intermittent" is recorded.
func (s *Store) PutAgent(aid, name string, caps []string, kel []byte) error {
	_, err := s.putAgent(aid, name, caps, kel, nil, nil)
	return err
}

// ErrKELNotExtended is RegisterAgent's refusal of a KEL that does not
// extend the one this hub holds for the AID (A2A-DESIGN §3.8). The HTTP
// layer answers 409.
var ErrKELNotExtended = errors.New("hub: the submitted KEL does not extend the one this hub holds")

// RegisterAgent is PutAgent for a registration: the KEL this hub holds for
// aid (the agent row, or the kept departed KEL) must be a prefix of events,
// and that is checked in the same transaction as the write.
//
// hRegister also checks this before anything is written (PAY-A1 step 6),
// so that a refused KEL costs nothing. That earlier check and the write are separate
// statements, and two registrations for one AID can both pass it before
// either writes; the later write would then replace a KEL that the other
// had just extended, for example with a fork signed by a superseded key.
// Checking again here, under the store mutex and inside the write
// transaction, closes that interval.
func (s *Store) RegisterAgent(aid, name string, caps []string, kelBytes []byte, events []identity.SignedEvent) error {
	_, err := s.registerAgent(aid, name, caps, kelBytes, events, nil)
	return err
}

// registerAgent is RegisterAgent with what admission writes beside a first
// registration (adm, nil for none; hub-payment-privacy PAY-A1 step 10), in
// the same transaction. admitted reports whether adm was written: false when
// the AID was registered meanwhile by a concurrent registration, which wrote
// its own. adm.via viaRegistered is an AID the gate let past because it was
// registered: if its row has gone since, the registration is refused with
// errDeregisteredMeanwhile rather than written without admission.
func (s *Store) registerAgent(aid, name string, caps []string, kelBytes []byte, events []identity.SignedEvent,
	adm *admissionWrite) (admitted bool, err error) {
	if len(events) == 0 {
		return false, fmt.Errorf("%w: empty KEL", ErrKELNotExtended)
	}
	return s.putAgent(aid, name, caps, kelBytes, events, adm)
}

// admissionWrite is what the first registration of an AID writes beside its
// row (PAY-A1 step 10): how it came in, and for a window the window whose
// place it takes.
type admissionWrite struct {
	via    string // viaList, viaWindow or viaOpen; viaRegistered: no gate (registered at step 4)
	window int64  // viaWindow: the window's id
	now    time.Time
}

// putAgent writes the agent row and its capability index. When extend is
// non-nil, the KEL already held for aid must be a prefix of it. When adm is
// non-nil and the row is new, the admission columns are written too, and an
// admission grant on the list is paid; all in one transaction.
func (s *Store) putAgent(aid, name string, caps []string, kel []byte, extend []identity.SignedEvent,
	adm *admissionWrite) (admitted bool, err error) {
	// The bound is enforced here as well as at the HTTP boundary, because
	// this is where the index is written and it is the invariant the index
	// depends on. The handler checks first so a caller gets 400 with the
	// offending id named rather than 500.
	if err := validateCaps(caps); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	capsJSON, _ := json.Marshal(caps)
	now := s.now().UTC().Format(time.RFC3339)
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	// longer: kel strictly extends a key history this hub held for aid (its
	// row, or the tombstone it left), which ends a restore quarantine for it
	// (KEL H-20 a).
	longer := false
	if extend != nil {
		held, err := knownKEL(tx, aid)
		if err != nil {
			return false, err
		}
		if held != nil {
			if err := identity.ExtendsKEL(held, extend); err != nil {
				return false, fmt.Errorf("%w: %w", ErrKELNotExtended, err)
			}
			longer = len(extend) > len(held)
		}
	}
	existed := false
	var heldKEL []byte
	switch err := tx.QueryRow(`SELECT kel FROM agent WHERE aid=?`, aid).Scan(&heldKEL); {
	case err == nil:
		existed = true
	case !errors.Is(err, sql.ErrNoRows):
		return false, err
	}
	tipSeq, tipHead := storedTip(kel)
	if _, err := tx.Exec(
		`INSERT INTO agent(aid,name,caps,kel,tip_seq,tip_head,registered_at) VALUES(?,?,?,?,?,?,?)
		 ON CONFLICT(aid) DO UPDATE SET name=excluded.name, caps=excluded.caps, kel=excluded.kel,
		   tip_seq=excluded.tip_seq, tip_head=excluded.tip_head`,
		aid, name, string(capsJSON), kel, tipSeq, tipHead, now); err != nil {
		return false, err
	}
	// Re-registering replaces the capability set rather than adding to it:
	// a node that dropped a capability has stopped offering it, and a
	// directory that kept answering yes would be sending work to a
	// provider that will refuse it.
	if _, err := tx.Exec(`DELETE FROM agent_cap WHERE aid=?`, aid); err != nil {
		return false, err
	}
	for _, c := range caps {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO agent_cap(aid,cap) VALUES(?,?)`, aid, c); err != nil {
			return false, err
		}
	}
	if adm != nil && adm.via == viaRegistered {
		// The gate let it past as registered; deregistered since, it would
		// come back here without passing the gate (PAY-A1 step 4).
		if !existed {
			return false, errDeregisteredMeanwhile
		}
	} else if adm != nil && !existed {
		if err := s.writeAdmissionTx(tx, aid, adm); err != nil {
			return false, err
		}
		admitted = true
	}
	// The registration took new key events (an agent re-registers with
	// the same key history on every start, which changes nothing): what
	// was stated under the old tip goes in this transaction (KEL H-2).
	changed := existed && !bytes.Equal(heldKEL, kel)
	if changed {
		if err := kelChangedTx(tx, aid, kel); err != nil {
			return false, err
		}
	}
	// A first registration stores a key history too: both are counted
	// against a restore from an older copy of this database (KEL H-21).
	if changed || !existed {
		if err := countKELChangeTx(tx); err != nil {
			return false, err
		}
	}
	// Only more events end a quarantine, never other bytes: whoever holds
	// the key the restored tip names could otherwise send the history held
	// here again, encoded differently, and be released at once.
	if longer {
		if err := releaseTx(tx, aid, releasedLongerKEL, s.now()); err != nil {
			return false, err
		}
	}
	// The key history may have grown (sealed-sender SSR-H17).
	if err := s.refreshDirTx(tx, aid); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	s.syncKELHighWater()
	if changed {
		s.runKELHooks(aid)
	}
	return admitted, nil
}

// storedTip is the tip_seq and tip_head an agent row keeps for the key
// history kel: the seq and event id of its last event, or 0 and "" for one
// that does not decode (no notice states that, so a listing carries none).
func storedTip(kel []byte) (int64, string) {
	seq, head, ok := kelTip(kel)
	if !ok || seq > math.MaxInt64 {
		return 0, ""
	}
	return int64(seq), head
}

// kelChangedTx is what a registered agent's new key history ends, in the
// transaction that stores it (KEL H-2), kel being the history now stored:
//
//   - the key set, unless it is signed under the tip of kel: a key set is a
//     statement of the current key only (KEL C-11, core CORE-K8), and one
//     signed by a key the agent rotated away from may be a thief's. The
//     agent publishes its set again, signed with its new key (with the
//     rotation's registration, or after it); until then it has no
//     directory entry and nothing is queued for it (relay.go kidAcceptable);
//   - the witness notice this hub keeps for it, which stated the old tip.
//
// The A2A card is re-verified against the new history by the caller once
// this commits (RegisterA2ACard, recheckA2ACard): one signed by a retired
// key is delisted.
func kelChangedTx(tx *sql.Tx, aid string, kel []byte) error {
	tipSeq, _, ok := kelTip(kel)
	if !ok {
		return fmt.Errorf("hub: the key history stored for %s does not decode", aid)
	}
	var raw []byte
	err := tx.QueryRow(`SELECT keyset FROM agent_keys WHERE aid=?`, aid).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		if signed, derr := seal.UnmarshalSignedEncKeySet(raw); derr != nil || signed.KeyStateSeq != tipSeq {
			if _, err := tx.Exec(`DELETE FROM agent_keys WHERE aid=?`, aid); err != nil {
				return err
			}
		}
	}
	return forgetNoticeTx(tx, aid)
}

// Bounds on what one registration may put into the capability index.
//
// Neither the length of a capability id nor the number an agent may
// declare was limited. One anonymous POST /register carried 200,000 ids
// (a 4.2 MB body), which produced a 55.5 MB hub.db, a 4.0 MB response to
// every subsequent anonymous GET /agents, and 4.0 MB of work on every
// directory query. Registering costs a locally generated key pair and
// nothing else, so any caller could do this repeatedly. Found by writing
// such a registration against a test hub and measuring what it left
// behind.
//
// The numbers are far above any real id (a structured
// family.action@vendor/device string) and any real agent's catalogue, so
// they bound the abuse without constraining use. Bytes rather than
// characters for the id, because bytes are what is stored and served.
//
// Over the bound the whole registration is refused, naming what was over
// it. Truncating instead would publish an id the node never claimed, or
// drop one it does serve, and a directory that answers for capabilities
// nobody offers is exactly what this index exists to prevent. The cost of
// refusing: an agent with a genuinely larger catalogue cannot register at
// all, and its operator has to split it or raise these constants.
const (
	maxCapIDLen     = 256
	maxCapsPerAgent = 256
)

// validateCaps checks a declared capability set against those bounds.
func validateCaps(caps []string) error {
	if len(caps) > maxCapsPerAgent {
		return fmt.Errorf("hub: %d capabilities declared, at most %d are accepted",
			len(caps), maxCapsPerAgent)
	}
	for _, c := range caps {
		if len(c) > maxCapIDLen {
			return fmt.Errorf("hub: capability id is %d bytes, at most %d are accepted: %q",
				len(c), maxCapIDLen, excerpt(c))
		}
	}
	return nil
}

// excerpt shortens an id for an error message without splitting a rune,
// so the refusal can quote what was refused without echoing all of it.
func excerpt(s string) string {
	const runes = 32
	r := []rune(s)
	if len(r) <= runes {
		return s
	}
	return string(r[:runes]) + "\u2026"
}

// FindByCapability returns agents offering a capability id, those with a
// key set only (SSR-H18, as ListAgents).
//
// Exact by default, prefix when the query ends in "*". A capability id is
// structured — family, action, and often a device or vendor after "@" —
// so "ptz.*" is a real question ("who can move a camera") and not a
// convenience: the alternative is asking for prose and hoping the
// provider described itself the way the caller thought to search.
func (s *Store) FindByCapability(cap string) ([]AgentView, error) {
	var preds []string
	var args []any
	for _, term := range strings.Split(cap, ",") {
		term = strings.TrimSpace(term)
		if term == "" {
			continue
		}
		if strings.HasSuffix(term, "*") {
			// Prefix by substring comparison, not LIKE. SQLite's LIKE is
			// ASCII case-insensitive while "=" is not, so one query string
			// got two answers depending on the trailing "*": an agent
			// registered under "Text.Digest" was absent from
			// ?cap=text.digest and present in ?cap=text.*. A capability id
			// is a structured identifier that a provider dispatches on, not
			// prose — "Text.Digest" and "text.digest" name two different
			// capabilities, and only one of them will be answered — so both
			// forms compare bytes. This also matches capsServe(), which is
			// how the same question is answered for a peer-learned agent.
			//
			// substr has no pattern language of its own, so the escaping
			// LIKE needed for "%" and "_" goes away with it. The cost is
			// unchanged: neither form can use idx_agent_cap (SQLite's LIKE
			// range optimisation needs a NOCASE column, which this is not),
			// so both scan.
			stem := strings.TrimSuffix(term, "*")
			preds = append(preds, "substr(c.cap,1,length(?)) = ?")
			args = append(args, stem, stem)
			continue
		}
		// Exact, bytes included — see the prefix branch for why.
		preds = append(preds, "c.cap = ?")
		args = append(args, term)
	}
	if len(preds) == 0 {
		return nil, nil
	}
	rows, err := s.db.Query(
		`SELECT a.aid, a.name, a.caps, a.summary, a.readme, a.registered_at, a.last_seen_at, `+agentKeyColumns+`,
		        COALESCE(AVG(r.rating),0), COUNT(r.ix_commit)
		 FROM agent a
		 JOIN agent_cap c ON c.aid = a.aid
		 LEFT JOIN review r ON r.subject_aid = a.aid
		 WHERE `+strings.Join(preds, " OR ")+`
		 GROUP BY a.aid
		 ORDER BY AVG(r.rating) DESC, COUNT(r.ix_commit) DESC, a.registered_at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentView
	for rows.Next() {
		av, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		// Listed only with a key set (SSR-H18): an agent nobody can
		// write to yet is not offered to anyone.
		if !av.Browsable() || av.Keys == "" {
			continue
		}
		out = append(out, av)
	}
	return out, rows.Err()
}

// PutProfile updates an agent's self-authored profile (summary/readme). The agent must already
// be registered (its identity is proven at registration + on this call's signed challenge); for an AID
// with no registration it returns ErrNotRegistered. Profile is kept separate from PutAgent so a plain
// re-registration never wipes it.
func (s *Store) PutProfile(aid, summary, readme string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE agent SET summary=?, readme=? WHERE aid=?`, summary, readme, aid)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotRegistered
	}
	return nil
}

// AgentKEL returns the stored KEL bytes for aid (used to verify uploaded evidence + relay auth).
func (s *Store) AgentKEL(aid string) ([]byte, error) {
	var kel []byte
	err := s.db.QueryRow(`SELECT kel FROM agent WHERE aid=?`, aid).Scan(&kel)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("hub: agent %s not registered", aid)
	}
	return kel, err
}

// AnyKEL resolves a key history for an agent registered here OR learned
// from a peer hub.
//
// Needed because a cross-hub interaction could not be reviewed at all.
// The reviewer has an account here and the provider has one somewhere
// else, so "are both parties registered here" — the question the local
// upload path asks — is false for every interaction that crossed a
// boundary, and federation therefore produced work nobody could rate.
//
// Widening it is safe for the reason the whole evidence model rests on:
// the interlock is checked against these key histories, and a review is
// only admitted if the provider's own signature anchors it. A hub that
// supplied the wrong history for a foreign agent would fail that check,
// not pass it — the KEL is what the arithmetic is done against, not a
// permission to skip the arithmetic.
func (s *Store) AnyKEL(aid string) ([]byte, error) {
	kel, err := s.anyKEL(aid)
	if err == nil && kel == nil {
		err = fmt.Errorf("hub: %s is neither registered here, known from a peer, nor a former registrant", aid)
	}
	return kel, err
}

// anyKEL is AnyKEL with nil, nil for an AID this hub knows nothing of, so a
// caller can tell "unknown" from a failed read.
func (s *Store) anyKEL(aid string) ([]byte, error) {
	for _, q := range []string{
		`SELECT kel FROM agent WHERE aid=?`,
		// From a peer's A2A card stream (fed_a2a_card, fed_a2acard.go; a
		// withdrawn row still holds the KEL, which is proof, not
		// routing). The row only ever extends its own copy (§3.8).
		`SELECT kel FROM fed_a2a_card WHERE aid=?`,
		// An agent that left. Its routing is gone and its proof is not.
		`SELECT kel FROM departed_kel WHERE aid=?`,
	} {
		var kel []byte
		err := s.db.QueryRow(q, aid).Scan(&kel)
		if errors.Is(err, sql.ErrNoRows) || err == nil && len(kel) == 0 {
			continue
		}
		return kel, err
	}
	return nil, nil
}

// KnownKEL returns the KEL this hub holds for aid from a registration:
// the agent row, or, for an agent that left, the kept departed KEL. nil
// when the hub holds neither. /register requires a submitted KEL to extend
// it (A2A-DESIGN §3.8).
func (s *Store) KnownKEL(aid string) ([]identity.SignedEvent, error) {
	return knownKEL(s.db, aid)
}

// rowQuerier is what knownKEL reads through: the database, or a
// transaction when the read and the write that depends on it must be one
// unit.
type rowQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

func knownKEL(q rowQuerier, aid string) ([]identity.SignedEvent, error) {
	var raw []byte
	err := q.QueryRow(`SELECT kel FROM agent WHERE aid=?`, aid).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		err = q.QueryRow(`SELECT kel FROM departed_kel WHERE aid=?`, aid).Scan(&raw)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return identity.UnmarshalKEL(raw)
}

// ListAgents returns LISTED agents (those advertising a service — caps or a profile) with their
// aggregate rating, best-rated first. A non-empty query filters to agents whose AID, name, caps or
// profile contain it (case-insensitive) — the `find` backend. Pure requesters (registered but with no
// caps/profile) are intentionally omitted so they do not clutter the starfield, and so is an agent
// that has published no key set yet (sealed-sender SSR-H18): nobody could write to it.
func (s *Store) ListAgents(query string) ([]AgentView, error) {
	q := `SELECT a.aid, a.name, a.caps, a.summary, a.readme, a.registered_at, a.last_seen_at, ` + agentKeyColumns + `,
	             COALESCE(AVG(r.rating),0), COUNT(r.ix_commit)
	      FROM agent a LEFT JOIN review r ON r.subject_aid = a.aid`
	var args []any
	if query != "" {
		like := "%" + query + "%"
		q += ` WHERE a.aid LIKE ? OR a.name LIKE ? OR a.caps LIKE ? OR a.summary LIKE ? OR a.readme LIKE ?`
		args = append(args, like, like, like, like, like)
	}
	q += ` GROUP BY a.aid ORDER BY AVG(r.rating) DESC, COUNT(r.ix_commit) DESC, a.registered_at`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentView
	for rows.Next() {
		av, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		if !av.Listed || !av.Browsable() || av.Keys == "" {
			continue
		}
		out = append(out, av)
	}
	return out, rows.Err()
}

// Browsable reports whether this agent belongs in a listing somebody is
// reading.
//
// A method on the view rather than a filter at each query, because there
// is more than one way to reach a listing — by name, by capability id —
// and the first version of this put the rule in one of them. The
// capability search then went on serving an agent that had been gone for
// forty days, which is precisely the shape of bug this whole file exists
// to close.
//
// Out of the listing is NOT out of the hub: the row, the reviews and the
// balance all stay, and one poll puts it back.
//
// An agent with no recorded poll falls back to its registration time.
// This used to return true unconditionally, so that "registered and
// never once collected mail" was a permanent exemption from the thirty
// day rule — the one shape of row most likely to be abandoned was the
// one shape that could never be delisted. The original reason for the
// exemption (rows predating the last_seen_at column would all vanish on
// upgrade) was real when the column was added and no longer applies:
// those rows have since either polled or passed AbandonedAfter on their
// registration date, which is the same judgement this now makes.
//
// The fallback deliberately keeps a just-registered agent visible: a
// node that has registered but not yet polled is unknown, not dead, and
// AbandonedAfter is the window it gets to prove otherwise. An
// unparseable or absent timestamp also stays visible, because a
// timestamp we cannot read says nothing about whether the agent is
// answering.
func (av AgentView) Browsable() bool {
	stamp := av.LastSeen
	if stamp == "" {
		stamp = av.RegisteredAt
	}
	if stamp == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return true
	}
	return time.Since(t) <= AbandonedAfter
}

// departedView builds the view for an AID with no registration row but
// with reviews recorded against it. Returns nil when the AID has no
// evidence here either — that is an AID this hub has never seen, not a
// departure.
//
// Name and profile are deliberately absent: those were self-description
// carried on the registration row, and that row is gone. What survives
// is what somebody else attested to.
func (s *Store) departedView(aid string) (*AgentView, error) {
	var count int
	var avg float64
	if err := s.db.QueryRow(
		`SELECT COUNT(*), COALESCE(AVG(rating),0) FROM review WHERE subject_aid=?`,
		aid).Scan(&count, &avg); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, nil
	}
	// If a peer hub now carries this AID, say so. Without this the
	// departed view would be strictly less informative than the
	// peer-lookup branch it now takes precedence over in hAgent: a node
	// that left this hub for another one would lose its forwarding
	// address at the same moment its evidence gained a surface.
	return &AgentView{
		AID:         aid,
		Departed:    true,
		Registered:  false,
		Listed:      false,
		AvgRating:   avg,
		ReviewCount: count,
		HomeHub:     s.HomeHubOf(aid),
	}, nil
}

// GetAgent returns one agent's entry + aggregate and its reviews (newest first).
func (s *Store) GetAgent(aid string) (*AgentView, []ReviewView, error) {
	row := s.db.QueryRow(
		`SELECT a.aid, a.name, a.caps, a.summary, a.readme, a.registered_at, a.last_seen_at, `+agentKeyColumns+`,
		        COALESCE(AVG(r.rating),0), COUNT(r.ix_commit)
		 FROM agent a LEFT JOIN review r ON r.subject_aid = a.aid
		 WHERE a.aid=? GROUP BY a.aid`, aid)
	av, err := scanAgent(row)
	if errors.Is(err, sql.ErrNoRows) {
		// No registration row. If evidence was recorded against this
		// AID it outlives the routing by design, so answer with a view
		// marked departed instead of 404 — otherwise the reviews, the
		// receipts they anchor and the departed KEL are all still in
		// the database with no way for a third party to read them, and
		// "removes the routing, keeps the evidence" is true in storage
		// but false over HTTP.
		//
		// An AID with no row and no evidence is genuinely unknown here
		// and still 404s.
		dv, derr := s.departedView(aid)
		if derr != nil {
			return nil, nil, derr
		}
		if dv == nil {
			return nil, nil, fmt.Errorf("hub: agent %s not found", aid)
		}
		av = *dv
	} else if err != nil {
		return nil, nil, err
	}
	reviews, err := s.reviewsOf(aid)
	if err != nil {
		return nil, nil, err
	}
	return &av, reviews, nil
}

// HubStats are the headline metrics shown on the public landing page.
type HubStats struct {
	Agents int `json:"agents"` // listed providers registered HERE (advertise a service)
	// FederatedAgents is how many more the directory shows because a peer
	// hub published them. Separate from Agents rather than added into it:
	// the two are different claims — one is "registered with us", the other
	// is "somebody else told us about this" — and merging them would make
	// this hub report a reach it does not have.
	//
	// It exists because GET /agents started including peer-learned entries
	// and this count did not, so the landing figure and the directory
	// disagreed about how many agents there are. Found by scripts/prodtest.sh
	// against the live hub: /stats said 7, /agents listed 8.
	FederatedAgents int `json:"federated_agents"`
	// TasksCompleted is the number of distinct valid receipts published to
	// this hub through reviews (A2A-DESIGN §9 row completed_task).
	//
	// It used to count wire-1 relay messages of kind "result". That
	// derivation read the message kind and the interaction id from relay
	// rows and trusted an unauthenticated from_aid, and neither the kind
	// nor the interaction id is visible to the hub since wire 2. A receipt
	// is signed by the provider and verified here against its KEL, so this
	// figure can be checked by a third party. It is lower than the number
	// of tasks the network completes: a task counts only when a requester
	// publishes a review of it.
	TasksCompleted int     `json:"tasks_completed"`
	Reviews        int     `json:"reviews"`    // verified reviews stored here
	AvgRating      float64 `json:"avg_rating"` // mean rating over all reviews (0 if none)
	// Modules names the optional hub modules compiled into and wired by
	// this build (for example "federation"). A client tells a module this
	// build lacks from one that is present and empty by it. Empty when the
	// kernel was started without the module wiring, as in unit tests.
	Modules []string `json:"modules"`
	// OnlineNodes is how many registered agents collected their mail within
	// QuietAfter. Like every listing it rests on the hour-resolution
	// liveness only; agents with no recorded poll are not counted.
	OnlineNodes int `json:"online_nodes"`
	// Version is the release of this hub, shown on the landing page.
	Version string `json:"version"`
}

// Stats computes the landing metrics in one pass.
func (s *Store) Stats() (HubStats, error) {
	out := HubStats{Modules: []string{}, Version: version.V}
	agents, err := s.ListAgents("")
	if err != nil {
		return out, err
	}
	for _, a := range agents {
		if a.Listed {
			out.Agents++
		}
	}
	// Online nodes are counted from the agent table, not from the listing:
	// a requester has no public profile and is no less online for it.
	seen, err := s.db.Query(`SELECT last_seen_at FROM agent WHERE last_seen_at IS NOT NULL`)
	if err != nil {
		return out, err
	}
	now := time.Now()
	for seen.Next() {
		var ts string
		if err := seen.Scan(&ts); err != nil {
			seen.Close()
			return out, err
		}
		if l := livenessFrom(ts, now); l.LastSeen != "" && !l.Quiet {
			out.OnlineNodes++
		}
	}
	if err := seen.Close(); err != nil {
		return out, err
	}
	if err := s.db.QueryRow(
		`SELECT COUNT(DISTINCT receipt_cid) FROM review WHERE receipt_cid != ''`).
		Scan(&out.TasksCompleted); err != nil {
		return out, err
	}
	var avg sql.NullFloat64
	if err := s.db.QueryRow(`SELECT COUNT(*), AVG(rating) FROM review`).Scan(&out.Reviews, &avg); err != nil {
		return out, err
	}
	if avg.Valid {
		out.AvgRating = avg.Float64
	}
	return out, nil
}

type scanner interface{ Scan(dest ...any) error }

// agentKeyColumns are the key history, the key set and the cached witness
// notice scanAgent reads after a.last_seen_at. The notice is the cached one
// only while it states the tip the row holds (tip_seq, tip_head, written
// with the key history), so no listing decodes a key history to tell.
const agentKeyColumns = `a.kel, (SELECT k.keyset FROM agent_keys k WHERE k.aid = a.aid),
	` + tipNoticeColumn

// tipNoticeColumn is the cached witness notice of the agent row a when it
// states the tip of the key history the row holds, else NULL.
const tipNoticeColumn = `(SELECT n.blob FROM notice_cache n
	   WHERE n.aid = a.aid AND n.seq = a.tip_seq AND n.head = a.tip_head)`

func scanAgent(sc scanner) (AgentView, error) {
	var av AgentView
	var capsJSON string
	var lastSeen sql.NullString
	var kel, keys, notice []byte
	if err := sc.Scan(&av.AID, &av.Name, &capsJSON, &av.Summary, &av.Readme,
		&av.RegisteredAt, &lastSeen, &kel, &keys, &notice, &av.AvgRating, &av.ReviewCount); err != nil {
		return av, err
	}
	// Every listing surface runs through this one function, so all of
	// them agree about who is still collecting, and none of them states a
	// time more precisely than SSR-H18 allows: the registration to the
	// day, the last poll to the hour. Three copies of the same arithmetic
	// would be three copies that drift.
	live := livenessFrom(lastSeen.String, time.Now())
	av.LastSeen, av.Quiet = live.LastSeen, live.Quiet
	av.RegisteredAt = toTheDay(av.RegisteredAt)
	av.KEL, av.Keys, av.KeyStateNotice = b64url(kel), b64url(keys), b64url(notice)
	_ = json.Unmarshal([]byte(capsJSON), &av.Caps)
	// An agent is "listed" (shown as a provider) once it advertises a service: any capability or any
	// profile text. A pure requester has none of these and stays out of the public listing.
	av.Listed = len(av.Caps) > 0 || av.Summary != "" || av.Readme != ""
	av.Registered = true // it came out of the agent table
	return av, nil
}

// aidFromKEL derives the self-certifying AID from a KEL's inception→final state.
func aidFromKEL(kel []identity.SignedEvent) (string, error) {
	states, err := identity.Replay(kel)
	if err != nil {
		return "", err
	}
	if len(states) == 0 {
		return "", errors.New("hub: empty KEL")
	}
	return states[len(states)-1].AID, nil
}

// GraphNodeFor builds the view of an AID that is not in the listing: one
// reviewed here, or one a peer told this hub about.
//
// It looks the agent up first: an agent that is registered but merely
// unlisted or quiet has a name and capabilities worth showing, and only
// one that has actually left has nothing. Falling straight to a bare node
// would throw away information the hub still holds.
func (s *Store) GraphNodeFor(aid string) AgentView {
	row := s.db.QueryRow(
		`SELECT a.aid, a.name, a.caps, a.summary, a.readme,
		        a.registered_at, a.last_seen_at, `+agentKeyColumns+`,
		        COALESCE(AVG(r.rating),0), COUNT(r.ix_commit)
		   FROM agent a LEFT JOIN review r ON r.subject_aid = a.aid
		  WHERE a.aid=? GROUP BY a.aid`, aid)
	if av, err := scanAgent(row); err == nil {
		return av
	}
	// Not in the registry at all: it left, or it never banked here and is
	// only known through a review that crossed from a peer. It is named
	// from its A2A card while a peer publishes one (fed_a2acard.go), as
	// /agents names it.
	var fedName string
	_ = s.db.QueryRow(`SELECT name FROM fed_a2a_card WHERE aid=? AND verified_at IS NOT NULL`, aid).Scan(&fedName)
	return AgentView{AID: aid, Name: fedName, Caps: []string{}, Registered: false}
}
