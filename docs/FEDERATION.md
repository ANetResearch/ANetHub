# Roster federation, hub records and standby mailboxes (hub 0.4.0)

This document describes the hub side of automatic federation introduced by hub 0.4.0 (connectivity v2,
sections 3.3.6 and 3.4): the federation roster and its key state, the owner's roster tooling, hub records,
the federation event channel, and standby mailboxes. Routes, actions, frames and reason codes are
registered in the ANetCore wire registry; this document states what the hub does with them and how an
operator configures and observes them.

## Configuration

Federation is configured in `federation.json` in the hub data directory. The member `peers` takes either
a static peer table (private deployments, unchanged from hub 0.3) or the string `"roster"`:

```json
{"delivery": "allowlist", "discovery": "allowlist", "home": "https://hub.example.org", "peers": "roster"}
```

With `"peers": "roster"` the delivery and discovery peers are every hub of the roster this hub holds,
other than itself. A newer roster replaces the peer table at once; a hub that the roster no longer lists
stops being a peer immediately, and its signed requests are refused with `not_peer`. Peer key histories
are pinned and checked for forks as before (`/hub/identity`, KEL H-15).

Every hub that holds a roster serves `GET /v4/hubs` and its own record, whatever its `peers` setting.

## Roster and federation key state

The roster is a document signed by the federation key, which exists only on the owner's workstation.
The hub verifies it under its federation key state (`roster-state.json` in the data directory):

- A hub without state takes the keys compiled into the binary (`internal/fedkeys`) as candidates. The
  list is empty until the owner hands over the public key; such a hub accepts no roster.
- A roster is accepted only when it verifies under the current key, or under the `next_key` of the held
  roster while that key is pending (from acceptance of the introducing roster until its `expires` plus
  7 days, measured on the hub's clock). A roster signed by a void key is refused (`roster_key_void`).
- `seq` never decreases; an equal `seq` is accepted only with identical bytes. A held roster that no longer
  verifies at start is dropped, but the `seq` the state file names still bounds what is accepted.
- `internal/fedkeys` carries a key epoch. A binary with a higher epoch discards persisted state and the
  held roster at start.

`roster-state.json` carries the key state, the held roster with its signature, and the rosters that
introduced a key (at most 8) for the `chain` member of its answers. It is written as one file, replaced
atomically, so that an interrupted write never separates the state from its roster. The hub also writes
`roster.json` and `roster.json.sig` as a copy for the operator; it never reads them.

**Releases with a higher key epoch.** After such a binary is installed, the hub holds no roster and, in
roster mode, has no peers. The operator publishes the current roster on each hub with
`anet-hub roster publish` as part of the upgrade; until then the hub serves its own users only.

| Timer | Interval |
|---|---|
| A roster published on this host (`anet-hub roster publish`) is taken | at start, then every minute |
| Each peer is asked `GET /fed/v4/roster?since=<held seq>` (roster mode) | every 10 minutes, plus or minus 10 % |
| Each roster hub's record is fetched from that hub (`GET /v4/hub/record`) | every hour, and after a newer roster |

`/healthz` states `roster_seq` and, when there are any, `roster_warnings`: the roster expires within
14 days, the roster has expired and is held within its 7-day grace, the roster has expired beyond its
grace, and `roster key transition missed` (a newer roster arrived signed by a key the hub cannot verify,
which means the hub missed the roster that introduced that key).

## Owner tooling: `anet-hub roster`

The commands run on the owner's workstation; a `darwin-arm64` build is part of every release. None of them
contacts a network.

| Command | Effect |
|---|---|
| `anet-hub roster keygen --out <file> [--backup <file>]` | Creates an Ed25519 federation key and writes its 32-byte seed with mode 0600. Refuses to overwrite an existing file. Prints the public key (base64url) and its SHA-256 fingerprint. `--backup` also writes a copy sealed under a passphrase read from the terminal (scrypt N=2^20, r=8, p=1; XChaCha20-Poly1305); the key file is removed if the backup cannot be written. |
| `anet-hub roster restore-backup --from <file.enc> --out <file>` | Restores the federation key from the copy `keygen --backup` wrote. The passphrase is read from the terminal only. The key file is written with mode 0600 and never over an existing file, after the recovered key has been checked against the public key the backup names. Only the parameters `keygen` writes are accepted. Prints the public key and its fingerprint, never the key. |
| `anet-hub roster next --from <roster> [--out <file>] [--expires 30d] [--next-key <b64url> \| --keep-next-key] [--add <json>] [--remove <aid>]` | Writes the next roster: `seq` plus one, `issued` now, `expires` at most 30 days later. When `--from` names a `next_key`, one of `--keep-next-key` (name it again) and `--next-key ""` (name none) is required. Prints the date on which a named `next_key` becomes void. |
| `anet-hub roster sign --key <file> <roster>` | Writes `<roster>.sig`. Refuses a key file readable by group or others. |
| `anet-hub roster verify --pub <b64url> <roster> <sig>` | Verifies a signature. |
| `anet-hub roster publish <dir>` | On a hub host: checks `roster.json` and `roster.json.sig` in `<dir>` against the hub's key state and hands them to the running hub, which takes them within a minute. Only the hub process writes the key state. Run as the owner of `hub.db`, or as root, which hands the files over to that user; another user is refused. |

## Hub records

Each roster hub publishes a record signed with its current key-history key (`anet-hub-record/1`): its
wire versions, its push URLs (within the hosts the roster assigns to it), its relay state, whether it
accepts registrations and standby mailboxes, and its admission token keys for the current and the next
week. The record is signed again every hour, and at once when its content changes; `seq` is persisted in
`hub_meta` and never decreases. A hub publishes no record while it holds no roster that lists it or has no
token key.

When a hub gossips records it verifies each with `fedroster.VerifyRecord` against its token-key log
(`record-tokens.json` in the data directory). A record whose token key for a week differs from one the hub
accepted before is refused, the earlier record stays held, and the hub logs an alarm line naming the hub
and the week (`ALARM record-equivocation`). The key history served beside a record extends the key
history pinned for that hub; it never replaces it.

| Route | Answer |
|---|---|
| `GET /v4/hubs[?since=<seq>]` | The held roster and its signature, every roster hub's record as last fetched (at most 2 hours old, this hub's own first), and with `since` the introducing rosters since that `seq`; `Cache-Control: max-age=300` |
| `GET /v4/hub/record` | This hub's record, signature and key history |
| `GET /fed/v4/roster[?since=<seq>]` | The answer of `/v4/hubs`, to roster peers only (relayauth `fed_roster`) |

## Federation event channel: `GET /fed/v4/events`

Each hub in roster mode keeps one WebSocket to each peer. The upgrade is signed by the connecting hub
(relayauth `fed_events`, `GET`, `/fed/v4/events`, empty body). A row that arrived by `/fed/v3/forward` is
stored with the forwarding hub's AID (`relay_message.src_hub`, schema 4; it names a hub, never a sender).
When such a row leaves the mailbox by acknowledgement, expiry or the deletion of a standby mailbox, the
hub sends `{"t":"gone","rids":[...]}` (1 to 256 rids) to the forwarding hub, which tells the watches of
rows it forwarded to that peer to ask `/fed/v3/relay-status`; a gone event from another peer for the same
rid asks nothing. A gone event carries no handle and no delivery confirmation. When a hub leaves the
roster, its event connection is ended as soon as the new roster is held.

Both sides ping every 25 seconds and close with 4408 after 60 seconds of silence; a frame that the
registry does not define for its direction is answered `err` `bad_frame` and closed with 4400. A gone
event for a hub that holds no connection is dropped; that hub's watches fall back to polling.

## Standby mailboxes

A roster hub with the role `mailbox` keeps a standby mailbox for an identity whose witness is another
roster hub, so that mail reaches the identity while its home hub is unavailable.

### Registration: `POST /v4/mailbox/standby`

Signed by the identity (relayauth `standby`); body `{"aid", "kel", "keys", "notice", "prev_seq"}`. The hub
applies the checks of 3.3.6 in order, each refusal costing no more than the checks before it.

| Check | Rule | Refusal |
|---|---|---|
| 1 | Wire 4; per client address (IPv4 address or IPv6 /64) 30 per minute with a burst of 60, and per IPv6 /48 120 per minute; body at most 1 MiB | 426 `wire_too_old`, 429 `rate_limited`, 413 `too_large` |
| 2 | Strict body; `X-ANet-AID` equals `aid` | 400 `bad_request`, 401 `unauthorized` |
| 3 | The key history decodes within the caps and replays to `aid`; the identity is not deactivated; the signature verifies under its tip; when a row exists, the key history equals or extends the stored one | 400 `kel_invalid`, `aid_deactivated`, 401 `unauthorized`, 409 `kel_rollback` |
| 4 | The witness is a roster hub with the role `mailbox`, and not this hub (nor is the identity registered here); this hub is itself a roster hub with the role `mailbox` | 403 `standby_witness_not_member`, 409 `standby_is_witness`, 507 `standby_full` |
| 4a | `notice` is a witness notice about the tip of the submitted key history, verified under the key history this hub pins for the witness, at most 6 hours old; a self-designated witness and a key-history prefix that ends before a rotation fail here | 403 `standby_notice_invalid` |
| 5 | Per identity 1 registration per minute with a burst of 5; per witness hub 10 registrations per second that create a row or move one to that witness (a repeated registration does not count); at most 200,000 rows per hub, and per witness hub its share (below) | 429 `rate_limited`, 507 `standby_full` |
| 6 | The key set as for `POST /agents/{aid}/keys` | 409 `keys_rollback`, 400 `bad_request` |
| 7 | The row and the key set in one transaction | |

The row (`mailbox_standby`) stores the hour of the notice (`notice_hour`), the UTC day of creation and the
UTC day the row ends (`exp_day`, the notice's day plus 30). A repeated registration, which a node sends
once per UTC day, refreshes these values and writes only what changed. Nothing else extends the row.

The identities of one witness hub may hold at most max(10,000, 200,000 / *n*) rows, where *n* is the number
of other roster hubs with the role `mailbox`, and their key histories at most 8 KiB per row of that share
on average; the hub as a whole holds at most 200,000 rows and 200,000 times 8 KiB of key histories. Every
write that lengthens a row's key history is charged to these budgets: a registration past them is
refused `standby_full`, and a key-history push past them is not taken. The
specification gives no values for these bounds; they are proposed here.

### Effects

- The standby identity is authenticated for `poll`, `ack`, `push` (`sub`), `keys`, `revoke` and
  `peer_token`. When the notice is more than 7 days old, or while the roster no longer lists the row's
  witness at all, the row is stale: `keys` and `peer_token` are refused 403
  `standby_notice_stale`, while draining and revocations stay open.
- `poll` answers carry no notice (`key_state_notice_error` `not_witness`). `session` is not offered.
- The mailbox holds at most 500 rows and 128 MiB (`mailbox_full`). Forwards and local sends to a standby
  identity are checked against its stored mailbox key exactly as for a registered agent.
- A key-history push (`POST /agents/kel:push`) for a standby identity extends the row's key history and
  drops a key set not signed under the new tip; a deactivation deletes the row with its mailbox. The
  push is answered 404 `unknown_aid` in every case, as for an identity this hub does not know, and it
  never changes the row's witness: only a registration with a notice of the new witness does.
- Until a signature by the identity's current key has verified, every request about an identity that is
  not registered here receives the same answer whether or not a standby row exists (401 `unauthorized`,
  "The signer ... is not registered here"; for a push subscription `unknown_aid`), at the same cost: the
  key is looked up in memory and exactly one signature verification is made in either case, and the row
  is read only afterwards. Reasons that depend on the row, such as `standby_notice_stale`, are given
  only after that.
- Every replacement of the row's key history and every deletion of the row is reported to the push
  channel: a subscription verified against the old row ends with `sub_err` `unauthorized`, or
  `unknown_aid` when the row is gone.
- The janitor runs hourly and when a new roster is held. It sets `exp_day` to at most the current UTC
  day plus 7 for every row whose witness the roster no longer lists, so that a node offline at that
  moment can still drain its mail, and deletes in batches every row whose `exp_day` has ended, with its
  mailbox. If the witness returns to the roster, the next daily re-post sets `exp_day` from its notice
  again. A witness that stays in the roster but loses the role `mailbox` only closes registration under
  it (check 4); its rows run out through the age of their notice, so that a mistaken roster edit drops
  no mail.
- The identity is absent from `/agents`, `/directory:bucket`, `/a2a/v1/agents`, cards, reviews and stats.

`POST /v4/mailbox/standby:leave` (relayauth `standby_leave`, body `{}`) deletes the row at once with its
queued rows and answers `{"status":"left","pending":<rows deleted>}`. It shares the client-address buckets
of the registration.

### Standby buckets: `POST /fed/v4/standby:bucket`

A roster peer (relayauth `fed_standby_bucket`) asks for one bucket of this hub's standby identities, under
the rules of `/directory:bucket`; the answer lists `{hash, kel, keys}` per identity and is never merged
into a public directory answer. When a sender's `X-ANet-Home` names a roster hub that holds no directory
entry for the recipient, the origin hub asks that hub's standby bucket, verifies the entry as it verifies
a directory entry (key history replays to the recipient and is active, its witness is another roster
mailbox hub, the key set verifies under the key history and carries a usable mailbox key), and forwards
the envelope to the named hub (SR-10). The mailbox key so found is kept for that hub only: it serves later
sends that name the same hub, never sends without a hint or with another, and never replaces a key the
directory gave. An entry with a shorter key history or a lower mailbox key epoch than one already held for
the identity is not kept, and a credential signed under another epoch has the resolution made again.

## Data held

| Data | Where | Retention |
|---|---|---|
| Federation key state, held roster, introducing rosters | `roster-state.json` (and the copy `roster.json`, `roster.json.sig`) | Until replaced by a newer roster or a binary with a higher key epoch |
| Token keys seen in peer records | `record-tokens.json` | Pruned when a hub leaves the roster, and to the current and the previous week |
| Standby rows | `mailbox_standby`: AID, witness AID, key history, notice hour, creation day, end day | Until `standby:leave`, a deactivation, or the end of `exp_day` (at most 7 days after the witness leaves the roster) |
| Forwarding hub of a queued row | `relay_message.src_hub` | With the row |
