# Edge listener, relay, QAD and relay admission (hub 0.4.0)

This document describes the hub's edge listener, the embedded relay server, the QUIC address discovery
service (QAD) and relay admission introduced by hub 0.4.0 (connectivity v2, section 4.3; work package
H3). The routes and reason codes are registered in the ANetCore wire registry (`hub_api.endpoints`,
`reasons.hub`); this document states what the hub does with them and how an operator configures,
operates and observes them.

## Overview

| Part | Where | Purpose |
|---|---|---|
| Edge listener | TCP 8443, TLS, `--edge-listen` | The relay (`/relay`, `/ping`) and the push and watch channels (`/v4/push`, `/v4/watch`) without nginx |
| Relay | `/relay` on the edge listener | Carries QUIC datagrams between endpoints that have no direct path; protocol v3 only |
| QAD | UDP 7842, `--qad-listen` | Tells a node the address and port it is seen from (reflexive address), with the same certificate |
| Token issuance | `POST /v4/peer/tokens` (API listener) | Blind admission tokens for registered agents: 4 per AID and week |
| Admission | `POST /v4/peer/admit`, `POST /v4/peer/withdraw` (API listener) | Anonymous redemption of a token for an endpoint key, and its withdrawal |
| Propagation | `POST /fed/v4/peer-admit`, `POST /fed/v4/peer-ban` | Local admissions passed to the other relay hubs; advisory ban reports |
| Relay list | `GET /v4/relays` | The roster's relays, for nodes |

The relay admits an endpoint only when the admission table of this hub admits it. An endpoint is admitted
by a row of its own origin: `local` (redeemed here) or `hub:<AID>` (propagated by that roster hub). The
table holds endpoint IDs and expiry times, never an AID. A ban at this hub refuses the endpoint whatever
rows exist.

## Edge listener

The edge listener is started with `--edge-listen` (production `:8443`) and requires `--relay-url`, the
relay URL that the roster states for this hub. It serves:

| Path | Handler |
|---|---|
| `/relay` | The relay server (WebSocket upgrade, `Sec-WebSocket-Protocol: iroh-relay-v3`) |
| `/ping` | The relay's latency probe |
| `/v4/push`, `/v4/watch` | The push and watch channels (docs/PUSH.md) |
| anything else | 404 `not_found` in the wire-3 error body |

TLS 1.2 or later is required, and only HTTP/1.1 is negotiated (WebSocket upgrades are HTTP/1.1). The TLS
handshake and the request headers must complete within 10 seconds, headers are limited to 64 KiB, and a
keep-alive connection that sends no further request is closed after 30 seconds.

### Connection bounds

The edge listener is not behind nginx, so it bounds by itself what one host can hold open. A connection
past a bound is closed at once, before the TLS handshake.

| Bound | Value | Counts |
|---|---|---|
| Total | the process's descriptor limit less 8,192 | every connection of the listener, established or not |
| Per source address | 32 | connections that are not established WebSockets |
| Per IPv4 /24 or IPv6 /48 | 256 | the same |
| Unauthenticated relay connections per source address | 8 (further upgrades receive 503) | `/relay` connections upgraded but not yet authenticated |
| Unauthenticated relay connections per IPv4 /24 or IPv6 /48 | 32 | the same |
| Unauthenticated relay connections in all | 192 (of the relay's 256), shared between IPv4 /16s and IPv6 /32s | the same |

A push or watch connection leaves the per-address and per-network counts when it is upgraded; established
sessions are bounded by `--relay-max-clients` and the channel budgets (docs/PUSH.md). A `/relay`
connection is upgraded before the relay authenticates it, and until then it holds one of the relay's 256
unauthenticated places; it therefore stays in those counts, and in the smaller unauthenticated share, until
the relay's access decision has run, and it is closed when it has not authenticated within 10 seconds. One
address can hold at most 8 of the 256 places, and one network 32. When the edge holds 192, a new
unauthenticated relay connection from a block (IPv4 /16, IPv6 /32) with fewer of them takes the place of the
oldest connection of the block with the most, which is closed (`edge_relay_auth_evicted`); one from a block
already among the most represented receives 503. A few networks can therefore delay the clients of other
networks by a handshake, but not shut them out.

Two residuals are accepted. The bounds refuse rather than evict: one party behind a shared IPv4 address
(carrier NAT, an office) that keeps 32 connections each making a request every 30 seconds, or eight
addresses of one /24 that keep 256, shut the other clients of that address or network out of 8443 for as
long as it does so; clients elsewhere are not affected, and push and watch remain reachable on 443. And the
total can be filled from about 330 IPv4 /24s or IPv6 /48s, which then refuses new connections while
leaving the reserve to the rest of the hub.
The reserve of 8,192 descriptors is left to the API listener, the database, federation and QAD, so that the
edge cannot exhaust the descriptors the rest of the hub needs. The unit sets `LimitNOFILE=262144`, above the
budgets held at once (50,000 push, 100,000 watch, 20,000 relay clients) and the reserve.

### Certificate

The listener and QAD present the hub's Let's Encrypt certificate, read from `--edge-cert` and `--edge-key`
(production `/etc/anet-hub/tls/fullchain.pem` and `privkey.pem`). The certbot deploy hook
`deploy/anet-hub-tls` copies the renewed files there (owner root, group anet-hub, mode 0640) and runs
`systemctl reload anet-hub`, which sends SIGHUP to the hub's main process (`ExecReload`). The hub reads
the files again on every SIGHUP and every 12 hours. A handshake after a reload presents the new
certificate; connections already established keep theirs and are not interrupted. When the files do not
form a valid pair, or the new certificate has already expired, the certificate in use is kept, the failure
is logged once and counted (`edge_cert_reload_failures`). SIGHUP never stops the hub, with or without an
edge listener: it is caught from the start of the process, and a SIGHUP received while the hub is still
starting is acted on once the certificate is loaded.

### Logging

The edge listener writes no access log. The HTTP server's error log is discarded, so TLS handshake
failures and protocol errors, which name a client address, are not written. Nothing the relay, QAD or
admission code logs names an endpoint ID, an AID or a client address; the counters are numbers only.

## Relay

The relay server is go-iroh's (ANet fork, patches F1 and F8). The hub configures it as follows.

- **Protocol v3 only.** A client signs the server's challenge bound to the hub's canonical relay URL
  (`--relay-url`). A signature made for another relay's URL, or an older protocol version, is refused.
- **Access decision.** After the handshake has proved the endpoint key, the relay asks the hub whether
  the endpoint is admitted and until when (`aghub.Server.PeerAdmittedUntil`, decided in memory: the
  latest `exp` of the endpoint's rows, when no ban is active). A refused client receives the relay's
  generic denial.
- **Expiry at each frame.** The relay enforces the end of the admission at the time of each frame (fork
  `relayserver.WithAccessExpiry`): once it has passed, the next datagram the endpoint sends or that is
  addressed to it, or its next ping, makes the relay ask again; a refusal drops the frame and ends the
  session (`relay_expired`). An admission extended in the meantime continues without a reconnect. An
  endpoint whose admission has ended therefore neither sends nor receives another datagram, whether or
  not the sweep (every 30 seconds) has reached it. One residual is accepted: a session keeps the latest
  `exp` of its rows as its end, so when the row with that `exp` is withdrawn while an earlier-ending row
  still admits the endpoint, frames pass after the earlier row's `exp` until the next sweep, at most
  30 seconds; any removal after that point ends the session.
- **Ending sessions.** Every removal (a ban, a withdrawal, an origin's withdrawal, a complete set or a
  roster change that removes a propagated row, the expiry of a row) ends the endpoint's live relay
  session at once (`Server.Disconnect`) when no row admits it afterwards, whatever the table held before.
  A replacement of the token master secret removes no row: admissions already made stay until their
  `exp` (4.3.2).
- **Traffic controls** (F8, SR-15), below.

### Traffic controls

| Control | Default | Flag | Kind |
|---|---|---|---|
| Client rate: bytes per second the relay reads from one client | 4 MiB/s (about 33.5 Mbit/s) | `--relay-client-rate` | Shaper: the client waits, nothing is dropped |
| Relay clients | 20,000; further clients receive 503 | `--relay-max-clients` | Bound |
| Unsolicited traffic: datagrams from S to D until D has sent to S | 32 per 10 s | (fixed) | Policer |
| Inbound cap: bytes per second forwarded to one destination over all sources | 16 MiB/s | `--relay-inbound-rate` | Policer: excess datagrams are dropped |

#### Choice of the inbound cap

The specification's default of 8 MiB/s cut relayed throughput in the NAT lab from 93 to about 51 Mbit/s
(G2 review). The cap is a policer: datagrams above it are dropped, QUIC treats the drops as congestion,
and a single transfer settles well below the cap. The client rate, by contrast, is a shaper that delays
a sender and drops nothing.

The measurement (`internal/edge/inboundcap_measure_test.go`, run with `ANETHUB_RELAY_MEASURE=1`) relays
one QUIC transfer of 16 MiB between two go-iroh endpoints that reach each other only through the edge's
relay. Each endpoint's link to the relay is shaped to 100 Mbit/s per direction with 10 ms of one-way
delay (a relayed round trip of 40 ms). Median of three runs:

| Client rate | Cap 8 MiB/s | Cap 16 MiB/s | Cap 32 MiB/s | No cap |
|---|---|---|---|---|
| 4 MiB/s (default) | 33.6 Mbit/s | 33.6 Mbit/s | 33.6 Mbit/s | 33.6 Mbit/s |
| Unlimited | 56.5 Mbit/s (44.0 to 62.1) | 77.9 Mbit/s | 75.7 Mbit/s | 80.1 Mbit/s |

With an unlimited client rate, the 8 MiB/s cap drops datagrams and costs about 30 percent of the
throughput, as in the lab; from 16 MiB/s the cap drops nothing, and the remaining differences are within
the spread of the runs. With the default client rate, one sender
cannot reach any of the caps.

The cap's purpose (SR-15) is to bound what many admitted sources together can send toward one node.
Eight sources sending as fast as their client rate allows toward one destination that had answered each
of them (`TestInboundCapFloodMeasurement`, loopback, unshaped):

| Cap | Received by the destination |
|---|---|
| 16 MiB/s (default) | 16.3 MiB/s (137 Mbit/s) |
| 8 MiB/s | 8.2 MiB/s (69 Mbit/s) |
| None | 33.3 MiB/s (280 Mbit/s) |

The default is therefore four times the client rate, 16 MiB/s: one transfer, and up to three concurrent
senders at the full client rate, never reach it, so it costs ordinary traffic nothing, while a flood from
many admitted sources toward one destination stays bounded. Strangers remain limited by the unsolicited
limit (32 datagrams per 10 s per source until the destination answers). An operator who raises
`--relay-client-rate` should keep `--relay-inbound-rate` at least twice that value; a value of 0 or less
disables the cap.

## QAD

QAD runs on `--qad-listen` (production `:7842`, the port the roster states beside the relay URL) with the
edge listener's certificate, reloaded with it. A node connects with QUIC from the socket it uses for
peers and receives the address and port the hub observes. The service bounds its connections in total, per
host and per IPv4 /24 or IPv6 /48 (fork package `qad`). At a bound, an attempt whose address is proven (a
Retry token or a completed handshake) replaces the oldest connection that has received its report, within
the same host or network for the host and network bounds; an unproven attempt never replaces one (fixes of
the G2 review items R-1 and R-2, in the fork's `v0.6.1-anet.1`).

## Relay admission tokens

### Master secret and weekly keys

The token master secret is 32 random bytes in `peer-token.key` in the data directory (`--peer-token-key`
to place it elsewhere), mode 0600, made at the first start. A file of another size stops the start; a file
readable by others is narrowed to 0600. Each hub has its own secret; it is never copied to another hub.

The key of week `kid` (`kid` = unix milliseconds divided by 604,800,000) is derived from the secret
(RFC 9497 VOPRF ristretto255-SHA512, mode 0x01; ANetCore `peertoken`). The hub record lists the current
week's public key, and the next week's from 48 hours before that week begins (`aghub.Server.TokenKeys`).
A public key is stored in `peer_token_pub` when it is first listed or used and is never replaced. When
the master secret is replaced, a week whose stored key the new secret does not derive issues and verifies
no token; the record then lists the next week's key at once, and nodes obtain new tokens for it.

### Issuance: `POST /v4/peer/tokens`

Signed with relayauth action `peer_token` by a registered agent or by the holder of a standby mailbox
here (a stale standby is refused `standby_notice_stale`). Body `{"kid": uint, "blinded": [b64url, ...]}`; answer
`{"kid": uint, "evaluated": [b64url, ...], "proof": b64url}`. Checks, in order:

1. relayauth (401 `unauthorized`);
2. the AID is not banned from issuance (403 `issuance_banned`);
3. a strict body (400 `bad_request`);
4. `kid` is the current week and this hub may use its key (400 `token_kid`);
5. 1 to 4 elements, each a canonical ristretto255 element other than the identity (400 `bad_request`);
6. a request whose SHA-256 over the decoded elements equals one already counted for this AID and week is
   evaluated again and answered without counting; otherwise the AID's tokens of the week plus the request
   stay within 4 (429 `token_quota`, `retry_after` in the body = seconds to the next week; the
   `Retry-After` header is at most a day, as for every hub refusal).

The hub stores per AID and week only the count and the hashes of the requests counted
(`peer_token_issued`).

## Admission and withdrawal

Both routes are anonymous: a request carrying any `X-ANet-*` identity header is refused (400
`identity_headers_not_allowed`), and each client address may make 10 requests per minute with a burst of
20 (429 `rate_limited`).

### `POST /v4/peer/admit`

Body `{"endpoint", "ts", "kid", "nonce", "out", "pop"}`; answer `{"admitted": true, "exp": uint}`. After
the two checks above:

1. a strict body (400 `bad_request`);
2. `ts` within 5 minutes of the hub's clock (401 `ts_stale`);
3. the endpoint is a valid endpoint ID, not of small order (400 `bad_request`);
4. `kid` is the current or the previous week, with a key this hub may use (400 `token_kid`);
5. the token `(kid, nonce)` is not spent (409 `token_spent`); a repeat of the redemption that spent it,
   by the same endpoint with a valid `pop` while its local row is still there, is answered 200 with that
   row's `exp`;
6. `pop`, the endpoint key's signature over `"anet-peer-admit/1" 0x00 hubAID 0x00 ts 0x00 endpoint
   nonce`, verifies (403 `pop_invalid`);
7. the token output verifies under the week's key (403 `token_invalid`);
8. the endpoint is not banned here (403 `endpoint_banned`);
9. in one transaction the ban table is read again (403 `endpoint_banned` for a ban another process wrote
   and this one has not read yet, with nothing written), the token is recorded as spent with the
   endpoint, and the local row is written with `exp` = now + 7 days rounded up to the full hour (an
   existing later `exp` is kept).

### `POST /v4/peer/withdraw`

Body `{"endpoint", "ts", "pop"}`; answer `{"admitted": false}`. `ts` must be within 5 minutes of the
hub's clock and not earlier than the start of the hub process (401 `ts_stale`); `pop` signs
`"anet-peer-withdraw/1" 0x00 hubAID 0x00 ts 0x00 endpoint` (403 `pop_invalid`). A withdrawal proof is
taken once: the hub remembers each for twice the window, and a repeat is refused (401 `ts_stale`). The
process-start rule covers the proofs received before a restart. The proof of a withdrawal of an endpoint
that has no row is remembered only while the cache (200,000 proofs) is less than half full, so that
withdrawals of self-made keys cannot fill it; when the cache is full, a withdrawal of an endpoint with a
row is refused 429 `rate_limited`. The local row is deleted, the relay session ends unless a propagated
row still admits the endpoint, and the withdrawal is propagated.

## Propagation between hubs

A hub sends its local rows to every roster hub that runs a relay: in roster mode (`"peers": "roster"`), the
hubs of the usable roster with the role `relay` and a relay URL; with a static peer table in
`federation.json`, which states no roles, every peer. A new roster changes the receivers at once. A hub in
roster mode without a usable roster sends to no one. The rows are sent with `POST /fed/v4/peer-admit`,
signed with relayauth action
`fed_peer_admit`. Body `{"items": [{"endpoint": b64url, "exp": uint}], "full": {"id": b64url, "last":
bool}}` with 1 to 1,000 items, each endpoint at most once; answer `{"stored": uint}`. Each peer may send
200 requests at once and 20 per second after that (429 `rate_limited` with `Retry-After` beyond); a
complete set of 100,000 rows is 100 requests.

- Changes are batched for 500 ms and sent as deltas. An item with `exp` 0 withdraws the sender's row of
  that endpoint; it never touches a local row or another hub's row.
- A complete set (`full` with a random 16-byte id) is sent at start, every 6 hours and after the link to
  a peer was down for more than an hour. When its request with `last: true` arrives, the receiver deletes
  every row of that origin not marked with the set's id. A hub with no active local row sends a complete
  set of one withdrawal of a fixed placeholder endpoint (the public key of the Ed25519 seed
  SHA-256("anet hub empty admission set")), since a request carries at least one item.
- A withdrawal a peer did not accept is kept in `peer_admit_outq` and sent again, with the reconnect
  backoff (1 s, doubling, at most 60 s, with jitter), until the peer accepts it or leaves the roster. A
  later row change of the same endpoint, or a complete set, settles it.
- The receiver rounds each `exp` up to the full hour, caps it at now + 7 days rounded up, treats an `exp`
  at or before now as a withdrawal, and holds at most 100,000 rows per source hub (429 `source_rate`
  beyond). The rows are counted as they are written, without a scan; rows expired since the last sweep
  (at most 30 seconds) still count.
- The rows and queues of a hub that leaves the roster are deleted, and the relay sessions only its rows
  admitted are ended.

An endpoint admitted at one hub reaches another hub's relay within about 0.5 s on a healthy link (the
batch delay plus one request; `TestRelayAdmissionReachesAnotherHubsRelay`).

## Bans and reports

| Command | Effect |
|---|---|
| `anet-hub peer ban <endpoint> [--for 30d]` | Bans the endpoint (43-character base64url) at this hub's relay; deletes its local row |
| `anet-hub peer ban --from-report <endpoint> [--for <duration>]` | Adopts the reports of the endpoint: a ban until the latest reported `until`, or for `--for` |
| `anet-hub peer reports [--json]` | Lists the active advisory reports of other hubs |
| `anet-hub peer ban-issuance <AID> [--for 30d]` | The AID obtains no tokens here |

`--for` takes days (`30d`) or a duration (`12h`), at most a year; the default is 30 days. An endpoint ID
that begins with `-` is read as the endpoint, not as a flag; `--` before it is also accepted. The
commands run beside a running hub. The hub reads a ban within 2 seconds: it ends the endpoint's relay session,
propagates the withdrawal of the local row, and reports the ban to every hub from which it holds a
propagated row of the endpoint (`POST /fed/v4/peer-ban`, `{"items": [{"endpoint", "until"}]}`). A ban acts
at this hub's relay only.

A received report is advisory: it is stored in `peer_ban_report` (`until` capped at 30 days, at most 1,000
active reports per reporting hub, further items answered but not stored, the receipt hour kept) and
changes neither bans nor admissions. The operator adopts it with `peer ban --from-report`.

## Relay list: `GET /v4/relays`

Anonymous; `{"relays": [{"hub", "url", "qad_port", "region", "state"}]}`, `Cache-Control: max-age=300`.
The list is every hub of the usable roster with the role `relay` and a relay URL, in roster order; its
state is `up` when the hub's newest record held here says so and is fresh (unexpired, and fetched within
the last 2 hours, the age past which `/v4/hubs` no longer serves a record), and `down` otherwise; this
hub's own entry states its edge listener (`up` while it serves). Without a usable roster the list is empty.

## The hub record

The `tokens` member of this hub's record (package H2, 3.4.3) lists the token keys of `TokenKeys`: the
current week's, and the next week's from 48 hours before it begins. A hub whose keys cannot be read lists
none and therefore publishes no record. The record's relay state is `up` while the edge listener serves and
`down` otherwise, also on a hub that runs no edge listener.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--edge-listen` | none | TLS listener of the relay and the channels, e.g. `:8443`; requires `--relay-url` |
| `--edge-cert`, `--edge-key` | `/etc/anet-hub/tls/fullchain.pem`, `privkey.pem` | The hub's certificate chain and key |
| `--qad-listen` | none | UDP address of QAD, e.g. `:7842`; requires `--edge-listen` |
| `--relay-url` | none | The relay URL the roster states (package H1's flag); protocol v3 binds signatures to it |
| `--relay-client-rate` | 4194304 | Bytes per second the relay reads from one client |
| `--relay-max-clients` | 20000 | Relay clients past which new ones receive 503 |
| `--relay-inbound-rate` | 16777216 | Bytes per second forwarded to one destination; 0 or less disables the cap |
| `--peer-token-key` | `<data>/peer-token.key` | The token master secret |

The binary starts no edge listener and no QAD unless the flags name them; `deploy/anet-hub.service` sets
both for production.

## Counters

The hub logs one line of relay counters every hour; `aghub.Server.AdmissionCounters` and
`edge.Edge.Counters` return them. They name no AID, endpoint or address.

| Counter | Meaning |
|---|---|
| `relay_clients` | Connected relay clients |
| `relay_accepted`, `relay_denied`, `relay_refused_full` | Handshakes admitted, refused by the access decision, refused at `--relay-max-clients` |
| `relay_disconnected`, `relay_expired` | Sessions ended by the hub (ban, withdrawal, expiry); sessions ended by the relay at the first frame after their admission ended |
| `relay_datagrams`, `relay_dropped` | Datagrams forwarded; dropped (destination gone or its queue full) |
| `relay_unsolicited_dropped`, `relay_inbound_dropped` | Datagrams dropped by the unsolicited limit and by the inbound cap |
| `qad_reports`, `qad_refused`, `qad_retries`, `qad_evicted`, `qad_conns` | QAD connections reported, refused, Retry packets sent, connections replaced, open connections |
| `edge_cert_reloads`, `edge_cert_reload_failures` | Certificate reloads and failed reloads |
| `edge_conns`, `edge_conns_pending` | Open connections of the edge listener; those not established WebSockets |
| `edge_refused_total`, `edge_refused_pending` | Connections closed at the total; at the per-address or per-network bound |
| `edge_relay_unauthenticated`, `edge_refused_relay_auth`, `edge_relay_auth_timeouts`, `edge_relay_auth_evicted` | Upgraded relay connections not yet authenticated; upgrades refused at their share (503); closed for not authenticating within 10 seconds; closed to give their place to a less represented block |
| `peer_tokens_issued`, `peer_tokens_refused` | Tokens issued; issuance requests refused |
| `peer_admissions`, `peer_withdrawals` | Redemptions and withdrawals |
| `peer_admit_refused_<reason>` | Refusals of the admission routes, by reason |
| `peer_fed_rows_stored`, `peer_fed_rows_dropped_by_set` | Propagated items stored; rows deleted by complete sets |
| `peer_ban_reports`, `peer_bans_applied`, `peer_admissions_expired`, `relay_disconnected_by_hub` | Reports stored, bans applied, admissions expired, sessions that existed and were ended |
| `peer_admitted_endpoints`, `peer_bans_active` | Endpoints with an admission row in memory; active bans |

## Stored data

| Table | Holds | Kept |
|---|---|---|
| `peer_admit` | endpoint, origin, `exp` on a full hour, complete-set id | until `exp` |
| `peer_token_issued` | AID, week, count, request hashes | the current and the previous week |
| `peer_token_spent` | week, nonce, endpoint | the current and the previous week |
| `peer_token_pub` | week, public key | 8 weeks |
| `peer_ban` | endpoint, `until` | until `until` |
| `peer_ban_report` | endpoint, reporting hub, `until`, receipt hour | until `until`, at most 30 days |
| `peer_admit_outq` | peer hub, endpoint | until the peer accepts the withdrawal |
| `peer_token_ban` | AID, `until` | until `until` |

No admission table holds an AID, and nothing links a token's issuance to its redemption. `peer_admit`,
`peer_token_issued` and `peer_token_spent` are `WITHOUT ROWID` tables: their rows are stored by key (the
endpoint, the AID, the random nonce), so a copy of the database keeps neither the order in which agents
drew tokens nor the order of redemptions. The tables are part of schema 4 (`internal/aghub/schema4.go`).

The weekly backup of `deploy/hub-db-roll.sh` keeps every one of them, in particular the spent tokens, and
copies `peer-token.key` beside it as `peer-token-backup-<date>.key` (mode 0600, the same date as the
backup), pruned with its backup. `anet-hub restore` leaves the hub's own `peer-token.key` in place. A
restore rolls the spent and issued tokens back to the backup: tokens spent after it can be spent again,
and quotas reopen, for at most the two weeks of keys a hub accepts.

The copy of the master secret does not weaken the unlinkability of tokens (the blinding hides the link
from the key holder as well), but it allows tokens to be made for every future week. A copy of the backup
directory taken off the host must therefore be handled as a secret. When a copy may have been exposed,
replace the master secret: stop the hub, remove `peer-token.key` (and its copies), start the hub, which
makes a new one. The hub then publishes no key, and issues and verifies no token, for the weeks whose
published key the new secret does not derive, and lists the next free week at once (4.3.2); admissions
already made stay until their `exp`.

## Deployment

The deployment files are in `deploy/`; deployment itself is performed with the owner (connectivity v2,
9.3 and 9.4).

| File | Content |
|---|---|
| `anet-hub.service` | `ExecStart` with the edge listener, QAD and `--relay-url`; `ExecReload=/bin/kill -HUP $MAINPID`; `RuntimeDirectory=anet-hub` (mode 0750) |
| `anet-hub-tls` | The certbot deploy hook, installed as `/etc/letsencrypt/renewal-hooks/deploy/anet-hub-tls` and run once by hand |
| `nginx-hub.conf`, `nginx-hub.conf.example`, `nginx-hub-v4.locations` | The `$anet_connection_upgrade` map and `location ^~ /v4/` on 443 for nodes that cannot reach 8443 |
| `hub-db-roll.sh` | Backups with the copy of the token master secret |

TCP 8443 and UDP 7842 must be open in the host's firewall. Both are unprivileged ports; the unit needs no
capability.

## Interfaces for other hub components

| Interface | Used by |
|---|---|
| `aghub.Server.PeerAdmittedUntil(endpoint)` | The relay's access decision with its end (`internal/edge`); `PeerAdmitted` without the end |
| `aghub.Server.SetRelayDisconnect(f)` | The edge listener: ends live sessions; `f` reports whether one existed |
| `aghub.Server.TokenKeys(now)`, `aghub.Server.RecordTokenKeys(now)` | The `tokens` member of the hub record, through `SetRecordTokens` (`cmd/anet-hub`, `wire_relay_admission.go`) |
| `aghub.Server.SetRelayList(f)`, `aghub.Server.LocalRelayState()` | `GET /v4/relays` from `federation.Service.RosterRelays` (`cmd/anet-hub`) |
| `edge.Edge.State()` | The record's relay state, through `SetRelayState` (`cmd/anet-hub`, `edge.go`) |
| `aghub.LoadPeerTokenMaster`, `aghub.Server.SetPeerTokenMaster` | Start-up |
| `aghub.Server.BanEndpoint`, `aghub.Store.BanEndpoint`, `aghub.Store.BanIssuance` | The `peer` subcommands |
| `federation.Service.SetRelayPeers(f)`, `federation.Service.RosterRelayPeers()`, `federation.Service.RosterRelays()` | The relay hubs of the roster (`cmd/anet-hub`, `wire_relay_admission.go`) |
| `federation.Service.SetPeerAdmission`, `PeerAdmitHandler`, `PeerBanHandler`, `StartAdmissionPropagation`, `StartBanReports` | `cmd/anet-hub` (`wire_relay_admission.go`) |
| `edge.New`, `edge.Edge.Disconnect`, `edge.Edge.Counters` | `cmd/anet-hub` (`edge.go`) |
