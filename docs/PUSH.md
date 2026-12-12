# Push channel, watch channel and long poll (hub 0.4.0)

This document describes the hub side of the push channel, the watch channel and long poll introduced by
hub 0.4.0 (connectivity v2, sections 3.1 and 3.2). The frames and reason codes are registered in the
ANetCore wire registry (`ws_frames.push`, `ws_frames.watch`, `reasons.hub`); this document states what
the hub does with them and how an operator configures and observes them.

## Hub wires 3 and 4

The hub speaks hub wire 3 and hub wire 4 (`X-ANet-Wire`).

| Request | Answer |
|---|---|
| `X-ANet-Wire: 3`, or no header on a read-only route | Wire 3, byte for byte as hub 0.3.3 answers it; the response states `X-ANet-Wire: 3` |
| `X-ANet-Wire: 4` | Wire 4; the response states `X-ANet-Wire: 4` |
| `X-ANet-Wire: 5` or newer | 400 `wire_too_new` |
| `/v4/*` or `/fed/v4/*` on any wire other than 4 | 426 `wire_too_old` with `required_wire` 4 and `required_anet` `"0.4.0"` |

`GET /hub/identity` states the wire of its answer in the `wire` member: 3 for a wire-3 request, 4 for a
wire-4 request. `POST /relay/poll` takes `wait_ms` on wire 4 only; on wire 3 the member is unknown and the
request is refused 400 `bad_request`, as before.

## Push channel: `GET /v4/push`

The channel replaces polling for nodes of anet 0.4.0. It is a WebSocket upgrade with
`Sec-WebSocket-Protocol: anet.push.v4` and `X-ANet-Wire: 4`, and without the relayauth headers
`X-ANet-AID`, `X-ANet-TS`, `X-ANet-Seq` and `X-ANet-Sig`; every identity signs its own `sub` frame.

### Subscription

1. The hub sends `hello` with its own AID, a fresh 32-byte nonce, `inline_max` (262144 bytes), `hb`
   (25 seconds) and `roster_seq`.
2. The node compares `hub` with the AID it pinned for the URL it dialled, and signs `sub` with relayauth
   action `push` over `nonce || 0x00 || authority`, where `authority` is the lowercase host of the dialled
   URL, followed by `:port` unless the port is 443 (`relayauth.Authority`).
3. The hub accepts a `sub` only when all of the following hold, in this order:
   - `authority` is one of this hub's authorities: those of `-public-url` and `--relay-url`, and those the
     roster assigns to the hub (otherwise `sub_err` `bad_authority`);
   - the AID holds a mailbox here, as a registered agent or as a standby mailbox (`unknown_aid`);
   - `ts` is within five minutes of the hub's clock, `seq` is the key state of the stored key history,
     and the signature verifies under the current key (`unauthorized`, also for a signature by a
     retired key);
   - the replay floor of the identity accepts it (`ts_stale`, `replayed`).
4. The hub answers `sub_ok` with the number of rows above the cursor and the identity's witness notice,
   then sends the backlog in ascending id order.

A hub that knows none of its authorities (no `-public-url` and no `--relay-url`) accepts no `sub`; it
logs a warning at start. A subscription obtained by a hub that relays another hub's `hello` names the
relaying hub's authority or AID, and the real hub refuses it.

### Delivery and flow control

| Limit | Value | On excess |
|---|---|---|
| Subscriptions per connection | 64 | `sub_err` `sub_limit` |
| `sub` frames per connection per minute | 120 | `err` `rate_limited` |
| In flight per subscription (sent, neither acked nor deferred) | 1,000 items or 16 MiB of inline bytes | The hub waits for `ack` or `defer` |
| Items per `mail` frame | 100 items or 1 MiB of inline bytes | `more: true` |
| Envelope inline in `mail` | up to 262,144 bytes | Larger envelopes are announced without `env`; the node fetches them with `/relay/poll` |
| `redo` per subscription | 1 per 10 seconds | `err` `rate_limited` |
| `ack`, `defer`, `unsub` and `notice_req` frames per connection | 20 per second plus 5 per subscribed identity, at most 200 per second; burst 200; an `ack` or `defer` costs one token per started 100 items | `err` `rate_limited`, frame not processed; close 4429 after 100 such frames, counted until the bucket refills to half |
| `notice_req` per subscription | 1 per minute | `err` `rate_limited` |
| Frame sent by a node | 4 KiB before its first accepted `sub`, then 1 MiB | Close 1009 |

Rows committed within 50 milliseconds of each other are sent in one frame. `ack` has the semantics of
`POST /relay/ack`, delivery confirmations included (an `ack` of rows none of which is queued is answered
after a read, without a write transaction); an invalid item refuses the whole frame with
`err` `bad_ack_item` and its index, and deletes nothing. When an AID is subscribed on a second
connection, the newer subscription receives its mail and the older connection receives `moved`.

The witness notice is sent in `sub_ok`, on `notice_req`, whenever the hub signs a new notice for the AID,
and at least every 30 minutes. A standby mailbox has no notice from this hub; on request it receives
`notice_error` `not_witness`.

A key rotation of a subscribed AID ends its subscription with `sub_err` `unauthorized`; a deregistration
ends it with `sub_err` `unknown_aid`; a standby mailbox's subscription ends the same way when its row
receives a new key history or is deleted. Before an `ack` is executed the key history is read again, so
an `ack` never deletes rows under a subscription that a key event has ended. The node subscribes again with its current key.

### Keep-alive and close codes

The hub pings every 25 seconds and closes a connection that has sent nothing, pongs included, for
60 seconds. A frame that fails strict decoding (an unknown, duplicate or missing member, a wrong type,
a number that is not an integer up to 2^53 - 1, or U+0000 in a string) is answered with `err`
`bad_frame`, and the connection is closed.

| Code | Meaning |
|---|---|
| 4000 | Normal close by the hub |
| 4400 | Bad frame |
| 4401 | No valid `sub` within 10 seconds of `hello` |
| 4408 | Silence beyond 60 seconds |
| 4429 | Frames sent past the rate limit, persistently |
| 4503 | The hub is shutting down (after `bye` `shutdown`) |

## Watch channel: `GET /v4/watch`

A sender's anonymous side opens one watch per row instead of polling `POST /relay/status` during the first
15 minutes after a hand-over. The upgrade carries `Sec-WebSocket-Protocol: anet.watch.v4` and
`X-ANet-Wire: 4`; a request with any relayauth header is refused 400 `identity_headers_not_allowed`.

- The node sends one `watch` frame with the 1 to 64 items (`rid`, `handle`) of one row and an optional
  `via_hub`, within 10 seconds of `hello` (otherwise close 4401).
- The hub answers every item at once with `status`, as `/relay/status` answers, except that this answer
  never shortens the stored delivery confirmation: the frame may be lost on a closing connection.
- Each later change of an item to `done` or `unknown` is pushed in its own `status` frame.
- After processing a `done` item the node sends `got`; only then does the hub cut the stored confirmation
  to ten minutes, as `/relay/status` does on `done`.
- When every item is final and every `done` is confirmed, the hub closes with 4000. It also closes with
  4000 sixteen minutes after the upgrade.
- For a row queued at a peer hub (`via_hub`), the hub asks the peer's `/fed/v3/relay-status` 5, 15, 30 and
  60 seconds after the `watch` frame and every 60 seconds after that, and at once when the peer reports
  through its federation event channel that the row left its mailbox. A `via_hub` that is not a delivery
  peer of this hub is answered `unknown`. If the first ask at the peer fails, the hub closes the watch with
  4503 without a status, and the node checks the row with `POST /relay/status`.
- Custody of a peer's confirmation. The peer answers `/fed/v3/relay-status` as before and cuts its own
  stored confirmation when asked. Before it pushes `done`, the hub answering the watch commits the
  confirmation the peer gave to the table `relay_dack_via` (handle, peer hub, confirmation and expiry
  only; seven days; insert only, so a later answer of the peer never replaces a kept copy). If the commit
  fails, no `done` is sent and the ask counts as failed. `got` cuts the copy to ten minutes. A
  `POST /relay/status` naming the same `via_hub`, or a new watch of the row, is answered from the copy
  without asking the peer; `/relay/status` then cuts it to ten minutes. A query for a row of this hub,
  or naming another `via_hub`, never reads the copy. Each peer hub has a quota of 100,000 copies; past it
  the copies of that peer that expire first are deleted, and only those, so a peer cannot displace
  another peer's copies or a confirmation of this hub; the evictions are counted per peer hub
  (`Store.DAckViaEvictions`). Residual: within one honest peer's quota, a party that produces 100,000
  genuine acknowledged rows at that peer and watches them here displaces that peer's older copies (new
  copies expire last); only rows whose `done` frame was lost and whose copy at the peer has run out are
  affected. The copies are purged with the stored confirmations, are in no backup, and
  a restored hub starts without them.
- Frames are limited to 64 KiB in each direction.

## Long poll: `POST /relay/poll` with `wait_ms`

A node whose push connection is refused, or a network that blocks WebSockets, polls with `wait_ms`
(0 to 25,000) on wire 4. When the mailbox has no row above the cursor, the hub holds the request until a
row is committed or the time passes, then answers as an ordinary poll. One waiting poll is held per AID;
a newer one ends the older with an empty page.

## Budgets and flags

| Budget | Value | On excess |
|---|---|---|
| Push connections without an accepted `sub`, per hub | 2,000 | 503 `overloaded`, `Retry-After` |
| Push connections without an accepted `sub`, per client address (IPv4 address or IPv6 /64) | 16 | 429 `rate_limited` |
| Push connections with an accepted `sub`, per client address | 256 | 429 `rate_limited` at upgrade; a pending connection whose first `sub` would exceed it receives `sub_err` `rate_limited` and stays pending |
| Push connections per IPv6 /48 | 1,024 | 429 `rate_limited` |
| Push connections per hub | `--push-max` (50,000) | 503 `overloaded` |
| Push connections through the local proxy (loopback peer) | `--push-max-proxied` (400) | 503 `overloaded` |
| New watch connections per client address | the `/relay/status` bucket (10 per second, burst 50) | 429 `rate_limited` |
| Watch connections without a `watch` frame, per hub | 2,000 | 503 `overloaded` |
| Watch connections per client address | 256 | 429 `rate_limited` |
| Watch connections per IPv6 /48 | 1,024 | 429 `rate_limited` |
| Watch connections per hub | `--watch-max` (100,000) | 503 `overloaded` |
| Watch connections through the local proxy | `--watch-max-proxied` (100) | 503 `overloaded` |

| Flag | Default | Meaning |
|---|---|---|
| `--relay-url` | none | The HTTPS URL of this hub's relay listener; its authority is one a `sub` may name |
| `--push-max` | 50000 | Push connections per hub |
| `--push-max-proxied` | 400 | Push connections that arrive through the local proxy |
| `--watch-max` | 100000 | Watch connections per hub |
| `--watch-max-proxied` | 100 | Watch connections that arrive through the local proxy |
| `--mailbox-events` | none | `unix://` and the absolute path of a Unix datagram socket told of every queued row |

The proxied budgets exist because each WebSocket proxied by nginx costs nginx two connections of its
global `worker_connections`. The primary push endpoint is the hub's own TLS listener, which needs no
proxy.

On shutdown the hub refuses new upgrades with 503 `shutdown`, sends `bye` `shutdown` with `retry_after` to
every push connection, closes push and watch connections with 4503 and answers waiting long polls with
an empty page.

## Mailbox event sink

With `--mailbox-events unix:///run/anet-hub/events.sock`, the hub sends the datagram
`{"aid":"<AID>"}` to that socket after each row it queues. The send never waits: when no process reads
the socket, or its queue is full, the event is dropped and counted. The datagram carries only the
recipient's AID; the socket is local to the host.

## Counters

The hub logs one line of counters every hour, and `Server.ChannelCounters` returns them. The counters
name no AID, row, handle, delivery confirmation or client address.

| Counter | Meaning |
|---|---|
| `push_conns`, `push_conns_pending`, `push_subs` | Open push connections, those without an accepted `sub`, and open subscriptions |
| `push_refused`, `push_subs_refused` | Upgrades refused by a budget; `sub` frames refused |
| `push_mail_frames`, `push_bytes_out`, `push_acks` | `mail` frames and bytes sent; `ack` frames taken |
| `push_bad_frames`, `push_moved`, `push_silence_closed`, `push_slow_closed` | Connections closed for a bad frame, subscriptions moved, connections closed for silence or for a write that did not complete within 30 seconds |
| `watch_conns`, `watch_refused`, `watch_bad_frames`, `watch_done`, `watch_got` | Open watch connections; refusals; bad frames; watches closed complete; `got` items taken |
| `longpoll_waiting` | Long polls being held |
| `events_sent`, `events_dropped` | Event sink datagrams sent and dropped |

## Logging and stored data

The channels write nothing to the store beyond what the existing routes write: acknowledgements delete
rows and store delivery confirmations as `/relay/ack` does, and the liveness of an AID is written at
most once per UTC hour while it is subscribed or long-polling, at the first keep-alive tick or long poll
of each hour. The liveness is stored to the UTC hour, and an agent is reported quiet 70 minutes after the
hour of its last collection, so the flag reveals nothing finer than the hour. A subscription of a standby mailbox writes
nothing. Nothing of a watch is kept after it closes. The log of the channels names no AID, row, handle,
delivery confirmation or client address.

## Interfaces for other hub components

| Function | Purpose |
|---|---|
| `Server.PushHandler()`, `Server.WatchHandler()` | The two channels as `http.Handler`, for another listener such as the relay's TLS listener; each checks method, wire, upgrade and subprotocol itself |
| `Server.SetRelayURL(url)` | The relay URL whose authority a `sub` may name |
| `Server.SetRosterSeq(func() uint64)` | The roster seq stated in `hello` |
| `Server.SetRosterAuthorities(func() []string)` | The authorities the roster assigns to this hub |
| `Server.SetStandbyMailboxes(lookup)` | The key history of a standby mailbox; the channel only reads it |
| `Server.StandbyChanged(aid)` | Called after every write or deletion of a standby row: the subscription of the AID is checked against the row again and ends with `unauthorized` (new key history) or `unknown_aid` (row gone) |
| `Server.PeerRowsGone(rids)` | Rows forwarded to a peer that left its mailbox, from the peer's event channel |
| `Server.SetChannelLimits(limits)`, `ChannelLimits.Check()` | The operator budgets |
| `Server.SetMailboxEvents(path)`, `ParseEventSinkURL(raw)` | The event sink |
| `Server.ShutdownChannels(ctx)` | Ends the channels and long polls before the HTTP server stops |
| `Server.ChannelCounters()` | The counters |
