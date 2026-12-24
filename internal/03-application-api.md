# 03 – Interface for applications

For programs such as the HNET scanner and the HNET platform. The application
never speaks NJE itself, only to njord.

## Transport

- **HTTP/JSON over a Unix socket** (default, access via file permissions).
- Optionally TCP on localhost or on the LAN, then only with a token.
- **Event stream** via Server-Sent Events (SSE), alternatively WebSocket.
- A Rust client library (`njord-client`) and a short Python example.
- Versioned (`/v1/...`), OpenAPI description generated from the code.

## Status (2026-12-21)

Built: Unix socket with per-user rights, SSE events, `njord-client`, every
operation in the table below. Not built: TCP access with a token,
WebSocket, OpenAPI description, the Python example, the events
`file.failed`, `link.error`, and the per-node command queue.

Link control (2026-12-21): `POST /v1/links/{name}/start|stop|drain`,
operators only (403 otherwise, 404 for an unknown link or action),
answers `{name, mode}` with the mode now set: `active`, `drain` or
`stopped`. `GET /v1/links` shows each link's `mode`. A stopped link signs
off, does not dial and refuses an incoming OPEN with NAK 04 (temporary,
retry later `[Z p.210]`), sent `stopped_nak_secs` after the OPEN. `drain` stops offering queued files, refuses new
offers from the partner with B0 (reason X'0C08' "stream drained"), lets
the streams in flight finish, then signs off and is `stopped`; draining a
stopped link leaves it stopped. The mode is not in the config: a reload
keeps it (also for a link it restarts), a restart of njordd starts every
link `active`.

## Operations

| Operation | Purpose |
|---|---|
| `POST /v1/messages` | Message to `user@node` or to the console of a node |
| `POST /v1/commands` | Command to a node: `{node, text}`. Immediate response with `request_id`; replies arrive as events. A command to our own node is answered by njord itself (as RSCS does for `SMSG RSCS CMD <own node>`), with the same `command.reply` events; nothing goes out on a link |
| `GET /v1/commands/{id}` | Replies collected for a command so far |
| `POST /v1/files` | Send a text file as VM SENDFILE (NETDATA punch): `{to: "USER@NODE", name, ftype, lines: [...], changed?: RFC 3339, recfm?: "F"\|"V", lrecl?: N}` (default V; F pads to `lrecl`, default 80, and answers 400 if a line is longer); returns `{id, link}`. Queued in `<spool_dir>/out/` until the partner completes it (C0). For a user on our own node it goes straight into the spool and returns `{id, local: true}`; an unknown login gives 422. A request may have up to 64 MB (413 above). Print/raw formats: not yet |
| `POST /v1/jobs` | Send a job (SYSIN): `{node, lines: [...]}`, at most 80 characters per line; returns `{id, link, job_name}`. 400 for a bad deck, 422 without a route, for a link with `jobs = false` and for our own node. Queued like a file; `device` is `job` |
| `GET /v1/outbox` | Queued files (own; operators all) |
| `DELETE /v1/outbox/{id}` | Take a file out of the queue (a transfer already running still completes) |
| `GET /v1/spool` | The caller's incoming files; operators `?user=USER` or `?user=*` |
| `GET /v1/spool/{id}` | A file: `?format=text` (default; decoded lines, NETDATA unpacked) or `?format=raw` (stored records, hex) |
| `DELETE /v1/spool/{id}` | Delete (purge) a file |
| `GET /v1/links` | Links with state, since when, counters, last error |
| `POST /v1/links/{name}/start` `…/stop` `…/drain` | Control links (operator only) |
| `GET /v1/routes` | Routing table |
| `GET /v1/events` | Event stream (SSE); normal users see only their own messages and replies |
| `GET /v1/inbox` `DELETE /v1/inbox` | The caller's message inbox; operators may pass `?user=` |
| `GET /v1/status` | Own node, version, uptime, links up |

## Events

`message.received`, `command.reply`, `file.received` (implemented: id,
link, from/to node and user, name, type, records, netdata), `file.sent`
(implemented: id, link, from user, to node/user, name, type, records),
`file.failed`, `link.up`, `link.down` (with reason), `link.error`.

Every event: time (UTC), origin node/user, destination, content or
reference to the spool file, and for `command.reply` the presumed
`request_id`.

## Matching replies

NJE has no correlation ID. njord assigns a reply to a command if it comes
from the command's target node and lies within the time window
(configurable, default 180 s). With several open commands to the same node
this is marked `ambiguous`. Applications that need it exactly send only one
command per node at a time (njord can enforce this on request: a queue per
target node).

Experience from HNET: replies sometimes arrive minutes later; error messages
such as `DMTRGY303E` come from an intermediate node, not from the target.

## Hooks

For simple cases without a permanent connection: on `file.received`
(optionally per recipient) start a program, with the metadata as JSON on
stdin.
