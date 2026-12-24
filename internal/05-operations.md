# 05 – Operations

## Configuration

One TOML file, e.g. `/etc/njord/njord.toml`:

```toml
[node]
name = "HNETHUB"        # own node name, max. 8 (njord is the software, not a node)
codepage = "cp037"
max_hops = 16           # files for other nodes over this hop count are held
hold_days = 7           # undeliverable files kept for their sender; 0: forever

[[link]]
name = "DEARN"
host = "dearn.example"  # or IP
port = 175
mode = "active"         # active | passive | both
allow_from = ["192.0.2.10"]   # TCP source address; IPs inside the OPEN record are not checked
buffer = 1012          # partners offer 1012; the smaller side wins
codepage = "cp037"

[routes]
default = "DEARN"
"DRNMIG3A" = "DRNMIG3A"
```

SIGHUP reloads the config file (`kill -HUP $(pidof njordd)`). If the file
is not valid, njordd logs an ERROR and keeps the running config. Otherwise:

- Routes, `[users]`, `[[command]]` and `max_hops` apply at once.
- Links: a new link starts, a removed one signs off, a changed one signs
  off and starts again. Links that have not changed stay up; a different
  `allow_from` alone only changes what the listener accepts.
- `[node]` (name, listen, trace_dir, spool_dir; all but `max_hops`) and
  `[api]` need a restart: njordd logs a WARN and keeps the old values.
- Files already in the outbox keep the link they were queued for. Files
  for a removed link wait there until a link of that name exists again;
  `njord cancel` takes them out. Held files for other nodes are looked at
  again (see Routing).
- A link stopped or draining with `njord link` stays so; a restart of
  njordd starts every link again.
- One INFO line `config reloaded` lists added, removed and restarted links.

`systemctl reload njordd` does the same with `ExecReload=/bin/kill -HUP
$MAINPID` in the unit. Before 2026-11-22 SIGHUP ended njordd.

## Link control

`njord link stop NAME` signs a link off and keeps it off: no dialling, and
an incoming OPEN gets NAK 04 (retry later). `njord link start NAME` lets
it dial and accept again at once. `njord link drain NAME` finishes the
files in flight in both directions, offers no queued file and refuses new
offers (B0), then signs off and leaves the link stopped. Operators only.
`njord links` shows `stopped` and `draining`. Files for a stopped link
wait in the outbox.

The NAK for a stopped link, and for a call within the same time after a
signon refused for its password, comes `stopped_nak_secs` (link setting,
default 10) after the OPEN. RSCS on DEARN redials at once after NAK 04,
about five times a second (seen 2026-12-22); the delay keeps that to one
attempt per interval. NJE38 backs off by itself (5, 10, 20, 40, then 60 s).

## Big files

Sending, receiving and forwarding read and write the spool in pieces, so
memory does not grow with the file: 57 MB over three nodes (send, forward,
receive) kept each njordd under 8 MB (2026-12-22). `njord sendfile` hands
the whole file to njordd in one request, at most 64 MB, and njordd holds it
in memory while it queues it. A file still coming in is `.new-…` in the
spool directory; leftovers of a crash are removed at start.

## Several files at once

`streams = N` on a link (1 to 7, default 1) sends up to N files at the same
time, so a small file does not wait for a big one. Only for partners that
take several streams; NJE38 has one. Incoming streams are always accepted
on any number. Jobs (SYSIN) have streams of their own, N as well, so a job
never keeps a file waiting.

`jobs = false` on a link: the partner takes no jobs, and njord holds jobs
for it in the spool (WARN). Needed for NJE38: it leaves the offer of a
SYSIN stream unanswered (DRNMIG3A, 2026-12-24). An offer without an answer
for a minute is logged once with a WARN; the file goes on waiting, because
the protocol sets no limit. The same goes for a file that was sent whole
but is not completed (C0).

`split_datasets = true` on a link: a file with several data sets, such as
the output of a JES2 job, is forwarded as one file per data set, each with
the job header and trailer. Also for NJE38, which takes one data set per
file and otherwise never completes the stream (2.3.0 and 2.5.0,
2026-12-24). Data sets without records are left out. The receiver sends a
receipt for each part. Files already queued for the link are not split.

## Spool

- A directory, e.g. `/var/spool/njord`, one file per spool entry plus
  metadata (JSON). Atomic writes (temp + rename).
- Survives restarts; half-received files are discarded and cleanly
  requested again.
- Quota per user and in total, configurable retention period.

## Routing

- Static table: node → link, default route.
- NMRs (messages and commands) for other nodes are forwarded unchanged
  (built 2026-11-28). As the spec says for intermediate nodes `[Z p.126]`,
  they are not spooled: one whose next link is not connected or busy is
  dropped and logged. A command for a node we have no route to gets
  `Location X is not defined` back to its user (the RSCS text for an
  unknown node in `Q`); a message gets no answer, so two nodes cannot
  bounce error texts.
- Loops: NMRs have no hop count. An NMR is never sent back out of the
  link it came in on (so the default route pointing at the arrival link
  counts as "no route"), and our own NMRs coming back are dropped. A
  configured route that points back at the arrival link is a loop between
  two route tables: dropped and logged, without the "not defined" reply.
- Loop brake for NMRs in transit (agreed with Mike and hnet-probe,
  2026-11-28), against rings over three or more nodes: a command
  byte-identical to one forwarded in the last 5 s is dropped; a message
  only when more than 200 byte-identical ones go out within 2 s
  (multi-line replies repeat lines, e.g. JES2 `$D CONNECT`). Each drop is a
  WARN with target node and text. Only NMRs that would really be sent
  count; NMRs for our node are not affected.
- Each link queues up to 1024 NMRs, so a 200-line reply and forwarded
  bursts are not cut short (it was 64, which lost lines in a 300-line burst
  test).
- Files for other nodes are stored and forwarded (built 2026-11-28): once
  a file is durably in the spool (and so acknowledged to the partner),
  njord counts one hop in the job header (NJHGHOPS, "incremented at
  intermediate nodes" `[Z p.18]`; only those two bytes change), queues it
  in the outbox of the link the route names, then removes it from the
  spool. A link that is down gets it when it comes up. Nobody is told, as
  an intermediate node does not report; the destination node does.
- A file can hold data sets for several destinations: JES2 sends the print
  and punch output of a job in one file, whatever their `/*ROUTE` cards
  say (`*MULTI*` in RSCS's messages). njord divides it by node and user
  when it is received, before it is acknowledged; each part has the job
  header and trailer and is handled as a file of its own (2026-12-24).
- A file for another node stays held in the spool, with a WARN naming the
  target, when: its headers could not be decoded; there is no route, or
  only the default route back to the link it came in on; a configured
  route points back at that link (a loop); its hop count would go above
  `[node] max_hops` (default 16; JES2 holds a job over its threshold the
  same way).
- Jobs (SYSIN) for other nodes go the same way (built 2026-12-24), on a
  SYSIN stream; the target is NJHGXEQN in the job header. njord runs no
  jobs: one for this node is held in the spool with a WARN. A job without
  a route is held too, without the messages and the notice file described
  below, because RSCS's behaviour for jobs has not been seen; it goes out
  when a reload brings a route. Jobs held before that date have an error
  in their metadata and stay held.
- Two of these are held as RSCS holds them (`10-wire-format.md` 7.4): a
  file for a node with no route (pseudo link `*UNKNOWN`) and a file for a
  user this system does not have (`*NOTHERE`). The origin user gets
  RSCS's messages (`User X not in CP directory -- file (0005) enqueued on
  link *NOTHERE`, `Sent file 0012 (0005) on link *UNKNOWN to
  NJNOSUCH(OPERATOR)`: njord's spool number, the origin's job id) and a
  notice file from SYSTEM. With `CMD <node> PURGE 0012` or
  `CMD <node> TRANSFER 0012 TO node user` the origin user deletes the file
  or sends it elsewhere; only the origin user (same user at the same node)
  may, anyone else gets `File 0012 not found`. Files from SYSTEM and
  notice files are held without a word, so two nodes never trade notices.
  The other holds (loop, max_hops, jobs, undecodable) say nothing.
- A file held on `*NOTHERE` or `*UNKNOWN` is deleted `[node] hold_days`
  (default 7) after it was held, with an INFO line `held file expired`;
  the notice file names that date (RSCS: 2 days). njordd checks at start
  and every 10 minutes. `hold_days = 0` keeps them until an operator
  deletes them in `spool/files`; so are files held before 2026-12-02 and
  the other holds (loop, max_hops, jobs, undecodable). The date is fixed
  when the file is held: a reload changes it only for files held later.
  A transferred file that cannot be sent on is held again without a date.
- At start and after every reload, njordd looks at the held files for
  other nodes again (held on `*UNKNOWN`, or held without a mark for a
  loop): a file that now has a route out of another link than the one it
  came in on is forwarded, with an INFO line `held file has a route now`.
  The others stay held without a word; the origin is not told a second
  time. Files on `*NOTHERE` stay as they are. A file with another reason
  to hold (max_hops, a job, undecodable) gets its WARN again each time.
- Later: take the table over from the HNET platform (generated routes).

## Robustness

- Reconnect with growing interval (backoff), configurable upper limit.
- Detect dead partners (idle interval, timeout). Note: on the RSCS TCP
  link observed so far there is no NJE-level idle traffic, only TCP
  keepalive (see 10, section 8), so the mechanism is still open (09).
- Every link change in the log with its reason (`peer reset`, `NAK reason`,
  `signon rejected`, `timeout` …). This is what we lack today with DEARN.
- Raw capture per link (pcap or own format) for reproduction.
- Dynamic IP (2026-11-27): after a test node's public IP changed, DEARN
  reset DRNMIG9A's OPEN about 30 ms after connect and reported "No connect
  path to DRNMIG9A". The DNS names still held the old A record next to the
  new one. Most likely RSCS had resolved HOSTN to the old address: it dialed
  that, and it matched our inbound connection to no link. The link came
  back on 2026-11-28 11:03 UTC when DEARN dialed in again. njord needed no
  change; keep the DNS records current and restart the link on DEARN after
  an IP change.

## Security

### How RSCS and NJE38 do it (research 2026-12-02)

Sources: z/VM 7.3 RSCS manuals (SC24-6320-73 Planning and Configuration,
SC24-6319-73 Operation and Use, SC24-6317-73 Exit Customization; no V3R2
manuals at hand, so newer additions may be in there) and the NJE38 v2.5.0
guide and source (DRNMIG3A runs v2.3.0).

- **Origin is trusted.** Both take the origin node and user of a command
  from the NMR as sent. Neither checks that it came in over the link that
  leads to that node. RSCS leaves that to installation exits (19 command
  screening, 32 NMR reception), which get the arrival link.
- **Who may do what.** RSCS: general users (anyone, any node) may QUERY,
  CPQUERY, CMD, MSG and CHANGE, FLUSH, PURGE, TRANSFER files they
  originated or that are destined for them (node + user); operators are
  named with `AUTH` (link- or system-authorized, also remote users).
  NJE38: queries (`D ROUTES`, `D NODES` …) for anyone; cancelling a file
  for its origin or destination user; everything else only for users in
  `AUTH user AT node` (`NJE023E` otherwise).
- **Held files.** RSCS keeps undeliverable files on `*NOTHERE` /
  `*UNKNOWN` for `PURGE=` days (default 7, 0 never) and sends no notice for
  files from SYSTEM. njord does the same.
- **Link passwords.** RSCS TCPNJE links can require line and node
  passwords in the signon (`RLPASS`/`RNPASS`, sent: `TLPASS`/`TNPASS`;
  newer RSCS also TLS). NJE38's line driver can send and check a line
  password (`MC7VER` in DMTXJE), but its `LINK` statement has no operand
  for one, so in practice it has none. Hercules TCPNJE has none.
- **Flooding.** RSCS: `SLOWDOWN` holds input on all links when too many
  files are queued; `MAXHOPS` (64) drops looping traffic; `QMSGLIM` caps
  query replies. No inbound file size or message rate limit was found.

### njord (2026-12-02)

- Allowed IPs per link (`allow_from`), node name check in OPEN: built.
- Signon passwords per link (2026-12-22): `send_line_password` and
  `send_node_password` (on RSCS `RLPASS`, `RNPASS`),
  `require_line_password` and `require_node_password` (`TLPASS`,
  `TNPASS`). 1 to 8 characters, folded to upper case. A
  wrong or missing one ends the signon with a signoff before our own
  passwords go out (if we answer the signon), and `WARN signon refused`
  says which one was wrong. Tested with RSCS on DEARN (2026-12-22). RSCS
  refuses the same way: message `Incorrect password received on link`, a
  signoff, and it **deactivates the link**, which then needs a `START`
  there. When njord refuses, RSCS calls again at once, twice a second;
  njord then holds its calls for `stopped_nak_secs`.
  On RSCS the passwords go on the `PARM` statement; `#` continues a line. NJE sends them in
  clear text: they keep out mistakes and casual visitors, not someone who
  reads the line; keep `allow_from` too. Passwords do not appear in logs,
  config errors or traces (`5C` there); njordd warns if other users can
  read the config file.
- API: Unix socket, rights by the caller's uid, operators in `[users]
  ops`. No TCP API.
- Commands from other nodes: the default commands only query, as RSCS
  and NJE38 allow general users. `PURGE` and `TRANSFER` of held files for
  their origin user, as RSCS allows general users (njord: origin only, not
  the destination user; anyone else gets `File n not found` where RSCS
  names the owner, DMT342E). Origin trusted, as in RSCS and NJE38. No
  operator commands from other nodes (nothing like `AUTH`).
- Limits: commands per origin node (5 at once, then 1 per second), the
  transit loop brake, `max_hops` (16), held files expire. Not built: a
  spool limit like `SLOWDOWN`, file size, message rate, streams.
- Links run in clear text; TLS between njord nodes: later.

## Logging and metrics

- Structured logs (text or JSON) via `tracing`, journald-friendly.
- Optional Prometheus endpoint: links, buffers, errors, spool usage.

## Delivery

- One static binary for Linux x86_64 and aarch64; macOS for development.
- systemd unit, Docker image, example configuration.
- Runs as its own user `njord`; port 175 via `CAP_NET_BIND_SERVICE`.
