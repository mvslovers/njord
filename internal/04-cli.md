# 04 – Interface to the operating system (command line)

Goal: on the Linux node, sending messages and files should be as natural as
with TELL and SENDFILE under VM, but with today's habits (subcommands,
`--json`, tab completion, man pages).

One binary `njord`, with subcommands. Short names (`tell`, `sendfile`,
`receive`, `rdrlist`) optionally as symlinks, like Busybox.

## Users

- The Unix login becomes the NJE user: upper case, at most 8 characters.
  Different mappings in the configuration.
- Every user has their own inbox (reader) in the spool.
- Normal users may send and read their own inbox.
- Group `njord-ops`: control links and routes, see other users' spool files.
- The sender is always the real Unix user, not freely selectable.

## Commands

| Command | Model | Purpose |
|---|---|---|
| `njord tell USER@NODE text…` | TELL | Send a message |
| `njord cmd NODE 'Q SYS'` | SMSG RSCS CMD | Command to a node, prints the replies. The text is sent in upper case, as CMS does (RSCS rejects `q sys`). Stops 3 s after the last reply (at most 30 s); `--wait N` waits the full N s |
| `njord sendfile FILE USER@NODE` | SENDFILE | Send a file; `--class`, `--name NAME.TYPE`, `--print`/`--punch`, `--netdata`, `--codepage` |
| `njord submit FILE NODE` | SUBMIT | Send a job (at most 80 columns, CP037) to run on another node. The output comes back as files. Who may run what is for that node to decide; the job names the real Unix user. Exit code 2 if there is no route, the link has `jobs = false`, or the node is our own |
| `njord rdrlist` / `njord list` | RDRLIST | Show own inbox |
| `njord peek ID` | PEEK | View a file without taking it |
| `njord receive ID [-o FILE]` | RECEIVE | Take a file (NETDATA is unpacked) |
| `njord purge ID` | PURGE | Delete a file |
| `njord transfer ID USER@NODE` | TRANSFER | Pass a file on |
| `njord listen` | – | Show incoming messages continuously (like `tail -f`) |
| `njord links` | Q LINKS | Links and state |
| `njord link start|stop|drain NAME` | START/DRAIN | Control links (ops) |
| `njord routes` | Q ROUTES | Routing table |
| `njord status` | Q SYS | Own state |
| `njord trace NAME on|off` | TRACE | Raw capture of a link (ops) |

All commands: `--json` for scripts, meaningful exit codes (0 ok, 1 error,
2 unknown destination, 3 timeout …).

Status (2026-12-02): built are `tell`, `cmd`, `sendfile` (`--as NAME
TYPE` only), `submit` (2026-12-24), `rdrlist`, `peek`, `receive`, `purge`, `listen`, `links`,
`routes`, `status`, and besides the table `messages`, `set msg`, `queue`,
`cancel`; `--json`; exit codes 0, 1, 2 (422 from the API), 3, 4 (no
daemon), 64 (usage). Not built: `transfer`, `link start|stop|drain`,
`trace on|off`, the other `sendfile` options (`--class`, `--print`,
`--netdata`, `--codepage`), symlinks, tab completion, man pages. Operators
are listed in `[users] ops` (no `njord-ops` group).

## Incoming messages to local users (implemented 2026-11-20)

- A message to `USER@<our node>` is delivered to the Unix login `user`
  (or the login mapped in `[users.map]`). Messages for logins that do not
  exist are logged and not stored (no reply yet: the RSCS/NJE38 text for
  that case is not known).
- Every user has an inbox (`<spool_dir>/messages/USER.jsonl`, daemon-only
  0600/0700). `njord messages` shows it, `njord messages --clear` shows and
  empties it; operators may add `--user USER`.
- `njord listen` shows new messages live; normal users only see their own
  messages and command replies (and link changes). Operators (`[users.ops]`,
  the daemon's own user, root) see everything, including console messages.
- Messages that carry a sending user (TELL) are never taken as command
  replies, even from a node we just sent a command to.
- Hooks run in the user's own process, not in the daemon (the daemon is
  not root): `njord listen --exec PROG` runs PROG for every message with the
  event as JSON on stdin. Start it from the user's session or a
  `systemd --user` unit; that gives each user their own "service VM".
- Terminals (like write(1) / CP SET MSG): every message for a local user
  is also written to all terminals the user owns (`/dev/pts/N`, macOS
  `/dev/ttysNNN`; `who` lists no tty names on Debian 13), as
  `HH:MM:SS From NODE(USER): text` with a bell. Only terminals
  the daemon may open are written: its own user's, or group-writable ones
  (`mesg y`) when njordd has the `tty` group (systemd:
  `SupplementaryGroups=tty`). `mesg n` blocks it, as with write(1).
  `njord set msg on|off` switches it per user (default on); `njord set`
  shows it. Control characters are removed from remote text before it
  reaches a terminal (no escape sequences from the network).
- File hooks: `njord listen --exec PROG` also runs PROG for every
  `file.received` event of the user (JSON on stdin, with the spool `id`);
  PROG can fetch it with `njord peek ID` / `njord receive ID`.

## Sending files (implemented 2026-11-21)

- `njord sendfile FILE USER@NODE` or `njord sendfile FILE [TO] USER AT
  NODE` sends a UTF-8 text file as VM SENDFILE does (NETDATA on a punch
  file; each line one record, CP037). The CMS name and type come from
  `name.ext` (1-8 each, upper case) or `--as NAME TYPE`.
- The file is RECFM V unless `--recfm F` is given: then each line is padded
  with blanks to `--lrecl N` (default 80), and a longer line refuses the
  whole file. `--lrecl` without `--recfm F` is an error.
- The file waits in the outbox until the partner completes it (C0); a
  refused file (B0) is offered again after 5 minutes, a broken connection
  offers it again after the next signon. `njord queue` lists the caller's
  queued files, `njord cancel ID` removes one.
- The receiving node's receipt (RSCS: `File (NNNN) spooled to …`) arrives
  as an ordinary message.
- To a user on our own node (implemented 2026-11-23): no link is used.
  The file goes straight into the spool as if it had come in (number from
  the spool, `link` = our node), with `file.received` and hooks; the
  sender gets the same receipt in their inbox, from our node. A login that
  does not exist is refused at once (`no local user …`), nothing is
  spooled. The receipt wording is RSCS's for remote files; what CP shows
  for a local SENDFILE has not been compared.

## Incoming files (implemented 2026-11-20)

- njordd stores every received SYSOUT object in the spool
  (`<spool_dir>/files/NNNN.rec` + `NNNN.json`, daemon-only) and only then
  acknowledges it to the sender (C0). Files for other nodes are forwarded
  (`05-operations.md`); held ones and files for logins that do not exist
  stay in the spool; operators see them with `njord rdrlist --user '*'`.
- `njord rdrlist` lists the caller's files (for USER at our node);
  `njord peek ID` shows a file as text (CP037, NETDATA unpacked; print
  files without their carriage control byte, machine control records that
  only move the paper left out, as NJE38's NJ38RECV does);
  `njord receive ID [-o FILE]` writes it as text to FILE (default
  `name.type` in lower case, not overwritten) and purges it;
  `njord purge ID` deletes it. Binary/raw access: API `?format=raw`.
