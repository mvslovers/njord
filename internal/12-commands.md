# 12 – Commands addressed to njord

Every NJE implementation has its own command set and reply format. njord
answers a small set of read-only queries by default, in formats that
existing parsers (hnet-probe, `src/hnet_probe/parse.py`) already read, and
lets operators add their own commands.

Decided with Mike, 2026-11-20. Source for formats: hnet-probe and
the real replies in its test data.

## What other nodes answer (observed by hnet-probe)

| Command | Answered by |
|---|---|
| `Q SYS` | RSCS (VM/ESA, z/VM, VM/370), NJE38, FUNET-NJE/NJE-II, Jnet, 3270BBS. JES2: `$HASP244 … INVALID COMMAND` |
| `Q LINKS` | 3270BBS |
| `D ROUTES` | NJE38 (`NJE020I` + table) |
| `$D CONNECT` | JES2 |
| `CPQ CPLEVEL` | VM |

Replies come as one message NMR per line, at most 132 characters. Parsers
recognise formats by their header lines, and errors by text (`not
defined`, `Invalid command`, `No active route`, `NJE030E` …).

## Who may ask

For now **every node with a route back** may use the default commands
(like NJE38, which refuses commands from nodes it cannot answer). Commands
from a node without a route back are dropped and logged. Per-origin rate
limit: bursts of 5, then 1 per second; excess commands are dropped and
logged. Authorisation as in NJE38/RSCS comes later.

## Default commands

| Command (also accepted) | Reply |
|---|---|
| `Q SYS` (`QUERY SYS`, `Q SYSTEM`, `QUERY SYSTEM`) | banner, link table, end line |
| `Q LINKS` | link table, end line |
| `Q SYS NODES` (`Q SYSTEM NODES`) | route table, RSCS format |
| `D ROUTES` (`DISPLAY ROUTES`) | route table, NJE38 format (hnet-probe reads it) |
| `Q <node>` | where `<node>` is reached |
| `CPQ TIME` (`CPQUERY TIME`) | time and daemon CPU, as VM CP answers it |
| `CPQ CPLEVEL` | software and OS level, daemon start as IPL |
| `Q SYS LEVEL` | software level, RSCS style |
| `HELP` | the commands enabled here |
| anything else | `Invalid command <word>` |

Held files (since 2026-12-02; `05-operations.md`, held files): the origin
user of a file held on `*NOTHERE` or `*UNKNOWN` may send

| Command | Reply (as RSCS, DEARN) |
|---|---|
| `PURGE <n>` | `1 file(s) purged on link *NOTHERE` |
| `TRANSFER <n> TO <node> <user>` | `1 file(s) transferred on link *UNKNOWN`, then `Sent file <n> (<job>) on link <link> to <node>(<user>)` when it is queued |
| either, for a file that is not held or not theirs | `File <n> not found` |
| `PURGE`, `TRANSFER <n>` without `TO` | `Invalid keyword ...` |

These two are checked before the own commands below: a `[[command]]` with
the pattern `PURGE *` or `TRANSFER *` is never reached.

`Q SYS`:

```
NJORD 0.1.0 node DRNMIG9A, up 3h12m, 2 of 2 links active
Link                         Line
Name     Status     Type     Addr LU Name  Logmode  Queueing
DEARN    connect    TCPNJE   0000 ...      ...      priority
DRNMIG3A connect    TCPNJE   0000 ...      ...      priority
2 links found
```

- The banner names the software (njord), its version, the node, uptime
  and links up of links defined. hnet-probe reads it as format "njord";
  the table below it is the RSCS VM format (`rscs-vm`).
- Status: `connect` = signed on; `active` = started, not connected.
  Type is always `TCPNJE`. Links appear in configuration order.
- The end line `n links found` lets parsers stop waiting.

`D ROUTES`:

```
NJE020I  Routes status for node DRNMIG9A
Node      Primary     Alternates
DEARN     DEARN
DRNMIG3A  DRNMIG3A
*         DEARN
```

Direct links first, then configured routes, then `*` for the default route.

`Q SYS NODES` (real reply from DEARN to `Q SYSTEM NODES`, 2026-11-20):

```
Node                                                  Alternate
Name     --------------- Primary Links -------------- Link
*        DEARN    ...      ...      ...      ...      ...
CEARN    DEARN    ...      ...      ...      ...      ...
DEARN    DEARN    ...      ...      ...      ...      ...
DRNMIG3A DRNMIG3A ...      ...      ...      ...      ...
4 nodes found
```

Default route first, then routed nodes, then direct links.

`Q <node>`, in the RSCS formats (real replies from DEARN, 2026-11-20):

```
Link                         Line                          (direct link)
Name     Status     Type     Addr Hold Trace Drain
DRNMIG3A connect    TCPNJE   0000 no   none  no

Node                                                  Alternate   (routed)
Name     --------------- Primary Links -------------- Link
IRLEARN  CEARN    ...      ...      ...      ...      ...

DEARN is the local node                                      (own node)
```

RSCS shows unknown nodes with its default route (`*UNKNOWN` at DEARN, even
for `Q LEVEL`). njord answers only for nodes it knows (direct links and
configured routes) and says `Location X is not defined` for everything else
(Mike, 2026-11-20): njord's default route names a real link, which would
look like knowledge of the node.

`Q SYS LEVEL` (RSCS: `RSCS Networking Version 3, Release 2.0-9901`):
`NJORD Version 0.1.0`.

`CPQ CPLEVEL` (VM CP at DEARN: `CPQ: VM/ESA Version 2 Release 4.0, service
level 9903`, `CPQ: Generated at …`, `CPQ: IPL at 01/26/21 13:56:42 EST`):

```
CPQ: NJORD Version 0.1.0 on Linux 6.12.113+deb13-amd64 (x86_64)
CPQ: IPL at 11/20/26 10:56:31 CET
```

IPL is the daemon start; no "Generated at" line yet.

`CPQ TIME` (real reply from DEARN, 2026-11-20):

```
CPQ: TIME IS 04:22:57 EST FRIDAY 11/20/26
CPQ: CONNECT= 00:28:37 VIRTCPU= 000:01.73 TOTCPU= 000:03.07
```

njord: local time and zone of the host; CONNECT is the daemon's uptime,
VIRTCPU its user CPU time, TOTCPU user + system. Other CPQ operands: reply
not decided yet (asked Mike what DEARN says).

Normal replies never contain the error texts parsers look for; real errors
use the classic texts (`Location X is not defined`, `Invalid command …`).

## Reply NMRs

A message NMR from our node to the command's origin node. If the command
named its originating user (NMRFLAG `20`), the reply goes to that user,
otherwise to the operator console (ROUT `4100`, as RSCS does). No timestamp
(NMRTYPE `04`), level/priority `77` as RSCS sends it. NMRs are not
queued: if the route back is down, the reply is dropped.

## Own commands

`[[command]]` entries in the configuration, checked before the defaults (so
they can also replace one):

```toml
[[command]]
pattern = "Q WEATHER *"        # * matches the rest; case-insensitive
allow = ["*"]                  # "NODE", "USER@NODE" or "*" (default)
text = ["Sunny, 21 C"]         # fixed reply lines

[[command]]
pattern = "Q SYS L"
alias = "Q LINKS"              # same as a default command

[[command]]
pattern = "CPQ *"
program = "/usr/local/libexec/njord-cpq"
timeout_secs = 10              # default 10
max_lines = 20                 # default 20
```

A program gets one JSON object on stdin
(`{"from_node", "from_user", "to_node", "command"}`) and each stdout line
becomes one reply line (cut at 132 characters). Exit status and stderr are
logged. Exactly one of `text`, `alias`, `program` per entry.

## Later

- Authorisation per command and origin (as NJE38 AUTH, RSCS AUTH).
- Further reply dialects per node if a network needs them.
- Forwarding commands for other nodes (intermediate node).
