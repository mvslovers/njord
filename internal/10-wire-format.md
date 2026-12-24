# 10 – Wire format (TCPNJE)

What njord has to put on the wire and accept from it, for v1 (TCP/IP,
messages, commands, SYSOUT). Every statement carries its source:

| Tag | Source |
|---|---|
| `[Z p.N]` | IBM *z/OS Network Job Entry (NJE) Formats and Protocols*, z/OS 2.3 (SA32-0988-30, file `hasa600_v2r3.pdf`, 2017), page N. **Primary spec.** |
| `[SC23]` | IBM SC23-0070-3 (1998). Older edition, **no TCP/IP chapter**; not compared field by field with Z. |
| `[cap-a HH:MM:SS]`, `[cap-b …]` | Local captures DEARN (RSCS) ↔ DRNMIG3T (NJE38 behind Ferrite's TCP backend), 2026-11-19/20, see `testdata/captures/` (not in git). |
| `[unverified]` | Neither spec nor capture checked yet. |

Caveat on the captures: only the bytes **sent by DEARN** are real-system
behaviour (RSCS). The other side is NJE38 driven through Ferrite's TCP line
backend, which had known defects while the captures were taken. Nothing
here shows JES2 or a native NJE38 TCP stack yet.

All character fields are EBCDIC (CP037 unless configured otherwise), names
left-aligned and blank-padded. All binary fields are big-endian.

## 1. Layers

```
TCP connection
 └─ control record exchange (OPEN / ACK / NAK), 33 bytes, no framing
 └─ then only transmission blocks:
     TTB (8) ─ TTR (4) ─ record ─ TTR (4) ─ record … ─ TTREOB (4 × 00)
                          └─ the "record" is a CTC-style NJE buffer:
                             DLE STX? BCB FCS { RCB SRCB data … } …
                             or a 2-byte BSC control sequence
```

TCPNJE transports **CTC line protocol** NJE buffers over TCP `[Z p.209]`.

## 2. Connection setup

### 2.1 TCP

- Listen port default 175 `[Z p.209]`. Configurable per link; the DEARN
  link uses 43175 on both sides `[cap-b]`.
- Either side may connect `[Z p.209]`. The connecting side uses an
  ephemeral source port `[cap-b 14:55:20]`.
- A connection that does not match a configured link is closed `[Z p.209]`.

### 2.2 Control record (IPv4), 33 bytes `[Z p.210]`

| Offset | Len | Field | Content |
|---|---|---|---|
| 0 | 8 | TYPE | `OPEN`, `ACK`, `NAK` (SSL: `OPEN SSL`, `NAK SSL`) |
| 8 | 8 | RHOST | NJE node name of the **sender** of this record |
| 16 | 4 | RIP | IPv4 address of the sender, binary |
| 20 | 8 | OHOST | NJE node name of the **expected receiver** |
| 28 | 4 | OIP | IPv4 address of the expected receiver |
| 32 | 1 | R | NAK reason (0 otherwise) |

- The connecting side sends OPEN as the first data; the other side answers
  with ACK or NAK `[Z p.210]`. Confirmed `[cap-b 14:55:20]`.
- The receiver checks OHOST against its own name and looks up the link by
  RHOST `[Z p.210]`.
- **IPs are each side's own view.** DEARN puts its private address as RIP
  and our public (NAT) address as OIP, and it accepts our private address as
  RIP `[cap-b]`. njord must check **names only**, never RIP/OIP. The TCP
  source address (`allow_from`) is a separate check.
- Record is sent as one 33-byte unit, not in a TTB `[cap-b]`.

NAK reasons and what to do `[Z p.209]`:

| R | Meaning | Receiver of a connect | Sender on getting this NAK |
|---|---|---|---|
| — | Control record invalid | close the socket, no NAK | — |
| `01` | No such link (or SSL mismatch, data `NAK SSL`) | send NAK, close | close, retry after a **random** delay (SSL: no retry) |
| `02` | Link already connected → old connection assumed dead | send NAK, close, **terminate the existing session** | close, terminate, optionally restart |
| `03` | Link is itself attempting an active open | close, send NAK | close, retry after a random delay |
| `04` | Temporary condition | close, send NAK | close, retry after a random delay |

The spec's collision handling is NAK `03` plus a random back-off. Ferrite's
"keep the connection from the lower EBCDIC name" is Ferrite's own rule
(per the capture README), not the spec. **Decision (provisional, 2026-11-20): follow the
spec.** Seen live (HNETHUB–DEARN, 2026-11-22, both sides dialing at
njordd's start): each side refused the other with NAK `03`, DEARN dialed
again at once, and the link was up 0.5 s later. No change needed.

IPv6 uses a different record (`OPENNJE`/`ACKNJE`/`NAKNJE`, version byte,
255-byte host names) `[Z p.212]`. Not in v1.

### 2.3 Primary/secondary negotiation `[Z p.213-214]`

After ACK, inside TTB/TTR framing:

| Client (connected) sends | Meaning | Server answers | Primary |
|---|---|---|---|
| SOH ENQ `012D` | wants to be primary | DLE ACK0 `1070` | client |
| SYN NAK `323D` | either role | SOH ENQ | client answers DLE ACK0 → server |

- A client that sent SOH ENQ and gets anything but DLE ACK0 closes the
  connection; a server that answered SYN NAK with SOH ENQ and gets anything
  but DLE ACK0 (e.g. another SOH ENQ) closes it too `[Z p.213-214]`. The
  spec text also says a server wanting to be primary "can send a SOHENQ"
  in reply to SOH ENQ, which then fails by the rule above; njord never does
  that.
- The primary sends signon I, the secondary answers J `[Z p.141, 213]`.
- **RSCS as client sends SYN NAK** `[cap-b 17:22:44]`, so njord as server
  must answer with SOH ENQ and become primary. If no SOH ENQ comes, RSCS
  gives up after **60 s** and deactivates the link (RSCS log: 1009 "Call
  cancelled") `[cap-a 11:29–11:41]`.
- RSCS as server answers our SOH ENQ with DLE ACK0 `[cap-b 14:55:20]`.
- **Decision (provisional):** njord as client sends SOH ENQ (be primary). Confirmed to
  work against RSCS `[cap-b 14:55:20]`.

Links stay in state ACTIVE until I/J are exchanged, then CONNECT
`[Z p.210]`.

**Hercules' TCPNJE device (NJE38 on dev1) behaves like a BSC line**
`[live 2026-11-20 09:27, Hercules tcpnje.c]`: it passes DLE ACK0 from NJE38
through until signon is complete, so NJE38 as secondary may acknowledge our
initial signon with DLE ACK0 before it sends J. It also holds NJE38's output
until NJE38 writes a null buffer or DLE ACK0 (idle), drops outgoing null
buffers, DLE ETB and (after signon) DLE ACK0, and sends an empty TTB (no
TTR) as keepalive after about 200 idle writes (~10 min). njord, as primary
waiting for J, answers each DLE ACK0 with one null buffer
`10 02 90 8F CF 00`; once connected it never answers DLE ACK0 or null
buffers.

**NJE38 as secondary behind Ferrite's tcpnje** `[live 2026-11-20 09:51]`
does not accept the partner's initial signon: it answers I and every
following null buffer with DLE ACK0 and never sends J. With `SYN NAK` from
njord (NJE38 primary) signon works. njord therefore paces signon null
buffers (at most 1/s, at most 30) and has a per-link `hello` option.

## 3. Framing `[Z p.215-216]`

- **TTB**, 8 bytes: flag (0), unused, length (2, total block length including
  TTB, all TTRs and the TTREOB), 4 reserved.
- **TTR**, 4 bytes: flag (0), unused, length (2) of the following record.
- **TTREOB**: 4 zero bytes, ends the block.
- Max. TCP send/receive 8192; reads are variable, so the reader must
  reassemble across TCP segments.

Observed `[cap-a, cap-b]`, 138 blocks, 151 TTRs, all flags 0: **RSCS
always sends one TTR per block.** Our side (Ferrite) sometimes put 2–3
TTRs into one block, each TTR a complete NJE buffer with its own BCB, and
RSCS accepted that. TCP segmentation splits blocks arbitrarily (RSCS sends
TTB+TTR and the record in separate segments). Example, SOH ENQ:

```
00 00 00 12 00 00 00 00 | 00 00 00 02 | 01 2D | 00 00 00 00
TTB len=18                TTR len=2     data    TTREOB
```

## 4. NJE buffer (CTC/BSC format)

### 4.1 Layout `[Z p.147]`

```
DLE STX | BCB | FCS (2) | RCB SRCB SCB… data … SCB 00 | RCB SRCB … | 00 (EOB)
```

Observed: every data buffer starts with `10 02` (DLE STX) and has **no**
trailing DLE ETB `[cap-a, cap-b]`. Whether the leading DLE STX is part of
the CTC format or a TCPNJE habit: `[unverified]` in the spec text; accept
and send it as observed.

- Buffer size: minimum 300, maximum 32K `[Z p.147]`. Negotiated in signon
  (`NCCIBFSZ`); RSCS and NJE38 both offer **1012** (`X'03F4'`) `[cap-b]`.
- The agreed size includes the DLE ETB of the BSC line, which TCPNJE does
  not carry: a block may have at most **agreed - 2** bytes on the wire.
  NJE38 reads exactly the agreed size (`CCWC` in DMTXJE) and looks for the
  ETB in it. A block of 1012 bytes was refused and lost, 1011 and less
  arrived (DRNMIG3A, 2026-12-22). Largest block seen from partners: 1009
  (NJE38), 992 (RSCS).
- Header records (NJH, DSH, NJT) must each be first in their buffer, and in
  separate buffers unless NCCIPACK was agreed `[Z p.147]`.
- Records of different streams must not share a buffer unless NCCIMRCB was
  agreed `[Z p.151, 153]`.
- Observed: SYSOUT buffers carry many records each (62 SYSOUT records in
  the two transfers of cap-a); NMR, stream control and F0 buffers carry one
  `[cap-a, cap-b]`, decoded by `njord-proto`.

### 4.2 BCB `[Z p.148]`

| Bits | Meaning |
|---|---|
| `1000 cccc` | normal block, sequence `cccc` (mod 16) |
| `1001 ....` | bypass sequence check ("ignore") |
| `1010 cccc` | reset expected count to `cccc` |
| others | reserved |

- Both counters start at 0 after line initialisation `[Z p.148]`.
- Wrong count → send RCB `E0` (sequence error) and the peer terminates the
  connection; duplicate → resend last buffer, discard duplicate `[Z p.148]`.
- NJE38 answers a gap with `E0` + expected BCB, drops every block until the
  count matches again (16 blocks for one lost) and still acknowledges the
  file with `C0` (2026-12-22). So njord ends the connection on `E0` and
  sends the file again after the next signon; on a gap in what it receives
  it sends `E0` and ends the connection.
- Observed: each side numbers its own buffers `80, 81, 82 …` from signon on,
  strictly +1 mod 16 in every session of both captures; **no
  acknowledgement buffers** in between `[cap-a, cap-b]`. Signon I/J carry BCB
  `80`. Our side's signoff carried `90` (bypass) `[cap-a 11:29:47]`.
- Reset `A0+n` seen from Ferrite's TCPNJE backend (DRNMIG1A, 2026-12-03;
  Hercules does the same): after null blocks it keeps back, the next block
  carries `A6`, the one after that `86`. njord takes the reset as "next
  normal block is `cccc`" and notes only real gaps.

### 4.3 FCS `[Z p.151]`

Two bytes, `1... .... 1... ....` mandatory. Bit `.1.. ....` in byte 1 is
**wait-a-bit** (hold all). Then one bit per stream (SYSIN 1–7 / SYSOUT 1–7)
and one for console (`.1.. ....` in byte 2). At most 8 SYSIN and 8 SYSOUT
streams per direction on BSC/CTC.

Observed: always `8F CF` (no hold, all streams enabled) `[cap-a, cap-b]`.

### 4.4 RCB `[Z p.153]`

| RCB | Meaning (SRCB = …) |
|---|---|
| `00` | end of block |
| `90` | request to initiate stream (RCB of the stream) |
| `A0` | permission to initiate (RCB of the stream) |
| `B0` | negative permission / receiver cancel (RCB of the stream), reason as an ordinary 2-character SCB string: BSC `B0 9x C2 rc1 rc2` (Table 52 `[Z p.157]`), so it parses like any other record. Reasons `[Z p.155-156]`. **`[unverified]`** on the wire: no capture shows a B0 |
| `C0` | acknowledge transmission complete (RCB of the stream) |
| `D0` | ready to receive stream (RCB of the stream) |
| `E0` | BCB sequence error (expected count) |
| `F0` | general control record (NCCR, see 5) |
| `98`–`F8` | SYSIN record, stream 1–7 |
| `99`–`F9` | SYSOUT record, stream 1–7 |
| `9A` | operator command / console message (NMR), SRCB `80` |

Unexpected, unknown or wrong RCB → terminate the connection (all streams)
`[Z p.153]`. A request for an already active stream is answered with `B0`
instead `[Z p.153]`. B0 reason codes: `[Z p.155-156]`.

SYSOUT SRCB `[Z p.155]`: `10cc ss00`, cc = carriage control (00 none,
01 machine, 10 ASA, 11 CPDS), ss = spanning (00 none, 10 first, 01 middle,
11 last); `1100 0000` job header, `1110 0000` data set header, `1101 0000`
job trailer.

Observed stream control buffer, 9 bytes `[cap-a 11:10]`:
`10 02 BCB 8F CF 90 99 00 00` = request to initiate SYSOUT 1.
Every non-F0 buffer in both captures (NMRs, stream control, SYSOUT data,
both directions) ends in `00 00`: the record's EOR SCB `00` plus the EOB
RCB `00`. F0 buffers have neither (signoff ends right after `F0 C2`;
I/J end with the last feature byte) `[cap-a, cap-b]`. Encode exactly like
this.

### 4.5 SCB (compression) `[Z p.152]`

| Bits | Meaning |
|---|---|
| `00 000000` | end of record (EOR) |
| `01 000000` | terminate the stream (transmitter cancel) |
| `10 0bbbbb` | insert `b` blanks (1–31) |
| `10 1ddddd` | repeat the next byte `d` times (1–31) |
| `11 cccccc` | `c` uncompressed bytes follow (1–63) |

Always used on BSC/CTC, even for uncompressed data; an SCB at least every
64 bytes; every record ends with SCB `00` `[Z p.152]`. **F0 records are not
compressed** `[Z p.154]`; NMRs are (`[cap-b 14:55:23]`: SCB `CD` = 13 bytes
literal, then `88` = 8 blanks, then `FC` = 60 bytes literal).

## 5. NCCR – signon and signoff `[Z p.141-145]`

RCB `F0`, SRCB `I`/`J`/`K`/`L`/`M`/`N`/`B`. Only I/J/B are needed for v1;
K, M, N are JES2-only, L JES2/JES3 `[Z p.141]`. I and J must be the only
record in their buffer `[Z p.154]`.

### 5.1 Initial signon (I), 41 bytes from RCB

| Off | Len | Field | Content |
|---|---|---|---|
| 0 | 1 | NCCRCB | `F0` |
| 1 | 1 | NCCSRCB | `C9` (I) |
| 2 | 1 | NCCIDL | `29` = 41, length from RCB |
| 3 | 8 | NCCINODE | primary node name |
| 11 | 1 | NCCIQUAL | member number, `01` |
| 12 | 4 | NCCIEVNT | 0 in I |
| 16 | 2 | NCCIREST | resistance; RSCS sends 0 |
| 18 | 2 | NCCIBFSZ | max buffer this side can receive (> 300) |
| 20 | 8 | NCCILPAS | line password, blanks |
| 28 | 8 | NCCINPAS | node password, blanks |
| 36 | 1 | NCCIFLG | 0 |
| 37 | 4 | NCCIFEAT | feature bits |

**Short form, 37 bytes.** RSCS Networking Release 2 (5748-XP1, 1982,
driver DMTNJI; DRNMIG1B via Ferrite, 2026-12-07) sends I with NCCIDL `25`
= 37: the record ends after NCCIFLG, there is no NCCIFEAT. Its NCCIREST is
`00C8` (200). njord reads the missing features as 0 and answers with a J of
the same 37-byte form. RSCS V2R2 (DRNMIG1C) already sends the 41-byte form
with features `00000000`, V3 (DRNMIG1A) with `10000000`.

The spec table lists NCCINODE at offset 4 in I and 3 in J `[Z p.141, 143]`;
the capture has it at **3** in both `[cap-b 14:55:21]`. Use 3.

**Passwords.** EBCDIC, padded with blanks; blanks mean none. The spec
names no answer to a wrong one. NJE38 ends its link task; njord sends a
signoff (B) in place of the J and closes. RSCS (DEARN, 2026-12-22) does
the same, for a wrong and for a missing line or node password:
`10 02 90 00 00 F0 C2 00 00` instead of the J, one zero more than needed.

### 5.2 Response signon (J)

Same layout, SRCB `D1`, node name = secondary. NCCIEVNT: 0, or
`FFFFFFFF` for a predefined connection `[Z p.143]`. RSCS sends `FFFFFFFF`
`[cap-b 14:55:21]`.

### 5.3 Feature bits (first byte of NCCIFEAT) `[Z p.141-142]`

| Bit | Name | Meaning |
|---|---|---|
| `80` | NCCIPREP | BSC/CTC quiesce (PREPARE mode) |
| `40` | NCCITRM | SNA termination options |
| `10` | NCCIPACK | several NJE headers per buffer |
| `08` | NCCIRIF | request-to-initiate may be skipped after first object in a stream |
| `04` | NCCIMRCB | mixed RCBs per buffer (the spec also names `04` NCCIMRTS, `[Z p.166]`; conflict noted) |
| `02` | NCCINOS | non-output SYSOUT |
| `01` | NCCISSIN | spanned SYSIN |

The primary sets what it has and wants; the secondary sets in J what it
accepts; a feature is in effect only when set in both `[Z p.169]`.
Observed: both sides send `10 00 00 00` (NCCIPACK only) `[cap-b]`.
**Decision (provisional)** for njord v1: offer `10` (or nothing), honour only what both
set.

### 5.4 Signoff (B)

`F0 C2`, nothing else `[Z p.145]`. No reply expected; the sender closes
`[Z p.184]`. Observed: `10 02 90 8F CF F0 C2` (7 bytes) from our side
`[cap-a 11:29:47]`.

## 6. NMR (RCB `9A`, SRCB `80`) `[Z p.129-139]`

Header 30 bytes (`X'1E'`), then NMRMSG. Compressed with SCBs like any
non-F0 record.

| Off | Len | Field | Content |
|---|---|---|---|
| 0 | 1 | NMRFLAG | `80` command; `40` W remote; `20` T userid in NMROUT; `10` U console |
| 1 | 1 | NMRLEVEL/PRIO | messages: level (hi 4 bits) + priority (lo 4); RSCS `70` notify, `30` command reply; commands: `77` |
| 2 | 1 | NMRTYPE | `08` userid in NMRMSG; `04` no timestamp; `02` formatted command |
| 3 | 1 | NMRML | length of NMRMSG (commands ≤ 132, messages ≤ 148) |
| 4 | 8 | NMRTONOD | destination node |
| 12 | 1 | NMRTOQUL | destination qualifier |
| 13 | 8 | NMROUT | user / console / routing, see below |
| 21 | 8 | NMRFMNOD | origin node |
| 29 | 1 | NMRFMQUL | origin qualifier |
| 30 | n | NMRMSG | text (with optional timestamp / userid prefix) |

- **Command** (FLAG `80`, TYPE bit `02` off): NMROUT = originating user;
  NMRMSG = command text `[Z p.130-132]`.
- **Message** (FLAG bit `80` off): NMROUT = destination user if FLAG `20`;
  otherwise MCS fields, which RSCS fills as DESC `0000` ROUT `4100`
  CONID `00000000` when no user is given `[Z p.138]`.
- NMRMSG for messages by NMRTYPE `[Z p.135]`: `08`/`04` off → 8-byte
  timestamp + text; `04` → text; `08` → timestamp + userid + text; `08`+`04`
  → userid (8) + text.
- RSCS sets NMRECSID (origin userid in NMRMSG) for messages from a VM user
  `[Z p.139]`.
- In all 61 NMRs of the captures, NMRML equals the length of NMRMSG. All
  messages there have TYPE `04` (no timestamp) `[cap-a, cap-b]`.
- For a message with timestamp, NMRML excludes the 8-byte timestamp
  `[Z p.137]`. JES2 on MVS/SP 1.3 counts it in: its reply to `Q SYS` has
  TYPE `00`, NMRML `34` and a 52-byte NMRMSG (`23.41.29` + text). njord
  accepts both forms and relays an NMR with the NMRML it came with.
- Commands from RSCS's own users (RXSRV) look like the relayed one: FLAG
  `A0`, `77`, TYPE `00`, qualifiers `00` `[cap-b]`; `Nmr::command` builds
  exactly that.
- NMRs are not spooled at intermediate nodes; if the next hop is down they
  are dropped `[Z p.129]`.

Observed command relayed by RSCS `[cap-b 17:22:44]`, `Q SYS` from
DRNMIG3A user OP to DRNMIG3T: SCB `CF` + 15 bytes, FLAG **`A0`** (command,
userid in NMROUT), `77`, TYPE `00`, ML `05`, TONOD `DRNMIG3T`, TOQUL `00`,
NMROUT `OP` + 6 blanks (as SCB `86`), FMNOD `DRNMIG3A`, FMQUL **`40`**,
text `Q SYS`, then `00 00`.

Observed message from RSCS `[cap-b 14:55:21]`: FLAG `00`, `77`, TYPE `04`,
ML `32`, TONOD `DRNMIG3T`, TOQUL **`40`** (a blank, not `00`), NMROUT
`0000 4100 00000000`, FMNOD `DEARN`, FMQUL `00`, text "Signon of …".
njord must accept `40` in both qualifier fields.

## 7. Streams (SYSOUT) `[Z p.163-167]`

Sender → `90 xx` (request), receiver → `A0 xx` (permission) or `B0 xx`
(refused), sender → records on stream `xx`: job header, data set
header(s), data, job trailer, then EOF (`xx 00` with SCB `00`), receiver →
`C0 xx` (transmission complete). The sender may purge its copy only after
`C0` `[Z p.164-165]`.

Observed `[cap-a 11:10–11:20]`, both directions: `90 99` → `A0 99` →
header/data buffers on `99` → `C0 99`. Data buffers fill up to the
negotiated 1012 bytes. Observed record order per
transfer, both directions `[cap-a]`: job header (SRCB `C0`), data set
header(s) (`E0`), data (`80`, no carriage control), job trailer (`D0`),
then **EOF as an empty record `99 80 00`** (SRCB `80`, only SCB `00`), not
SRCB `00` as Table 57 `[Z p.165]` suggests.

### 7.1 Header records (NJH, DSH, NJT) `[Z ch. 3-5]`

Each header is a 4-byte prefix (length 2, flags 1, sequence 1) and then
sections, each with its own prefix (length 2, type 1, modifier 1). The first
section is the general section (type `00`). Field offsets in the spec tables
are relative to the section start.

- **Segments `[cap-a]`**: a header longer than a record is split into
  segments, and each segment's prefix holds *that segment's* length, not the
  combined length the spec names `[Z p.48]`. RSCS DSH of 300 bytes:
  `0100 00 80` + 252 bytes, then `0030 00 01` + 44 bytes. Sequence byte:
  `80` = more segments follow, low 7 bits = segment number.
- RSCS NJH: 204 bytes, general section only. RSCS DSH: general section
  (112 bytes) + RSCS section `87` (184 bytes: class, CP device type `82` =
  punch, `41` = print (CMS PRINT, 2026-11-22), distribution code, file name and type (12 bytes each), priority,
  TAG text). NJE38 DSH: 160 bytes, general + a 44-byte `87` section. RSCS NJT
  has an extra section `89` after the general section; NJE38's has not.
- **Recipient**: DSH `NDHGNODE`/`NDHGRMT`. RSCS puts the *sender* into NJH
  `NJHGUSID`, `NJHGORGR` and `NJHGXEQU`, and the recipient into
  `NJHGPRTN/PRTR` and `NJHGPUNN/PUNR`.
- RSCS leaves `NJHGACCT` and `NJHGFORM` as binary zeros, not blanks.
- **`NDHGNREC` is not reliable**: NJE38 sent 4 with 5 data records.
- **CMS PRINT via RSCS** (DEARN, 2026-11-22): SRCB `90` (machine carriage
  control), LRECL 137. A record `8B` alone (skip to channel 1), the heading
  `FILE: name type fm ... PAGE nnnnn` with `01` (write, no space), `1B` alone
  (space 3), then each line with `09` (write, space 1).

- **Jobs (SYSIN)**, from RSCS on DEARN (`CP TAG DEV PUNCH node JOB`,
  2026-12-22 and 12-24): `90 98`, then on stream `98` job header, cards
  (SRCB `80`, `50` + 80 bytes), job trailer. **No data set header.** The
  target is NJH `NJHGXEQN` (offset X'50'), `NJHGXEQU` is binary zeros.
  `NJHGPRTN/PUNN` and `PRTR/PUNR` hold the sender's node and user,
  `NJHGJNAM` is `RSCSnnnn` (not the name on the JOB card).
  RSCS on DRNMIG1A grants `98` and JES2 on DRNMIG3B behind it ran the job
  and sent the output back (2026-12-24). NJE38 on DRNMIG3A answers `90 98`
  with nothing at all, neither `A0` nor `B0`.
- **Several data sets in one file**: JES2 sends a job's output as one
  file with a data set header per data set. NJE38 (DRNMIG3A, 2026-12-24)
  granted the stream, kept a file with 15 records, as many as the first of
  the three data sets has, and then sent neither `C0` nor `B0`. RSCS on
  DEARN completes such files.

### 7.2 Data records `[Z p.161]`

Every data record starts with a one-byte record length (carriage control
included), then the data; trailing blanks may be cut and are restored up to
that length. RSCS punch files: `99 80` + `50` + 80 bytes `[cap]`. Spanned
records (SRCB `..ss..` = first/middle/last) carry SEGL, the first also LRECL
(2): implemented from the spec, **`[unverified]`**.

### 7.3 NETDATA (SENDFILE/TRANSMIT)

The card images carry a byte stream of segments: length (1, counting itself
and the flags), flags (1: `80` first, `40` last, `20` control record),
data. Control records begin with `INMR01` … `INMR06` and contain text
units: key (2), count (2), then count × (length (2), value). INMR02 has a
4-byte file number before its text units. The stream ends at INMR06; the
rest of the last card is zeros. All of this is `[cap]`, both from RSCS
(SENDFILE) and NJE38 (TRANSMIT). Keys confirmed by their values: `1011`/`1012`
from node/user, `1001`/`1002` to node/user, `1024` time, `0002` data set
name (VM: mode, name, type; MVS: the qualifiers), `0042` LRECL. Other keys
are kept as numbers.

### 7.4 Receipt to the sender (NMR message, not part of NJE)

After storing a file, the receiving node sends a message to the origin
user (NJH `NJHGORGN`/`NJHGORGR`). Texts differ by product (all observed
from DEARN, 2026-11-19/20):

- RSCS (VM/ESA), receiver: `File (0026) spooled to MAINT -- origin
  DRNMIG3A(IBMUSER) 11/20/26 09:10:17 EST` (the origin's job id NJHGJID,
  local user, origin, job entry time NJHGETS in the receiver's time
  zone). The number is not the receiver's spool id: NJE38's job 3 came
  back as `File (0003)` `[cap-a]`, njord's job 1 as `File (0001)`
  (2026-11-21), while DEARN's own spool ids are in the 0500s.
- NJE38 (MVS), receiver: `File (0024) received at destination node for
  DRNMIG3A(IBMUSER)`.

njord sends the RSCS form, only for files for an existing local user, and
writes the same line to that user's terminals (RSCS does both).

For a user it does not know, RSCS (DEARN, 2026-11-20) sends `User FIX0MIF
not in CP directory -- file (0029) enqueued on link *NOTHERE`, then `Sent
file 0556 (0029) on link *NOTHERE to DEARN(FIX0MIF)`, and sends the
origin a file (NJE145I there); the 2026-11-29 test below shows that this
file is a notice, not the original. njord does the same (see "njord"
below). The CP line
`RDR FILE 0059 SENT FROM RSCS     PUN WAS 0558 RECS 0004 CPY  001 A NOHOLD
NOKEEP` that the recipient also sees on VM comes from CP (the RSCS machine
punching into the reader); njord has no counterpart and does not imitate it.

#### Undeliverable files at RSCS (DEARN, 2026-11-29, Mike's OK)

Two SENDFILE files from DRNMIG9A(MIKE): `RETTEST ONE` to `NOSUCHU@DEARN`
(unknown user) and `RETTEST TWO` to `OPERATOR@NJNOSUCH` (unknown node).
RSCS returns neither file. It keeps it on a pseudo link (`*NOTHERE`,
`*UNKNOWN`) for 2 days and tells the origin user:

| Case | Messages (from `@DEARN`, to the origin user) |
|---|---|
| unknown user | `User NOSUCHU not in CP directory -- file (0004) enqueued on link *NOTHERE`, `Sent file 1358 (0004) on link *NOTHERE to DEARN(NOSUCHU)` |
| unknown node | `Sent file 1360 (0005) on link *UNKNOWN to NJNOSUCH(OPERATOR)` |

`1358`/`1360` are DEARN's spool ids, `(0004)`/`(0005)` the origin's job
id. Then, 0.1 s later, a notice file to the origin user:

- NJH/DSH: origin `DEARN(SYSTEM)`, job name `RSCS0000`, job id 0, class N,
  punch, LRECL 80, NETDATA; CMS name `*NOTHERE NOTICE` or
  `*UNKNOWN NOTICE`; 15 and 19 records.
- Text (a site-editable RSCS template, "(support person)" not filled in):
  header lines `From:`/`Contact:`, for `*NOTHERE` also `Purge:` and
  `Transfer:` with the commands, `Regarding:  File sent to NOSUCHU at DEARN`
  and `File name: RETTEST ONE, size: 4 records`, then prose explaining the
  hold, the 2-day purge and the commands
  `CP SMSG netid CMD DEARN TRANSFER 1358 TO newnode newuser` and
  `CP SMSG netid CMD DEARN PURGE 1358`.

The origin can act with an RSCS command to the holding node:

| Command (from MIKE@DRNMIG9A) | Replies |
|---|---|
| `PURGE 1358` | `1 file(s) purged on link *NOTHERE` |
| `TRANSFER 1360 TO DRNMIG9A MIKE` | `1 file(s) transferred on link *UNKNOWN`, `Sent file 1360 (0005) on link DRNMIG9A to DRNMIG9A(MIKE)`; the file arrived with origin and job id unchanged |
| `PURGE 9999`, `TRANSFER 9999 TO DRNMIG9A MIKE`, `TRANSFER 9999 TO X` (no such file) | `File 9999 not found` |
| `PURGE`, `TRANSFER 9999` (no number, no `TO`) | `Invalid keyword ...` (literally) |

What TRANSFER changes (`RETTEST THREE`, sent to `OPERATOR@NJNOSUCH`,
transferred back to `DRNMIG9A MIKE`, 2026-12-02): the data set header now
names DRNMIG9A(MIKE) (NDHGNODE, NDHGRMT). The job header (print and punch
destination, X'60'-X'7F') and the NETDATA INMR01 `1001`/`1002` still name
NJNOSUCH(OPERATOR). NJHGHOPS went from 0 to 1. The RSCS section also has
NDHVDIST `RSCS` where njord sends blanks.

njord holds undeliverable files the same way since 2026-12-02: the same
messages (with its spool number), a notice file shaped like RSCS's (from
SYSTEM, class N, `*NOTHERE NOTICE` / `*UNKNOWN NOTICE`, job id 0,
priority 0; job name `SYSTEM`, the sender, as for njord's own files, where
RSCS names it `RSCS` + job id, `RSCS0000`) with its own text, including the
date it will be deleted (`hold_days`), and PURGE / TRANSFER
with the replies above. TRANSFER rewrites only NDHGNODE/NDHGRMT, as RSCS.
`File n not found` also for a file that exists but belongs to someone
else: njord's choice (RSCS's answer for that case is not known).

Live test with RSCS (Mike as FIX0MIG at DEARN, 2026-12-02): `SENDFILE W
EXEC` to FOOBAR at DRNMIG9A gave both `*NOTHERE` lines on his terminal and
the notice in his reader (`RDR FILE 0063 SENT FROM RSCS PUN WAS 1689 RECS
0012 CPY 001 N`; PEEK showed the text as sent). `TRANSFER 0017 TO DRNMIG9A
MIKE`, `PURGE 0018` and the error cases (`PURGE 0018` again, `PURGE 0017`
after the transfer, `PURGE`, `TRANSFER 0017`) answered as in the table
above. `TRANSFER 0019 TO DRNMIG3A IBMUSER` went on to NJE38: `1 file(s)
transferred on link *NOTHERE`, `Sent file 0019 (1690) on link DRNMIG3A to
DRNMIG3A(IBMUSER)`, then from DRNMIG3A `File (0065) received at destination
node for DRNMIG3A(IBMUSER)` (NJE38 names its own number, not the job id). RSCS's receipt for njord's notice, `File (0000) spooled to FIX0MIG
-- origin DRNMIG9A(SYSTEM) 12/02/26 10:33:18 CET`, came to the node
(`@DRNMIG9A`, no user): for a file from SYSTEM RSCS tells the node, not a
user SYSTEM. njord does the same since then.

Before that, njord (9A) answered each notice file with its usual receipt
`File (0000) spooled to MIKE -- origin DEARN(SYSTEM) …` to `SYSTEM@DEARN`;
DEARN did not react. A large file from DEARN (`VMARC MODULE`, 178
records, 2026-12-02) is kept with these samples
(locally, not in git). The raw files are kept outside git as well.

### 7.5 Sending (SENDFILE form)

njord sends a text file the way VM SENDFILE does it through RSCS
(`njord-proto::sendfile`). `tests/sendfile_golden.rs` rebuilds both RSCS
files in the captures from their decoded values. The NETDATA cards match
byte for byte; the headers match except for the fields listed below.

- **Flow** `[cap]`: `90 99` request, partner answers `A0 99`, then job
  header, data set header, the cards (`99 80`, `50` + 80 bytes each), job
  trailer, EOF `99 80 00`; the partner completes with `C0 99`. Records are
  packed into buffers up to the agreed size, one stream per buffer
  `[Z p.151]`. They go out one buffer at a time, each only when the socket
  took the last one, so a hold in the partner's FCS (stream bit or
  wait-a-bit) stops the file within what the socket buffers hold (64 KB
  asked for), and messages get in between. With `streams` over 1 the
  streams (`99`, `A9` … `F9`) take turns. `B0` during the transfer
  (receiver cancel) ends it. No partner has held a stream in any trace so
  far; the code follows the spec and is tested with a scripted partner.
- NJE38 has one SYSOUT stream each way (`99`, fixed in DMTXJE), and it
  clears the stream's FCS bit when its receive buffers run out
  (`XC $FCSOUT,TCTFCS`). It stops all its own output when we clear any bit.
- **NETDATA**, as RSCS builds it `[cap]`:
  - INMR01: `0042` LRECL 80 (2 bytes), `1011`/`1012` from node/user,
    `1001`/`1002` to node/user, `1024` send time in UTC
    (`yyyymmddhhmmss` + `000000`), `102F` file count 1 (4 bytes).
  - INMR02 (file 1): `102C` file size (8 bytes), `003C` `4000`, `0042`
    length of the longest record (4 bytes), `1028` `INMCOPY`, `0049`
    `0002` (RECFM V; F is `8000` with the record length in `0042`), `0002` mode/name/type, `102D` mode number, `1021` last change
    (20 digits).
  - INMR03: `102C` as in INMR02, `003C` `4000`, `0042` 80, `0049` `0001`.
  - Data: one segment per record (`C0`); an empty line is one blank, as
    CMS has no empty records `[cap]`. Records over 253 bytes are split
    into first/middle/last segments; CMS RECEIVE unpacked records of up
    to 255 bytes correctly (DEARN, 2026-12-22).
  - `102C`: record lengths plus 2 bytes per record, rounded up to 4 KB
    blocks. CMS SENDFILE sent `0xE9000` for 10,000 records of 931,404
    bytes `[cap]`. For RECFM F it is records times LRECL, not rounded:
    `0x16D0` for 73 records F 80 `[cap 2026-12-22]`. It matters: NJE38 RECEIVE allocates the data set from
    it and ended with SB37 when njord sent a fixed `0x1000` (2026-12-22).
  - INMR06, then zeros to the end of the last card.
  - njord sends file mode `A1` and the file's mtime in UTC as `1021`.
- **Headers**: field by field as RSCS, except:
  - NJH: `NJHGJNAM` is the sending user (as NJE38), not `RSCSnnnn`;
    `NJHGFLG1` 0 (RSCS sets reserved bit `08`); `NJHGORGQ` 0 (RSCS 01);
    `NJHGROOM` blanks (RSCS the CP distribution code). `NJHGJID` is
    njord's outbox number.
  - DSH general: `NDHGFORM`, `NDHGUCS`, `NDHGXWTR`, `NDHGNAME` blanks
    (RSCS: `STANDARD`, zeros, the recipient, zeros).
  - RSCS section `87`: the 44-byte form NJE38 sends (up to the release
    number, no TAG), device `82` (punch) as RSCS, `NDHVDIST` blanks,
    version/release 0.
  - NJT: general section only (as NJE38; RSCS adds an `89` section).
- **Accepted live** (2026-11-21): NJE38 on DRNMIG3T (`File (0006)
  received at destination node for DRNMIG3T(IBMUSER)`) and RSCS on DEARN
  (`File (0001) spooled to MAINT -- origin DRNMIG9A(MIKE) 11/21/26
  12:29:48 EST`). CMS `RECEIVE` on DEARN unpacked it to the original four
  lines, the empty third line included (2026-11-21).

Abnormal end, reason codes, MRTS/LRTS: `[Z p.165-167]`; v1 implements LRTS
(no MRTS flag offered).

### 7.6 Sending a job (`njord submit`)

Built as RSCS on DEARN sends one (7.1, five captured jobs) and equal to it
byte by byte, except for: `NJHGFLG1` 0 (RSCS sets reserved bit `08`),
`NJHGORGQ` 0 (RSCS 01), `NJHGROOM` blanks, no trailer section `89`.
`NJHGJNAM` is the name on the JOB card, or the user if the first card is
not one (RSCS: `RSCSnnnn`). `NJHGICRD` and `NJTGACRD` are the card count.
Print and punch destination: the sending user.

## 8. Idle, keepalive, teardown

- On BSC/CTC the spec expects a null buffer every 1–2 s when idle, unless
  PREPARE (`80`) is agreed `[Z p.185]`; RSCS "always uses null buffers" on
  those lines `[Z p.238]`.
- **Over TCP, RSCS sends nothing at all when idle** (PREPARE not agreed)
  `[cap-b 17:50–06:37]`. Its TCP stack sends a keepalive probe after 20 min
  idle. njord must answer TCP keepalives (the kernel does) and must not
  rely on NJE-level idle traffic to detect a dead peer. Whether njord
  should *send* null buffers when idle: `[unverified]`, test against NJE38
  and RSCS before deciding. **Decision (provisional):** default off, as observed.
- Signoff: see 5.4. After our signoff RSCS redials within ~110 ms
  `[cap-b 17:50:27]`; while shutting down njord must **refuse** (not
  accept) inbound connects, otherwise RSCS hangs 60 s and deactivates.
- RSCS redial after a refused connect: 1, 2, 4, 8, 16, 32 s, then every
  60 s `[cap-b 14:48]`.

## 9. Differences from `02-protocol.md` (to be folded in)

| 02 says | Wire / spec says |
|---|---|
| Idle: empty buffers/ACK at the agreed interval | Over TCP: no NJE idle traffic from RSCS; TCP keepalive only (8) |
| Collisions "per spec" | Spec: NAK `03` + random retry (2.2) |
| Config example `buffer = 1024` | Partners offer 1012; negotiate smaller (5.1) |
| — | New: answer SYN NAK with SOH ENQ within 60 s (2.3) |
| — | New: refuse inbound connects while shutting down (8) |
| — | New: check node names only, not IPs in control records (2.2) |
