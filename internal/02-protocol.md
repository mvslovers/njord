# 02 – Protocol

Authoritative are IBM *Network Job Entry (NJE) Formats and Protocols*
(SA32-0988 / SC23-0070) and the behaviour of the real partners. This file
states requirements; the checked byte layouts with sources are in
[10-wire-format.md](10-wire-format.md), which wins where the two differ.

## Layers

| Layer | Contents |
|---|---|
| TCP | Port 175 by default, configurable per link |
| Connection setup | OPEN / ACK / NAK control record with own and remote node name and IP, reason on NAK |
| Framing | TTB (block header with length) and TTR (record header), end marker |
| NJE buffer | BCB (block sequence number), FCS (flow control per stream), then RCB/SRCB records |
| Data | SCB compression (repetitions of blanks and characters) |

## Sequence

1. **Connect.** Both sides can open actively. Resolve collisions (both
   open at the same time) according to the spec: NAK X'03' and a random
   retry delay. Evaluate and log NAK reasons. Check node names in the
   control record, not the IP addresses (they differ behind NAT).
   When the partner connects and sends SYN NAK (RSCS does), answer with
   SOH ENQ at once; RSCS gives up after 60 s and deactivates the link.
2. **Signon.** Initial signon and response signon (NCCR "I"/"J") with node
   name, buffer size, passwords (usually empty), feature bits. Negotiate the
   buffer size; the smaller one wins.
3. **Operation.**
   - Idle: over TCP, RSCS sends no NJE traffic at all when idle, only TCP
     keepalive probes (every 20 min). Answer keepalives; do not rely on
     NJE idle traffic for dead-peer detection. Whether to send null
     buffers when idle is open (see 09).
   - Check block sequence numbers, handle errors according to the spec.
   - FCS: hold and release streams when the partner asks for it.
4. **Streams.** Before sending a file, ask for permission (Request to
   Initiate Stream), wait for Permission Granted, send, EOF, completion.
   Several streams at the same time, number limited per link.
5. **Teardown.** Send and accept signoff (NCCR "B") cleanly. While
   shutting down, refuse inbound connects: RSCS redials ~110 ms after our
   signoff, and an accepted but unserved call makes it hang 60 s and
   deactivate the link.

## Messages and commands (NMR)

- Message to a user, message to a console/operator, command to a node.
- Origin and destination node, origin user, text in EBCDIC.
- Forward according to the routing table if not for us.
- Incoming commands to us: at least `Q SYS`, `Q LINKS`, `Q <node>`;
  `CPQ`-like queries only if harmless. Reply format modelled on RSCS, so
  that existing parsers (hnet) can read it.
- **No correlation in the protocol.** Replies to commands carry no request
  ID. njord matches them by origin node and time window and says so openly
  in the API (see 03).

## Files

- Header records NJH (job header), DSH (data set header) with sections, NJT
  (job trailer). Carry unknown sections along unchanged.
- Print with ASA or machine carriage control, punch 80 bytes.
- Class, form, dist, name/type (VM TAG field), origin and destination.
- Recognise, unpack and generate NETDATA (INMR01…INMR06) (for
  RECEIVE/SENDFILE with VM and MVS partners).

## Character sets

- Default CP037; configurable per link and per partner (1047, 273, 500 …).
- Translation tables as data, not scattered through the code.

## Partner quirks (to be collected)

| Partner | Known / to check |
|---|---|
| RSCS (DEARN, VM/ESA 2.4) | Resets links now and then (`Connection reset by peer`; once traced to unanswered TCP keepalives, see 09). Sends SYN NAK as client; redials 1, 2, 4 … 32 s, then every 60 s; after a dropped connection RESTART GCS restarts the link (2026-12-02). Sets NMRTOQUL to X'40'. Holds undeliverable files on `*NOTHERE`/`*UNKNOWN` (10, 7.4) |
| NJE38 (DRNMIG3A, MVS 3.8) | Hercules' TCPNJE device speaks BSC line discipline during signon (DLE ACK0). Answers `D ROUTES` (`NJE020I`) to anyone; operator commands only for users in its AUTH list (`NJE023E`); `NJE030E` is "user from unknown node"; file receipt `File (n) received at destination node` with its own number. Does not count NJHGHOPS when it forwards |
| JES2 (z/OS) | `$D CONNECT`, DISPMAX, signon feature bits |
| FUNET-NJE (ALIJKU*) | observe only |
