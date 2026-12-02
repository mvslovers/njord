# 09 – Open questions

- Why did RSCS on DEARN drop its links to DRNMIG3A and DRNMIG3T
  (2026-11-20)? Hypothesis: RSCS's TCP keepalive (20 min idle) got no
  answer and DEARN reset after ~2.5 min. Never settled; both nodes have no
  DEARN link any more (behind DRNMIG9A since 2026-11-28). Still relevant
  for njord's own link to DEARN, which RSCS resets now and then
  (`Connection reset by peer`).
- Should njord send null buffers when idle over TCP? RSCS does not, and
  NJE38 and RSCS run without them (`idle_null_secs` defaults to 0). JES2
  untested.
- Leading DLE STX in every TCP data buffer: observed, not found in the spec
  text yet (see 10, 4.1).
- Spec conflict: feature bit X'04' is NCCIMRCB in the signon table but
  NCCIMRTS in the stream control chapter (see 10, 5.3).
- Exact wire layout of a B0 (receiver cancel) record with its reason code
  (Table 59 `[Z p.166]`); none in the captures. Needed before njord can
  refuse a file.
- Is there a local VM/RSCS system for tests (stage 5)?
- Which RSCS version/link type does DEARN expect for TCPNJE (parameters in
  LINKDEFINE/PARM)? Known for the DRNMIG3T link: `TYPE TCPNJE`, `LCLPORT`,
  `RMTPORT`, `HOSTN`.

- RSCS answers DMT342E ("File … owned by …") when someone else's file is
  purged; exact text not seen live (njord says `File n not found`).
- NJE030E from DRNMIG3A to DRNMIG9A users (2026-11-20): "user from
  unknown node" per the v2.5.0 source; why, on v2.3.0?

## Resolved

- Security model (2026-12-02): RSCS and NJE38 trust the origin in the
  NMR; see `05-operations.md`, Security.

- Reply format for incoming `Q SYS` (2026-11-20): RSCS format, see
  `12-commands.md`.
- DEARN restarts its link after a dropped TCP connection by itself with
  RESTART GCS (test 2026-12-02: DEARN dialed in 5 s after 9A listened
  again).
- Undeliverable files at RSCS (2026-11-29/12-02): held on `*NOTHERE` /
  `*UNKNOWN`, notice file, PURGE/TRANSFER (`10-wire-format.md` 7.4).

- Names (2026-11-20): **njord is the software, never a node name**; other
  people run it under their own node names. The HNET hub node is
  **HNETHUB** (probes send results to `AGENT@HNETHUB`). For the LAN tests
  (M2) njord runs as node **DRNMIG9A** on a Linux test host, port 44175, linked
  to DRNMIG3A; the development instance is **DRNMIG9B** against DRNMIG3T.

- Licence: MIT (2026-11-20).
- Spec: z/OS NJE Formats and Protocols SA32-0988-30 is the primary source;
  SC23-0070-0/-3 and GG22-9373-02 also available (2026-11-20).
- FERRITE captures: two pcaps DEARN ↔ DRNMIG3T with OPEN/ACK, signon,
  NMRs, two file transfers and a link reset (2026-11-20).
