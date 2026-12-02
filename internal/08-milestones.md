# 08 – Milestones

| # | Result | Done when |
|---|---|---|
| M0 | Spec and captures available | SC23-0070 and at least one link setup with messages as pcap. **Done 2026-11-20** (SA32-0988-30, captures decoded, see 10) |
| M1 | `njord-proto`: framing, signon, NMR, SCB, EBCDIC | All captures decode without errors. **Done 2026-11-20** (`cargo test --test captures`; header records still opaque until M4) |
| M2 | `njordd` holds a link to DRNMIG3A | 24 h without a drop, reconnect tested. **Done**: longest run 123 h without a drop (2026-11-23 to 11-28, ended by a planned restart); reconnects after every restart of either side |
| M3 | Messages and commands, CLI `tell`/`cmd`/`listen`, API with events | The hnet scanner can send `Q SYS` via njord and read the replies. Built 2026-11-20. The scanner itself still runs from DEARN; scanning through njord was only discussed (2026-12-02), so the done-criterion is open |
| M4 | Send/receive files, NETDATA, `sendfile`/`receive`/`rdrlist` | HNETPROB result from DEARN lands in the spool, hook starts `hnetprobe.py`. Receive side built 2026-11-20 (spool, C0 after fsync, rdrlist/peek/receive/purge, file hook). Send side built 2026-11-21 (`sendfile`, outbox, `queue`/`cancel`), accepted by NJE38 and RSCS. **Done 2026-11-22**: HNETHUB sent job J0011 to RXSRV@DEARN, the HNETPROB result came back as a CMS PRINT file to AGENT@HNETHUB, and the hub's `hnet-ingest` hook received it and imported scan-20261122-J0011 |
| M5 | Live on DEARN | Own node HNETHUB in HNET (run by njord), routes entered on DEARN/CEARN. **Done** 2026-11-22 (HNETHUB live, see M4). HNETHUB is left untouched since 2026-12-02 and will probably be shut down; DRNMIG9A is the node that gets new builds |
| M6 | Intermediate node (forwarding NMRs and files), routes from the platform | Started 2026-11-28 (Mike): DRNMIG9A becomes the only local node on DEARN, DRNMIG3A/3T/9B behind it. NMR forwarding and file store-and-forward (NJHGHOPS, max_hops) built 2026-11-28. Undeliverable files held as RSCS does: messages, notice file, PURGE/TRANSFER by the origin user, deleted after `hold_days` (2026-12-02, tested live with RSCS and NJE38). Config reload on SIGHUP (2026-11-29). Open: routes from the platform |

After M6: v1 scope and the remaining gaps are to be agreed (2026-12-02).

Crates:
- `njord-proto` – protocol, no I/O, easy to test.
- `njordd` – daemon (tokio), links, spool, routing, API.
- `njord` – CLI.
- `njord-client` – client library for the API.
