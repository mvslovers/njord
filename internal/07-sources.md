# 07 – Sources

| Source | Role |
|---|---|
| IBM *z/OS Network Job Entry (NJE) Formats and Protocols*, SA32-0988-30 (z/OS 2.3, 2017), `hasa600_v2r3.pdf` | **Authoritative.** Only edition here with the TCP/IP chapter (ch. 12). Local copy, not in the repo |
| IBM SC23-0070-0 and -3 (1998), GG22-9373-02 (1986) | Older editions, local copies (not in the repo). No TCP/IP layer |
| DEARN (RSCS, VM/ESA 2.4, internet) | Real RSCS behaviour |
| DRNMIG3A (NJE38, MVS 3.8, LAN) | Real NJE38 behaviour |
| Captures recorded with Ferrite | Test data under `testdata/captures/`, **local only, not in git** (public IPs, real file contents). DEARN ↔ DRNMIG3T, 2026-11-19/20 |
| RSCS documentation (TCPNJE link driver, configuration) | How the partner is set up |
| FUNET-NJE (C) | **Not a reference.** Only for looking things up when unclear |
| hnet scanner (hnet-probe project) | Reply formats of the nodes, experience with timing |

Rule: if the spec and a real system contradict each other, the real system
wins for compatibility, and we write the difference down.
