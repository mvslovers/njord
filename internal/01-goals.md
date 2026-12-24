# 01 – Goals and scope

## Why

The known Unix NJE implementations (FUNET-NJE, UnixNJE, HUJI-NJE) are old,
hard to build and configure, and not designed to be driven by programs. For
the HNET platform we need exactly that: send commands, read replies as
events, react to incoming files.

## Goals

1. **A good neighbour in the network.** Behaves towards RSCS, JES2 and NJE38
   the way they expect. No dropped links, no flooding.
2. **Built for programs.** Local API with an event stream (see 03).
3. **Built for people.** A modern command line that feels like TELL,
   SENDFILE, RECEIVE and RDRLIST (see 04).
4. **Easy to run.** One binary, one TOML file, systemd unit, Docker image.
   Understandable logs.
5. **Traceable.** Every link setup and teardown is logged with its reason.
   Optional raw capture per link for troubleshooting.
6. **Standalone.** Open source, not tied to the HNET platform.

## Scope of version 1

- NJE over TCP/IP (VMNET/TCPNJE), active and passive.
- Several links at the same time.
- Send and receive messages and commands (NMR).
- Send and receive files (SYSOUT: print and punch, including NETDATA).
- Answer incoming commands addressed to us, such as `Q SYS` and `Q LINKS`.
- Static routing table; forwarding messages between links.

## Later

- Store-and-forward of files as an intermediate node.
- Accept and forward SYSIN/jobs (not execute them).
- Further code pages and record formats as needed.
- TLS tunnel between njord nodes (optional, outside the NJE protocol).

## Status (2026-12-02)

Version 1 scope, as planned above:

| Item | State |
|---|---|
| NJE over TCP/IP, active and passive | built; RSCS (DEARN) and NJE38 (DRNMIG3A, DRNMIG3T) |
| Several links at the same time | built (9A: DEARN, DRNMIG3A, DRNMIG3T) |
| Messages and commands (NMR) | built, both directions |
| Files (SYSOUT print and punch, NETDATA) | built; sending: punch/NETDATA only, no print files from njord |
| Answer commands addressed to us | built (`12-commands.md`) |
| Static routing, forwarding messages | built (M6), reload on SIGHUP |

Built ahead of plan (from "Later", M6 with Mike's OK, 2026-11-28 to
12-02): store-and-forward of files, undeliverable files held as RSCS
does (notice file, PURGE/TRANSFER, expiry).

Jobs (SYSIN) for other nodes are forwarded since 2026-12-24.

Still "Later": further code pages, TLS.
Not built from the goals: Docker image; JES2 never tested. What is still
missing for a v1 is to be agreed (2026-12-02).

## Explicitly not

- BSC, SNA/LU0, CTCA.
- Job execution. njord is not a JES.
- Own protocol extensions that other nodes would have to understand.
