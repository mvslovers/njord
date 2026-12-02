# njord – Requirements (internal)

As of 2026-12-02. Working documents. Public documentation will go into the
top-level directory later.

| File | Contents |
|---|---|
| [01-goals.md](01-goals.md) | Why, scope, what is explicitly out |
| [02-protocol.md](02-protocol.md) | NJE over TCP/IP: what we have to speak |
| [03-application-api.md](03-application-api.md) | Interface for programs (HNET platform and others) |
| [04-cli.md](04-cli.md) | Interface to the operating system: tell, cmd, sendfile, receive … |
| [05-operations.md](05-operations.md) | Configuration, spool, routing, security, logging, deployment |
| [06-tests.md](06-tests.md) | Test partners, captures, stages up to the live network |
| [07-sources.md](07-sources.md) | Specification, lookup, captures |
| [08-milestones.md](08-milestones.md) | Order of implementation |
| [09-open-questions.md](09-open-questions.md) | Open questions |
| [10-wire-format.md](10-wire-format.md) | TCPNJE wire format with sources (spec pages, captures) |
| [12-commands.md](12-commands.md) | Commands addressed to njord and their replies |

Principle for the truth: **the specification (z/OS NJE Formats and Protocols
SA32-0988, successor of SC23-0070) and real systems**
(DEARN on the internet, DRNMIG3A on the LAN) decide. FUNET-NJE is not a
reference, only for looking things up when in doubt.

Context: njord is the Linux NJE node of the HNET platform
(the HNET hub project defines the contract), but it is
meant to be standalone and usable by the whole scene.
