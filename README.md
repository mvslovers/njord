# njord

A modern NJE (Network Job Entry) node for Linux, written in Rust.

njord speaks NJE over TCP/IP with RSCS, JES2, NJE38 and other NJE nodes. It
sends and receives messages, commands and files, and it is built from the
start to be driven by programs (local API, event stream) and by people
(a shell CLI in the spirit of TELL, SENDFILE and RECEIVE).

Status: in development, not released. It runs as the node DRNMIG9A in a
test network with RSCS (VM) and NJE38 (MVS 3.8): links, messages,
commands, files, forwarding as an intermediate node. Requirements and
working notes live in [`internal/`](internal/README.md).

The name: Njord is the Norse god of the sea and of seafaring. It also starts with NJ.
