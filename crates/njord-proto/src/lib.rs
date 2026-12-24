//! NJE over TCP/IP (TCPNJE) wire format, without I/O.
//!
//! Layers, outermost first (see `internal/10-wire-format.md`):
//!
//! 1. [`control`]: the 33-byte OPEN/ACK/NAK control record exchanged once
//!    after the TCP connect.
//! 2. [`framing`]: TTB/TTR transmission blocks carrying one or more records.
//! 3. [`buffer`]: each TTR record is either a 2-byte link control sequence
//!    (SOH ENQ, DLE ACK0, SYN NAK) or an NJE buffer (DLE STX, BCB, FCS,
//!    RCB/SRCB records).
//! 4. [`scb`]: string control byte compression of non-F0 records.
//! 5. [`nccr`] and [`nmr`]: typed signon/signoff and nodal message records.
//! 6. [`job`]: SYSOUT/SYSIN objects (job and data set headers, data
//!    records, job trailer) assembled from one stream.
//!
//! Decoding is lossless: re-encoding a decoded value gives the same bytes.

pub mod buffer;
pub mod control;
pub mod ebcdic;
mod ebcdic_table;
pub mod error;
pub mod framing;
pub mod job;
pub mod nccr;
pub mod netdata;
pub mod nmr;
pub mod scb;
pub mod sendfile;
pub mod submit;

pub use error::{Error, Result};
