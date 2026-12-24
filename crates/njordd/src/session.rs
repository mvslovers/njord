//! One TCPNJE connection as a state machine without I/O.
//!
//! The caller feeds it bytes and timer ticks and carries out the returned
//! [`Action`]s. Covers both TCP roles (client/server) and both NJE roles
//! (primary/secondary). See `internal/10-wire-format.md`, sections 2 and 5.

use njord_proto::buffer::{
    FCS_ALL_ENABLED, LinkControl, NjeBuffer, NjeRecord, Payload, RecordType, fcs_allows, nccr_srcb,
    rcb,
};
use njord_proto::control::{self, ControlRecord, Kind};
use njord_proto::framing::{Block, Decoder};
use njord_proto::nccr::{self, Password, Signon, SignonKind};
use njord_proto::nmr::Nmr;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub local_node: String,
    pub remote_node: String,
    /// Largest buffer we accept (offered in signon).
    pub buffer_size: u16,
    /// First byte of NCCIFEAT we offer.
    pub features: u8,
    /// Limit for every wait during connection setup.
    pub handshake_timeout: Duration,
    /// Send a null buffer after this much send silence (None: never).
    pub idle_null: Option<Duration>,
    /// What we send after ACK when we connected.
    pub hello: Hello,
    /// Grant SYSOUT/SYSIN streams (there is a spool). Without, offers are
    /// refused with B0.
    pub accept_files: bool,
    /// Signon passwords to send and to require.
    pub passwords: crate::config::Passwords,
}

/// B0 reason for a refused stream offer: X'0C08' "stream drained"
/// `[Z p.156]`. [unverified] on the wire; no capture shows a B0.
pub const REFUSE_REASON: [u8; 2] = [0x0C, 0x08];

/// The client's first link control sequence after ACK. `[Z p.213]`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Hello {
    /// SOH ENQ: we want to be primary (JES style; works with Hercules).
    #[default]
    SohEnq,
    /// SYN NAK: either role; the server becomes primary (RSCS style).
    SynNak,
}

/// Least time between two null buffers we send while waiting for the
/// response signon, and how many we send at most.
const NULL_GAP: Duration = Duration::from_secs(1);
const MAX_SIGNON_NULLS: u32 = 30;

/// Why a session ended. Logged as the link-down reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// The peer answered our OPEN with NAK.
    PeerNak(u8),
    /// We rejected the peer's OPEN with NAK.
    SentNak(u8),
    PeerSignoff,
    LocalStop,
    Timeout(&'static str),
    /// A wrong or missing password, or the partner refused ours.
    SignonRefused(String),
    Protocol(String),
}

/// Room for DLE ETB in the agreed buffer size. TCPNJE does not carry the two
/// bytes, but a BSC partner's line adds them before its program reads the
/// block: NJE38 reads the agreed 1012 bytes, misses the ETB of a full block,
/// refuses it and never gets it again (DRNMIG3A, 2026-12-22).
const LINE_TRAILER: usize = 2;

impl std::fmt::Display for CloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CloseReason::PeerNak(r) => write!(f, "peer sent NAK reason X'{r:02X}'"),
            CloseReason::SentNak(r) => write!(f, "we sent NAK reason X'{r:02X}'"),
            CloseReason::PeerSignoff => write!(f, "peer signed off"),
            CloseReason::LocalStop => write!(f, "local stop"),
            CloseReason::Timeout(w) => write!(f, "timeout waiting for {w}"),
            CloseReason::SignonRefused(m) => write!(f, "signon refused: {m}"),
            CloseReason::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Signon complete.
    Up {
        primary: bool,
        buffer_size: u16,
        features: [u8; 4],
        peer_node: String,
    },
    Nmr(Nmr),
    /// A complete inbound SYSOUT/SYSIN object: the records of the stream,
    /// raw, from job header to the record before EOF, without those taken
    /// before with [`Session::take_received`]. Not acknowledged
    /// yet: the caller stores it and then calls [`Session::file_stored`].
    FileReceived {
        stream_rcb: u8,
        records: Vec<NjeRecord>,
    },
    /// The partner granted (A0), completed (C0) or refused (B0, with its
    /// reason bytes) one of our outbound streams. After `StreamComplete`
    /// of a file offered with [`Session::offer`] the partner has it.
    StreamGranted(u8),
    StreamComplete(u8),
    StreamRefused {
        stream_rcb: u8,
        reason: Vec<u8>,
    },
    /// Something worth logging that does not end the session.
    Note(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Send(Vec<u8>),
    Event(Event),
    /// Close the connection after sending everything before this action.
    Close(CloseReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Client: OPEN sent, waiting for ACK/NAK.
    AwaitAck,
    /// Client: SOH ENQ sent, waiting for DLE ACK0.
    ClientAwaitAck0,
    /// Client: SYN NAK sent, waiting for the server's SOH ENQ.
    ClientAwaitSohEnq,
    /// Server: ACK sent, waiting for SOH ENQ or SYN NAK.
    ServerAwaitLinkCtl,
    /// Server: answered SYN NAK with SOH ENQ, waiting for DLE ACK0.
    ServerAwaitAck0,
    /// Secondary: waiting for the initial signon.
    AwaitInitial,
    /// Primary: initial signon sent, waiting for the response.
    AwaitResponse,
    Connected,
    Closed,
}

impl State {
    fn waiting_for(self) -> &'static str {
        match self {
            State::AwaitAck => "ACK",
            State::ClientAwaitAck0 | State::ServerAwaitAck0 => "DLE ACK0",
            State::ServerAwaitLinkCtl => "SOH ENQ or SYN NAK",
            State::ClientAwaitSohEnq => "SOH ENQ",
            State::AwaitInitial => "initial signon",
            State::AwaitResponse => "response signon",
            State::Connected | State::Closed => "nothing",
        }
    }
}

#[derive(Debug, Default)]
struct InboundStream {
    /// Records not yet taken with [`Session::take_received`].
    records: Vec<NjeRecord>,
    size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutPhase {
    /// Request (90) sent, waiting for A0 or B0.
    Offered,
    /// Granted: records go out buffer by buffer, as the partner's FCS
    /// allows.
    Open,
    /// All records and EOF sent, waiting for C0.
    Sent,
}

#[derive(Debug)]
struct OutboundStream {
    phase: OutPhase,
    /// Records supplied and not yet sent, with their encoded length.
    queue: std::collections::VecDeque<NjeRecord>,
    queued: usize,
    /// The queue ends with EOF, nothing more is supplied.
    last: bool,
}

pub struct Session {
    cfg: SessionConfig,
    state: State,
    decoder: Decoder,
    deadline: Option<Instant>,
    out_seq: u8,
    in_seq: Option<u8>,
    last_send: Instant,
    inbound: std::collections::BTreeMap<u8, InboundStream>,
    /// Streams received in full, waiting for the store before C0.
    storing: std::collections::BTreeSet<u8>,
    /// The objects we are sending, by stream RCB.
    outbound: std::collections::BTreeMap<u8, OutboundStream>,
    /// The stream that sent the last buffer; the next one has its turn.
    last_out: u8,
    /// The partner's latest FCS.
    peer_fcs: [u8; 2],
    /// Buffer size agreed in signon.
    agreed_buffer: u16,
    /// A null buffer owed to the partner during signon (paced).
    null_due: Option<Instant>,
    signon_nulls: u32,
    /// Draining: new stream offers are refused with B0.
    draining: bool,
}

impl Session {
    fn new(cfg: SessionConfig, state: State, now: Instant) -> Self {
        let deadline = Some(now + cfg.handshake_timeout);
        let agreed_buffer = cfg.buffer_size;
        Session {
            cfg,
            state,
            decoder: Decoder::new(),
            deadline,
            out_seq: 0,
            in_seq: None,
            last_send: now,
            inbound: Default::default(),
            storing: Default::default(),
            outbound: Default::default(),
            last_out: 0,
            draining: false,
            peer_fcs: FCS_ALL_ENABLED,
            agreed_buffer,
            null_due: None,
            signon_nulls: 0,
        }
    }

    /// We connected to the peer. `local_ip`/`peer_ip` go into OPEN as our
    /// view of the addresses.
    pub fn client(
        cfg: SessionConfig,
        local_ip: Ipv4Addr,
        peer_ip: Ipv4Addr,
        now: Instant,
    ) -> (Self, Vec<Action>) {
        let open = ControlRecord::new(
            Kind::Open,
            &cfg.local_node,
            local_ip,
            &cfg.remote_node,
            peer_ip,
            0,
        )
        .expect("node names are validated in the config");
        let s = Session::new(cfg, State::AwaitAck, now);
        (s, vec![Action::Send(open.encode().to_vec())])
    }

    /// The peer connected and sent `open`. Answers ACK, or NAK and close.
    pub fn server(cfg: SessionConfig, open: &ControlRecord, now: Instant) -> (Self, Vec<Action>) {
        let mut s = Session::new(cfg, State::ServerAwaitLinkCtl, now);
        let ok = open.kind() == Some(Kind::Open)
            && open.sender() == s.cfg.remote_node
            && open.receiver() == s.cfg.local_node;
        if !ok {
            s.state = State::Closed;
            return (s, nak(open, control::reason::NO_SUCH_LINK));
        }
        (s, vec![Action::Send(reply(open, Kind::Ack, 0).to_vec())])
    }

    pub fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// When [`Session::on_timer`] must be called next.
    pub fn deadline(&self) -> Option<Instant> {
        match (self.state, self.cfg.idle_null) {
            (State::Connected, Some(d)) => Some(self.last_send + d),
            (State::Connected | State::Closed, None) => None,
            _ => match (self.deadline, self.null_due) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
        }
    }

    pub fn on_timer(&mut self, now: Instant) -> Vec<Action> {
        match self.state {
            State::Closed => vec![],
            State::Connected => match self.cfg.idle_null {
                Some(d) if now >= self.last_send + d => {
                    vec![self.send_buffer(Vec::new(), false, now)]
                }
                _ => vec![],
            },
            s => match self.deadline {
                Some(dl) if now >= dl => self.close(CloseReason::Timeout(s.waiting_for())),
                _ => match self.null_due {
                    Some(due) if now >= due => {
                        self.null_due = None;
                        self.send_signon_null(now)
                    }
                    _ => vec![],
                },
            },
        }
    }

    /// Send a nodal message record. Only while connected; NJE does not
    /// queue NMRs, so the caller drops it otherwise.
    pub fn send_nmr(&mut self, n: &Nmr, now: Instant) -> Option<Vec<Action>> {
        if self.state != State::Connected {
            return None;
        }
        Some(vec![self.send_buffer(vec![n.to_record()], false, now)])
    }

    /// Orderly local stop: signoff if connected, then close.
    /// Send records in one buffer (the caller keeps them within the
    /// buffer size). None if not signed on.
    pub fn send_records(&mut self, records: Vec<NjeRecord>, now: Instant) -> Option<Vec<Action>> {
        self.is_connected()
            .then(|| vec![self.send_buffer(records, false, now)])
    }

    /// Offer an object on `stream_rcb` with the request (90). After A0 its
    /// records are fetched as they are needed: [`Session::wants`] names a
    /// stream to [`Session::supply`], [`Session::next_buffer`] gives one
    /// buffer at a time. C0 completes the object
    /// ([`Event::StreamComplete`]). None if not signed on or the stream is
    /// in use.
    pub fn offer(&mut self, stream_rcb: u8, now: Instant) -> Option<Vec<Action>> {
        if !self.is_connected() || self.outbound.contains_key(&stream_rcb) {
            return None;
        }
        self.outbound.insert(
            stream_rcb,
            OutboundStream {
                phase: OutPhase::Offered,
                queue: Default::default(),
                queued: 0,
                last: false,
            },
        );
        Some(vec![self.send_buffer(
            vec![NjeRecord::control(rcb::REQUEST_INIT, stream_rcb)],
            false,
            now,
        )])
    }

    /// Most bytes one buffer may have.
    fn buffer_limit(&self) -> usize {
        (self.agreed_buffer as usize).saturating_sub(LINE_TRAILER)
    }

    /// A granted stream that has less than one buffer of records left. Not
    /// one the partner holds: it takes no memory while it waits.
    pub fn wants(&self) -> Option<u8> {
        let limit = self.buffer_limit();
        self.outbound
            .iter()
            .find(|(rcb, o)| {
                o.phase == OutPhase::Open
                    && !o.last
                    && o.queued < limit
                    && fcs_allows(self.peer_fcs, **rcb)
            })
            .map(|(rcb, _)| *rcb)
    }

    /// The next records of the object on `stream_rcb` (job header to job
    /// trailer), `last` with the final ones; EOF is added. The records may
    /// come from another stream number (a forwarded file).
    pub fn supply(&mut self, stream_rcb: u8, records: Vec<NjeRecord>, last: bool) {
        let Some(o) = self.outbound.get_mut(&stream_rcb) else {
            return;
        };
        let eof = last.then(|| njord_proto::sendfile::eof_for(stream_rcb));
        for mut r in records.into_iter().chain(eof) {
            r.rcb = stream_rcb;
            o.queued += r.encoded_len();
            o.queue.push_back(r);
        }
        o.last |= last;
    }

    /// One buffer of file data, if a stream has one ready and the partner
    /// does not hold it. The streams take turns; a buffer has records of one
    /// stream only `[Z p.151]`. Call it again only once the line took the
    /// buffer, so that a hold and messages get through in between.
    pub fn next_buffer(&mut self, now: Instant) -> Option<Action> {
        if !self.is_connected() {
            return None;
        }
        let limit = self.buffer_limit();
        let fcs = self.peer_fcs;
        let ready = |(rcb, o): (&u8, &OutboundStream)| {
            (o.phase == OutPhase::Open && (o.last || o.queued >= limit) && fcs_allows(fcs, *rcb))
                .then_some(*rcb)
        };
        let turn = self.last_out;
        let stream_rcb = self
            .outbound
            .range(turn.saturating_add(1)..)
            .find_map(ready)
            .or_else(|| self.outbound.range(..=turn).find_map(ready))?;
        self.last_out = stream_rcb;
        let o = self.outbound.get_mut(&stream_rcb).expect("just found");
        let mut records = Vec::new();
        // DLE STX BCB FCS(2) … EOB: 6 bytes around the records.
        let mut size = 6;
        while let Some(r) = o.queue.front() {
            let n = r.encoded_len();
            if !records.is_empty() && size + n > limit {
                break;
            }
            size += n;
            o.queued -= n;
            records.push(o.queue.pop_front().expect("just seen"));
        }
        if o.last && o.queue.is_empty() {
            o.phase = OutPhase::Sent;
        }
        Some(self.send_buffer(records, false, now))
    }

    /// True while the object offered on `stream_rcb` is not yet completed
    /// or refused.
    pub fn is_sending(&self, stream_rcb: u8) -> bool {
        self.outbound.contains_key(&stream_rcb)
    }

    /// Whether the whole file went out on this stream and the partner has
    /// not completed it (C0) yet.
    pub fn awaits_completion(&self, stream_rcb: u8) -> bool {
        self.outbound
            .get(&stream_rcb)
            .is_some_and(|o| o.phase == OutPhase::Sent)
    }

    /// Refuse new stream offers (B0) while draining; streams in flight go
    /// on.
    pub fn set_draining(&mut self, on: bool) {
        self.draining = on;
    }

    /// No stream in flight either way.
    pub fn is_idle(&self) -> bool {
        self.outbound.is_empty() && self.inbound.is_empty() && self.storing.is_empty()
    }

    /// Records received so far on streams that have at least `bytes` of
    /// them, so that a big file need not stay in memory until its end.
    pub fn take_received(&mut self, bytes: usize) -> Vec<(u8, Vec<NjeRecord>)> {
        self.inbound
            .iter_mut()
            .filter(|(_, st)| st.size >= bytes)
            .map(|(rcb, st)| {
                st.size = 0;
                (*rcb, std::mem::take(&mut st.records))
            })
            .collect()
    }

    /// End the session because a file coming in cannot be stored: no C0, so
    /// the sender keeps it.
    pub fn abort_receive(&mut self) -> Vec<Action> {
        self.close(CloseReason::Protocol(
            "received file could not be stored, not acknowledged".into(),
        ))
    }

    /// The object from `FileReceived` is stored (`ok`): acknowledge it
    /// with C0. If it could not be stored, end the session without C0, so
    /// the sender keeps the file and sends it again later.
    pub fn file_stored(&mut self, stream_rcb: u8, ok: bool, now: Instant) -> Vec<Action> {
        if !self.storing.remove(&stream_rcb) || !self.is_connected() {
            return Vec::new();
        }
        if !ok {
            return self.abort_receive();
        }
        vec![self.send_buffer(
            vec![NjeRecord::control(rcb::COMPLETE, stream_rcb)],
            false,
            now,
        )]
    }

    pub fn stop(&mut self, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        if self.state == State::Connected {
            out.push(self.send_buffer(vec![nccr::signoff()], false, now));
        }
        out.extend(self.close(CloseReason::LocalStop));
        out
    }

    pub fn on_data(&mut self, data: &[u8], now: Instant) -> Vec<Action> {
        if self.state == State::Closed {
            return vec![];
        }
        self.decoder.feed(data);
        let mut out = Vec::new();
        if self.state == State::AwaitAck {
            let Some(raw) = self.decoder.take_raw(control::LEN) else {
                return out;
            };
            out.extend(self.on_control(&raw, now));
        }
        while self.state != State::Closed {
            let block = match self.decoder.next_block() {
                Ok(Some(b)) => b,
                Ok(None) => break,
                Err(e) => {
                    out.extend(self.close(CloseReason::Protocol(format!("framing: {e}"))));
                    break;
                }
            };
            for rec in block.records {
                if self.state == State::Closed {
                    break;
                }
                match Payload::decode(&rec.data) {
                    Ok(p) => out.extend(self.on_payload(p, now)),
                    Err(e) => out.extend(self.close(CloseReason::Protocol(format!("buffer: {e}")))),
                }
            }
        }
        out
    }

    fn on_control(&mut self, raw: &[u8], now: Instant) -> Vec<Action> {
        let rec = match ControlRecord::decode(raw) {
            Ok(r) => r,
            Err(e) => return self.close(CloseReason::Protocol(format!("control record: {e}"))),
        };
        match rec.kind() {
            Some(Kind::Ack) => {
                let mut out = Vec::new();
                if rec.sender() != self.cfg.remote_node {
                    out.push(Action::Event(Event::Note(format!(
                        "ACK names sender {:?}, expected {:?}",
                        rec.sender(),
                        self.cfg.remote_node
                    ))));
                }
                match self.cfg.hello {
                    Hello::SohEnq => {
                        out.push(self.send_link(LinkControl::SohEnq, now));
                        self.state = State::ClientAwaitAck0;
                    }
                    Hello::SynNak => {
                        out.push(self.send_link(LinkControl::SynNak, now));
                        self.state = State::ClientAwaitSohEnq;
                    }
                }
                out
            }
            Some(Kind::Nak | Kind::NakSsl) => self.close(CloseReason::PeerNak(rec.reason)),
            other => self.close(CloseReason::Protocol(format!(
                "expected ACK, got {other:?}"
            ))),
        }
    }

    fn on_payload(&mut self, p: Payload, now: Instant) -> Vec<Action> {
        use LinkControl::*;
        match (self.state, p) {
            (State::ClientAwaitAck0, Payload::Link(DleAck0)) => self.become_primary(now),
            (State::ClientAwaitSohEnq, Payload::Link(SohEnq)) => {
                let a = self.send_link(DleAck0, now);
                self.state = State::AwaitInitial;
                self.deadline = Some(now + self.cfg.handshake_timeout);
                vec![a]
            }
            (State::ClientAwaitAck0, Payload::Link(SohEnq)) => {
                // Server wants to be primary. The spec text allows it, its
                // sequence chart does not; RSCS and JES never do it.
                let mut out = vec![Action::Event(Event::Note(
                    "server answered SOH ENQ with SOH ENQ; becoming secondary".into(),
                ))];
                out.push(self.send_link(DleAck0, now));
                self.state = State::AwaitInitial;
                self.deadline = Some(now + self.cfg.handshake_timeout);
                out
            }
            (State::ServerAwaitLinkCtl, Payload::Link(SohEnq)) => {
                let a = self.send_link(DleAck0, now);
                self.state = State::AwaitInitial;
                self.deadline = Some(now + self.cfg.handshake_timeout);
                vec![a]
            }
            (State::ServerAwaitLinkCtl, Payload::Link(SynNak)) => {
                let a = self.send_link(SohEnq, now);
                self.state = State::ServerAwaitAck0;
                self.deadline = Some(now + self.cfg.handshake_timeout);
                vec![a]
            }
            (State::ServerAwaitAck0, Payload::Link(DleAck0)) => self.become_primary(now),
            // BSC line discipline, seen from Hercules' TCPNJE device: the
            // secondary acknowledges our initial signon with DLE ACK0 and
            // only sends its response signon after we turned the line
            // around. Answer each DLE ACK0 with one null buffer (bypass
            // BCB, as Hercules inserts them); null buffers we receive
            // during signon are ignored. Bounded by the handshake timeout.
            (State::AwaitResponse, Payload::Link(DleAck0)) => {
                // Paced: a partner that answers every null buffer with DLE
                // ACK0 must not get a ping-pong at network speed (seen
                // against DRNMIG3T, 2026-11-20 09:51).
                if self.null_due.is_some() {
                    return vec![]; // one is already owed
                }
                if now >= self.last_send + NULL_GAP {
                    self.send_signon_null(now)
                } else {
                    self.null_due = Some(self.last_send + NULL_GAP);
                    vec![]
                }
            }
            (State::AwaitInitial, Payload::Link(DleAck0)) => vec![],
            (State::AwaitInitial | State::AwaitResponse, Payload::Buffer(b)) if b.is_null() => {
                vec![]
            }
            (State::AwaitInitial, Payload::Buffer(b)) => {
                self.on_signon_buffer(b, SignonKind::Initial, now)
            }
            (State::AwaitResponse, Payload::Buffer(b)) => {
                self.on_signon_buffer(b, SignonKind::Response, now)
            }
            // Connected: DLE ACK0 and null buffers are acknowledgements or
            // idle traffic. Never answer them, or two sides ping-pong.
            (State::Connected, Payload::Link(_)) => vec![],
            (State::Connected, Payload::Buffer(b)) => self.on_buffer(b, now),
            (s, p) => self.close(CloseReason::Protocol(format!(
                "unexpected {} while waiting for {}",
                describe(&p),
                s.waiting_for()
            ))),
        }
    }

    /// Our signon record, with the passwords for this link.
    fn signon(&self, kind: SignonKind, features: u8) -> Signon {
        let mut s = Signon::new(kind, &self.cfg.local_node, self.cfg.buffer_size, features)
            .expect("node name validated");
        let p = &self.cfg.passwords;
        s.line_password = p.send_line.unwrap_or(Password::BLANK);
        s.node_password = p.send_node.unwrap_or(Password::BLANK);
        s
    }

    /// Check the partner's passwords: what is wrong with them, never what
    /// they are.
    fn check_passwords(&self, s: &Signon) -> Result<Vec<Action>, String> {
        let p = &self.cfg.passwords;
        let mut notes = Vec::new();
        for (what, want, got) in [
            ("line", &p.require_line, &s.line_password),
            ("node", &p.require_node, &s.node_password),
        ] {
            match want {
                Some(w) if w == got => {}
                Some(_) if got.is_blank() => {
                    return Err(format!("partner sent no {what} password"));
                }
                Some(_) => return Err(format!("partner sent a wrong {what} password")),
                None if !got.is_blank() => notes.push(Action::Event(Event::Note(format!(
                    "partner sent a {what} password, but none is required here"
                )))),
                None => {}
            }
        }
        Ok(notes)
    }

    fn become_primary(&mut self, now: Instant) -> Vec<Action> {
        let i = self.signon(SignonKind::Initial, self.cfg.features);
        self.state = State::AwaitResponse;
        self.deadline = Some(now + self.cfg.handshake_timeout);
        vec![self.send_buffer(vec![i.to_record()], true, now)]
    }

    fn on_signon_buffer(&mut self, b: NjeBuffer, expect: SignonKind, now: Instant) -> Vec<Action> {
        let Some(rec) = b.records.first().filter(|_| b.records.len() == 1) else {
            return self.close(CloseReason::Protocol(
                "signon buffer must hold one record".into(),
            ));
        };
        if rec.record_type() == Some(RecordType::Nccr(nccr_srcb::SIGNOFF)) {
            // njord's answer to a wrong password; NJE38 just hangs up.
            return self.close(CloseReason::SignonRefused(
                "partner signed off instead of answering the signon; \
                 check the passwords on both sides"
                    .into(),
            ));
        }
        let s = match Signon::from_record(rec) {
            Ok(s) if s.kind == expect => s,
            Ok(s) => {
                return self.close(CloseReason::Protocol(format!(
                    "expected {expect:?} signon, got {:?}",
                    s.kind
                )));
            }
            Err(e) => return self.close(CloseReason::Protocol(format!("signon: {e}"))),
        };
        self.in_seq = b.sequence();
        if s.node_name() != self.cfg.remote_node {
            return self.close(CloseReason::Protocol(format!(
                "signon from node {:?}, expected {:?}",
                s.node_name(),
                self.cfg.remote_node
            )));
        }
        // Before our J: a partner that fails does not see our passwords.
        let mut out = match self.check_passwords(&s) {
            Ok(notes) => notes,
            Err(why) => {
                // The spec names no answer; a signoff ends it in order.
                let mut out = vec![self.send_buffer(vec![nccr::signoff()], false, now)];
                out.extend(self.close(CloseReason::SignonRefused(why)));
                return out;
            }
        };
        let (primary, mine) = match expect {
            SignonKind::Initial => {
                let mut j = self.signon(SignonKind::Response, self.cfg.features & s.features[0]);
                j.event = 0xFFFF_FFFF; // predefined connection, as RSCS sends it
                // Answer an old partner in its own form: no NCCIFEAT.
                j.short = s.short;
                out.push(self.send_buffer(vec![j.to_record()], true, now));
                (false, j)
            }
            SignonKind::Response => (true, self.signon(SignonKind::Initial, self.cfg.features)),
        };
        let (init, resp) = if primary { (&mine, &s) } else { (&s, &mine) };
        self.agreed_buffer = nccr::agreed_buffer_size(init, resp);
        self.state = State::Connected;
        self.deadline = None;
        out.push(Action::Event(Event::Up {
            primary,
            buffer_size: nccr::agreed_buffer_size(init, resp),
            features: nccr::agreed_features(init, resp),
            peer_node: s.node_name(),
        }));
        out
    }

    fn on_buffer(&mut self, b: NjeBuffer, now: Instant) -> Vec<Action> {
        let mut out = Vec::new();
        if let Some(seq) = b.sequence() {
            if let Some(last) = self.in_seq {
                let expected = (last + 1) & 0x0F;
                if seq == last {
                    // Spec: discard a duplicate `[Z p.148]`.
                    out.push(Action::Event(Event::Note(format!(
                        "BCB sequence {seq} again, duplicate dropped"
                    ))));
                    return out;
                }
                if seq != expected {
                    // Buffers are lost. Tell the peer and end the
                    // connection `[Z p.148]`: a file in flight would be
                    // stored with a hole.
                    out.push(self.send_buffer(
                        vec![NjeRecord::control(rcb::BCB_ERROR, 0x80 | expected)],
                        false,
                        now,
                    ));
                    out.extend(self.close(CloseReason::Protocol(format!(
                        "lost buffers: BCB sequence {seq} after {last}"
                    ))));
                    return out;
                }
            }
            self.in_seq = Some(seq);
        } else if let Some(next) = b.reset_count() {
            // Hercules and Ferrite send one after null blocks they kept back.
            self.in_seq = Some(next.wrapping_sub(1) & 0x0F);
        }
        self.peer_fcs = b.fcs;
        for r in b.records {
            match r.record_type() {
                Some(RecordType::Nccr(nccr_srcb::SIGNOFF)) => {
                    out.extend(self.close(CloseReason::PeerSignoff));
                    return out;
                }
                Some(RecordType::Nmr) => match Nmr::from_record(&r) {
                    Ok(n) => out.push(Action::Event(Event::Nmr(n))),
                    Err(e) => out.push(Action::Event(Event::Note(format!("bad NMR ignored: {e}")))),
                },
                Some(RecordType::RequestInit { stream_rcb }) => {
                    let busy = self.inbound.contains_key(&stream_rcb)
                        || self.storing.contains(&stream_rcb);
                    if !self.cfg.accept_files || self.draining || busy {
                        // Spec: an offer for an active stream gets B0, the
                        // connection stays `[Z p.152]`.
                        out.push(Action::Event(Event::Note(format!(
                            "peer offers stream X'{stream_rcb:02X}', refused ({})",
                            if busy {
                                "stream busy"
                            } else if self.draining {
                                "link draining"
                            } else {
                                "no spool"
                            }
                        ))));
                        out.push(self.send_buffer(
                            vec![NjeRecord::compressed(
                                rcb::CANCEL,
                                stream_rcb,
                                &REFUSE_REASON,
                            )],
                            false,
                            now,
                        ));
                        continue;
                    }
                    // Accept: A0 is byte-verified against RSCS.
                    self.inbound.insert(stream_rcb, InboundStream::default());
                    out.push(Action::Event(Event::Note(format!(
                        "peer offers stream X'{stream_rcb:02X}', granting"
                    ))));
                    out.push(self.send_buffer(
                        vec![NjeRecord::control(rcb::PERMISSION, stream_rcb)],
                        false,
                        now,
                    ));
                }
                Some(RecordType::Permission { stream_rcb }) => {
                    out.push(Action::Event(Event::StreamGranted(stream_rcb)));
                    if let Some(o) = self.outbound.get_mut(&stream_rcb) {
                        if o.phase == OutPhase::Offered {
                            o.phase = OutPhase::Open;
                        }
                    }
                }
                Some(RecordType::Complete { stream_rcb }) => {
                    if self
                        .outbound
                        .get(&stream_rcb)
                        .is_some_and(|o| o.phase == OutPhase::Sent)
                    {
                        self.outbound.remove(&stream_rcb);
                    }
                    out.push(Action::Event(Event::StreamComplete(stream_rcb)))
                }
                Some(RecordType::Cancel { stream_rcb }) => {
                    // Also in the middle of a transfer (receiver cancel).
                    self.outbound.remove(&stream_rcb);
                    out.push(Action::Event(Event::StreamRefused {
                        stream_rcb,
                        reason: r.data().unwrap_or_default(),
                    }))
                }
                Some(RecordType::Sysout(_) | RecordType::Sysin(_)) => {
                    let stream_rcb = r.rcb;
                    let eof = r.body == [0];
                    match self.inbound.get_mut(&stream_rcb) {
                        None => out.push(Action::Event(Event::Note(format!(
                            "record for stream X'{stream_rcb:02X}' that was not started, ignored"
                        )))),
                        Some(st) if !eof => {
                            st.size += r.encoded_len();
                            st.records.push(r);
                        }
                        Some(_) => {
                            let st = self.inbound.remove(&stream_rcb).unwrap();
                            self.storing.insert(stream_rcb);
                            out.push(Action::Event(Event::FileReceived {
                                stream_rcb,
                                records: st.records,
                            }));
                        }
                    }
                }
                Some(RecordType::BcbError { expected }) => {
                    // The peer lost buffers of ours and drops what follows.
                    // Going on would let it acknowledge a file with a hole
                    // (NJE38, 2026-12-22); the file is sent again after the
                    // next signon.
                    out.extend(self.close(CloseReason::Protocol(format!(
                        "partner lost buffers: it expected BCB X'{expected:02X}'"
                    ))));
                    return out;
                }
                other => out.push(Action::Event(Event::Note(format!(
                    "ignored record RCB X'{:02X}' SRCB X'{:02X}' ({other:?})",
                    r.rcb, r.srcb
                )))),
            }
        }
        out
    }

    /// One paced null buffer while waiting for the response signon; give
    /// up after `MAX_SIGNON_NULLS`.
    fn send_signon_null(&mut self, now: Instant) -> Vec<Action> {
        self.signon_nulls += 1;
        if self.signon_nulls > MAX_SIGNON_NULLS {
            return self.close(CloseReason::Protocol(
                "partner keeps answering DLE ACK0 without a response signon".into(),
            ));
        }
        vec![self.send_raw_buffer(NjeBuffer::null_ignore_seq(), now)]
    }

    /// Send a prepared buffer as is (its BCB does not use our count).
    fn send_raw_buffer(&mut self, buf: NjeBuffer, now: Instant) -> Action {
        self.last_send = now;
        Action::Send(Block::single(buf.encode()).encode())
    }

    fn send_link(&mut self, l: LinkControl, now: Instant) -> Action {
        self.last_send = now;
        Action::Send(Block::single(l.bytes().to_vec()).encode())
    }

    /// Wrap records in a buffer with the next BCB. Signon buffers start
    /// the count: they carry sequence 0.
    fn send_buffer(&mut self, records: Vec<NjeRecord>, signon: bool, now: Instant) -> Action {
        if signon {
            self.out_seq = 0;
        }
        let buf = NjeBuffer::new(
            NjeBuffer::bcb_normal(self.out_seq),
            FCS_ALL_ENABLED,
            records,
        );
        self.out_seq = (self.out_seq + 1) & 0x0F;
        self.last_send = now;
        Action::Send(Block::single(buf.encode()).encode())
    }

    fn close(&mut self, reason: CloseReason) -> Vec<Action> {
        self.state = State::Closed;
        self.deadline = None;
        vec![Action::Close(reason)]
    }
}

/// The reply to an OPEN: the opener's fields mirrored, so the receiver sees
/// its own view of names and addresses (Ferrite does this, RSCS accepts it).
pub fn reply(open: &ControlRecord, kind: Kind, reason: u8) -> [u8; control::LEN] {
    let mut r = ControlRecord::new(
        kind,
        "",
        Ipv4Addr::UNSPECIFIED,
        "",
        Ipv4Addr::UNSPECIFIED,
        reason,
    )
    .expect("fixed kind");
    r.rhost = open.ohost;
    r.rip = open.oip;
    r.ohost = open.rhost;
    r.oip = open.rip;
    r.encode()
}

/// NAK the peer's OPEN and close.
pub fn nak(open: &ControlRecord, reason: u8) -> Vec<Action> {
    vec![
        Action::Send(reply(open, Kind::Nak, reason).to_vec()),
        Action::Close(CloseReason::SentNak(reason)),
    ]
}

fn describe(p: &Payload) -> String {
    match p {
        Payload::Link(l) => format!("{l:?}"),
        Payload::Buffer(b) => match b.records.first() {
            Some(r) => format!("buffer with RCB X'{:02X}' SRCB X'{:02X}'", r.rcb, r.srcb),
            None => "null buffer".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(local: &str, remote: &str) -> SessionConfig {
        SessionConfig {
            local_node: local.into(),
            remote_node: remote.into(),
            buffer_size: 1012,
            features: 0x10,
            handshake_timeout: Duration::from_secs(60),
            idle_null: None,
            hello: Hello::SohEnq,
            accept_files: true,
            passwords: Default::default(),
        }
    }

    fn sends(actions: &[Action]) -> Vec<u8> {
        actions
            .iter()
            .filter_map(|a| {
                if let Action::Send(b) = a {
                    Some(b.clone())
                } else {
                    None
                }
            })
            .flatten()
            .collect()
    }

    fn has_up(actions: &[Action]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, Action::Event(Event::Up { .. })))
    }

    /// Pump bytes between a client and a server session until quiet.
    fn pump(c: &mut Session, s: &mut Session, mut to_s: Vec<u8>, now: Instant) -> (bool, bool) {
        let (mut c_up, mut s_up) = (false, false);
        let mut to_c = Vec::new();
        let mut first = true;
        for _ in 0..20 {
            if !to_s.is_empty() {
                if first {
                    // The server session starts after the listener read OPEN.
                    first = false;
                    let open = ControlRecord::decode(&to_s[..33]).unwrap();
                    let (ns, a) = Session::server(s.cfg.clone(), &open, now);
                    *s = ns;
                    s_up |= has_up(&a);
                    to_c.extend(sends(&a));
                    let rest = to_s.split_off(33);
                    to_s = rest;
                }
                let a = s.on_data(&std::mem::take(&mut to_s), now);
                s_up |= has_up(&a);
                to_c.extend(sends(&a));
            }
            if !to_c.is_empty() {
                let a = c.on_data(&std::mem::take(&mut to_c), now);
                c_up |= has_up(&a);
                to_s.extend(sends(&a));
            }
        }
        (c_up, s_up)
    }

    fn events(actions: &[Action]) -> Vec<Event> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Event(e) => Some(e.clone()),
                _ => None,
            })
            .collect()
    }

    /// Offer a whole file at once.
    fn offer(c: &mut Session, rcb: u8, recs: Vec<NjeRecord>, now: Instant) -> Vec<Action> {
        let a = c.offer(rcb, now).unwrap();
        c.supply(rcb, recs, true);
        a
    }

    /// All buffers the session has ready.
    fn buffers(c: &mut Session, now: Instant) -> Vec<Action> {
        std::iter::from_fn(|| c.next_buffer(now)).collect()
    }

    fn sample_file(lines: usize) -> Vec<NjeRecord> {
        let e = njord_proto::ebcdic::encode;
        njord_proto::sendfile::SendFile {
            job_id: 7,
            from_node: "DRNMIG9A".into(),
            from_user: "ALICE".into(),
            to_node: "DRNMIG9B".into(),
            to_user: "BOB".into(),
            file_name: "HELLO".into(),
            file_type: "TEXT".into(),
            file_mode: "A".into(),
            mode_number: "1".into(),
            sent: "20261121120000".into(),
            sent_stck: 0,
            changed: "20261121120000".into(),
            records: (0..lines)
                .map(|i| e(&format!("line {i} {}", "x".repeat(i % 70))))
                .collect(),
            fixed: None,
            style: Default::default(),
        }
        .records()
    }

    /// Client sends a multi-buffer file to the server: 90, A0, records in
    /// buffers within the agreed size, EOF, C0 once stored.
    #[test]
    fn outbound_file() {
        let now = Instant::now();
        let (mut c, a) = Session::client(
            cfg("DRNMIG9A", "DRNMIG9B"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            now,
        );
        let mut s = Session::new(cfg("DRNMIG9B", "DRNMIG9A"), State::Closed, now);
        assert_eq!(pump(&mut c, &mut s, sends(&a), now), (true, true));
        let recs = sample_file(200);
        let request = offer(&mut c, 0x99, recs.clone(), now);
        assert!(c.offer(0x99, now).is_none(), "one file per stream");
        let grant = s.on_data(&sends(&request), now);
        let mut data = c.on_data(&sends(&grant), now);
        data.extend(buffers(&mut c, now));
        assert!(events(&data).contains(&Event::StreamGranted(0x99)));
        // Every buffer within 1012 bytes, DLE ETB included.
        let mut dec = Decoder::new();
        dec.feed(&sends(&data));
        let mut nbuf = 0;
        while let Some(b) = dec.next_block().unwrap() {
            for r in &b.records {
                assert!(r.data.len() <= 1010, "buffer of {}", r.data.len());
                nbuf += 1;
            }
        }
        assert!(nbuf > 3, "{nbuf} buffers");
        let got = s.on_data(&sends(&data), now);
        let Some(Event::FileReceived { records, .. }) = events(&got).into_iter().next() else {
            panic!("no file: {got:?}");
        };
        assert_eq!(records, recs);
        assert!(c.is_sending(0x99));
        let c0 = s.file_stored(0x99, true, now);
        let done = c.on_data(&sends(&c0), now);
        assert_eq!(events(&done), vec![Event::StreamComplete(0x99)]);
        assert!(!c.is_sending(0x99));
    }

    /// Full buffers leave room for DLE ETB: 1010 of the agreed 1012 bytes,
    /// for every record length.
    #[test]
    fn full_buffers_leave_room_for_etb() {
        let mut fullest = 0;
        for len in 1..=255usize {
            let now = Instant::now();
            let mut c = Session::new(cfg("DRNMIG9A", "DRNMIG9B"), State::Connected, now);
            let data: Vec<u8> = (0..len).map(|i| i as u8 | 0x81).collect();
            let recs = vec![NjeRecord::compressed(0x99, 0x80, &data); 1500 / len + 40];
            offer(&mut c, 0x99, recs, now);
            c.outbound.get_mut(&0x99).unwrap().phase = OutPhase::Open;
            let mut dec = Decoder::new();
            dec.feed(&sends(&buffers(&mut c, now)));
            while let Some(b) = dec.next_block().unwrap() {
                for r in &b.records {
                    assert!(
                        r.data.len() <= 1010,
                        "len {len}: buffer of {}",
                        r.data.len()
                    );
                    fullest = fullest.max(r.data.len());
                }
            }
        }
        assert_eq!(fullest, 1010);
    }

    /// B0 instead of A0 ends the offer; the caller keeps the file.
    #[test]
    fn outbound_file_refused() {
        let now = Instant::now();
        let (mut c, a) = Session::client(
            cfg("DRNMIG9A", "DRNMIG9B"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            now,
        );
        let mut nofiles = cfg("DRNMIG9B", "DRNMIG9A");
        nofiles.accept_files = false;
        let mut s = Session::new(nofiles, State::Closed, now);
        assert_eq!(pump(&mut c, &mut s, sends(&a), now), (true, true));
        let a = offer(&mut c, 0x99, sample_file(3), now);
        let b0 = s.on_data(&sends(&a), now);
        let ev = events(&c.on_data(&sends(&b0), now));
        assert_eq!(
            ev,
            vec![Event::StreamRefused {
                stream_rcb: 0x99,
                reason: REFUSE_REASON.to_vec()
            }]
        );
        assert!(!c.is_sending(0x99));
    }

    /// Draining: a stream in flight goes on to its end, a new offer gets
    /// B0, and the session is idle once the stored file is acknowledged.
    #[test]
    fn draining_refuses_new_offers() {
        let now = Instant::now();
        let (mut c, a) = Session::client(
            cfg("DRNMIG9A", "DRNMIG9B"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            now,
        );
        let mut s = Session::new(cfg("DRNMIG9B", "DRNMIG9A"), State::Closed, now);
        assert_eq!(pump(&mut c, &mut s, sends(&a), now), (true, true));
        assert!(s.is_idle());
        let request = offer(&mut c, 0x99, sample_file(3), now);
        let grant = s.on_data(&sends(&request), now);
        s.set_draining(true);
        let mut data = c.on_data(&sends(&grant), now);
        data.extend(buffers(&mut c, now));
        let got = s.on_data(&sends(&data), now);
        assert!(matches!(
            events(&got).first(),
            Some(Event::FileReceived { .. })
        ));
        assert!(!s.is_idle(), "stored file not yet acknowledged");
        let c0 = s.file_stored(0x99, true, now);
        assert_eq!(
            events(&c.on_data(&sends(&c0), now)),
            vec![Event::StreamComplete(0x99)]
        );
        assert!(s.is_idle());
        let request = offer(&mut c, 0x99, sample_file(3), now);
        let b0 = s.on_data(&sends(&request), now);
        assert_eq!(
            events(&c.on_data(&sends(&b0), now)),
            vec![Event::StreamRefused {
                stream_rcb: 0x99,
                reason: REFUSE_REASON.to_vec()
            }]
        );
        assert!(s.is_idle());
    }

    /// A0 while the partner's FCS holds the stream: wait for an FCS that
    /// releases it.
    #[test]
    fn outbound_file_waits_for_fcs() {
        let now = Instant::now();
        let (mut c, a) = Session::client(
            cfg("DRNMIG9A", "DRNMIG9B"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            now,
        );
        let mut s = Session::new(cfg("DRNMIG9B", "DRNMIG9A"), State::Closed, now);
        assert_eq!(pump(&mut c, &mut s, sends(&a), now), (true, true));
        offer(&mut c, 0x99, sample_file(3), now);
        let held = NjeBuffer::new(
            0x81,
            [0x8F, 0xCE],
            vec![NjeRecord::control(rcb::PERMISSION, 0x99)],
        );
        let a = c.on_data(&Block::single(held.encode()).encode(), now);
        assert_eq!(sends(&a), Vec::<u8>::new());
        assert!(c.next_buffer(now).is_none(), "nothing sent while held");
        fcs(&mut c, 0x82, FCS_ALL_ENABLED, now);
        assert!(c.next_buffer(now).is_some(), "sent once released");
    }

    /// A client and a server with these passwords, run through the signon.
    /// Returns whether each came up and why it closed.
    fn signon_with(
        client: crate::config::Passwords,
        server: crate::config::Passwords,
        hello: Hello,
    ) -> [(bool, Option<CloseReason>); 2] {
        let now = Instant::now();
        let (mut cc, mut sc) = (cfg("NODEA", "NODEB"), cfg("NODEB", "NODEA"));
        (cc.passwords, sc.passwords, cc.hello) = (client, server, hello);
        let (mut c, a) = Session::client(cc, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, now);
        let mut s = Session::new(sc, State::Closed, now);
        let mut res = [(false, None), (false, None)];
        let mut note = |i: usize, acts: &[Action]| {
            for a in acts {
                match a {
                    Action::Close(r) => {
                        res[i].1.get_or_insert(r.clone());
                    }
                    Action::Event(Event::Up { .. }) => res[i].0 = true,
                    _ => {}
                }
            }
        };
        let open = sends(&a);
        let (srv, mut acts) =
            Session::server(s.cfg.clone(), &ControlRecord::decode(&open).unwrap(), now);
        s = srv;
        for _ in 0..10 {
            note(1, &acts);
            let b = c.on_data(&sends(&acts), now);
            note(0, &b);
            acts = s.on_data(&sends(&b), now);
        }
        res
    }

    /// Passwords are checked by both ends, whichever is primary; the
    /// reason says what is wrong, not the password.
    #[test]
    fn signon_passwords() {
        use crate::config::Passwords;
        let p = |s: &str| Password::new(s);
        let a = Passwords {
            send_line: p("ALINE"),
            send_node: p("ANODE"),
            require_line: p("BLINE"),
            require_node: p("BNODE"),
        };
        let b = Passwords {
            send_line: p("BLINE"),
            send_node: p("BNODE"),
            require_line: p("ALINE"),
            require_node: p("ANODE"),
        };
        for hello in [Hello::SohEnq, Hello::SynNak] {
            let ok = signon_with(a.clone(), b.clone(), hello);
            assert_eq!(ok, [(true, None), (true, None)]);
            // One end sends a wrong or no password: the other refuses.
            let mut wrong = a.clone();
            wrong.send_node = p("OTHER");
            let mut none = a.clone();
            none.send_line = None;
            for (bad, why) in [
                (wrong, "partner sent a wrong node password"),
                (none, "partner sent no line password"),
            ] {
                let [client, server] = signon_with(bad.clone(), b.clone(), hello);
                // The refused end is told, unless it was up already.
                assert!(client.0 || matches!(client.1, Some(CloseReason::SignonRefused(_))));
                assert_eq!(
                    server,
                    (false, Some(CloseReason::SignonRefused(why.into())))
                );
                // The same with the roles turned round.
                let [client, _] = signon_with(b.clone(), bad, hello);
                assert_eq!(
                    client,
                    (false, Some(CloseReason::SignonRefused(why.into())))
                );
            }
            // Sent but not required: fine.
            let mut open = b.clone();
            (open.require_line, open.require_node) = (None, None);
            assert_eq!(
                signon_with(a.clone(), open, hello),
                [(true, None), (true, None)]
            );
        }
    }

    /// An empty buffer from the partner with this FCS.
    fn fcs(c: &mut Session, bcb: u8, fcs: [u8; 2], now: Instant) {
        let b = NjeBuffer::new(bcb, fcs, Vec::new());
        assert_eq!(c.on_data(&Block::single(b.encode()).encode(), now), vec![]);
    }

    /// Stream RCB and number of records of each buffer in `actions`.
    fn data_buffers(actions: &[Action]) -> Vec<(u8, usize)> {
        let mut dec = Decoder::new();
        dec.feed(&sends(actions));
        let mut out = Vec::new();
        while let Some(b) = dec.next_block().unwrap() {
            for r in &b.records {
                let b = NjeBuffer::decode(&r.data).unwrap();
                let rcb = b.records[0].rcb;
                assert!(b.records.iter().all(|r| r.rcb == rcb), "streams mixed");
                out.push((rcb, b.records.len()));
            }
        }
        out
    }

    fn connected() -> Session {
        Session::new(
            cfg("DRNMIG9A", "DRNMIG9B"),
            State::Connected,
            Instant::now(),
        )
    }

    /// The partner holds the stream in the middle of a file (stream bit,
    /// then wait-a-bit): nothing goes out on it and no records are asked
    /// for, messages still go. Released, it goes on where it stopped.
    #[test]
    fn hold_in_the_middle_of_a_file() {
        let now = Instant::now();
        let mut c = connected();
        let recs = sample_file(300);
        c.offer(0x99, now).unwrap();
        assert_eq!(c.wants(), None, "not before A0");
        let grant = NjeBuffer::new(
            0x80,
            FCS_ALL_ENABLED,
            vec![NjeRecord::control(rcb::PERMISSION, 0x99)],
        );
        c.on_data(&Block::single(grant.encode()).encode(), now);
        assert_eq!(c.wants(), Some(0x99));
        let (first, rest) = recs.split_at(100);
        c.supply(0x99, first.to_vec(), false);
        assert_eq!(c.wants(), None);
        let mut sent = vec![c.next_buffer(now).unwrap()];
        for (bcb, hold) in [(0x81, [0x8F, 0xCE]), (0x83, [0xCF, 0xCF])] {
            fcs(&mut c, bcb, hold, now);
            assert!(c.next_buffer(now).is_none(), "held by {hold:02X?}");
            assert_eq!(c.wants(), None);
            let n = Nmr::message("DRNMIG9A", Some("A"), "DRNMIG9B", Some("B"), "hi").unwrap();
            assert!(c.send_nmr(&n, now).is_some());
            fcs(&mut c, bcb + 1, FCS_ALL_ENABLED, now);
            sent.push(c.next_buffer(now).expect("released"));
        }
        sent.extend(buffers(&mut c, now));
        assert_eq!(c.wants(), Some(0x99), "less than a buffer left");
        c.supply(0x99, rest.to_vec(), true);
        sent.extend(buffers(&mut c, now));
        assert_eq!(c.wants(), None);
        let n: usize = data_buffers(&sent).iter().map(|b| b.1).sum();
        assert_eq!(n, recs.len() + 1, "all records and EOF, each once");
    }

    /// Two files at the same time: the streams take turns, buffers are not
    /// mixed, a hold on one lets the other go on, each C0 ends its own.
    #[test]
    fn streams_take_turns() {
        let now = Instant::now();
        let mut c = connected();
        // The second file was stored from stream 1 and goes out on 2.
        offer(&mut c, 0x99, sample_file(400), now);
        offer(&mut c, 0xA9, sample_file(200), now);
        let grant = NjeBuffer::new(
            0x80,
            FCS_ALL_ENABLED,
            vec![
                NjeRecord::control(rcb::PERMISSION, 0x99),
                NjeRecord::control(rcb::PERMISSION, 0xA9),
            ],
        );
        c.on_data(&Block::single(grant.encode()).encode(), now);
        let four: Vec<Action> = (0..4).map(|_| c.next_buffer(now).unwrap()).collect();
        let order: Vec<u8> = data_buffers(&four).iter().map(|b| b.0).collect();
        assert_eq!(order, [0x99, 0xA9, 0x99, 0xA9]);
        // Hold stream 1 only.
        fcs(&mut c, 0x81, [0x8F, 0xCE], now);
        let two = data_buffers(&buffers(&mut c, now));
        assert!(
            !two.is_empty() && two.iter().all(|b| b.0 == 0xA9),
            "{two:?}"
        );
        let done = NjeBuffer::new(
            0x82,
            FCS_ALL_ENABLED,
            vec![NjeRecord::control(rcb::COMPLETE, 0xA9)],
        );
        let a = c.on_data(&Block::single(done.encode()).encode(), now);
        assert_eq!(events(&a), vec![Event::StreamComplete(0xA9)]);
        assert!(c.is_sending(0x99) && !c.is_sending(0xA9));
        let one = data_buffers(&buffers(&mut c, now));
        assert!(!one.is_empty() && one.iter().all(|b| b.0 == 0x99));
    }

    /// B0 in the middle of a transfer (receiver cancel): nothing more goes
    /// out on the stream.
    #[test]
    fn cancel_in_the_middle_of_a_file() {
        let now = Instant::now();
        let mut c = connected();
        offer(&mut c, 0x99, sample_file(300), now);
        c.outbound.get_mut(&0x99).unwrap().phase = OutPhase::Open;
        c.next_buffer(now).unwrap();
        let b0 = NjeBuffer::new(
            0x80,
            FCS_ALL_ENABLED,
            vec![NjeRecord::compressed(rcb::CANCEL, 0x99, &REFUSE_REASON)],
        );
        let a = c.on_data(&Block::single(b0.encode()).encode(), now);
        assert!(matches!(events(&a)[..], [Event::StreamRefused { .. }]));
        assert!(c.next_buffer(now).is_none());
        assert!(c.is_idle());
    }

    /// A reset BCB `A0+n` sets the expected count: the block `8n` after it
    /// is in sequence (Ferrite, DRNMIG1A 2026-12-03: `A6` then `86`).
    #[test]
    fn reset_bcb_sets_expected_count() {
        let now = Instant::now();
        let (mut c, a) = Session::client(
            cfg("DRNMIG9A", "DRNMIG9B"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            now,
        );
        let mut s = Session::new(cfg("DRNMIG9B", "DRNMIG9A"), State::Closed, now);
        assert_eq!(pump(&mut c, &mut s, sends(&a), now), (true, true));
        let notes = |c: &mut Session, bcb: u8| {
            let b = NjeBuffer::new(bcb, FCS_ALL_ENABLED, Vec::new());
            events(&c.on_data(&Block::single(b.encode()).encode(), now))
                .into_iter()
                .filter(|e| matches!(e, Event::Note(n) if n.starts_with("BCB")))
                .count()
        };
        assert_eq!(notes(&mut c, 0x81), 0);
        assert_eq!(notes(&mut c, 0xA6), 0);
        assert_eq!(notes(&mut c, 0x86), 0, "in sequence after the reset");
        assert_eq!(notes(&mut c, 0x87), 0);
        assert_eq!(notes(&mut c, 0x87), 1, "a duplicate is dropped");
        assert!(c.is_connected());
        // A real gap: E0 with the expected count, then the connection ends.
        let b = NjeBuffer::new(0x8A, FCS_ALL_ENABLED, Vec::new());
        let a = c.on_data(&Block::single(b.encode()).encode(), now);
        let sent = sends(&a);
        assert!(sent.windows(2).any(|w| w == [0xE0, 0x88]), "{sent:02X?}");
        assert!(matches!(
            a.last(),
            Some(Action::Close(CloseReason::Protocol(_)))
        ));
    }

    /// `E0` from the partner: buffers of ours are lost, the connection ends
    /// and nothing counts as sent (NJE38 on DRNMIG3A, 2026-12-22: `E0 8F`).
    #[test]
    fn bcb_error_from_partner_ends_the_session() {
        let now = Instant::now();
        let (mut c, a) = Session::client(
            cfg("DRNMIG9A", "DRNMIG9B"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            now,
        );
        let mut s = Session::new(cfg("DRNMIG9B", "DRNMIG9A"), State::Closed, now);
        assert_eq!(pump(&mut c, &mut s, sends(&a), now), (true, true));
        // C0 in the same buffer after E0 must not count.
        let b = NjeBuffer::new(
            0x81,
            FCS_ALL_ENABLED,
            vec![
                NjeRecord::control(rcb::BCB_ERROR, 0x8F),
                NjeRecord::control(rcb::COMPLETE, 0x99),
            ],
        );
        let a = c.on_data(&Block::single(b.encode()).encode(), now);
        assert!(events(&a).is_empty());
        assert!(matches!(
            a.last(),
            Some(Action::Close(CloseReason::Protocol(_)))
        ));
    }

    #[test]
    fn client_server_signon() {
        let now = Instant::now();
        let (mut c, a) = Session::client(
            cfg("DRNMIG9A", "DRNMIG9B"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            now,
        );
        let mut s = Session::new(cfg("DRNMIG9B", "DRNMIG9A"), State::Closed, now);
        let (c_up, s_up) = pump(&mut c, &mut s, sends(&a), now);
        assert!(c_up && s_up);
        assert!(c.is_connected() && s.is_connected());

        // Signoff from the client closes the server with PeerSignoff.
        let a = c.stop(now);
        assert!(matches!(
            a.last(),
            Some(Action::Close(CloseReason::LocalStop))
        ));
        let b = s.on_data(&sends(&a), now);
        assert_eq!(b, vec![Action::Close(CloseReason::PeerSignoff)]);
    }

    #[test]
    fn server_answers_syn_nak() {
        let now = Instant::now();
        let open = ControlRecord::new(
            Kind::Open,
            "DEARN",
            Ipv4Addr::LOCALHOST,
            "DRNMIG9A",
            Ipv4Addr::LOCALHOST,
            0,
        )
        .unwrap();
        let (mut s, a) = Session::server(cfg("DRNMIG9A", "DEARN"), &open, now);
        assert_eq!(
            ControlRecord::decode(&sends(&a)).unwrap().kind(),
            Some(Kind::Ack)
        );
        let a = s.on_data(&Block::single(vec![0x32, 0x3D]).encode(), now);
        assert_eq!(sends(&a), Block::single(vec![0x01, 0x2D]).encode());
        let a = s.on_data(&Block::single(vec![0x10, 0x70]).encode(), now);
        // Initial signon follows.
        let blk = Block::decode(&sends(&a)).unwrap();
        let NjeBuffer { records, .. } = NjeBuffer::decode(&blk.records[0].data).unwrap();
        assert_eq!(
            Signon::from_record(&records[0]).unwrap().kind,
            SignonKind::Initial
        );
    }

    /// Hercules' TCPNJE (NJE38 as secondary) acknowledges the initial
    /// signon with DLE ACK0 before sending J. Seen live on DRNMIG3A.
    #[test]
    fn hercules_acks_initial_signon() {
        let now = Instant::now();
        let (mut c, _) = Session::client(
            cfg("DRNMIG9A", "DRNMIG3A"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            now,
        );
        let ack = ControlRecord::new(
            Kind::Ack,
            "DRNMIG3A",
            Ipv4Addr::LOCALHOST,
            "DRNMIG9A",
            Ipv4Addr::LOCALHOST,
            0,
        )
        .unwrap();
        c.on_data(&ack.encode(), now);
        let ack0 = Block::single(vec![0x10, 0x70]).encode();
        let a = c.on_data(&ack0, now); // answers SOH ENQ: we are primary, I sent
        assert_eq!(a.len(), 1);
        // BSC ack of our I, right away: owed, paced by NULL_GAP.
        assert!(sends(&c.on_data(&ack0, now)).is_empty());
        assert_eq!(c.deadline(), Some(now + NULL_GAP));
        let a = c.on_timer(now + NULL_GAP);
        assert_eq!(
            sends(&a),
            Block::single(vec![0x10, 0x02, 0x90, 0x8F, 0xCF, 0x00]).encode()
        );
        let null = Block::single(vec![0x10, 0x02, 0x90, 0x8F, 0xCF, 0x00]).encode();
        assert!(c.on_data(&null, now).is_empty());
        let j = Signon::new(SignonKind::Response, "DRNMIG3A", 1012, 0x10).unwrap();
        let jbuf =
            Block::single(NjeBuffer::new(0x80, FCS_ALL_ENABLED, vec![j.to_record()]).encode())
                .encode();
        assert!(has_up(&c.on_data(&jbuf, now)));
        // Connected: DLE ACK0 and null buffers get no answer.
        assert!(c.on_data(&ack0, now).is_empty());
        assert!(c.on_data(&null, now).is_empty());
    }

    /// A partner answering every null buffer with DLE ACK0 gets at most
    /// one null buffer per second and is given up after 30.
    #[test]
    fn no_ping_pong_during_signon() {
        let t0 = Instant::now();
        let (mut c, _) = Session::client(
            cfg("DRNMIG9B", "DRNMIG3T"),
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            t0,
        );
        let ack = ControlRecord::new(
            Kind::Ack,
            "DRNMIG3T",
            Ipv4Addr::LOCALHOST,
            "DRNMIG9B",
            Ipv4Addr::LOCALHOST,
            0,
        )
        .unwrap();
        c.on_data(&ack.encode(), t0);
        let ack0 = Block::single(vec![0x10, 0x70]).encode();
        c.on_data(&ack0, t0); // I sent
        let null_len = Block::single(vec![0x10, 0x02, 0x90, 0x8F, 0xCF, 0x00])
            .encode()
            .len();
        let mut nulls = 0;
        let mut now = t0;
        // The partner answers instantly, 2 ms per round trip, for 100 s.
        for _ in 0..50_000 {
            now += Duration::from_millis(2);
            if let Some(d) = c.deadline().filter(|d| *d <= now) {
                nulls += sends(&c.on_timer(d)).len() / null_len;
            }
            let a = c.on_data(&ack0, now);
            nulls += sends(&a).len() / null_len;
            if c.is_closed() {
                break;
            }
        }
        assert!(c.is_closed(), "gives up");
        assert!(
            nulls <= MAX_SIGNON_NULLS as usize,
            "sent {nulls} null buffers"
        );
        assert!(
            now - t0 >= Duration::from_secs(MAX_SIGNON_NULLS as u64 - 2),
            "paced at ~1/s"
        );
    }

    #[test]
    fn client_syn_nak_becomes_secondary() {
        let now = Instant::now();
        let mut c1 = cfg("DRNMIG9B", "DRNMIG3T");
        c1.hello = Hello::SynNak;
        let (mut c, _) = Session::client(c1, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, now);
        let ack = ControlRecord::new(
            Kind::Ack,
            "DRNMIG3T",
            Ipv4Addr::LOCALHOST,
            "DRNMIG9B",
            Ipv4Addr::LOCALHOST,
            0,
        )
        .unwrap();
        assert_eq!(
            sends(&c.on_data(&ack.encode(), now)),
            Block::single(vec![0x32, 0x3D]).encode()
        );
        assert_eq!(
            sends(&c.on_data(&Block::single(vec![0x01, 0x2D]).encode(), now)),
            Block::single(vec![0x10, 0x70]).encode()
        );
        let i = Signon::new(SignonKind::Initial, "DRNMIG3T", 1012, 0x10).unwrap();
        let ibuf =
            Block::single(NjeBuffer::new(0x80, FCS_ALL_ENABLED, vec![i.to_record()]).encode())
                .encode();
        let a = c.on_data(&ibuf, now);
        assert!(has_up(&a));
        let blk = Block::decode(&sends(&a)).unwrap();
        let b = NjeBuffer::decode(&blk.records[0].data).unwrap();
        assert_eq!(
            Signon::from_record(&b.records[0]).unwrap().kind,
            SignonKind::Response
        );
    }

    /// RSCS Networking Release 2 (DRNMIG1B via Ferrite, 2026-12-07) dials
    /// in and signs on with the 37-byte I without NCCIFEAT; njord answers
    /// with a J of the same form.
    #[test]
    fn short_signon_gets_short_answer() {
        let now = Instant::now();
        let open = ControlRecord::new(
            Kind::Open,
            "DRNMIG1B",
            Ipv4Addr::LOCALHOST,
            "DRNMIG9A",
            Ipv4Addr::LOCALHOST,
            0,
        )
        .unwrap();
        let (mut s, _) = Session::server(cfg("DRNMIG9A", "DRNMIG1B"), &open, now);
        assert_eq!(
            sends(&s.on_data(&Block::single(vec![0x01, 0x2D]).encode(), now)),
            Block::single(vec![0x10, 0x70]).encode()
        );
        let mut i = Signon::new(SignonKind::Initial, "DRNMIG1B", 1012, 0).unwrap();
        i.short = true;
        i.resistance = 200;
        let ibuf =
            Block::single(NjeBuffer::new(0x80, FCS_ALL_ENABLED, vec![i.to_record()]).encode())
                .encode();
        let a = s.on_data(&ibuf, now);
        assert!(has_up(&a));
        let blk = Block::decode(&sends(&a)).unwrap();
        let b = NjeBuffer::decode(&blk.records[0].data).unwrap();
        let j = Signon::from_record(&b.records[0]).unwrap();
        assert_eq!(j.kind, SignonKind::Response);
        assert!(j.short, "J in the partner's 37-byte form");
        assert_eq!(
            b.records[0].encoded_len(),
            njord_proto::nccr::SHORT_SIGNON_LEN
        );
    }

    #[test]
    fn wrong_names_get_nak() {
        let now = Instant::now();
        let open = ControlRecord::new(
            Kind::Open,
            "OTHER",
            Ipv4Addr::LOCALHOST,
            "DRNMIG9A",
            Ipv4Addr::LOCALHOST,
            0,
        )
        .unwrap();
        let (s, a) = Session::server(cfg("DRNMIG9A", "DEARN"), &open, now);
        assert!(s.is_closed());
        assert_eq!(ControlRecord::decode(&sends(&a)).unwrap().reason, 1);
    }

    #[test]
    fn handshake_timeout() {
        let now = Instant::now();
        let (mut c, _) =
            Session::client(cfg("A", "B"), Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, now);
        assert!(c.on_timer(now + Duration::from_secs(59)).is_empty());
        assert_eq!(
            c.on_timer(now + Duration::from_secs(60)),
            vec![Action::Close(CloseReason::Timeout("ACK"))]
        );
    }

    #[test]
    fn peer_nak() {
        let now = Instant::now();
        let (mut c, _) =
            Session::client(cfg("A", "B"), Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, now);
        let n = ControlRecord::new(
            Kind::Nak,
            "B",
            Ipv4Addr::LOCALHOST,
            "A",
            Ipv4Addr::LOCALHOST,
            3,
        )
        .unwrap();
        assert_eq!(
            c.on_data(&n.encode(), now),
            vec![Action::Close(CloseReason::PeerNak(3))]
        );
    }

    #[test]
    fn inbound_file_and_null_buffers() {
        let now = Instant::now();
        let (mut c, a) =
            Session::client(cfg("A", "B"), Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, now);
        let mut s = Session::new(cfg("B", "A"), State::Closed, now);
        pump(&mut c, &mut s, sends(&a), now);
        let buf = |seq: u8, recs: Vec<NjeRecord>| {
            Block::single(NjeBuffer::new(0x80 | seq, FCS_ALL_ENABLED, recs).encode()).encode()
        };
        // Null buffer: nothing happens.
        let null = Block::single(vec![0x10, 0x02, 0x81, 0x8F, 0xCF]).encode();
        assert!(s.on_data(&null, now).is_empty());
        // Offer, grant, data, EOF, complete.
        let a = s.on_data(
            &buf(2, vec![NjeRecord::control(rcb::REQUEST_INIT, 0x99)]),
            now,
        );
        assert!(sends(&a).windows(2).any(|w| w == [0xA0, 0x99]));
        s.on_data(
            &buf(3, vec![NjeRecord::compressed(0x99, 0x80, b"\xC8\xC9")]),
            now,
        );
        let a = s.on_data(
            &buf(
                4,
                vec![NjeRecord {
                    rcb: 0x99,
                    srcb: 0x80,
                    body: vec![0],
                }],
            ),
            now,
        );
        assert!(a.iter().any(|x| matches!(x, Action::Event(Event::FileReceived { records, .. }) if records.len() == 1)));
        // No C0 before the file is stored.
        assert!(!sends(&a).windows(2).any(|w| w == [0xC0, 0x99]));
        // A second offer on the same stream meanwhile: B0 X'0C08'.
        let a = s.on_data(
            &buf(5, vec![NjeRecord::control(rcb::REQUEST_INIT, 0x99)]),
            now,
        );
        assert!(
            sends(&a)
                .windows(6)
                .any(|w| w == [0xB0, 0x99, 0xC2, 0x0C, 0x08, 0x00])
        );
        let a = s.file_stored(0x99, true, now);
        assert!(sends(&a).windows(2).any(|w| w == [0xC0, 0x99]));
        assert!(s.file_stored(0x99, true, now).is_empty());
    }

    #[test]
    fn idle_null_buffer() {
        let now = Instant::now();
        let mut c1 = cfg("A", "B");
        c1.idle_null = Some(Duration::from_secs(30));
        let (mut c, a) = Session::client(c1, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, now);
        let mut s = Session::new(cfg("B", "A"), State::Closed, now);
        pump(&mut c, &mut s, sends(&a), now);
        assert_eq!(c.deadline(), Some(now + Duration::from_secs(30)));
        let a = c.on_timer(now + Duration::from_secs(30));
        assert_eq!(sends(&a).len(), 8 + 4 + 6 + 4);
        assert!(s.deadline().is_none());
    }
}
