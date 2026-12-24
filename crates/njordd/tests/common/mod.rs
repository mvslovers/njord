//! Shared test helpers: a scripted partner node over TCP.
#![allow(dead_code)]

use njord_proto::nmr::Nmr;
use njordd::session::{Action, Event, Hello, Session, SessionConfig};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub struct Peer {
    pub stream: TcpStream,
    pub s: Session,
    pub replies: Vec<Nmr>,
    pub events: Vec<Event>,
}

impl Peer {
    pub async fn connect(port: u16, me: &str, them: &str) -> Peer {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let cfg = SessionConfig {
            local_node: me.into(),
            remote_node: them.into(),
            buffer_size: 1012,
            features: 0x10,
            handshake_timeout: Duration::from_secs(5),
            idle_null: None,
            hello: Hello::SohEnq,
            accept_files: true,
            passwords: Default::default(),
        };
        let (s, a) = Session::client(
            cfg,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            Instant::now(),
        );
        let mut p = Peer {
            stream,
            s,
            replies: Vec::new(),
            events: Vec::new(),
        };
        p.apply(a).await;
        let end = Instant::now() + Duration::from_secs(5);
        while !p.s.is_connected() {
            assert!(Instant::now() < end, "no signon");
            p.pump(Duration::from_millis(200)).await;
        }
        p
    }

    pub async fn apply(&mut self, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Send(b) => self.stream.write_all(&b).await.unwrap(),
                Action::Event(Event::Nmr(n)) => self.replies.push(n),
                Action::Close(r) => panic!("peer session closed: {r}"),
                Action::Event(e) => self.events.push(e),
            }
        }
    }

    pub async fn pump(&mut self, wait: Duration) {
        let mut buf = [0u8; 4096];
        if let Ok(Ok(n)) = tokio::time::timeout(wait, self.stream.read(&mut buf)).await {
            assert!(n > 0, "njordd closed the connection");
            let a = self.s.on_data(&buf[..n], Instant::now());
            self.apply(a).await;
        }
    }

    pub async fn command(&mut self, text: &str) -> Vec<String> {
        self.replies.clear();
        let n = Nmr::command("PEER", "OP", "NJTEST", text).unwrap();
        let a = self.s.send_nmr(&n, Instant::now()).unwrap();
        self.apply(a).await;
        // Collect until 500 ms of silence.
        let mut last = self.replies.len();
        loop {
            self.pump(Duration::from_millis(500)).await;
            if self.replies.len() == last {
                break;
            }
            last = self.replies.len();
        }
        self.replies.iter().map(|n| n.text()).collect()
    }
}

impl Peer {
    /// Send an NMR to njordd.
    pub async fn send(&mut self, n: &Nmr) {
        let a = self.s.send_nmr(n, Instant::now()).unwrap();
        self.apply(a).await;
    }
}

use njord_proto::buffer::NjeRecord;
use njord_proto::ebcdic;
use njord_proto::job::{Header, SECTION_RSCS, Section};

fn text(s: &str, n: usize) -> Vec<u8> {
    let mut v = ebcdic::encode(s);
    v.resize(n, ebcdic::BLANK);
    v
}

fn put(b: &mut [u8], off: usize, v: &[u8]) {
    b[off - 4..off - 4 + v.len()].copy_from_slice(v);
}

/// A punch file FROM(FUSER) → TO(TUSER) named HELLO TEXT with `lines`,
/// laid out like the RSCS headers in the captures (synthetic values).
pub fn punch_file(
    from: &str,
    fuser: &str,
    to: &str,
    tuser: &str,
    lines: &[&str],
) -> Vec<NjeRecord> {
    let mut g = vec![0u8; 0xC8 - 4];
    // Job id 291, distinct from any spool number in the tests.
    put(&mut g, 0x04, &291u16.to_be_bytes());
    put(&mut g, 0x18, &text("JOB0291", 8));
    put(&mut g, 0x20, &text(fuser, 8));
    put(&mut g, 0x40, &text(from, 8));
    put(&mut g, 0x48, &text(fuser, 8));
    put(&mut g, 0x70, &text(to, 8));
    put(&mut g, 0x78, &text(tuser, 8));
    let njh = Header {
        sections: vec![Section {
            kind: 0,
            modifier: 0,
            body: g,
        }],
    };
    let mut d = vec![0u8; 0x70 - 4];
    put(&mut d, 0x04, &text(to, 8));
    put(&mut d, 0x0C, &text(tuser, 8));
    put(&mut d, 0x2F, &text("A", 1));
    put(&mut d, 0x30, &(lines.len() as u32).to_be_bytes());
    put(&mut d, 0x36, &[0, 80]);
    let mut r = vec![0u8; 0xB8 - 4];
    put(&mut r, 0x05, &text("A", 1));
    put(&mut r, 0x06, &[0x82]);
    put(&mut r, 0x10, &text("HELLO", 12));
    put(&mut r, 0x1C, &text("TEXT", 12));
    let dsh = Header {
        sections: vec![
            Section {
                kind: 0,
                modifier: 0,
                body: d,
            },
            Section {
                kind: SECTION_RSCS,
                modifier: 0,
                body: r,
            },
        ],
    };
    let mut v = Vec::new();
    for s in njh.to_segments(256) {
        v.push(NjeRecord::compressed(0x99, 0xC0, &s));
    }
    for s in dsh.to_segments(256) {
        v.push(NjeRecord::compressed(0x99, 0xE0, &s));
    }
    for l in lines {
        let mut x = vec![80u8];
        x.extend(ebcdic::encode(l));
        v.push(NjeRecord::compressed(0x99, 0x80, &x));
    }
    let t = Header {
        sections: vec![Section {
            kind: 0,
            modifier: 0,
            body: vec![0; 0x2C - 4],
        }],
    };
    v.push(NjeRecord::compressed(0x99, 0xD0, &t.to_segments(256)[0]));
    v
}

impl Peer {
    /// Send a whole SYSOUT object on stream X'99': 90, wait for A0,
    /// records (a few per buffer), EOF; then wait for C0 or B0.
    pub async fn send_file(&mut self, records: Vec<NjeRecord>) -> Event {
        use njord_proto::buffer::rcb;
        let stream = records[0].rcb;
        self.events.clear();
        let a = self
            .s
            .send_records(
                vec![NjeRecord::control(rcb::REQUEST_INIT, stream)],
                Instant::now(),
            )
            .unwrap();
        self.apply(a).await;
        let grant = self
            .wait_event(|e| {
                matches!(e, Event::StreamGranted(r) if *r == stream)
                    || matches!(e, Event::StreamRefused { .. })
            })
            .await;
        if !matches!(grant, Event::StreamGranted(_)) {
            return grant;
        }
        for chunk in records.chunks(3) {
            let a = self.s.send_records(chunk.to_vec(), Instant::now()).unwrap();
            self.apply(a).await;
        }
        let eof = NjeRecord {
            rcb: stream,
            srcb: 0x80,
            body: vec![0],
        };
        let a = self.s.send_records(vec![eof], Instant::now()).unwrap();
        self.apply(a).await;
        self.wait_event(|e| {
            matches!(e, Event::StreamComplete(r) if *r == stream)
                || matches!(e, Event::StreamRefused { .. })
        })
        .await
    }

    pub async fn wait_event(&mut self, f: impl Fn(&Event) -> bool) -> Event {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(i) = self.events.iter().position(&f) {
                return self.events.remove(i);
            }
            assert!(
                Instant::now() < end,
                "timeout waiting for event; got {:?}",
                self.events
            );
            self.pump(Duration::from_millis(100)).await;
        }
    }
}

/// A job as RSCS sends it (DEARN, 2026-12-24): job header, cards, job
/// trailer, no data set header.
#[allow(dead_code)]
pub fn job_deck(rcb: u8, from: &str, fuser: &str, to: &str, cards: &[&str]) -> Vec<NjeRecord> {
    let general = |body| Header {
        sections: vec![Section {
            kind: 0,
            modifier: 0,
            body,
        }],
    };
    let mut g = vec![0u8; 0xC8 - 4];
    put(&mut g, 0x04, &291u16.to_be_bytes());
    put(&mut g, 0x06, &text("A", 1));
    put(&mut g, 0x18, &text("JOB0291", 8));
    put(&mut g, 0x40, &text(from, 8));
    put(&mut g, 0x48, &text(fuser, 8));
    put(&mut g, 0x50, &text(to, 8));
    let mut v = vec![NjeRecord::compressed(
        rcb,
        0xC0,
        &general(g).to_segments(256)[0],
    )];
    for c in cards {
        let mut x = vec![80u8];
        x.extend(text(c, 80));
        v.push(NjeRecord::compressed(rcb, 0x80, &x));
    }
    v.push(NjeRecord::compressed(
        rcb,
        0xD0,
        &general(vec![0; 0x2C - 4]).to_segments(256)[0],
    ));
    v
}
