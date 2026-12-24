//! Spool of received files: `<spool_dir>/files/NNNN.rec` (raw records as
//! received) and `NNNN.json` (metadata), daemon-only (0600 in 0700).
//! Files to send wait in `<spool_dir>/out/` in the same form until the
//! partner completes them (C0); their number is also the job id.
//!
//! A file is acknowledged to the sender (C0) only after both are on disk
//! and synced: C0 lets the sender purge its copy `[Z p.164-165]`. Files
//! that cannot be decoded, are for another node or for an unknown user
//! are kept all the same; nothing acknowledged is ever dropped.

use njord_proto::buffer::NjeRecord;
use njord_proto::job::{CarriageControl, DataRecord, DatasetInfo, Job};
use njord_proto::netdata;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileMeta {
    /// Spool file number, 1-9999 like a VM spool id.
    pub id: u32,
    /// Time received, UTC.
    pub time: String,
    /// Link it arrived on.
    pub link: String,
    pub from_node: String,
    pub from_user: String,
    pub to_node: String,
    pub to_user: String,
    /// VM file name and type (RSCS section), or the NETDATA data set name.
    pub name: Option<String>,
    pub ftype: Option<String>,
    pub class: String,
    /// "punch", "print" or "unknown", from the CP device type; "job" for
    /// SYSIN.
    pub device: String,
    pub records: usize,
    pub lrecl: u16,
    pub netdata: bool,
    pub job_id: u32,
    pub job_name: String,
    /// When the job entered the origin system (NJHGETS), UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_time: Option<String>,
    /// Why the headers could not be decoded; the raw records are kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Held as undeliverable, on RSCS's pseudo link: `*NOTHERE` (no such
    /// user here) or `*UNKNOWN` (no route to the node). Only such files
    /// can be purged or transferred by their origin user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<String>,
    /// When a held file is deleted (`[node] hold_days` after it was held,
    /// as its notice says), UTC. None: kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_until: Option<String>,
}

/// CP device type of the RSCS section (`NDHVIDEV`): observed `82` for a
/// punch file from RSCS SENDFILE `[cap]`, `41` for a CMS PRINT file from
/// RSCS on DEARN (2026-11-22); NJE38 sends `80`.
fn device_name(dev: Option<u8>) -> &'static str {
    match dev {
        Some(0x82) => "punch",
        Some(0x41) | Some(0x80) | Some(0x81) => "print",
        _ => "unknown",
    }
}

/// `device` of a job (SYSIN).
const JOB: &str = "job";

impl FileMeta {
    pub fn is_job(&self) -> bool {
        self.device == JOB
    }
}

/// Metadata from the records of one stream.
pub fn describe(records: &[NjeRecord]) -> FileMeta {
    let mut m = FileMeta {
        id: 0,
        time: crate::events::now(),
        link: String::new(),
        from_node: String::new(),
        from_user: String::new(),
        to_node: String::new(),
        to_user: String::new(),
        name: None,
        ftype: None,
        class: String::new(),
        device: "unknown".into(),
        records: 0,
        lrecl: 0,
        netdata: false,
        job_id: 0,
        job_name: String::new(),
        origin_time: None,
        error: None,
        held: None,
        held_until: None,
    };
    let job = match Job::from_records(records) {
        Ok(j) => j,
        Err(e) => {
            m.error = Some(e.to_string());
            return m;
        }
    };
    let ji = job.info();
    m.from_node = ji.origin_node;
    m.from_user = ji.origin_user;
    m.job_id = ji.job_id;
    m.job_name = ji.job_name;
    m.origin_time = njord_proto::job::stck_to_unix_micros(ji.entered_stck).and_then(|us| {
        let t = std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_micros(us.try_into().ok()?))?;
        Some(humantime::format_rfc3339_seconds(t).to_string())
    });
    if let Some(ds) = job.datasets.first() {
        let di = DatasetInfo::of(&ds.header);
        m.to_node = di.dest_node;
        m.to_user = di.dest_user;
        m.class = di.class;
        m.lrecl = di.lrecl;
        m.device = device_name(di.rscs.as_ref().map(|r| r.device)).into();
        if let Some(r) = &di.rscs {
            m.name = Some(r.file_name.clone()).filter(|s| !s.is_empty());
            m.ftype = Some(r.file_type.clone()).filter(|s| !s.is_empty());
        }
    }
    if records
        .first()
        .is_some_and(|r| njord_proto::job::is_sysin(r.rcb))
    {
        m.device = JOB.into();
        m.to_node = ji.exec_node;
        m.to_user = ji.exec_user;
        m.class = ji.job_class;
    }
    m.records = job.cards.len() + job.datasets.iter().map(|d| d.records.len()).sum::<usize>();
    if let Some(ds) = job.datasets.first() {
        let cards: Vec<Vec<u8>> = ds.records.iter().map(|r| r.data.clone()).collect();
        if netdata::looks_like_netdata(&cards) {
            m.netdata = true;
            if m.name.is_none() {
                // VM: mode, name, type. MVS: data set name qualifiers.
                match netdata::dsname_of(&cards).as_slice() {
                    [_, n, t] => {
                        m.name = Some(n.clone());
                        m.ftype = Some(t.clone());
                    }
                    parts if !parts.is_empty() => m.name = Some(parts.join(".")),
                    _ => {}
                }
            }
        }
    }
    m
}

#[derive(Debug, Clone)]
pub struct Spool {
    dir: PathBuf,
}

/// Raw record file: per record RCB, SRCB, u16 length, decompressed data.
fn encode_records(records: &[NjeRecord]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    for r in records {
        let d = r.data().map_err(std::io::Error::other)?;
        out.extend_from_slice(&[r.rcb, r.srcb]);
        out.extend_from_slice(&(d.len() as u16).to_be_bytes());
        out.extend_from_slice(&d);
    }
    Ok(out)
}

fn decode_records(b: &[u8]) -> std::io::Result<Vec<NjeRecord>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if i + 4 > b.len() {
            return Err(std::io::Error::other("spool record file truncated"));
        }
        let (rcb, srcb) = (b[i], b[i + 1]);
        let l = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        let d = b
            .get(i + 4..i + 4 + l)
            .ok_or_else(|| std::io::Error::other("spool record file truncated"))?;
        out.push(NjeRecord::compressed(rcb, srcb, d));
        i += 4 + l;
    }
    Ok(out)
}

/// Data records kept to describe a file; NETDATA has its name in the first
/// few cards.
const SAMPLE: usize = 64;
/// Files being written, in the spool directory until they get a number.
const NEW_PREFIX: &str = ".new-";

/// A file being written piece by piece. It enters the spool only with
/// [`NewFile::finish`]; dropped before, it is gone.
pub struct NewFile {
    spool: Spool,
    tmp: PathBuf,
    file: std::io::BufWriter<std::fs::File>,
    /// All headers and the first data records.
    sample: Vec<NjeRecord>,
    sampled: usize,
    trailer: bool,
    /// Data records, a spanned one counted once.
    records: usize,
    finished: bool,
}

impl NewFile {
    /// Append records. Blocking.
    pub fn append(&mut self, records: &[NjeRecord]) -> std::io::Result<()> {
        use njord_proto::job::srcb;
        use std::io::Write;
        self.file.write_all(&encode_records(records)?)?;
        for r in records {
            let data = r.srcb & 0xC0 == 0x80;
            // 0: a whole record, 8: the first segment of a spanned one.
            let starts = data && matches!(r.srcb & 0x0C, 0x00 | 0x08);
            self.records += usize::from(starts);
            // Data after the trailer is an error the description must show.
            // A spanned record is not cut in the middle.
            if !data || self.trailer || self.sampled < SAMPLE || !starts && self.sampled == SAMPLE {
                self.sample.push(r.clone());
            }
            if starts && self.sampled <= SAMPLE {
                self.sampled += 1;
            }
            self.trailer |= r.srcb == srcb::JOB_TRAILER;
        }
        Ok(())
    }

    /// Enter the file into the spool under the next number, durably.
    /// Blocking.
    pub fn finish(self, link: &str) -> std::io::Result<FileMeta> {
        let id = self.spool.reserve()?;
        self.finish_as(id, link)
    }

    /// Enter a received file: one spool file per destination, if its data
    /// sets have several (`*MULTI*` in RSCS's messages; JES2 sends a job's
    /// print and punch output in one file). All of them or none. Blocking.
    pub fn finish_received(mut self, link: &str) -> std::io::Result<Vec<FileMeta>> {
        let mut to: Vec<_> = self
            .sample
            .iter()
            .filter_map(njord_proto::job::destination)
            .collect();
        to.sort();
        to.dedup();
        if to.len() < 2 {
            return Ok(vec![self.finish(link)?]);
        }
        self.file.flush()?;
        let mut from = RecordReader::open(&self.tmp)?;
        let mut split = Splitter::new(&self.spool);
        loop {
            let (records, last) = from.chunk(64 * 1024)?;
            split.append(&records, njord_proto::job::destination)?;
            if last {
                return split.finish(link, false);
            }
        }
    }

    /// `id` is reserved ([`Spool::reserve`]); freed again on an error.
    fn finish_as(mut self, id: u32, link: &str) -> std::io::Result<FileMeta> {
        let mut meta = describe(&self.sample);
        if meta.error.is_none() {
            meta.records = self.records;
        }
        meta.id = id;
        meta.link = link.to_string();
        let res = self.enter(&meta);
        if res.is_err() {
            let _ = std::fs::remove_file(self.spool.path(id, "rec"));
            let _ = std::fs::remove_file(self.spool.path(id, "json"));
        }
        res.map(|()| meta)
    }

    fn enter(&mut self, meta: &FileMeta) -> std::io::Result<()> {
        use std::io::Write;
        self.file.flush()?;
        self.file.get_ref().sync_all()?;
        std::fs::rename(&self.tmp, self.spool.path(meta.id, "rec"))?;
        self.finished = true;
        let json = serde_json::to_vec_pretty(meta).map_err(std::io::Error::other)?;
        write_synced(&self.spool.path(meta.id, "json"), &json)?;
        std::fs::File::open(&self.spool.dir)?.sync_all()
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.finished {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// Divides a file with several data sets into files that each have the job
/// header, some of the data sets, and the job trailer.
pub struct Splitter {
    spool: Spool,
    job_header: Vec<NjeRecord>,
    parts: Vec<Part>,
    /// The part the last data set header went to.
    current: usize,
}

struct Part {
    file: NewFile,
    key: Option<Vec<u8>>,
    has_data: bool,
}

impl Splitter {
    /// The files go into `spool`.
    pub fn new(spool: &Spool) -> Self {
        Splitter {
            spool: spool.clone(),
            job_header: Vec::new(),
            parts: Vec::new(),
            current: 0,
        }
    }

    /// Append the next records. `key` is asked for each data set: those with
    /// the same key go into one file, one without a key gets its own.
    /// Blocking.
    pub fn append(
        &mut self,
        records: &[NjeRecord],
        key: impl Fn(&NjeRecord) -> Option<Vec<u8>>,
    ) -> std::io::Result<()> {
        use njord_proto::job::{srcb, starts_header};
        for run in records.chunk_by(|a, b| a.srcb == b.srcb && !starts_header(b)) {
            match run[0].srcb {
                srcb::JOB_HEADER => self.job_header.extend_from_slice(run),
                srcb::JOB_TRAILER => {
                    for p in &mut self.parts {
                        p.file.append(run)?;
                    }
                }
                s => {
                    if s == srcb::DATASET_HEADER && starts_header(&run[0]) {
                        let key = key(&run[0]);
                        let same = |p: &Part| key.is_some() && p.key == key;
                        self.current = match self.parts.iter().position(same) {
                            Some(i) => i,
                            None => {
                                let mut file = self.spool.create()?;
                                file.append(&self.job_header)?;
                                self.parts.push(Part {
                                    file,
                                    key,
                                    has_data: false,
                                });
                                self.parts.len() - 1
                            }
                        };
                    }
                    let Some(p) = self.parts.get_mut(self.current) else {
                        return Err(std::io::Error::other(
                            "data before the first data set header",
                        ));
                    };
                    p.has_data |= s != srcb::DATASET_HEADER;
                    p.file.append(run)?;
                }
            }
        }
        Ok(())
    }

    /// Enter the files into the spool, all or none. `skip_empty`: leave out
    /// those without data records. Blocking.
    pub fn finish(mut self, link: &str, skip_empty: bool) -> std::io::Result<Vec<FileMeta>> {
        self.parts.retain(|p| p.has_data || !skip_empty);
        if self.parts.is_empty() {
            return Err(std::io::Error::other("no data set with records"));
        }
        let mut done: Vec<FileMeta> = Vec::new();
        for p in self.parts {
            match p.file.finish(link) {
                Ok(m) => done.push(m),
                Err(e) => {
                    for m in done {
                        let _ = self.spool.delete(m.id);
                    }
                    return Err(e);
                }
            }
        }
        Ok(done)
    }
}

/// Reads a record file piece by piece, for sending.
pub struct RecordReader {
    file: std::io::BufReader<std::fs::File>,
    /// The next record, read ahead to know the last one.
    next: Option<NjeRecord>,
}

impl RecordReader {
    fn open(path: &Path) -> std::io::Result<Self> {
        let file = std::io::BufReader::new(std::fs::File::open(path)?);
        let mut r = RecordReader { file, next: None };
        r.next = r.read()?;
        Ok(r)
    }

    fn read(&mut self) -> std::io::Result<Option<NjeRecord>> {
        use std::io::{BufRead, Read};
        if self.file.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let mut head = [0u8; 4];
        self.file.read_exact(&mut head)?;
        let mut d = vec![0u8; u16::from_be_bytes([head[2], head[3]]) as usize];
        self.file.read_exact(&mut d)?;
        Ok(Some(NjeRecord::compressed(head[0], head[1], &d)))
    }

    /// RCB of the next record.
    pub fn rcb(&self) -> Option<u8> {
        self.next.as_ref().map(|r| r.rcb)
    }

    /// Records of about `bytes`, and whether they are the last ones.
    /// Blocking.
    pub fn chunk(&mut self, bytes: usize) -> std::io::Result<(Vec<NjeRecord>, bool)> {
        let mut out = Vec::new();
        let mut size = 0;
        while size < bytes {
            let Some(r) = self.next.take() else { break };
            size += r.encoded_len();
            out.push(r);
            self.next = self.read()?;
        }
        Ok((out, self.next.is_none()))
    }
}

fn write_synced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

impl Spool {
    pub fn new(spool_dir: &Path) -> Self {
        Spool {
            dir: spool_dir.join("files"),
        }
    }

    /// The queue of files to send.
    pub fn outbox(spool_dir: &Path) -> Self {
        Spool {
            dir: spool_dir.join("out"),
        }
    }

    fn ensure_dir(&self) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(&self.dir)?;
        std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))
    }

    fn path(&self, id: u32, ext: &str) -> PathBuf {
        self.dir.join(format!("{id:04}.{ext}"))
    }

    fn ids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().into_string().ok()?;
                n.strip_suffix(".json")?.parse().ok()
            })
            .collect();
        v.sort();
        v
    }

    /// Next free number after the last one given out (kept in `.last`,
    /// so numbers do not restart when the directory empties), wrapping at
    /// 9999.
    fn next_id(&self) -> std::io::Result<u32> {
        let used = self.ids();
        let last = std::fs::read_to_string(self.dir.join(".last"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|n| (1..=9999).contains(n));
        let start = match (last, used.last()) {
            (Some(l), Some(&u)) if u > l => u % 9999 + 1,
            (Some(l), _) => l % 9999 + 1,
            (None, Some(&u)) => u % 9999 + 1,
            (None, None) => 1,
        };
        let mut id = start;
        loop {
            if !self.path(id, "json").exists() && !self.path(id, "rec").exists() {
                // Best effort: a lost update only means a number is reused
                // once the directory is empty again.
                let _ = std::fs::write(self.dir.join(".last"), format!("{id}\n"));
                return Ok(id);
            }
            id = id % 9999 + 1;
            if id == start {
                return Err(std::io::Error::other("spool full (9999 files)"));
            }
        }
    }

    /// Take the next free number: its `.json` exists, empty, so that no
    /// other link or request gets the same.
    fn reserve(&self) -> std::io::Result<u32> {
        use std::os::unix::fs::OpenOptionsExt;
        self.ensure_dir()?;
        let mut tries = 0;
        loop {
            let id = self.next_id()?;
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.path(id, "json"))
            {
                Ok(_) => return Ok(id),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && tries < 100 => {
                    tries += 1
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Start a file that is written piece by piece. Blocking.
    pub fn create(&self) -> std::io::Result<NewFile> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNT: AtomicU64 = AtomicU64::new(0);
        self.ensure_dir()?;
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .dir
            .join(format!("{NEW_PREFIX}{}-{n}", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        Ok(NewFile {
            spool: self.clone(),
            tmp,
            file: std::io::BufWriter::new(file),
            sample: Vec::new(),
            sampled: 0,
            trailer: false,
            records: 0,
            finished: false,
        })
    }

    /// Remove half-written files and reserved numbers a crash left behind.
    /// Only at start.
    pub fn clean(&self) {
        for e in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            let reserved = name.ends_with(".json") && e.metadata().is_ok_and(|m| m.len() == 0);
            if name.starts_with(NEW_PREFIX) || reserved {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// Store a received object durably. Blocking; call from a blocking task.
    pub fn store(&self, link: &str, records: &[NjeRecord]) -> std::io::Result<FileMeta> {
        let mut f = self.create()?;
        f.append(records)?;
        f.finish(link)
    }

    /// Queue a file to send on `link`. `build` gets the file's number
    /// (reserved first, so concurrent submits never share one) and returns
    /// its records. Blocking.
    pub fn submit(
        &self,
        link: &str,
        build: impl FnOnce(u32) -> Vec<NjeRecord>,
    ) -> std::io::Result<FileMeta> {
        let id = self.reserve()?;
        let written = self.create().and_then(|mut f| {
            f.append(&build(id))?;
            Ok(f)
        });
        match written {
            Ok(f) => f.finish_as(id, link),
            Err(e) => {
                let _ = std::fs::remove_file(self.path(id, "json"));
                Err(e)
            }
        }
    }

    /// Write a file's metadata again (after a change). Blocking.
    pub fn save_meta(&self, meta: &FileMeta) -> std::io::Result<()> {
        if !self.path(meta.id, "json").exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("spool file {} is gone", meta.id),
            ));
        }
        let json = serde_json::to_vec_pretty(meta).map_err(std::io::Error::other)?;
        write_synced(&self.path(meta.id, "json"), &json)
    }

    /// Replace a file's records (after a change). Blocking.
    pub fn save_records(&self, id: u32, records: &[NjeRecord]) -> std::io::Result<()> {
        write_synced(&self.path(id, "rec"), &encode_records(records)?)
    }

    pub fn list(&self) -> Vec<FileMeta> {
        self.ids()
            .into_iter()
            .filter_map(|id| self.meta(id))
            .collect()
    }

    pub fn meta(&self, id: u32) -> Option<FileMeta> {
        let b = std::fs::read(self.path(id, "json")).ok()?;
        serde_json::from_slice(&b).ok()
    }

    pub fn records(&self, id: u32) -> std::io::Result<Vec<NjeRecord>> {
        decode_records(&std::fs::read(self.path(id, "rec"))?)
    }

    /// Open a file's records to read them piece by piece. Blocking.
    pub fn reader(&self, id: u32) -> std::io::Result<RecordReader> {
        RecordReader::open(&self.path(id, "rec"))
    }

    pub fn delete(&self, id: u32) -> std::io::Result<()> {
        std::fs::remove_file(self.path(id, "json"))?;
        match std::fs::remove_file(self.path(id, "rec")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// The file's content in a usable form.
pub enum Content {
    /// Unpacked NETDATA records (EBCDIC).
    Netdata(Vec<Vec<u8>>),
    /// Data records (EBCDIC) without their carriage control byte; machine
    /// control records that only move the paper are left out (as NJE38's
    /// NJ38RECV hands a print file to the user).
    Records(Vec<Vec<u8>>),
}

pub fn content(records: &[NjeRecord]) -> Result<Content, String> {
    let job = Job::from_records(records).map_err(|e| e.to_string())?;
    let recs: Vec<Vec<u8>> = job
        .datasets
        .iter()
        .flat_map(|d| d.records.iter().map(|r| r.data.clone()))
        .collect();
    if netdata::looks_like_netdata(&recs) {
        // NETDATA of the first data set only; more data sets are kept raw.
        let first: Vec<Vec<u8>> = job.datasets[0]
            .records
            .iter()
            .map(|r| r.data.clone())
            .collect();
        let u = netdata::unpack(&first).map_err(|e| format!("NETDATA: {e}"))?;
        return Ok(Content::Netdata(u.records));
    }
    Ok(Content::Records(
        job.cards
            .iter()
            .chain(job.datasets.iter().flat_map(|d| &d.records))
            .filter_map(line)
            .collect(),
    ))
}

/// The text of one data record: the carriage control byte removed, `None`
/// for a machine control "immediate" command (codes ending in binary 011,
/// e.g. X'8B' skip to channel 1, X'1B' space 3), which carries no line.
fn line(r: &DataRecord) -> Option<Vec<u8>> {
    match r.carriage_control() {
        CarriageControl::Machine => match r.data.split_first() {
            Some((cc, _)) if cc & 0x07 == 0x03 => None,
            Some((_, rest)) => Some(rest.to_vec()),
            None => Some(Vec::new()),
        },
        CarriageControl::Asa => Some(r.data.get(1..).unwrap_or_default().to_vec()),
        CarriageControl::None | CarriageControl::Cpds => Some(r.data.clone()),
    }
}

/// EBCDIC records as text lines (CP037), trailing blanks removed.
pub fn text_lines(recs: &[Vec<u8>]) -> Vec<String> {
    recs.iter()
        .map(|r| njord_proto::ebcdic::decode(r).trim_end().to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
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

    /// A small punch file NODEA(ALICE) → NODEB(BOB), two lines.
    pub fn sample() -> Vec<NjeRecord> {
        let mut g = vec![0u8; 0xC8 - 4];
        put(&mut g, 0x40, &text("NODEA", 8));
        put(&mut g, 0x48, &text("ALICE", 8));
        let njh = Header {
            sections: vec![Section {
                kind: 0,
                modifier: 0,
                body: g,
            }],
        };
        let mut d = vec![0u8; 0x70 - 4];
        put(&mut d, 0x04, &text("NODEB", 8));
        put(&mut d, 0x0C, &text("BOB", 8));
        put(&mut d, 0x2F, &text("A", 1));
        put(&mut d, 0x36, &[0, 80]);
        let mut r = vec![0u8; 0xB8 - 4];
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
        for l in ["hello", "world"] {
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

    /// Numbers go on after the last one, also when the queue was empty.
    #[test]
    fn outbox_numbers_do_not_restart() {
        let dir = std::env::temp_dir().join(format!("njord-outbox-{}", std::process::id()));
        let ob = Spool::outbox(&dir);
        let a = ob.submit("L", |_| sample()).unwrap();
        ob.delete(a.id).unwrap();
        let b = ob.submit("L", |_| sample()).unwrap();
        assert_eq!((a.id, b.id), (1, 2));
        assert_eq!(ob.list().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn store_list_read_delete() {
        let dir = std::env::temp_dir().join(format!("njord-spool-{}", std::process::id()));
        let sp = Spool::new(&dir);
        let m = sp.store("NODEA", &sample()).unwrap();
        assert_eq!(m.id, 1);
        assert_eq!(
            (m.from_node.as_str(), m.from_user.as_str()),
            ("NODEA", "ALICE")
        );
        assert_eq!((m.to_node.as_str(), m.to_user.as_str()), ("NODEB", "BOB"));
        assert_eq!(
            (m.name.as_deref(), m.ftype.as_deref()),
            (Some("HELLO"), Some("TEXT"))
        );
        assert_eq!(
            (m.device.as_str(), m.records, m.netdata),
            ("punch", 2, false)
        );
        assert_eq!(sp.store("NODEA", &sample()).unwrap().id, 2);
        assert_eq!(sp.list().len(), 2);
        let recs = sp.records(1).unwrap();
        match content(&recs).unwrap() {
            Content::Records(r) => assert_eq!(text_lines(&r), ["hello", "world"]),
            Content::Netdata(_) => panic!("not NETDATA"),
        }
        sp.delete(1).unwrap();
        assert_eq!(sp.list().len(), 1);
        assert_eq!(sp.store("NODEA", &sample()).unwrap().id, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn undecodable_is_kept() {
        let m = describe(&[NjeRecord::compressed(0x99, 0x80, &[1, 0xC1])]);
        assert!(m.error.is_some());
    }

    /// As RSCS sends a CMS PRINT file (machine control, SRCB 0x90): page
    /// eject alone, heading written without spacing, space 3 alone, lines.
    #[test]
    fn print_records_lose_carriage_control() {
        let rec = |cc: u8, s: &str| DataRecord {
            srcb: 0x90,
            data: [vec![cc], ebcdic::encode(s)].concat(),
        };
        let recs = [
            rec(0x8B, ""),
            rec(0x01, "FILE: X"),
            rec(0x1B, ""),
            rec(0x09, "hello"),
            rec(0x09, ""),
        ];
        let got: Vec<Vec<u8>> = recs.iter().filter_map(line).collect();
        assert_eq!(text_lines(&got), ["FILE: X", "hello", ""]);
        let asa = DataRecord {
            srcb: 0xA0,
            data: ebcdic::encode("1top"),
        };
        assert_eq!(line(&asa), Some(ebcdic::encode("top")));
    }

    #[test]
    fn device_types_seen_on_the_wire() {
        assert_eq!(device_name(Some(0x82)), "punch"); // RSCS SENDFILE
        assert_eq!(device_name(Some(0x41)), "print"); // RSCS, CMS PRINT
        assert_eq!(device_name(Some(0x80)), "print"); // NJE38
        assert_eq!(device_name(None), "unknown");
    }

    /// Written in pieces, a file is described as if stored at once, also
    /// with more data records than the sample keeps; the pieces read back
    /// are the same records.
    #[test]
    fn piecewise_write_and_read() {
        let dir = std::env::temp_dir().join(format!("njord-pieces-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sp = Spool::new(&dir);
        let mut recs = sample();
        let data = recs.iter().position(|r| r.srcb & 0xC0 == 0x80).unwrap();
        let line = recs[data].clone();
        for _ in 0..500 {
            recs.insert(data, line.clone());
        }
        let mut f = sp.create().unwrap();
        for c in recs.chunks(7) {
            f.append(c).unwrap();
        }
        let got = f.finish("NODEA").unwrap();
        let mut want = describe(&recs);
        assert_eq!(want.records, 502);
        (want.id, want.link, want.time) = (got.id, got.link.clone(), got.time.clone());
        assert_eq!(got, want);
        let mut r = sp.reader(got.id).unwrap();
        let mut back = Vec::new();
        loop {
            let (c, last) = r.chunk(300).unwrap();
            assert!(!c.is_empty());
            back.extend(c);
            if last {
                break;
            }
        }
        assert_eq!(back, sp.records(got.id).unwrap());
        assert_eq!(back.len(), recs.len());

        // Not finished: no trace of it. Left by a crash: removed at start.
        let mut f = sp.create().unwrap();
        f.append(&recs).unwrap();
        let left = || {
            std::fs::read_dir(sp.dir.as_path())
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(NEW_PREFIX))
                .count()
        };
        assert_eq!(left(), 1);
        drop(f);
        assert_eq!(left(), 0);
        std::mem::forget(sp.create().unwrap());
        let id = sp.reserve().unwrap();
        sp.clean();
        assert_eq!(left(), 0);
        assert!(!sp.path(id, "json").exists());
        assert_eq!(sp.list().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Files stored at the same moment (two links) get different numbers.
    #[test]
    fn concurrent_stores_get_their_own_numbers() {
        let dir = std::env::temp_dir().join(format!("njord-conc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sp = Spool::new(&dir);
        let mut ids: Vec<u32> = std::thread::scope(|s| {
            let t: Vec<_> = (0..8)
                .map(|_| s.spawn(|| sp.store("NODEA", &sample()).unwrap().id))
                .collect();
            t.into_iter().map(|t| t.join().unwrap()).collect()
        });
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 8);
        assert_eq!(sp.list().len(), 8);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
