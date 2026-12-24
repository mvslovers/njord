//! A job built by njord against the same job sent by RSCS on DEARN
//! (local captures, not in git; without them nothing is checked).

use njord_proto::buffer::NjeRecord;
use njord_proto::job::Job;
use njord_proto::submit::SubmitJob;

fn records(raw: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let l = u16::from_be_bytes([raw[i + 2], raw[i + 3]]) as usize;
        v.push((raw[i], raw[i + 1], raw[i + 4..i + 4 + l].to_vec()));
        i += 4 + l;
    }
    v
}

#[test]
fn rebuild_rscs_jobs() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/captures/spool-samples/sysin"
    );
    let mut n = 0;
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.path().extension().is_none_or(|x| x != "rec") {
            continue;
        }
        let mut want = records(&std::fs::read(e.path()).unwrap());
        let recs: Vec<_> = want
            .iter()
            .map(|(r, s, d)| NjeRecord::compressed(*r, *s, d))
            .collect();
        let job = Job::from_records(&recs).unwrap();
        let i = job.info();
        let built = SubmitJob {
            job_id: i.job_id as u16,
            from_node: i.origin_node,
            from_user: i.origin_user,
            to_node: i.exec_node,
            job_name: i.job_name,
            sent_stck: i.entered_stck,
            cards: job.cards.into_iter().map(|c| c.data).collect(),
        };
        let got: Vec<_> = built
            .records()
            .iter()
            .map(|r| (r.rcb, r.srcb, r.data().unwrap()))
            .collect();
        // What only describes the installation (segment prefix is 4 bytes).
        let h = &mut want[0].2;
        assert_eq!((h[4 + 0x08], h[4 + 0x0A]), (0x08, 0x01));
        h[4 + 0x08] = 0; // NJHGFLG1: a reserved bit
        h[4 + 0x0A] = 0; // NJHGORGQ
        h[4 + 0xAC..4 + 0xB4].fill(0x40); // NJHGROOM: distribution code
        // RSCS's extra trailer section X'89', 12 bytes.
        let t = &mut want.last_mut().unwrap().2;
        assert_eq!(t[4 + 0x2C + 2], 0x89);
        t.truncate(4 + 0x2C);
        t[1] = t.len() as u8;
        assert_eq!(got, want, "{}", e.path().display());
        n += 1;
    }
    eprintln!("{n} captured jobs rebuilt");
}
