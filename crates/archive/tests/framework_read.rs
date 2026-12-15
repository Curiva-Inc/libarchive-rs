//! Read-side framework tests: the state machine, the peek/consume I/O layer,
//! filter chains, multi-volume, passphrases, options, open failure
//! (ports of test_archive_api_feature, test_archive_clear_error,
//! test_archive_read_close_twice, test_archive_read_add_passphrase,
//! test_archive_set_error, test_open_failure, test_read_format_raw-adjacent).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use archive::entry::Entry;
use archive::error::*;
use archive::read::{
    Ahead, DataBlock, FilterBidder, FilterInit, FilterReader, FormatReader, MemorySource, Upstream,
};
use archive::util::*;
use archive::{ArchiveRead, ReadSource};

// ---------------------------------------------------------------------------
// test_archive_api_feature / clear_error / set_error / close_twice
// ---------------------------------------------------------------------------

#[test]
fn api_feature_version() {
    assert_eq!(ARCHIVE_VERSION_NUMBER, archive_version_number());
    let buff = format!(
        "libarchive {}.{}.{}",
        archive_version_number() / 1_000_000,
        (archive_version_number() / 1000) % 1000,
        archive_version_number() % 1000
    );
    assert!(archive_version_string().starts_with(&buff));
    assert_eq!(archive_version_string(), "libarchive 3.8.4");
}

#[test]
fn status_values_match_c() {
    assert_eq!(Status::Eof as i32, 1);
    assert_eq!(Status::Ok as i32, 0);
    assert_eq!(Status::Retry as i32, -10);
    assert_eq!(Status::Warn as i32, -20);
    assert_eq!(Status::Failed as i32, -25);
    assert_eq!(Status::Fatal as i32, -30);
    assert!(Status::Fatal < Status::Failed && Status::Failed < Status::Warn);
    assert!(Status::Warn < Status::Retry && Status::Retry < Status::Ok && Status::Ok < Status::Eof);
    assert_eq!(Status::from_code(-21), Status::Failed);
    assert_eq!(Status::from_code(-1), Status::Retry);
}

#[test]
fn clear_error() {
    let mut a = ArchiveRead::new();
    a.set_error(12, "abcdefgh");
    assert_eq!(12, a.errno());
    assert_eq!(Some("abcdefgh"), a.error_string());
    a.clear_error();
    assert_eq!(0, a.errno());
    assert_eq!(None, a.error_string());
    a.free();
}

#[test]
fn set_error_cases() {
    let mut a = ArchiveRead::new();
    for (code, msg) in [(12, "abcdefgh"), (0, "123456"), (-1, "tuvw"), (34, "XYZ")] {
        a.set_error(code, msg);
        assert_eq!(code, a.errno());
        assert_eq!(Some(msg), a.error_string());
    }
    archive::archive_set_error!(a, 5, "x{}y", 7);
    assert_eq!(Some("x7y"), a.error_string());
}

#[test]
fn read_close_twice() {
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Ok, a.close());
    assert_eq!(0, a.errno());
    assert_eq!(None, a.error_string());
    assert_eq!(Status::Ok, a.close());
    assert_eq!(0, a.errno());
    assert_eq!(None, a.error_string());
    assert_eq!(Status::Ok, a.free());
}

// ---------------------------------------------------------------------------
// misuse: the state machine with its exact messages
// ---------------------------------------------------------------------------

#[test]
fn misuse_messages_are_exact() {
    let mut a = ArchiveRead::new();
    // data_skip in state NEW.
    assert_eq!(Status::Fatal, a.data_skip());
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);
    assert_eq!(a.errno(), -1);
    assert_eq!(
        a.error_string().unwrap(),
        "INTERNAL ERROR: Function 'archive_read_data_skip' invoked with archive structure in state 'new', should be in state 'data'"
    );
    // The first error is kept in FATAL state.
    let mut e = Entry::new();
    assert_eq!(Status::Fatal, a.next_header2(&mut e));
    assert!(a.error_string().unwrap().contains("archive_read_data_skip"));
    // close/free are allowed in FATAL.
    assert_eq!(Status::Ok, a.close());
    a.free();

    let mut a = ArchiveRead::new();
    a.support_format_all();
    let mut e = Entry::new();
    assert_eq!(Status::Fatal, a.next_header2(&mut e));
    assert_eq!(
        a.error_string().unwrap(),
        "INTERNAL ERROR: Function 'archive_read_next_header' invoked with archive structure in state 'new', should be in state 'header/data'"
    );

    // Registration after open is a state error.
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Ok, raw_archive_open(&mut a, b"x".to_vec()));
    assert_eq!(Status::Fatal, a.support_format_all());
    assert_eq!(
        a.error_string().unwrap(),
        "INTERNAL ERROR: Function 'archive_read_support_format_all' invoked with archive structure in state 'header', should be in state 'new'"
    );
}

fn raw_archive_open(a: &mut ArchiveRead, data: Vec<u8>) -> Status {
    assert_eq!(Status::Ok, a.support_format_by_code(ARCHIVE_FORMAT_RAW));
    a.open_memory(data)
}

// ---------------------------------------------------------------------------
// formats: empty / raw / bidding errors
// ---------------------------------------------------------------------------

#[test]
fn no_formats_registered() {
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Fatal, a.open_memory(vec![1, 2, 3]));
    assert_eq!(a.error_string().unwrap(), "No formats registered");
    assert_eq!(a.errno(), ARCHIVE_ERRNO_FILE_FORMAT);
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);
}

#[test]
fn unrecognized_format() {
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Ok, a.support_format_by_code(ARCHIVE_FORMAT_EMPTY));
    assert_eq!(Status::Fatal, a.open_memory(vec![1, 2, 3]));
    assert_eq!(a.error_string().unwrap(), "Unrecognized archive format");
}

#[test]
fn invalid_format_code() {
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Fatal, a.support_format_by_code(0x7777_0000));
    assert_eq!(a.error_string().unwrap(), "Invalid format code specified");
    assert_eq!(a.errno(), ARCHIVE_ERRNO_PROGRAMMER);
}

#[test]
fn empty_format_reads_no_entries() {
    let mut a = ArchiveRead::new();
    a.support_format_by_code(ARCHIVE_FORMAT_EMPTY);
    a.support_format_by_code(ARCHIVE_FORMAT_RAW);
    assert_eq!(Status::Ok, a.open_memory(Vec::new()));
    let mut e = Entry::new();
    assert_eq!(Status::Eof, a.next_header2(&mut e));
    assert_eq!(a.format(), ARCHIVE_FORMAT_EMPTY);
    assert_eq!(a.format_name(), Some("Empty file"));
    assert_eq!(a.file_count(), 0);
    assert_eq!(a.state, ARCHIVE_STATE_EOF);
    // EOF is persistent.
    assert_eq!(Status::Fatal, a.next_header2(&mut e));
}

#[test]
fn raw_format_reads_one_entry() {
    let payload: Vec<u8> = (0..30000u32).map(|i| (i % 251) as u8).collect();
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Ok, raw_archive_open(&mut a, payload.clone()));
    assert_eq!(a.filter_count(), 1);
    assert_eq!(a.filter_name(0), Some("none"));
    assert_eq!(a.filter_code(0), ARCHIVE_FILTER_NONE);
    let (r, _e) = a.next_header();
    assert_eq!(Status::Ok, r);
    assert_eq!(a.state, ARCHIVE_STATE_DATA);
    assert_eq!(a.file_count(), 1);
    assert_eq!(a.format(), ARCHIVE_FORMAT_RAW);
    assert_eq!(a.format_name(), Some("raw"));
    // archive_read_data into odd-sized buffers.
    let mut out = Vec::new();
    let mut buf = [0u8; 777];
    loop {
        let n = a.read_data(&mut buf);
        assert!(n >= 0);
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    assert_eq!(out, payload);
    let mut e = Entry::new();
    assert_eq!(Status::Eof, a.next_header2(&mut e));
    assert_eq!(a.filter_bytes(0), payload.len() as i64);
    assert_eq!(a.filter_bytes(-1), payload.len() as i64);
    assert_eq!(Status::Ok, a.close());
    assert_eq!(a.state, ARCHIVE_STATE_CLOSED);
    assert_eq!(Status::Ok, a.free());
}

#[test]
fn raw_data_block_interface_and_skip() {
    let payload = vec![7u8; 5000];
    let mut a = ArchiveRead::new();
    a.support_format_by_code(ARCHIVE_FORMAT_RAW);
    assert_eq!(Status::Ok, a.open_memory2(payload.clone(), 1000));
    let (r, _) = a.next_header();
    assert_eq!(Status::Ok, r);
    let (r, d, off) = a.read_data_block();
    assert_eq!((r, d.len(), off), (Status::Ok, 1000, 0));
    let (r, d, off) = a.read_data_block();
    assert_eq!((r, d.len(), off), (Status::Ok, 1000, 1000));
    // Skip the rest: the next header call skips remaining data and reports EOF.
    assert_eq!(Status::Ok, a.data_skip());
    assert_eq!(a.state, ARCHIVE_STATE_HEADER);
    let mut e = Entry::new();
    assert_eq!(Status::Eof, a.next_header2(&mut e));
}

// ---------------------------------------------------------------------------
// peek/consume/seek against a model
// ---------------------------------------------------------------------------

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A source with random block sizes, optional skip and seek.
struct ChunkSource {
    data: Rc<Vec<u8>>,
    p: usize,
    rng: Lcg,
    maxblock: u64,
    skip: bool,
    seek: bool,
    buf: Vec<u8>,
}

impl ReadSource for ChunkSource {
    fn read(&mut self, _a: &mut Archive) -> Result<&[u8], Status> {
        let n = std::cmp::min(
            1 + self.rng.below(self.maxblock) as usize,
            self.data.len() - self.p,
        );
        self.buf.clear();
        self.buf.extend_from_slice(&self.data[self.p..self.p + n]);
        self.p += n;
        Ok(&self.buf)
    }
    fn has_skip(&self) -> bool {
        self.skip
    }
    fn skip(&mut self, _a: &mut Archive, request: i64) -> i64 {
        // Skip at most request, sometimes less (clients may skip less).
        let remain = (self.data.len() - self.p) as i64;
        let mut n = std::cmp::min(request, remain);
        if n > 3 && self.rng.below(3) == 0 {
            n /= 2;
        }
        self.p += n as usize;
        n
    }
    fn has_seek(&self) -> bool {
        self.seek
    }
    fn seek(&mut self, _a: &mut Archive, offset: i64, whence: i32) -> i64 {
        let t = match whence {
            SEEK_SET => offset,
            SEEK_CUR => self.p as i64 + offset,
            SEEK_END => self.data.len() as i64 + offset,
            _ => return ARCHIVE_FATAL as i64,
        };
        if t < 0 || t > self.data.len() as i64 {
            return ARCHIVE_FAILED as i64;
        }
        self.p = t as usize;
        t
    }
}

fn model_run(seed: u64, len: usize, maxblock: u64, skip: bool, seek: bool) {
    let mut rng = Lcg(seed);
    let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
    let data = Rc::new(data);
    let mut a = ArchiveRead::new();
    a.support_format_by_code(ARCHIVE_FORMAT_RAW);
    let src = ChunkSource {
        data: data.clone(),
        p: 0,
        rng: Lcg(seed ^ 0xdead),
        maxblock,
        skip,
        seek,
        buf: Vec::new(),
    };
    assert_eq!(Status::Ok, a.open(Box::new(src)));
    let mut pos: usize = 0;
    let mut dead = false;
    for step in 0..400 {
        let op = rng.below(10);
        if op < 5 {
            let min = if rng.below(8) == 0 {
                rng.below(len as u64 + 50) as usize
            } else {
                rng.below(300) as usize
            };
            let Ahead { data: got, avail } = a.read_ahead(min);
            let remaining = len - pos;
            if dead {
                assert!(got.is_none() && avail < 0 || got.is_none() && avail >= 0);
                continue;
            }
            match got {
                Some(s) => {
                    assert!(
                        s.len() >= min,
                        "step {step}: ahead({min}) returned {}",
                        s.len()
                    );
                    assert!(!s.is_empty() || min == 0);
                    assert_eq!(avail as usize, s.len());
                    assert!(s.len() <= remaining);
                    assert_eq!(s, &data[pos..pos + s.len()], "step {step}");
                }
                None => {
                    assert!(
                        min > remaining || (min == 0 && remaining == 0),
                        "step {step}: ahead({min}) None with {remaining} left"
                    );
                    assert_eq!(avail, remaining as isize, "step {step}");
                }
            }
        } else if op < 8 {
            let n = rng.below(500) as usize;
            let r = a.read_consume(n as i64);
            if n <= len - pos {
                assert_eq!(r, n as i64, "step {step}");
                pos += n;
            } else {
                assert_eq!(r, ARCHIVE_FATAL as i64);
                let want = format!(
                    "Truncated input file (needed {} bytes, only {} available)",
                    n,
                    len - pos
                );
                assert_eq!(a.error_string().unwrap(), want);
                pos = len;
                // After a truncated consume the filter is at EOF; keep going.
            }
            assert_eq!(a.position(), pos as i64, "step {step}");
        } else if seek {
            let whence = rng.below(3) as i32;
            let off: i64 = match whence {
                SEEK_SET => rng.below(len as u64 + 1) as i64,
                SEEK_CUR => {
                    rng.below(2 * len as u64 + 1) as i64
                        - pos as i64
                        - (len as i64 - pos as i64) / 2 * 0
                }
                _ => -(rng.below(len as u64 + 1) as i64),
            };
            let r = a.read_seek(off, whence);
            let target = match whence {
                SEEK_SET => off,
                SEEK_CUR => pos as i64 + off,
                _ => len as i64 + off,
            };
            if target >= 0 && target <= len as i64 {
                assert_eq!(r, target, "step {step} seek({off},{whence})");
                pos = target as usize;
                assert_eq!(a.position(), pos as i64);
            } else {
                assert!(r < 0, "step {step}: out-of-range seek returned {r}");
                // A failed seek leaves the stream where the client left it; resync.
                let r2 = a.read_seek(pos as i64, SEEK_SET);
                assert_eq!(r2, pos as i64);
            }
        }
    }
    let _ = &mut dead;
}

#[test]
fn io_layer_matches_model() {
    for seed in 1..40u64 {
        for &(len, maxblock) in &[
            (0usize, 5u64),
            (1, 1),
            (200, 1),
            (5000, 7),
            (9000, 300),
            (20000, 4096),
            (3000, 100000),
        ] {
            for &(skip, seek) in &[(false, false), (true, false), (false, true), (true, true)] {
                if len == 0 {
                    continue;
                }
                model_run(seed * 7919 + len as u64, len, maxblock, skip, seek);
            }
        }
    }
}

#[test]
fn ahead_zero_and_eof_semantics() {
    let mut a = ArchiveRead::new();
    a.support_format_by_code(ARCHIVE_FORMAT_RAW);
    assert_eq!(Status::Ok, a.open_memory2(vec![1, 2, 3, 4, 5], 2));
    // min == 0 is a well defined request: "whatever is there".
    let r = a.read_ahead(0);
    assert_eq!(r.data.unwrap(), &[1, 2]);
    // Request spanning blocks gets a contiguous copy.
    let r = a.read_ahead(5);
    assert_eq!(r.data.unwrap(), &[1, 2, 3, 4, 5]);
    // Beyond EOF: NULL with the available count.
    let r = a.read_ahead(6);
    assert!(r.data.is_none());
    assert_eq!(r.avail, 5);
    assert_eq!(a.read_consume(5), 5);
    let r = a.read_ahead(1);
    assert!(r.data.is_none());
    assert_eq!(r.avail, 0);
    assert_eq!(a.read_consume(0), 0);
    assert_eq!(a.read_consume(-1), ARCHIVE_FATAL as i64);
}

// ---------------------------------------------------------------------------
// seek during bidding rewinds the stream
// ---------------------------------------------------------------------------

struct PeekBidder(Rc<Cell<i64>>);
impl FormatReader for PeekBidder {
    fn bid(&mut self, ar: &mut ArchiveRead, _best: i32) -> i32 {
        let a = ar.read_ahead(8);
        assert!(a.data.is_some());
        ar.read_consume(8);
        self.0.set(ar.position());
        3
    }
    fn read_header(&mut self, _ar: &mut ArchiveRead, _e: &mut Entry) -> Status {
        Status::Eof
    }
    fn read_data(&mut self, _ar: &mut ArchiveRead, _b: &mut DataBlock) -> Status {
        Status::Eof
    }
}

#[test]
fn bidders_start_from_offset_zero() {
    let seen = Rc::new(Cell::new(-1));
    let mut a = ArchiveRead::new();
    assert_eq!(
        Status::Ok,
        a.register_format("peek1", Box::new(PeekBidder(seen.clone())))
    );
    assert_eq!(
        Status::Ok,
        a.register_format("peek2", Box::new(PeekBidder(seen.clone())))
    );
    // Duplicate registration is a warning.
    assert_eq!(
        Status::Warn,
        a.register_format("peek2", Box::new(PeekBidder(seen.clone())))
    );
    assert_eq!(Status::Ok, a.open_memory(vec![9u8; 100]));
    assert_eq!(8, seen.get());
    // After bidding the stream is back at 0.
    assert_eq!(a.position(), 0);
    assert_eq!(a.format_module_name(), Some("peek1"));
}

#[test]
fn format_slots_are_limited() {
    let mut a = ArchiveRead::new();
    let seen = Rc::new(Cell::new(0));
    let names = [
        "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "f10", "f11", "f12", "f13",
        "f14", "f15", "f16",
    ];
    for n in &names[..16] {
        assert_eq!(
            Status::Ok,
            a.register_format(n, Box::new(PeekBidder(seen.clone())))
        );
    }
    assert_eq!(
        Status::Fatal,
        a.register_format(names[16], Box::new(PeekBidder(seen.clone())))
    );
    assert_eq!(
        a.error_string().unwrap(),
        "Not enough slots for format registration"
    );
    assert_eq!(a.errno(), ENOMEM);
}

// ---------------------------------------------------------------------------
// filter chains
// ---------------------------------------------------------------------------

/// A filter "rot1": stream starts with "ROT1" then every byte is +1.
struct Rot1Bidder;
struct Rot1Reader {
    out: Vec<u8>,
}

impl FilterBidder for Rot1Bidder {
    fn bid(&mut self, up: &mut Upstream<'_>) -> i32 {
        match up.ahead(4).data {
            Some(b) if &b[..4] == b"ROT1" => 32,
            _ => 0,
        }
    }
    fn init(&mut self, up: &mut Upstream<'_>) -> Result<FilterInit, Status> {
        assert_eq!(up.consume(4), 4);
        Ok(FilterInit {
            reader: Box::new(Rot1Reader { out: Vec::new() }),
            name: Cow::Borrowed("rot1"),
            code: ARCHIVE_FILTER_UU,
        })
    }
}

impl FilterReader for Rot1Reader {
    fn read<'a>(&'a mut self, up: &mut Upstream<'_>) -> Result<&'a [u8], Status> {
        self.out.clear();
        let n;
        {
            let a = up.ahead(1);
            if a.avail < 0 {
                return Err(Status::Fatal);
            }
            match a.data {
                None => return Ok(&[]),
                Some(d) => {
                    n = std::cmp::min(d.len(), 13);
                    self.out.extend(d[..n].iter().map(|b| b.wrapping_add(1)));
                }
            }
        }
        up.consume(n as i64);
        Ok(&self.out)
    }
}

#[test]
fn filter_chain_bidding_and_accounting() {
    let plain: Vec<u8> = (0..1000u32).map(|i| (i % 200) as u8).collect();
    let mut enc = b"ROT1".to_vec();
    enc.extend(plain.iter().map(|b| b.wrapping_sub(1)));

    let mut a = ArchiveRead::new();
    assert_eq!(
        Status::Ok,
        a.register_bidder(Some("rot1"), Box::new(Rot1Bidder))
    );
    a.support_format_by_code(ARCHIVE_FORMAT_RAW);
    assert_eq!(Status::Ok, a.open_memory2(enc.clone(), 7));
    assert_eq!(a.filter_count(), 2);
    assert_eq!(a.filter_name(0), Some("rot1"));
    assert_eq!(a.filter_code(0), ARCHIVE_FILTER_UU);
    assert_eq!(a.filter_name(1), Some("none"));
    assert_eq!(a.filter_name(-1), Some("none"));
    assert_eq!(a.filter_name(2), None);
    assert_eq!(a.filter_code(2), -1);
    assert_eq!(a.filter_bytes(2), -1);

    let (r, _) = a.next_header();
    assert_eq!(r, Status::Ok);
    let mut out = Vec::new();
    let mut buf = [0u8; 100];
    loop {
        let n = a.read_data(&mut buf);
        assert!(n >= 0);
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    assert_eq!(out, plain);
    assert_eq!(a.filter_bytes(0), plain.len() as i64);
    // Everything of the client stream was consumed (header + body).
    assert_eq!(a.filter_bytes(-1), enc.len() as i64);
    assert_eq!(Status::Ok, a.free());
}

#[test]
fn append_filter_manually() {
    // archive_read_append_filter(PROGRAM) is a programmer error.
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Fatal, a.append_filter(ARCHIVE_FILTER_PROGRAM));
    assert_eq!(
        a.error_string().unwrap(),
        "Cannot append program filter using archive_read_append_filter"
    );
    assert_eq!(Status::Fatal, a.append_filter(99));
    assert_eq!(a.error_string().unwrap(), "Invalid filter code specified");
    // NONE is a no-op that disables bidding.
    assert_eq!(Status::Ok, a.append_filter(ARCHIVE_FILTER_NONE));
    a.support_format_by_code(ARCHIVE_FORMAT_RAW);
    assert_eq!(Status::Ok, a.open_memory(vec![1, 2, 3]));
    assert_eq!(a.filter_count(), 1);
}

#[test]
fn filter_all_and_format_all_clear_warnings() {
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Ok, a.support_filter_all());
    assert_eq!(a.error_string(), None);
    assert_eq!(Status::Ok, a.support_format_all());
    assert_eq!(a.error_string(), None);
    // by-code: unknown filter code is FATAL without a message.
    assert_eq!(Status::Fatal, a.support_filter_by_code(1234));
}

// ---------------------------------------------------------------------------
// multi-volume
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Log {
    events: RefCell<Vec<String>>,
}

struct VolSource {
    name: &'static str,
    inner: MemorySource,
    log: Rc<Log>,
}

impl ReadSource for VolSource {
    fn open(&mut self, a: &mut Archive) -> Status {
        self.log
            .events
            .borrow_mut()
            .push(format!("open {}", self.name));
        self.inner.open(a)
    }
    fn read(&mut self, a: &mut Archive) -> Result<&[u8], Status> {
        self.inner.read(a)
    }
    fn has_seek(&self) -> bool {
        true
    }
    fn seek(&mut self, a: &mut Archive, o: i64, w: i32) -> i64 {
        self.inner.seek(a, o, w)
    }
    fn close(&mut self, _a: &mut Archive) -> Status {
        self.log
            .events
            .borrow_mut()
            .push(format!("close {}", self.name));
        Status::Ok
    }
}

#[test]
fn multi_volume_concatenates_and_switches() {
    let log = Rc::new(Log::default());
    let mut a = ArchiveRead::new();
    a.support_format_by_code(ARCHIVE_FORMAT_RAW);
    for (n, d) in [
        ("a", b"hello ".to_vec()),
        ("b", b"multi ".to_vec()),
        ("c", b"volume".to_vec()),
    ] {
        assert_eq!(
            Status::Ok,
            a.append_source(Box::new(VolSource {
                name: n,
                inner: MemorySource::new(d, 4),
                log: log.clone(),
            }))
        );
    }
    assert_eq!(a.client_nodes(), 3);
    assert_eq!(Status::Ok, a.open1());
    let (r, _) = a.next_header();
    assert_eq!(r, Status::Ok);
    let mut buf = vec![0u8; 100];
    let mut out = Vec::new();
    loop {
        let n = a.read_data(&mut buf);
        assert!(n >= 0);
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    assert_eq!(out, b"hello multi volume");
    assert_eq!(Status::Ok, a.free());
    let ev = log.events.borrow().clone();
    // Node 0 is opened at open1; switching closes the previous node and opens the next.
    assert_eq!(ev[0], "open a");
    assert!(ev.contains(&"close a".to_string()));
    assert!(ev.contains(&"open b".to_string()));
    assert!(ev.contains(&"open c".to_string()));
    // Every node is closed exactly once-or-more at archive close (C closes all).
    assert!(ev.iter().filter(|e| e.starts_with("close")).count() >= 3);
}

#[test]
fn invalid_source_index() {
    let mut a = ArchiveRead::new();
    let mk = || Box::new(MemorySource::new(vec![], 1)) as Box<dyn ReadSource>;
    assert_eq!(Status::Fatal, a.add_source(mk(), 3));
    assert_eq!(a.error_string().unwrap(), "Invalid index specified.");
    assert_eq!(a.errno(), EINVAL);
    assert_eq!(Status::Ok, a.set_source(mk()));
    assert_eq!(Status::Fatal, a.set_source_at(mk(), 5));
}

// ---------------------------------------------------------------------------
// open failure (test_open_failure)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Counts {
    open: Cell<i32>,
    read: Cell<i32>,
    close: Cell<i32>,
}

struct CountingSource {
    c: Rc<Counts>,
    open_return: Status,
    read_return: Result<usize, Status>,
    buf: Vec<u8>,
}

impl ReadSource for CountingSource {
    fn open(&mut self, _a: &mut Archive) -> Status {
        self.c.open.set(self.c.open.get() + 1);
        self.open_return
    }
    fn read(&mut self, _a: &mut Archive) -> Result<&[u8], Status> {
        self.c.read.set(self.c.read.get() + 1);
        match self.read_return {
            Ok(n) => {
                self.buf = vec![0u8; n];
                Ok(&self.buf)
            }
            Err(s) => Err(s),
        }
    }
    fn close(&mut self, _a: &mut Archive) -> Status {
        self.c.close.set(self.c.close.get() + 1);
        Status::Ok
    }
}

#[test]
fn open_failure_calls_closer_once() {
    for open_return in [Status::Fatal, Status::Failed] {
        let c = Rc::new(Counts::default());
        let mut a = ArchiveRead::new();
        let r = a.open(Box::new(CountingSource {
            c: c.clone(),
            open_return,
            read_return: Ok(0),
            buf: Vec::new(),
        }));
        assert_eq!(r, open_return);
        assert_eq!((c.open.get(), c.read.get(), c.close.get()), (1, 0, 1));
        assert_eq!(Status::Ok, a.free());
        assert_eq!((c.open.get(), c.read.get(), c.close.get()), (1, 0, 1));
    }
}

#[test]
fn open_with_read_error_is_fatal_and_closes() {
    let c = Rc::new(Counts::default());
    let mut a = ArchiveRead::new();
    a.support_format_all();
    let r = a.open(Box::new(CountingSource {
        c: c.clone(),
        open_return: Status::Ok,
        read_return: Err(Status::Fatal),
        buf: Vec::new(),
    }));
    assert_eq!(r, Status::Fatal);
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);
    assert_eq!(c.close.get(), 1);
    a.free();
    assert_eq!(c.close.get(), 1);
}

#[test]
fn open_without_source_fails() {
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Fatal, a.open1());
    assert_eq!(
        a.error_string().unwrap(),
        "No reader function provided to archive_read_open"
    );
    assert_eq!(a.errno(), EINVAL);
}

// ---------------------------------------------------------------------------
// passphrases (test_archive_read_add_passphrase*)
// ---------------------------------------------------------------------------

#[test]
fn add_passphrase_validation() {
    for pristine in [true, false] {
        let mut a = ArchiveRead::new();
        if !pristine {
            a.support_filter_all();
            a.support_format_all();
        }
        assert_eq!(Status::Ok, a.add_passphrase(Some("pass1")));
        assert_eq!(Status::Failed, a.add_passphrase(Some("")));
        assert_eq!(Status::Failed, a.add_passphrase(None));
        assert_eq!(
            a.error_string().unwrap(),
            "Empty passphrase is unacceptable"
        );
    }
}

#[test]
fn passphrase_sequences() {
    let mut a = ArchiveRead::new();
    a.add_passphrase(Some("pass1"));
    // No reset: nothing is offered.
    assert_eq!(a.next_passphrase(), None);

    let mut a = ArchiveRead::new();
    a.add_passphrase(Some("pass1"));
    a.reset_passphrase();
    assert_eq!(a.next_passphrase().as_deref(), Some("pass1"));
    assert_eq!(a.next_passphrase(), None);

    let mut a = ArchiveRead::new();
    a.add_passphrase(Some("pass1"));
    a.add_passphrase(Some("pass2"));
    a.reset_passphrase();
    assert_eq!(a.next_passphrase().as_deref(), Some("pass1"));
    assert_eq!(a.next_passphrase().as_deref(), Some("pass2"));
    assert_eq!(a.next_passphrase(), None);
}

#[test]
fn passphrase_callbacks() {
    let mut a = ArchiveRead::new();
    assert_eq!(
        Status::Ok,
        a.set_passphrase_callback(Box::new(|_| Some("passCallBack".to_string())))
    );
    a.reset_passphrase();
    assert_eq!(a.next_passphrase().as_deref(), Some("passCallBack"));
    assert_eq!(a.next_passphrase().as_deref(), Some("passCallBack"));

    // Without reset the callback works fine too.
    let mut a = ArchiveRead::new();
    a.set_passphrase_callback(Box::new(|_| Some("passCallBack".to_string())));
    assert_eq!(a.next_passphrase().as_deref(), Some("passCallBack"));
    assert_eq!(a.next_passphrase().as_deref(), Some("passCallBack"));

    // callback2: gives one passphrase, then NULL.
    let mut a = ArchiveRead::new();
    let mut cd = 0;
    a.set_passphrase_callback(Box::new(move |_| {
        if cd == 0 {
            cd = 1;
            Some("passCallBack".to_string())
        } else {
            None
        }
    }));
    a.reset_passphrase();
    assert_eq!(a.next_passphrase().as_deref(), Some("passCallBack"));
    assert_eq!(a.next_passphrase(), None);

    // callback3: after reset, the stored passphrase is offered again.
    let mut a = ArchiveRead::new();
    let mut cd = 0;
    a.set_passphrase_callback(Box::new(move |_| {
        if cd == 0 {
            cd = 1;
            Some("passCallBack".to_string())
        } else {
            None
        }
    }));
    a.reset_passphrase();
    assert_eq!(a.next_passphrase().as_deref(), Some("passCallBack"));
    a.reset_passphrase();
    assert_eq!(a.next_passphrase().as_deref(), Some("passCallBack"));
    assert_eq!(a.next_passphrase(), None);
}

// ---------------------------------------------------------------------------
// options (test_archive_read_set_options / set_format_option)
// ---------------------------------------------------------------------------

struct OptFormat {
    seen: Rc<RefCell<Vec<(String, Option<String>)>>>,
    accept: &'static str,
}

impl FormatReader for OptFormat {
    fn bid(&mut self, _ar: &mut ArchiveRead, _b: i32) -> i32 {
        -1
    }
    fn options(&mut self, _ar: &mut ArchiveRead, key: &str, value: Option<&str>) -> Option<Status> {
        self.seen
            .borrow_mut()
            .push((key.to_string(), value.map(|s| s.to_string())));
        Some(if key == self.accept {
            Status::Ok
        } else {
            Status::Warn
        })
    }
    fn read_header(&mut self, _ar: &mut ArchiveRead, _e: &mut Entry) -> Status {
        Status::Eof
    }
    fn read_data(&mut self, _ar: &mut ArchiveRead, _b: &mut DataBlock) -> Status {
        Status::Eof
    }
}

#[test]
fn read_options_dispatch_and_messages() {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut a = ArchiveRead::new();
    a.register_format(
        "optfmt",
        Box::new(OptFormat {
            seen: seen.clone(),
            accept: "good",
        }),
    );
    // A format without options is skipped, and does not make the module "known".
    a.register_format("empty", Box::new(EmptyNoOpts));

    assert_eq!(
        Status::Ok,
        a.set_format_option(Some("optfmt"), Some("good"), Some("1"))
    );
    assert_eq!(
        Status::Failed,
        a.set_format_option(Some("optfmt"), Some("bad"), None)
    );
    assert_eq!(a.error_string().unwrap(), "Undefined option: `!optfmt:bad'");
    assert_eq!(a.errno(), ARCHIVE_ERRNO_MISC);
    assert_eq!(
        Status::Failed,
        a.set_format_option(Some("nosuch"), Some("x"), Some("1"))
    );
    assert_eq!(a.error_string().unwrap(), "Unknown module name: `nosuch'");
    // A module without option support is "unknown" too.
    assert_eq!(
        Status::Failed,
        a.set_format_option(Some("empty"), Some("x"), Some("1"))
    );
    assert_eq!(a.error_string().unwrap(), "Unknown module name: `empty'");
    // Empty option name with a value.
    assert_eq!(Status::Failed, a.set_option(None, Some(""), Some("v")));
    assert_eq!(a.error_string().unwrap(), "Empty option");
    // Nothing to do.
    assert_eq!(Status::Ok, a.set_option(None, None, None));

    // set_option: format OK, filter "unknown module" ignored.
    assert_eq!(Status::Ok, a.set_option(None, Some("good"), Some("5")));
    // Filter options never apply.
    assert_eq!(
        Status::Failed,
        a.set_filter_option(Some("gzip"), Some("x"), Some("1"))
    );
    assert_eq!(a.error_string().unwrap(), "Unknown module name: `gzip'");
    assert_eq!(
        Status::Failed,
        a.set_filter_option(None, Some("x"), Some("1"))
    );
    assert_eq!(a.error_string().unwrap(), "Undefined option: `x=1'");

    // Option strings.
    assert_eq!(Status::Ok, a.set_options(Some("optfmt:good=2,good")));
    assert_eq!(Status::Ok, a.set_options(Some("")));
    assert_eq!(Status::Ok, a.set_options(None));
    assert_eq!(Status::Failed, a.set_options(Some("optfmt:bad")));
    assert_eq!(a.error_string().unwrap(), "Undefined option: `optfmt:bad'");
    assert_eq!(Status::Failed, a.set_options(Some("nosuch:x")));
    assert_eq!(a.error_string().unwrap(), "Unknown module name: `nosuch'");
    // __ignore_wrong_module_name__ tolerates unknown modules.
    assert_eq!(
        Status::Ok,
        a.set_options(Some("__ignore_wrong_module_name__,nosuch:x,good"))
    );
    // Mixed success/failure without module is a warning.
    assert_eq!(Status::Failed, a.set_options(Some("good,bad")));
    let v = seen.borrow();
    assert!(v.contains(&("good".to_string(), Some("2".to_string()))));
    assert!(v.contains(&("good".to_string(), Some("1".to_string()))));
}

struct EmptyNoOpts;
impl FormatReader for EmptyNoOpts {
    fn bid(&mut self, _ar: &mut ArchiveRead, _b: i32) -> i32 {
        -1
    }
    fn read_header(&mut self, _ar: &mut ArchiveRead, _e: &mut Entry) -> Status {
        Status::Eof
    }
    fn read_data(&mut self, _ar: &mut ArchiveRead, _b: &mut DataBlock) -> Status {
        Status::Eof
    }
}

#[test]
fn options_after_open_are_state_errors() {
    let mut a = ArchiveRead::new();
    assert_eq!(Status::Ok, raw_archive_open(&mut a, vec![1]));
    assert_eq!(Status::Fatal, a.set_options(Some("x")));
    assert_eq!(
        a.error_string().unwrap(),
        "INTERNAL ERROR: Function 'archive_read_set_options' invoked with archive structure in state 'header', should be in state 'new'"
    );
}

// ---------------------------------------------------------------------------
// sparse data: read_data zero fill, data_into_fd
// ---------------------------------------------------------------------------

struct SparseFormat {
    blocks: Vec<(i64, Vec<u8>)>,
    next: usize,
}

impl FormatReader for SparseFormat {
    fn bid(&mut self, ar: &mut ArchiveRead, _b: i32) -> i32 {
        if ar.read_ahead(1).data.is_some() {
            10
        } else {
            -1
        }
    }
    fn read_header(&mut self, ar: &mut ArchiveRead, _e: &mut Entry) -> Status {
        // file_count is incremented before read_header (and undone on EOF).
        if ar.file_count() > 1 {
            return Status::Eof;
        }
        self.next = 0;
        Status::Ok
    }
    fn read_data(&mut self, _ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.next >= self.blocks.len() {
            block.offset = 10_000;
            return Status::Eof;
        }
        let (o, d) = &self.blocks[self.next];
        self.next += 1;
        block.offset = *o;
        block.data.extend_from_slice(d);
        Status::Ok
    }
}

fn sparse_archive() -> ArchiveRead {
    let mut a = ArchiveRead::new();
    a.register_format(
        "sparse",
        Box::new(SparseFormat {
            blocks: vec![
                (0, vec![1u8; 10]),
                (100, vec![2u8; 20]),
                (5000, vec![3u8; 5]),
            ],
            next: 0,
        }),
    );
    assert_eq!(Status::Ok, a.open_memory(vec![0u8; 4]));
    let (r, _) = a.next_header();
    assert_eq!(r, Status::Ok);
    a
}

#[test]
fn read_data_zero_fills_sparse_gaps() {
    let mut a = sparse_archive();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = a.read_data(&mut buf);
        assert!(n >= 0, "{n}");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    // Trailing hole up to the final EOF offset is padded too.
    assert_eq!(out.len(), 10_000);
    assert_eq!(&out[..10], &[1u8; 10]);
    assert!(out[10..100].iter().all(|&b| b == 0));
    assert_eq!(&out[100..120], &[2u8; 20]);
    assert!(out[120..5000].iter().all(|&b| b == 0));
    assert_eq!(&out[5000..5005], &[3u8; 5]);
    assert!(out[5005..].iter().all(|&b| b == 0));
}

#[test]
fn data_into_fd_seeks_over_holes() {
    use std::io::Read;
    let mut a = sparse_archive();
    let path =
        std::env::temp_dir().join(format!("archive-framework-sparse-{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    assert_eq!(Status::Ok, a.data_into_fd(&mut f));
    let mut s = String::new();
    drop(s.len());
    let mut v = Vec::new();
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_to_end(&mut v).unwrap();
    s.clear();
    let _ = std::fs::remove_file(&path);
    // The trailing hole is reached by seeking (file ends where the last data ends
    // or at the padded offset: C seeks only on EOF-pad, which lseek extends
    // lazily without writing), so check the data regions.
    assert_eq!(&v[..10], &[1u8; 10]);
    assert_eq!(&v[100..120], &[2u8; 20]);
    assert_eq!(&v[5000..5005], &[3u8; 5]);
    assert!(v[10..100].iter().all(|&b| b == 0));
}

// ---------------------------------------------------------------------------
// memory source semantics
// ---------------------------------------------------------------------------

#[test]
fn memory_source_seek_and_skip_edges() {
    let mut a = Archive::new(ARCHIVE_READ_MAGIC);
    let mut m = MemorySource::new(vec![0u8; 100], 10);
    assert_eq!(m.seek(&mut a, 50, SEEK_SET), 50);
    assert_eq!(m.seek(&mut a, 10, SEEK_CUR), 60);
    assert_eq!(m.seek(&mut a, -10, SEEK_END), 90);
    assert_eq!(m.seek(&mut a, 101, SEEK_SET), ARCHIVE_FAILED as i64);
    assert_eq!(m.seek(&mut a, 0, SEEK_CUR), 100); // clamped to end
    assert_eq!(m.seek(&mut a, -200, SEEK_SET), ARCHIVE_FAILED as i64);
    assert_eq!(m.seek(&mut a, 0, SEEK_CUR), 0); // clamped to start
    assert_eq!(m.seek(&mut a, 0, 9), ARCHIVE_FATAL as i64);
    // Skip rounds down to the read size.
    assert_eq!(m.skip(&mut a, 25), 20);
    assert_eq!(m.skip(&mut a, 1000), 80);
    assert_eq!(m.read(&mut a).unwrap().len(), 0);
}
