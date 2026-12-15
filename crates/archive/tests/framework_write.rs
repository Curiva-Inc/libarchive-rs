//! Write-side framework tests: the client filter's blocking rules, filter
//! chains, state machine messages, options, passphrases, name/code dispatch
//! errors and the open_* sinks.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use archive::entry::Entry;
use archive::error::*;
use archive::util::*;
use archive::write::{FilterCtx, FilterWriter, FormatInfo, FormatWriter, MemoryOutput};
use archive::{ArchiveWrite, WriteSink};

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SinkLog {
    writes: RefCell<Vec<Vec<u8>>>,
    opened: Cell<i32>,
    closed: Cell<i32>,
    freed: Cell<i32>,
}

impl SinkLog {
    fn sizes(&self) -> Vec<usize> {
        self.writes.borrow().iter().map(|w| w.len()).collect()
    }
    fn bytes(&self) -> Vec<u8> {
        self.writes.borrow().concat()
    }
}

/// A sink which records everything; `max_chunk` makes it accept short writes,
/// `fail_after` makes later writes fail.
struct RecSink {
    log: Rc<SinkLog>,
    max_chunk: usize,
    fail_after: Option<usize>,
    return_zero: bool,
    overrun: bool,
}

impl RecSink {
    fn new(log: &Rc<SinkLog>) -> RecSink {
        RecSink {
            log: log.clone(),
            max_chunk: usize::MAX,
            fail_after: None,
            return_zero: false,
            overrun: false,
        }
    }
}

impl WriteSink for RecSink {
    fn open(&mut self, _a: &mut ArchiveWrite) -> Status {
        self.log.opened.set(self.log.opened.get() + 1);
        Status::Ok
    }
    fn write(&mut self, a: &mut ArchiveWrite, data: &[u8]) -> isize {
        if self.return_zero {
            return 0;
        }
        if let Some(n) = self.fail_after {
            if self.log.writes.borrow().len() >= n {
                a.set_error(EIO, "disk on fire");
                return -1;
            }
        }
        if self.overrun {
            return data.len() as isize + 1;
        }
        let n = std::cmp::min(self.max_chunk, data.len());
        self.log.writes.borrow_mut().push(data[..n].to_vec());
        n as isize
    }
    fn close(&mut self, _a: &mut ArchiveWrite) -> Status {
        self.log.closed.set(self.log.closed.get() + 1);
        Status::Ok
    }
    fn free(&mut self, _a: &mut ArchiveWrite) -> Status {
        self.log.freed.set(self.log.freed.get() + 1);
        Status::Ok
    }
}

/// A format which emits the pathname on a header and passes data through.
struct TestFormat {
    events: Rc<RefCell<Vec<String>>>,
    accept: &'static str,
}

impl TestFormat {
    fn new(events: &Rc<RefCell<Vec<String>>>) -> TestFormat {
        TestFormat {
            events: events.clone(),
            accept: "good",
        }
    }
}

impl FormatWriter for TestFormat {
    fn init(&mut self, _ar: &mut ArchiveWrite) -> Status {
        self.events.borrow_mut().push("init".into());
        Status::Ok
    }
    fn options(
        &mut self,
        _ar: &mut ArchiveWrite,
        key: &str,
        value: Option<&str>,
    ) -> Option<Status> {
        self.events
            .borrow_mut()
            .push(format!("opt {key}={}", value.unwrap_or("<none>")));
        Some(if key == self.accept {
            Status::Ok
        } else {
            Status::Warn
        })
    }
    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        self.events.borrow_mut().push("header".into());
        let p = entry.pathname().unwrap_or_default().to_vec();
        ar.write_output(&p)
    }
    fn write_data(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> isize {
        if ar.write_output(data) != Status::Ok {
            return ARCHIVE_FATAL as isize;
        }
        data.len() as isize
    }
    fn finish_entry(&mut self, _ar: &mut ArchiveWrite) -> Status {
        self.events.borrow_mut().push("finish_entry".into());
        Status::Ok
    }
    fn close(&mut self, _ar: &mut ArchiveWrite) -> Status {
        self.events.borrow_mut().push("close".into());
        Status::Ok
    }
    fn free(&mut self, _ar: &mut ArchiveWrite) -> Status {
        self.events.borrow_mut().push("free".into());
        Status::Ok
    }
}

fn test_format_info() -> FormatInfo {
    FormatInfo {
        name: "testfmt",
        format: ARCHIVE_FORMAT_TAR_USTAR,
        format_name: "Test format",
    }
}

fn new_writer(events: &Rc<RefCell<Vec<String>>>) -> ArchiveWrite {
    let mut a = ArchiveWrite::new();
    a.install_format(test_format_info(), Box::new(TestFormat::new(events)));
    a
}

fn entry_named(name: &str) -> Entry {
    let mut e = Entry::new();
    e.set_pathname(name);
    e
}

/// Write `n` payload bytes through the format and close.
fn run_blocking(
    bpb: Option<i32>,
    bilb: Option<i32>,
    n: usize,
    sink: RecSink,
) -> (Rc<SinkLog>, Status) {
    let log = sink.log.clone();
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    if let Some(b) = bpb {
        assert_eq!(Status::Ok, a.set_bytes_per_block(b));
    }
    if let Some(b) = bilb {
        assert_eq!(Status::Ok, a.set_bytes_in_last_block(b));
    }
    assert_eq!(Status::Ok, a.open(Box::new(sink)));
    assert_eq!(Status::Ok, a.write_output(&vec![0xAB; n]));
    let r = a.close();
    (log, r)
}

// ---------------------------------------------------------------------------
// block size defaults and accessors
// ---------------------------------------------------------------------------

#[test]
fn block_size_defaults_and_accessors() {
    let mut a = ArchiveWrite::new();
    assert_eq!(10240, a.get_bytes_per_block());
    assert_eq!(-1, a.get_bytes_in_last_block());
    assert_eq!(Status::Ok, a.set_bytes_per_block(512));
    assert_eq!(512, a.get_bytes_per_block());
    // Negative is ignored.
    assert_eq!(Status::Ok, a.set_bytes_per_block(-5));
    assert_eq!(512, a.get_bytes_per_block());
    assert_eq!(Status::Ok, a.set_bytes_per_block(0));
    assert_eq!(0, a.get_bytes_per_block());
    assert_eq!(Status::Ok, a.set_bytes_in_last_block(4));
    assert_eq!(4, a.get_bytes_in_last_block());
    assert_eq!(Status::Ok, a.set_skip_file(1, 2));
}

#[test]
fn set_bytes_per_block_after_open_is_a_state_error() {
    let log = Rc::new(SinkLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    assert_eq!(Status::Fatal, a.set_bytes_per_block(100));
    assert_eq!(
        a.error_string().unwrap(),
        "INTERNAL ERROR: Function 'archive_write_set_bytes_per_block' invoked with archive structure in state 'header', should be in state 'new'"
    );
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);
}

// ---------------------------------------------------------------------------
// the three blocking rules
// ---------------------------------------------------------------------------

#[test]
fn blocking_pads_last_block_by_default() {
    // bilb unset (-1): pad to the full block.
    let (log, r) = run_blocking(
        Some(10),
        None,
        25,
        RecSink::new(&Rc::new(SinkLog::default())),
    );
    let _ = log;
    assert_eq!(r, Status::Ok);
    let log = Rc::new(SinkLog::default());
    let (log, r) = run_blocking(Some(10), None, 25, RecSink::new(&log));
    assert_eq!(r, Status::Ok);
    assert_eq!(log.sizes(), vec![10, 10, 10]);
    let all = log.bytes();
    assert_eq!(&all[..25], &[0xAB; 25]);
    assert!(all[25..].iter().all(|&b| b == 0));
}

#[test]
fn blocking_bytes_in_last_block_zero_pads_to_full_block() {
    let log = Rc::new(SinkLog::default());
    let (log, _) = run_blocking(Some(10), Some(0), 25, RecSink::new(&log));
    assert_eq!(log.sizes(), vec![10, 10, 10]);
}

#[test]
fn blocking_bytes_in_last_block_one_does_not_pad() {
    let log = Rc::new(SinkLog::default());
    let (log, _) = run_blocking(Some(10), Some(1), 25, RecSink::new(&log));
    assert_eq!(log.sizes(), vec![10, 10, 5]);
    assert_eq!(log.bytes(), vec![0xAB; 25]);
}

#[test]
fn blocking_bytes_in_last_block_rounds_up() {
    let log = Rc::new(SinkLog::default());
    let (log, _) = run_blocking(Some(10), Some(4), 25, RecSink::new(&log));
    assert_eq!(log.sizes(), vec![10, 10, 8]);
    // Larger than the block: capped to the block size.
    let log = Rc::new(SinkLog::default());
    let (log, _) = run_blocking(Some(10), Some(64), 25, RecSink::new(&log));
    assert_eq!(log.sizes(), vec![10, 10, 10]);
}

#[test]
fn blocking_exact_multiple_has_no_trailing_block() {
    let log = Rc::new(SinkLog::default());
    let (log, _) = run_blocking(Some(10), None, 20, RecSink::new(&log));
    assert_eq!(log.sizes(), vec![10, 10]);
    // Nothing written at all: nothing is padded out.
    let log = Rc::new(SinkLog::default());
    let (log, _) = run_blocking(Some(10), None, 0, RecSink::new(&log));
    assert!(log.sizes().is_empty());
}

#[test]
fn blocking_zero_block_size_passes_through() {
    let log = Rc::new(SinkLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    a.set_bytes_per_block(0);
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    assert_eq!(Status::Ok, a.write_output(&[1, 2, 3]));
    assert_eq!(Status::Ok, a.write_output(&[4]));
    assert_eq!(Status::Ok, a.write_output(&[5, 6]));
    // Each write is handed straight to the client.
    assert_eq!(log.sizes(), vec![3, 1, 2]);
    assert_eq!(Status::Ok, a.close());
    assert_eq!(log.sizes(), vec![3, 1, 2]);
}

#[test]
fn blocking_big_writes_go_out_in_whole_blocks() {
    let log = Rc::new(SinkLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    a.set_bytes_per_block(8);
    a.set_bytes_in_last_block(1);
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    assert_eq!(Status::Ok, a.write_output(&[1; 3]));
    assert_eq!(Status::Ok, a.write_output(&[2; 30]));
    assert_eq!(Status::Ok, a.write_output(&[3; 4]));
    // 3+30+4 = 37 bytes: 4 full blocks of 8, then 5.
    assert_eq!(Status::Ok, a.close());
    assert_eq!(log.sizes(), vec![8, 8, 8, 8, 5]);
    let mut want = vec![1u8; 3];
    want.extend([2u8; 30]);
    want.extend([3u8; 4]);
    assert_eq!(log.bytes(), want);
}

#[test]
fn blocking_short_client_writes_are_retried() {
    let log = Rc::new(SinkLog::default());
    let mut sink = RecSink::new(&log);
    sink.max_chunk = 3;
    let (log, r) = run_blocking(Some(10), Some(1), 25, sink);
    assert_eq!(r, Status::Ok);
    assert_eq!(log.bytes(), vec![0xAB; 25]);
    assert!(log.sizes().iter().all(|&s| s <= 3));
}

#[test]
fn client_write_failures_are_fatal() {
    // Error return.
    let log = Rc::new(SinkLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    a.set_bytes_per_block(4);
    let mut s = RecSink::new(&log);
    s.fail_after = Some(1);
    assert_eq!(Status::Ok, a.open(Box::new(s)));
    assert_eq!(Status::Ok, a.write_output(&[0; 8])); // two blocks: first ok (1 write), the second... (see below)
    let _ = a.write_output(&[0; 8]);
    assert_eq!(a.errno(), EIO);
    assert_eq!(a.error_string(), Some("disk on fire"));

    // A zero return is a failure too.
    let log = Rc::new(SinkLog::default());
    let mut a = new_writer(&events);
    a.set_bytes_per_block(4);
    let mut s = RecSink::new(&log);
    s.return_zero = true;
    assert_eq!(Status::Ok, a.open(Box::new(s)));
    assert_eq!(Status::Fatal, a.write_output(&[0; 8]));

    // Returning more than was offered is "write overrun".
    let log = Rc::new(SinkLog::default());
    let mut a = new_writer(&events);
    a.set_bytes_per_block(4);
    let mut s = RecSink::new(&log);
    s.overrun = true;
    assert_eq!(Status::Ok, a.open(Box::new(s)));
    let _ = a.write_output(&[0; 2]);
    assert_eq!(Status::Fatal, a.write_output(&[0; 2]));
    assert_eq!(a.error_string(), Some("write overrun"));
}

// ---------------------------------------------------------------------------
// state machine
// ---------------------------------------------------------------------------

#[test]
fn full_lifecycle_calls_everything_once() {
    let log = Rc::new(SinkLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(a.format(), ARCHIVE_FORMAT_TAR_USTAR);
    assert_eq!(a.format_name(), Some("Test format"));
    assert_eq!(a.format_module_name(), Some("testfmt"));
    a.set_bytes_per_block(0);
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    assert_eq!(a.state, ARCHIVE_STATE_HEADER);
    let mut e = entry_named("abc");
    assert_eq!(Status::Ok, a.write_header(&mut e));
    assert_eq!(a.state, ARCHIVE_STATE_DATA);
    assert_eq!(4, a.write_data(b"1234"));
    assert_eq!(Status::Ok, a.finish_entry());
    assert_eq!(a.state, ARCHIVE_STATE_HEADER);
    let mut e2 = entry_named("de");
    assert_eq!(Status::Ok, a.write_header(&mut e2));
    // Closing in the middle of an entry finishes it.
    assert_eq!(Status::Ok, a.close());
    assert_eq!(a.state, ARCHIVE_STATE_CLOSED);
    assert_eq!(Status::Ok, a.close()); // close twice is fine
    assert_eq!(Status::Ok, a.free());
    assert_eq!(log.bytes(), b"abc1234de");
    assert_eq!(
        (log.opened.get(), log.closed.get(), log.freed.get()),
        (1, 1, 1)
    );
    assert_eq!(
        *events.borrow(),
        vec![
            "init",
            "header",
            "finish_entry",
            "header",
            "finish_entry",
            "close",
            "free"
        ]
    );
}

#[test]
fn drop_frees_like_free() {
    let log = Rc::new(SinkLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    {
        let mut a = new_writer(&events);
        a.set_bytes_per_block(0);
        assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
        let mut e = entry_named("x");
        assert_eq!(Status::Ok, a.write_header(&mut e));
    }
    assert_eq!(
        (log.opened.get(), log.closed.get(), log.freed.get()),
        (1, 1, 1)
    );
    assert!(events.borrow().contains(&"free".to_string()));
    assert_eq!(log.bytes(), b"x");
}

#[test]
fn close_and_free_when_never_opened() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(Status::Ok, a.close());
    assert_eq!(a.errno(), 0);
    assert_eq!(Status::Ok, a.free());
    assert_eq!(*events.borrow(), vec!["free"]);
}

#[test]
fn misuse_messages() {
    let log = Rc::new(SinkLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    assert_eq!(ARCHIVE_FATAL as isize, a.write_data(b"x"));
    assert_eq!(
        a.error_string().unwrap(),
        "INTERNAL ERROR: Function 'archive_write_data' invoked with archive structure in state 'header', should be in state 'data'"
    );
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);
    // free is allowed in FATAL; closer still runs once.
    assert_eq!(Status::Ok, a.free());
    assert_eq!(log.freed.get(), 1);
}

#[test]
fn write_header_without_format() {
    let log = Rc::new(SinkLog::default());
    let mut a = ArchiveWrite::new();
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    let mut e = entry_named("x");
    assert_eq!(Status::Fatal, a.write_header(&mut e));
    assert_eq!(
        a.error_string().unwrap(),
        "Format must be set before you can write to an archive."
    );
    assert_eq!(a.errno(), -1);
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);
}

#[test]
fn write_fail_forces_fatal() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(a.fail(), ARCHIVE_STATE_FATAL as i32);
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);
}

#[test]
fn open_failure_closes_filters_and_keeps_state() {
    struct FailOpen;
    impl WriteSink for FailOpen {
        fn open(&mut self, a: &mut ArchiveWrite) -> Status {
            a.set_error(EACCES, "nope");
            Status::Fatal
        }
        fn write(&mut self, _a: &mut ArchiveWrite, _d: &[u8]) -> isize {
            -1
        }
    }
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(Status::Fatal, a.open(Box::new(FailOpen)));
    assert_eq!(a.errno(), EACCES);
    assert_eq!(a.state, ARCHIVE_STATE_NEW);
}

// ---------------------------------------------------------------------------
// skip file
// ---------------------------------------------------------------------------

#[test]
fn archive_cannot_add_itself() {
    let log = Rc::new(SinkLog::default());
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(Status::Ok, a.set_skip_file(42, 4242));
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    let mut e = entry_named("self");
    e.set_dev(42);
    e.set_ino64(4242);
    assert_eq!(Status::Failed, a.write_header(&mut e));
    assert_eq!(a.error_string(), Some("Can't add archive to itself"));
    assert_eq!(a.errno(), 0);
    // A different inode is fine; the archive stays usable (not FATAL).
    let mut e2 = entry_named("other");
    e2.set_dev(42);
    e2.set_ino64(1);
    assert_eq!(Status::Ok, a.write_header(&mut e2));
}

// ---------------------------------------------------------------------------
// filter chains
// ---------------------------------------------------------------------------

struct MapFilter {
    name: &'static str,
    f: fn(u8) -> u8,
    log: Rc<RefCell<Vec<String>>>,
}

impl FilterWriter for MapFilter {
    fn open(&mut self, f: &mut FilterCtx<'_>) -> Status {
        self.log.borrow_mut().push(format!("open {}", self.name));
        f.set_name(self.name);
        Status::Ok
    }
    fn write(&mut self, f: &mut FilterCtx<'_>, data: &[u8]) -> Status {
        let v: Vec<u8> = data.iter().map(|&b| (self.f)(b)).collect();
        f.write_next(&v)
    }
    fn flush(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.log.borrow_mut().push(format!("flush {}", self.name));
        Status::Ok
    }
    fn close(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.log.borrow_mut().push(format!("close {}", self.name));
        Status::Ok
    }
    fn free(&mut self, _f: &mut FilterCtx<'_>) -> Status {
        self.log.borrow_mut().push(format!("free {}", self.name));
        Status::Ok
    }
    fn options(&mut self, _f: &mut FilterCtx<'_>, key: &str, _v: Option<&str>) -> Option<Status> {
        self.log
            .borrow_mut()
            .push(format!("fopt {} {key}", self.name));
        Some(if key == "ok" {
            Status::Ok
        } else {
            Status::Warn
        })
    }
}

#[test]
fn filter_chain_order_and_accounting() {
    let log = Rc::new(SinkLog::default());
    let flog = Rc::new(RefCell::new(Vec::new()));
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    a.add_filter(
        "add1",
        ARCHIVE_FILTER_UU,
        Box::new(MapFilter {
            name: "add1",
            f: |b| b.wrapping_add(1),
            log: flog.clone(),
        }),
    );
    a.add_filter(
        "mul2",
        ARCHIVE_FILTER_GZIP,
        Box::new(MapFilter {
            name: "mul2",
            f: |b| b.wrapping_mul(2),
            log: flog.clone(),
        }),
    );
    assert_eq!(a.num_filters(), 2);
    a.set_bytes_per_block(0);
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    assert_eq!(a.filter_count(), 3);
    assert_eq!(a.filter_name(0), Some("add1"));
    assert_eq!(a.filter_name(1), Some("mul2"));
    assert_eq!(a.filter_name(2), Some("none"));
    assert_eq!(a.filter_code(0), ARCHIVE_FILTER_UU);
    assert_eq!(a.filter_code(1), ARCHIVE_FILTER_GZIP);
    assert_eq!(a.filter_code(2), ARCHIVE_FILTER_NONE);

    let mut e = entry_named("\x01\x02");
    assert_eq!(Status::Ok, a.write_header(&mut e));
    assert_eq!(2, a.write_data(&[10, 20]));
    // Data goes through add1 then mul2: (x + 1) * 2.
    assert_eq!(Status::Ok, a.close());
    assert_eq!(log.bytes(), vec![4, 6, 22, 42]);
    // The format wrote 4 bytes into the first filter.
    assert_eq!(a.filter_bytes(0), 4);
    assert_eq!(a.filter_bytes(2), 4);
    assert_eq!(a.filter_bytes(3), -1);
    // Opening: last filter first; closing: first filter first.
    let l = flog.borrow().clone();
    assert_eq!(l[0], "open mul2");
    assert_eq!(l[1], "open add1");
    let ci = l.iter().position(|s| s == "close add1").unwrap();
    let cj = l.iter().position(|s| s == "close mul2").unwrap();
    assert!(ci < cj);
    drop(a);
    let l = flog.borrow().clone();
    assert!(l.contains(&"free add1".to_string()));
    assert!(l.contains(&"free mul2".to_string()));
}

#[test]
fn filters_are_flushed_at_entry_boundaries() {
    let log = Rc::new(SinkLog::default());
    let flog = Rc::new(RefCell::new(Vec::new()));
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    a.add_filter(
        "id",
        ARCHIVE_FILTER_NONE,
        Box::new(MapFilter {
            name: "id",
            f: |b| b,
            log: flog.clone(),
        }),
    );
    a.set_bytes_per_block(0);
    assert_eq!(Status::Ok, a.open(Box::new(RecSink::new(&log))));
    let mut e = entry_named("a");
    assert_eq!(Status::Ok, a.write_header(&mut e));
    // Nothing written before the first header: no flush.
    assert!(!flog.borrow().contains(&"flush id".to_string()));
    let mut e = entry_named("b");
    assert_eq!(Status::Ok, a.write_header(&mut e));
    assert!(flog.borrow().contains(&"flush id".to_string()));
}

#[test]
fn filter_options() {
    let log = Rc::new(SinkLog::default());
    let flog = Rc::new(RefCell::new(Vec::new()));
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    a.add_filter(
        "myfilt",
        ARCHIVE_FILTER_NONE,
        Box::new(MapFilter {
            name: "myfilt",
            f: |b| b,
            log: flog.clone(),
        }),
    );
    // Filters are named at add time too (the C passes the name to allocate_filter).
    assert_eq!(
        Status::Ok,
        a.set_filter_option(Some("myfilt"), Some("ok"), Some("1"))
    );
    assert_eq!(
        Status::Failed,
        a.set_filter_option(Some("myfilt"), Some("bad"), Some("1"))
    );
    assert_eq!(a.error_string(), Some("Undefined option: `myfilt:bad'"));
    assert_eq!(
        Status::Failed,
        a.set_filter_option(Some("zzz"), Some("ok"), None)
    );
    assert_eq!(a.error_string(), Some("Unknown module name: `zzz'"));
    // Module-less: succeeds if any filter takes it.
    assert_eq!(Status::Ok, a.set_filter_option(None, Some("ok"), None));
    let _ = log;
}

// ---------------------------------------------------------------------------
// options on the format, shared with the read side
// ---------------------------------------------------------------------------

#[test]
fn format_options() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(
        Status::Ok,
        a.set_format_option(Some("testfmt"), Some("good"), Some("1"))
    );
    assert_eq!(
        Status::Failed,
        a.set_format_option(Some("testfmt"), Some("bad"), None)
    );
    assert_eq!(a.error_string(), Some("Undefined option: `testfmt:bad'"));
    assert_eq!(
        Status::Failed,
        a.set_format_option(Some("other"), Some("good"), Some("1"))
    );
    assert_eq!(a.error_string(), Some("Unknown module name: `other'"));
    // set_option: format accepts, filters (none yet) are "unknown module".
    assert_eq!(Status::Ok, a.set_option(None, Some("good"), Some("2")));
    // set_options strings.
    assert_eq!(Status::Ok, a.set_options(Some("testfmt:good=3,good")));
    assert_eq!(
        Status::Ok,
        a.set_options(Some("__ignore_wrong_module_name__,nope:x,good"))
    );
    assert_eq!(Status::Failed, a.set_options(Some("nope:x")));
    assert_eq!(a.error_string(), Some("Unknown module name: `nope'"));
    assert_eq!(Status::Ok, a.set_options(None));
    assert_eq!(Status::Ok, a.set_options(Some("")));
    let ev = events.borrow();
    assert!(ev.contains(&"opt good=3".to_string()));
    assert!(ev.contains(&"opt good=<none>".to_string()));
}

#[test]
fn options_without_a_format() {
    let mut a = ArchiveWrite::new();
    // No format: a named module is unknown, an anonymous option fails.
    assert_eq!(
        Status::Failed,
        a.set_format_option(None, Some("x"), Some("1"))
    );
    assert_eq!(
        Status::Failed,
        a.set_option(Some("zip"), Some("x"), Some("1"))
    );
    assert_eq!(a.error_string(), Some("Unknown module name: `zip'"));
}

// ---------------------------------------------------------------------------
// passphrase
// ---------------------------------------------------------------------------

#[test]
fn write_passphrase() {
    let mut a = ArchiveWrite::new();
    assert_eq!(Status::Failed, a.set_passphrase(Some("")));
    assert_eq!(a.error_string(), Some("Empty passphrase is unacceptable"));
    assert_eq!(Status::Failed, a.set_passphrase(None));
    assert_eq!(a.get_passphrase(), None);
    assert_eq!(Status::Ok, a.set_passphrase(Some("secret")));
    assert_eq!(a.get_passphrase().as_deref(), Some("secret"));

    let mut a = ArchiveWrite::new();
    let calls = Rc::new(Cell::new(0));
    let c2 = calls.clone();
    assert_eq!(
        Status::Ok,
        a.set_passphrase_callback(Box::new(move |_| {
            c2.set(c2.get() + 1);
            Some("fromcb".to_string())
        }))
    );
    assert_eq!(a.get_passphrase().as_deref(), Some("fromcb"));
    // Cached after the first call.
    assert_eq!(a.get_passphrase().as_deref(), Some("fromcb"));
    assert_eq!(calls.get(), 1);
}

// ---------------------------------------------------------------------------
// dispatch errors (independent of which formats are ported)
// ---------------------------------------------------------------------------

#[test]
fn unknown_names_and_codes() {
    let mut a = ArchiveWrite::new();
    assert_eq!(Status::Fatal, a.add_filter_by_name("nosuch"));
    assert_eq!(a.error_string(), Some("No such filter 'nosuch'"));
    assert_eq!(a.errno(), EINVAL);
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);

    let mut a = ArchiveWrite::new();
    assert_eq!(Status::Fatal, a.add_filter_by_code(0x7777));
    assert_eq!(a.error_string(), Some("No such filter"));
    assert_eq!(a.errno(), EINVAL);

    let mut a = ArchiveWrite::new();
    assert_eq!(Status::Fatal, a.set_format_by_name("nosuch"));
    assert_eq!(a.error_string(), Some("No such format 'nosuch'"));
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);

    let mut a = ArchiveWrite::new();
    assert_eq!(Status::Fatal, a.set_format_by_code(0x7777_0000));
    assert_eq!(a.error_string(), Some("No such format"));
    assert_eq!(a.errno(), EINVAL);

    let mut a = ArchiveWrite::new();
    assert_eq!(Status::Fatal, a.set_format_filter_by_ext("archive.unknown"));
    assert_eq!(a.error_string(), Some("No such format 'archive.unknown'"));
    assert_eq!(a.state, ARCHIVE_STATE_FATAL);

    let mut a = ArchiveWrite::new();
    assert_eq!(
        Status::Fatal,
        a.set_format_filter_by_ext_def("archive.unknown", Some(".nope"))
    );
}

#[test]
fn filter_none_is_a_noop() {
    let mut a = ArchiveWrite::new();
    assert_eq!(Status::Ok, a.add_filter_by_code(ARCHIVE_FILTER_NONE));
    assert_eq!(a.num_filters(), 0);
}

// ---------------------------------------------------------------------------
// the open_* sinks
// ---------------------------------------------------------------------------

#[test]
fn open_memory_collects_and_does_not_pad_by_default() {
    let out = MemoryOutput::with_capacity(1000);
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(Status::Ok, a.open_memory(&out));
    assert_eq!(a.get_bytes_in_last_block(), 1);
    let mut e = entry_named("hello");
    assert_eq!(Status::Ok, a.write_header(&mut e));
    assert_eq!(Status::Ok, a.close());
    // The tail is flushed unpadded; `used` reports exactly the bytes.
    assert_eq!(out.used(), 5);
    assert_eq!(out.to_vec(), b"hello");
}

#[test]
fn open_memory_exhausted() {
    let out = MemoryOutput::with_capacity(4);
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    a.set_bytes_per_block(0);
    assert_eq!(Status::Ok, a.open_memory(&out));
    assert_eq!(Status::Ok, a.write_output(b"abcd"));
    assert_eq!(Status::Fatal, a.write_output(b"e"));
    assert_eq!(a.errno(), ENOMEM);
    assert_eq!(a.error_string(), Some("Buffer exhausted"));
    assert_eq!(out.used(), 4);
}

fn tmp_path(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("archive-fw-{tag}-{}", std::process::id()))
}

#[test]
fn open_filename_writes_a_file_and_skips_itself() {
    use std::os::unix::fs::MetadataExt;
    let path = tmp_path("wfile");
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    a.set_bytes_per_block(512);
    assert_eq!(Status::Ok, a.open_filename(Some(path.to_str().unwrap())));
    // Regular file: not padded.
    assert_eq!(a.get_bytes_in_last_block(), 1);
    let mut e = entry_named("payload");
    assert_eq!(Status::Ok, a.write_header(&mut e));
    // The output file itself is skipped.
    let md = std::fs::metadata(&path).unwrap();
    let mut me = entry_named("same-file");
    me.set_dev(md.dev());
    me.set_ino64(md.ino() as i64);
    assert_eq!(Status::Failed, a.write_header(&mut me));
    assert_eq!(a.error_string(), Some("Can't add archive to itself"));
    assert_eq!(Status::Ok, a.close());
    assert_eq!(std::fs::read(&path).unwrap(), b"payload");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn open_filename_failure_messages() {
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    let bad = "/nonexistent-dir-for-archive-test/x.tar";
    assert_eq!(Status::Fatal, a.open_filename(Some(bad)));
    assert_eq!(a.error_string().unwrap(), format!("Failed to open '{bad}'"));
    assert_eq!(a.errno(), ENOENT);
}

#[test]
fn open_fd_and_file_handle() {
    let path = tmp_path("wfd");
    let f = std::fs::File::create(&path).unwrap();
    let events = Rc::new(RefCell::new(Vec::new()));
    let mut a = new_writer(&events);
    assert_eq!(Status::Ok, a.open_fd(f));
    // Regular file: unpadded.
    assert_eq!(a.get_bytes_in_last_block(), 1);
    let mut e = entry_named("viafd");
    assert_eq!(Status::Ok, a.write_header(&mut e));
    assert_eq!(Status::Ok, a.close());
    assert_eq!(Status::Ok, a.free());
    assert_eq!(std::fs::read(&path).unwrap(), b"viafd");
    let _ = std::fs::remove_file(&path);

    let path = tmp_path("wfh");
    let f = std::fs::File::create(&path).unwrap();
    let mut a = new_writer(&events);
    a.set_bytes_per_block(0);
    assert_eq!(Status::Ok, a.open_file_handle(f));
    let mut e = entry_named("viafile");
    assert_eq!(Status::Ok, a.write_header(&mut e));
    assert_eq!(Status::Ok, a.close());
    assert_eq!(std::fs::read(&path).unwrap(), b"viafile");
    let _ = std::fs::remove_file(&path);
}
