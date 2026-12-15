mod common;
use archive::read::format::raw;
use archive::read::ArchiveRead;
use archive::util::*;
use archive_oracle::ffi;
use common::*;
use std::path::Path;

fn data() -> Vec<u8> {
    (0..500_000u32).map(|i| (i * 7 % 253) as u8).collect()
}

fn extract_c(dir: &Path, flags: i32) -> (Vec<i32>, usize) {
    let old = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir).unwrap();
    let d = data();
    // SAFETY: plain FFI use of the C library; the memory buffer outlives the archive.
    let r = unsafe {
        let a = ffi::archive_read_new();
        ffi::archive_read_support_filter_none(a);
        ffi::archive_read_support_format_raw(a);
        ffi::archive_read_open_memory(a, d.as_ptr() as *const _, d.len());
        let mut e: *mut ffi::archive_entry = std::ptr::null_mut();
        let h = ffi::archive_read_next_header(a, &mut e);
        let x = ffi::archive_read_extract(a, e, flags);
        let x2 = ffi::archive_read_extract(a, e, flags | ARCHIVE_EXTRACT_NO_OVERWRITE);
        ffi::archive_read_free(a);
        vec![h, x, x2]
    };
    std::env::set_current_dir(old).unwrap();
    (r, 0)
}

fn extract_rs(dir: &Path, flags: i32) -> (Vec<i32>, usize) {
    let old = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir).unwrap();
    let mut ar = ArchiveRead::new();
    raw::support(&mut ar);
    ar.open_memory(data());
    let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let c2 = calls.clone();
    ar.extract_set_progress_callback(Box::new(move || c2.set(c2.get() + 1)));
    let (h, e) = ar.next_header();
    let mut e = e.clone();
    let x = ar.extract(&mut e, flags).code();
    let x2 = ar
        .extract(&mut e, flags | ARCHIVE_EXTRACT_NO_OVERWRITE)
        .code();
    ar.free();
    std::env::set_current_dir(old).unwrap();
    (vec![h.code(), x, x2], calls.get())
}

#[test]
fn raw_entry_extracts_alike() {
    let _g = serial();
    for flags in [
        0,
        ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM,
        ARCHIVE_EXTRACT_SPARSE | ARCHIVE_EXTRACT_UNLINK,
    ] {
        let dc = tmpdir("ex-c");
        let dr = tmpdir("ex-r");
        let (c, _) = extract_c(&dc, flags);
        let (r, progress) = extract_rs(&dr, flags);
        assert_eq!(c, r, "flags {flags}");
        let (sc, sr) = (snapshot(&dc), snapshot(&dr));
        assert_eq!(sc, sr, "flags {flags}");
        assert_eq!(sc.len(), 1);
        if flags & ARCHIVE_EXTRACT_UNLINK == 0 {
            assert_eq!(sc[0].content, data());
        }
        assert!(progress > 0, "progress callback never called");
        let _ = std::fs::remove_dir_all(&dc);
        let _ = std::fs::remove_dir_all(&dr);
    }
}
