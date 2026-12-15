//! Regression tests for the last upstream `libarchive_test` failures: `archive_read_data` offset
//! carry-over (RAR5 `test_read_format_rar5_block_by_block`) and the encryption flags a 7zip crypto
//! coder sets on the archive's entry (`test_read_format_7zip_encryption_header`).
mod sz_common;
use archive::entry::Entry;
use archive::error::Status;
use archive::read::ArchiveRead;
use sz_common::load_uu;

#[test]
fn rar5_read_data_small_blocks_keeps_offset() {
    let bytes = load_uu("test_read_format_rar5_compressed.rar");
    let mut a = ArchiveRead::new();
    assert_eq!(a.support_filter_all(), Status::Ok);
    assert_eq!(a.support_format_all(), Status::Ok);
    assert_eq!(a.open_memory2(bytes, 130), Status::Ok);
    let (r, e) = a.next_header();
    assert_eq!(r, Status::Ok);
    assert_eq!(e.size(), 1200);
    let mut total = 0usize;
    let mut buf = [0u8; 173];
    loop {
        let n = a.read_data(&mut buf);
        assert!(n >= 0, "read_data returned {n}: {:?}", a.error_string());
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    assert_eq!(total, 1200);
}

#[test]
fn sevenzip_encrypted_header_flags_entry() {
    let bytes = load_uu("test_read_format_7zip_encryption_header.7z");
    for own_entry in [true, false] {
        let mut a = ArchiveRead::new();
        assert_eq!(a.support_filter_all(), Status::Ok);
        assert_eq!(a.support_format_all(), Status::Ok);
        assert_eq!(a.open_memory(bytes.clone()), Status::Ok);
        let flags = |e: &Entry| (e.is_data_encrypted(), e.is_metadata_encrypted());
        let (r, f) = if own_entry {
            let (r, e) = a.next_header();
            (r, flags(e))
        } else {
            let mut e = Entry::new();
            let r = a.next_header2(&mut e);
            (r, flags(&e))
        };
        assert_eq!(r, Status::Fatal);
        assert_eq!(f, (true, true), "own_entry={own_entry}");
        assert_eq!(a.has_encrypted_entries(), 1);
    }
}
