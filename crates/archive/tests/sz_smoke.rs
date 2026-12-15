mod sz_common;
use archive_oracle::ReadOptions;
use sz_common::*;

#[test]
fn smoke_adapter_on_empty() {
    let d = vec![0u8; 0];
    let c = archive_oracle::read_archive(&d, &ReadOptions::default());
    let r = rs_read_archive(&d, &ReadOptions::default());
    assert_eq!(c.entries.len(), r.entries.len());
}
