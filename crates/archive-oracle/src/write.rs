//! Writer wrapper: drives the C `archive_write_*` API into memory and records every status.

use crate::ffi::*;
use crate::read::{cstr, status};
use crate::types::*;
use std::ffi::CString;
use std::ptr;

fn cs(b: &[u8]) -> CString {
    CString::new(b.to_vec()).expect("interior NUL in oracle argument")
}
fn cstr_s(s: &str) -> CString {
    cs(s.as_bytes())
}

unsafe extern "C" fn sink(
    _a: *mut archive,
    cd: *mut c_void,
    buf: *const c_void,
    len: usize,
) -> isize {
    // SAFETY: `cd` is the `&mut Vec<u8>` passed to archive_write_open2; `buf` has `len` bytes.
    let v = &mut *(cd as *mut Vec<u8>);
    if len != 0 {
        v.extend_from_slice(std::slice::from_raw_parts(buf as *const u8, len));
    }
    len as isize
}

/// Build a C `archive_entry` from a description.
///
/// # Safety
/// Calls the C entry API; the returned entry must be freed with `archive_entry_free`.
pub(crate) unsafe fn build_entry(s: &EntrySpec) -> *mut archive_entry {
    let e = archive_entry_new();
    archive_entry_set_filetype(e, s.filetype);
    archive_entry_set_perm(e, s.perm as mode_t);
    if let Some(p) = &s.pathname {
        archive_entry_set_pathname(e, cs(p).as_ptr());
    }
    if let Some(p) = &s.hardlink {
        archive_entry_set_hardlink(e, cs(p).as_ptr());
    }
    if let Some(p) = &s.symlink {
        archive_entry_set_symlink(e, cs(p).as_ptr());
    }
    if let Some(t) = s.symlink_type {
        archive_entry_set_symlink_type(e, t);
    }
    archive_entry_set_uid(e, s.uid);
    archive_entry_set_gid(e, s.gid);
    if let Some(p) = &s.uname {
        archive_entry_set_uname(e, cs(p).as_ptr());
    }
    if let Some(p) = &s.gname {
        archive_entry_set_gname(e, cs(p).as_ptr());
    }
    match s.size {
        Some(n) => archive_entry_set_size(e, n),
        None => archive_entry_unset_size(e),
    }
    if let Some(t) = s.atime {
        archive_entry_set_atime(e, t.sec, t.nsec as c_long);
    }
    if let Some(t) = s.birthtime {
        archive_entry_set_birthtime(e, t.sec, t.nsec as c_long);
    }
    if let Some(t) = s.ctime {
        archive_entry_set_ctime(e, t.sec, t.nsec as c_long);
    }
    if let Some(t) = s.mtime {
        archive_entry_set_mtime(e, t.sec, t.nsec as c_long);
    }
    if let Some(d) = s.dev {
        archive_entry_set_dev(e, d as dev_t);
    }
    if let Some(i) = s.ino {
        archive_entry_set_ino64(e, i);
    }
    if let Some(n) = s.nlink {
        archive_entry_set_nlink(e, n);
    }
    archive_entry_set_rdevmajor(e, s.rdevmajor as dev_t);
    archive_entry_set_rdevminor(e, s.rdevminor as dev_t);
    if let Some(f) = &s.fflags_text {
        archive_entry_copy_fflags_text(e, cs(f).as_ptr());
    }
    for (k, v) in &s.xattrs {
        archive_entry_xattr_add_entry(e, cs(k).as_ptr(), v.as_ptr() as *const c_void, v.len());
    }
    for (o, l) in &s.sparse {
        archive_entry_sparse_add_entry(e, *o, *l);
    }
    for ac in &s.acl {
        let name = ac.name.as_ref().map(|n| cs(n));
        archive_entry_acl_add_entry(
            e,
            ac.atype,
            ac.permset,
            ac.tag,
            ac.qual,
            name.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
        );
    }
    if let Some(m) = &s.mac_metadata {
        archive_entry_copy_mac_metadata(e, m.as_ptr() as *const c_void, m.len());
    }
    e
}

/// Write an archive from a description with the C library; always returns what the library emitted.
pub fn write_archive(entries: &[EntrySpec], opts: &WriteOptions) -> WriteReport {
    let mut rep = WriteReport::default();
    let mut out: Vec<u8> = Vec::new();
    let mut mem_buf: Vec<u8> = Vec::new();
    let mut mem_used: usize = 0;
    // SAFETY: C API usage; `out` / `mem_buf` outlive the archive handle (freed before they drop).
    unsafe {
        let a = archive_write_new();
        assert!(!a.is_null(), "archive_write_new returned NULL");
        macro_rules! chk {
            ($label:expr, $idx:expr, $rc:expr) => {{
                let rc: c_int = $rc;
                if rc != ARCHIVE_OK {
                    rep.errors.push(($label.to_string(), $idx, status(a, rc)));
                }
                rc
            }};
        }
        chk!(
            format!("set_format_by_name {}", opts.format),
            None,
            archive_write_set_format_by_name(a, cstr_s(&opts.format).as_ptr())
        );
        rep.format_code = archive_format(a);
        rep.format_name = cstr(archive_format_name(a));
        for f in &opts.filters {
            chk!(
                format!("add_filter_by_name {f}"),
                None,
                archive_write_add_filter_by_name(a, cstr_s(f).as_ptr())
            );
        }
        if let Some(p) = &opts.passphrase {
            chk!(
                "set_passphrase",
                None,
                archive_write_set_passphrase(a, cstr_s(p).as_ptr())
            );
        }
        for o in &opts.options {
            chk!(
                format!("set_options {o}"),
                None,
                archive_write_set_options(a, cstr_s(o).as_ptr())
            );
        }
        let opt3 = |m: &Option<String>, o: &str, v: &Option<String>| {
            (
                m.as_ref().map(|s| cstr_s(s)),
                cstr_s(o),
                v.as_ref().map(|s| cstr_s(s)),
            )
        };
        for (m, o, v) in &opts.format_options {
            let (m_, o_, v_) = opt3(m, o, v);
            chk!(
                format!("set_format_option {o}"),
                None,
                archive_write_set_format_option(
                    a,
                    m_.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                    o_.as_ptr(),
                    v_.as_ref().map_or(ptr::null(), |c| c.as_ptr())
                )
            );
        }
        for (m, o, v) in &opts.filter_options {
            let (m_, o_, v_) = opt3(m, o, v);
            chk!(
                format!("set_filter_option {o}"),
                None,
                archive_write_set_filter_option(
                    a,
                    m_.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                    o_.as_ptr(),
                    v_.as_ref().map_or(ptr::null(), |c| c.as_ptr())
                )
            );
        }
        if let Some(n) = opts.bytes_per_block {
            chk!(
                "set_bytes_per_block",
                None,
                archive_write_set_bytes_per_block(a, n)
            );
        }
        if let Some(n) = opts.bytes_in_last_block {
            chk!(
                "set_bytes_in_last_block",
                None,
                archive_write_set_bytes_in_last_block(a, n)
            );
        }
        let open_rc = if let Some(cap) = opts.memory_cap {
            mem_buf = vec![0u8; cap];
            archive_write_open_memory(a, mem_buf.as_mut_ptr() as *mut c_void, cap, &mut mem_used)
        } else {
            archive_write_open2(
                a,
                &mut out as *mut Vec<u8> as *mut c_void,
                None,
                Some(sink),
                None,
                None,
            )
        };
        let opened = chk!("open", None, open_rc) == ARCHIVE_OK;
        if opened {
            'entries: for (i, s) in entries.iter().enumerate() {
                let e = build_entry(s);
                let rc = archive_write_header(a, e);
                if rc != ARCHIVE_OK {
                    rep.errors
                        .push(("write_header".to_string(), Some(i), status(a, rc)));
                }
                if rc == ARCHIVE_FATAL {
                    archive_entry_free(e);
                    break 'entries;
                }
                if (rc == ARCHIVE_OK || rc == ARCHIVE_WARN) && !s.data.is_empty() {
                    match s.write_mode {
                        WriteMode::Whole => {
                            let r = archive_write_data(
                                a,
                                s.data.as_ptr() as *const c_void,
                                s.data.len(),
                            );
                            if r < 0 {
                                rep.errors.push((
                                    "write_data".to_string(),
                                    Some(i),
                                    status(a, r as i32),
                                ));
                            }
                        }
                        WriteMode::Chunked(n) => {
                            for ch in s.data.chunks(n.max(1)) {
                                let r =
                                    archive_write_data(a, ch.as_ptr() as *const c_void, ch.len());
                                if r < 0 {
                                    rep.errors.push((
                                        "write_data".to_string(),
                                        Some(i),
                                        status(a, r as i32),
                                    ));
                                    break;
                                }
                            }
                        }
                        WriteMode::Blocks => {
                            let mut pos = 0usize;
                            for (off, len) in &s.sparse {
                                let l = (*len as usize).min(s.data.len().saturating_sub(pos));
                                let r = archive_write_data_block(
                                    a,
                                    s.data[pos..].as_ptr() as *const c_void,
                                    l,
                                    *off,
                                );
                                pos += l;
                                if r < 0 {
                                    rep.errors.push((
                                        "write_data_block".to_string(),
                                        Some(i),
                                        status(a, r as i32),
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                }
                let fr = archive_write_finish_entry(a);
                if fr != ARCHIVE_OK {
                    rep.errors
                        .push(("finish_entry".to_string(), Some(i), status(a, fr)));
                }
                archive_entry_free(e);
                if fr == ARCHIVE_FATAL {
                    break 'entries;
                }
            }
        }
        let crc = archive_write_close(a);
        rep.close = status(a, crc);
        archive_write_free(a);
    }
    rep.bytes = if opts.memory_cap.is_some() {
        mem_buf.truncate(mem_used);
        mem_buf
    } else {
        out
    };
    rep
}
