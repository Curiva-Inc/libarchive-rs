//! The program filter against the C: real programs (gzip, bzip2, xz, zstd,
//! cat, sh), failing programs, missing programs, signatures, append variants.

use ::archive::read::filter::program;
use archive_oracle::ffi::*;
use rfilters_difftest::*;
use std::ffi::{CStr, CString};
use std::os::raw::c_void;

#[derive(Debug, PartialEq, Eq, Default)]
struct Prog {
    setup: Vec<(i32, Option<String>)>,
    out: Outcome,
}

#[derive(Clone, Copy)]
enum Mode {
    Support,
    Append,
}

fn cstr(p: *const std::os::raw::c_char) -> Option<String> {
    if p.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
    }
}

fn c_prog(bytes: &[u8], cmd: &str, sig: Option<&[u8]>, mode: Mode) -> Prog {
    let mut p = Prog::default();
    unsafe {
        let a = archive_read_new();
        let cc = CString::new(cmd).unwrap();
        let rec = |p: &mut Prog, rc: i32| {
            p.setup.push((rc, cstr(archive_error_string(a))));
        };
        let rc = match (mode, sig) {
            (Mode::Support, None) => archive_read_support_filter_program(a, cc.as_ptr()),
            (Mode::Support, Some(s)) => archive_read_support_filter_program_signature(
                a,
                cc.as_ptr(),
                s.as_ptr() as *const c_void,
                s.len(),
            ),
            (Mode::Append, None) => archive_read_append_filter_program(a, cc.as_ptr()),
            (Mode::Append, Some(s)) => archive_read_append_filter_program_signature(
                a,
                cc.as_ptr(),
                s.as_ptr() as *const c_void,
                s.len(),
            ),
        };
        rec(&mut p, rc);
        let rc = archive_read_support_format_raw(a);
        rec(&mut p, rc);
        let rc = archive_read_open_memory(a, bytes.as_ptr() as *const c_void, bytes.len());
        rec(&mut p, rc);
        if rc == 0 {
            let mut e: *mut archive_entry = std::ptr::null_mut();
            let hrc = archive_read_next_header(a, &mut e);
            if hrc == 0 {
                loop {
                    let mut buf: *const c_void = std::ptr::null();
                    let mut len = 0usize;
                    let mut off = 0i64;
                    let rc = archive_read_data_block(a, &mut buf, &mut len, &mut off);
                    if rc == 1 {
                        break;
                    }
                    if rc != 0 {
                        p.out.data_err =
                            Some((rc, archive_errno(a), cstr(archive_error_string(a))));
                        break;
                    }
                    p.out
                        .blocks
                        .push(std::slice::from_raw_parts(buf as *const u8, len).to_vec());
                }
            }
            for i in 0..archive_filter_count(a) {
                p.out.filters.push((
                    archive_filter_code(a, i),
                    cstr(archive_filter_name(a, i)).unwrap_or_default(),
                ));
            }
        }
        let rc = archive_read_close(a);
        p.out.close = rc;
        p.setup.push((rc, cstr(archive_error_string(a))));
        archive_read_free(a);
    }
    p
}

fn rust_prog(bytes: &[u8], cmd: &str, sig: Option<&[u8]>, mode: Mode) -> Prog {
    use ::archive::error::Status;
    let mut p = Prog::default();
    let mut ar = ::archive::ArchiveRead::new();
    let rec = |p: &mut Prog, ar: &::archive::ArchiveRead, rc: i32| {
        p.setup.push((rc, ar.error_string().map(|s| s.to_string())));
    };
    let rc = match (mode, sig) {
        (Mode::Support, s) => program::support_signature(&mut ar, cmd, s),
        (Mode::Append, s) => ar.append_filter_program_signature(cmd, s),
    };
    rec(&mut p, &ar, rc as i32);
    ar.register_format("raw", rfilters_difftest::raw_bid());
    let rc = ar.open_memory(bytes.to_vec());
    // The C `raw` format registers after the program support call; the
    // setup entry for it is always OK.
    p.setup
        .insert(1, (0, p.setup[0].1.clone().filter(|_| false)));
    rec(&mut p, &ar, rc as i32);
    if rc == Status::Ok {
        loop {
            let a = ar.read_ahead(1);
            let av = a.avail;
            if av > 0 {
                p.out.blocks.push(a.data.unwrap()[..av as usize].to_vec());
                ar.read_consume(av as i64);
            } else if av == 0 {
                break;
            } else {
                p.out.data_err = Some((
                    av as i32,
                    ar.errno(),
                    ar.error_string().map(|s| s.to_string()),
                ));
                break;
            }
        }
        for i in 0..ar.filter_count() {
            p.out.filters.push((
                ar.filter_code(i),
                ar.filter_name(i).unwrap_or("").to_string(),
            ));
        }
    }
    let rc = ar.close() as i32;
    p.out.close = rc;
    p.setup.push((rc, ar.error_string().map(|s| s.to_string())));
    p
}

fn same(what: &str, bytes: &[u8], cmd: &str, sig: Option<&[u8]>, mode: Mode) -> Prog {
    let c = c_prog(bytes, cmd, sig, mode);
    let r = rust_prog(bytes, cmd, sig, mode);
    // the C records the error string as left by the previous call, the Rust
    // side the same; compare everything but the (always OK) raw setup slot.
    let strip = |p: &Prog| {
        let mut v = p.setup.clone();
        v.remove(1);
        v
    };
    assert_eq!(strip(&c), strip(&r), "{what}: setup");
    assert_eq!(c.out, r.out, "{what}: outcome");
    r
}

#[test]
fn real_programs() {
    let data = datasets()[5].1.clone();
    for (flt, cmd) in [
        ("gzip", "gzip -d"),
        ("bzip2", "bzip2 -d"),
        ("xz", "xz -d -qq"),
        ("zstd", "zstd -d -qq"),
        ("lzip", "cat"),
    ] {
        let z = c_compress(&data, flt, &[]);
        for mode in [Mode::Support, Mode::Append] {
            let p = same(
                &format!("{cmd}/{}", matches!(mode, Mode::Append)),
                &z,
                cmd,
                None,
                mode,
            );
            if flt != "lzip" {
                assert_eq!(p.out.blocks.concat(), data, "{cmd}");
                assert!(p.out.data_err.is_none(), "{cmd}: {:?}", p.out.data_err);
                assert_eq!(p.out.filters[0].1, format!("Program: {cmd}"));
            }
        }
    }
    // Big payload through a program (more than the pipe buffers hold).
    let big: Vec<u8> = (0..3_000_000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    let z = c_compress(&big, "gzip", &[]);
    let p = same("gzip big", &z, "gzip -d", None, Mode::Support);
    assert_eq!(p.out.blocks.concat(), big);
}

#[test]
fn signatures() {
    let data = datasets()[5].1.clone();
    let z = c_compress(&data, "gzip", &[]);
    let gz_sig = [0x1f, 0x8b];
    // matching, not matching, signature longer than the data
    for sig in [&gz_sig[..], &[0x42, 0x5a][..], &[0u8; 5000][..]] {
        for mode in [Mode::Support, Mode::Append] {
            same("sig", &z, "gzip -d", Some(sig), mode);
        }
    }
    // the program bidder wins over the built-in gzip only with no signature
    // bid; with `support_filter_all` first this is exercised via support.
    same("short", b"ab", "cat", Some(&gz_sig), Mode::Support);
}

#[test]
fn failing_and_missing_programs() {
    let data = b"hello world, hello world".to_vec();
    for cmd in [
        "false",
        "sh -c \"exit 3\"",
        "sh -c \"kill -9 $$\"",
        "sh -c \"kill -13 $$\"",
        "sh -c \"cat; exit 2\"",
        "/nonexistent/program --flag",
        "nonexistent-program-xyz",
        "sh -c \"head -c 5\"",
        "sh -c \"exec 1>&-; sleep 0\"",
        "sh -c \"head -c 200000 /dev/zero; exit 4\"",
        "sh -c \"head -c 200000 /dev/zero; kill -9 $$\"",
        "sh -c \"head -c 200000 /dev/zero; kill -13 $$\"",
        "sh -c \"head -c 200000 /dev/zero\"",
        "cat",
        "true",
        "",
        "  ",
        "\"unterminated",
        "cat \"a b\"",
    ] {
        for mode in [Mode::Support, Mode::Append] {
            same(cmd, &data, cmd, None, mode);
        }
    }
}

#[test]
fn lrzip_lzop_grzip_missing_programs() {
    // Programs are not installed here: both must fail identically; with the
    // programs present the same assertions still hold (shared behaviour).
    let magic: [(&str, Vec<u8>); 3] = [
        ("lrzip", b"LRZI\0\x06rest of the file".to_vec()),
        ("lzop", b"\x89LZO\0\r\n\x1a\nrest".to_vec()),
        (
            "grzip",
            [
                0x47, 0x52, 0x5a, 0x69, 0x70, 0x49, 0x49, 0x00, 0x02, 0x04, 0x3a, 0x29, 1, 2, 3,
            ]
            .to_vec(),
        ),
    ];
    for (f, bytes) in magic {
        for fl in [vec![f], vec![]] {
            for chunk in [None, Some(5)] {
                let c = c_read(&bytes, &fl, chunk);
                let r = rust_read(&bytes, &fl, chunk);
                assert_same(&format!("{f}/{fl:?}/{chunk:?}"), &c, &r);
            }
        }
    }
}
