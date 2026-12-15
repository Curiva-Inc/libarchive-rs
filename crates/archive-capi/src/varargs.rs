//! `archive_set_error`: the one variadic function of the public headers.

use std::os::raw::{c_char, c_int, c_long, c_longlong};

use archive::string::{ArchiveString, FmtArg};

use crate::handle::{set_error_on, Handle};
use crate::strings::{cstr, wchar_t, wstr};

/// C: libarchive/archive_util.c `archive_set_error`, with the format language of
/// archive_string_sprintf.c (`%c %d %o %u %x %X %s %S %ls %%` and the `l ll j z` length modifiers).
#[no_mangle]
pub unsafe extern "C" fn archive_set_error(
    a: *mut Handle,
    error_number: c_int,
    fmt: *const c_char,
    mut args: ...
) {
    crate::guard("archive_set_error", a, (), || {
        // SAFETY: `fmt` is a C string; the variadic arguments follow the conversions in it.
        unsafe {
            let msg = match cstr(fmt) {
                None => None,
                Some(f) => Some(String::from_utf8_lossy(&format_va(f, &mut args)).into_owned()),
            };
            set_error_on(a, error_number, msg);
        }
    })
}

pub(crate) unsafe fn format_va(fmt: &[u8], args: &mut std::ffi::VaList<'_>) -> Vec<u8> {
    // First pass: decode the conversions and pull the arguments out of the va_list.
    enum Raw {
        Int(i64),
        Uint(u64),
        Str(*const c_char),
        WStr(*const wchar_t),
    }
    let mut raws: Vec<Raw> = Vec::new();
    let at = |i: usize| fmt.get(i).copied().unwrap_or(0);
    let mut p = 0usize;
    while at(p) != 0 {
        if at(p) != b'%' {
            p += 1;
            continue;
        }
        p += 1;
        let mut long_flag = 0u8;
        match at(p) {
            b'l' => {
                if at(p + 1) == b'l' {
                    long_flag = b'L';
                    p += 2;
                } else {
                    long_flag = b'l';
                    p += 1;
                }
            }
            b'j' | b'z' => {
                long_flag = at(p);
                p += 1;
            }
            _ => {}
        }
        match at(p) {
            b'%' => {}
            b'c' => raws.push(Raw::Int(args.next_arg::<c_int>() as i64)),
            b'd' => raws.push(Raw::Int(match long_flag {
                b'j' | b'z' => args.next_arg::<i64>(),
                b'l' => args.next_arg::<c_long>() as i64,
                b'L' => args.next_arg::<c_longlong>(),
                _ => args.next_arg::<c_int>() as i64,
            })),
            b's' => match long_flag {
                b'l' | b'L' => raws.push(Raw::WStr(args.next_arg::<*const wchar_t>())),
                _ => raws.push(Raw::Str(args.next_arg::<*const c_char>())),
            },
            b'S' => raws.push(Raw::WStr(args.next_arg::<*const wchar_t>())),
            b'o' | b'u' | b'x' | b'X' => raws.push(Raw::Uint(match long_flag {
                b'j' | b'z' => args.next_arg::<u64>(),
                b'l' => args.next_arg::<std::os::raw::c_ulong>() as u64,
                b'L' => args.next_arg::<std::os::raw::c_ulonglong>(),
                _ => args.next_arg::<std::os::raw::c_uint>() as u64,
            })),
            _ => {
                // Unknown conversion: the C prints the '%' literally and consumes nothing.
                continue;
            }
        }
        p += 1;
    }
    let fargs: Vec<FmtArg<'_>> = raws
        .iter()
        .map(|r| match *r {
            Raw::Int(v) => FmtArg::Int(v),
            Raw::Uint(v) => FmtArg::Uint(v),
            Raw::Str(s) => FmtArg::Str(cstr(s)),
            Raw::WStr(w) => FmtArg::WStr(wstr(w)),
        })
        .collect();
    let mut s = ArchiveString::new();
    s.sprintf(fmt, &fargs);
    s.as_bytes().to_vec()
}
