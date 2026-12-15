//! Number/date/string encoders of the ISO9660 writer.
//!
//! C: libarchive/archive_write_set_format_iso9660.c:2170-2580 (`set_str`,
//! `set_num_7xx`, `set_date_time`, `set_time_915`, character maps).

use crate::endian::*;
use crate::time::localtime;

// C: libarchive/archive_write_set_format_iso9660.c:2288
pub(super) static A_CHARACTERS_MAP: [u8; 0x80] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00-0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10-1F
    1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 20-2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 30-3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40-4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, // 50-5F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 60-6F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 70-7F
];

// C: libarchive/archive_write_set_format_iso9660.c:2300
pub(super) static A1_CHARACTERS_MAP: [u8; 0x80] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00-0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10-1F
    1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 20-2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 30-3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40-4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, // 50-5F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 60-6F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, // 70-7F
];

// C: libarchive/archive_write_set_format_iso9660.c:2312
pub(super) static D_CHARACTERS_MAP: [u8; 0x80] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00-0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10-1F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 20-2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, // 30-3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40-4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, // 50-5F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 60-6F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 70-7F
];

// C: libarchive/archive_write_set_format_iso9660.c:2324
pub(super) static D1_CHARACTERS_MAP: [u8; 0x80] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00-0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10-1F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 20-2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, // 30-3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40-4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, // 50-5F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 60-6F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, // 70-7F
];

/// C: `get_system_identifier` (`uname().sysname`, truncated to `size - 1`).
pub(super) fn get_system_identifier(size: usize) -> Vec<u8> {
    // DEVIATION: no uname(2) without libc; the sysname is fixed per target OS.
    let name: &[u8] = if cfg!(target_os = "linux") {
        b"Linux"
    } else if cfg!(target_os = "macos") {
        b"Darwin"
    } else if cfg!(target_os = "freebsd") {
        b"FreeBSD"
    } else if cfg!(windows) {
        b"Windows"
    } else {
        b"Unknown"
    };
    let n = name.len().min(size.saturating_sub(1));
    name[..n].to_vec()
}

/// C: `set_str`. `s` is a C string (stops at the first NUL).
pub(super) fn set_str(p: &mut [u8], s: Option<&[u8]>, l: usize, f: u8, map: &[u8; 0x80]) {
    let s = s.unwrap_or(b"");
    let mut l = l;
    let mut i = 0;
    let mut si = 0;
    while si < s.len() && s[si] != 0 && l > 0 {
        let mut c = s[si];
        si += 1;
        if c >= 0x80 || map[c as usize] == 0 {
            // illegal character
            if c.is_ascii_lowercase() {
                c -= 0x20;
            } else {
                c = 0x5f;
            }
        }
        p[i] = c;
        i += 1;
        l -= 1;
    }
    // If l isn't zero, fill p buffer by the character which indicated by f.
    if l > 0 {
        for b in &mut p[i..i + l] {
            *b = f;
        }
    }
}

/// C: `joliet_allowed_char`.
pub(super) fn joliet_allowed_char(high: u8, low: u8) -> bool {
    let utf16 = ((high as u32) << 8) | low as u32;
    if utf16 <= 0x001F {
        return false;
    }
    !matches!(utf16, 0x002A | 0x002F | 0x003A | 0x003B | 0x003F | 0x005C)
}

/// C: `set_num_711`.
#[inline]
pub(super) fn set_num_711(p: &mut [u8], value: u8) {
    p[0] = value;
}

/// C: `set_num_712`.
#[inline]
pub(super) fn set_num_712(p: &mut [u8], value: i8) {
    p[0] = value as u8;
}

/// C: `set_num_721`.
#[inline]
pub(super) fn set_num_721(p: &mut [u8], value: u16) {
    archive_le16enc(p, value);
}

/// C: `set_num_722`.
#[inline]
pub(super) fn set_num_722(p: &mut [u8], value: u16) {
    archive_be16enc(p, value);
}

/// C: `set_num_723`.
#[inline]
pub(super) fn set_num_723(p: &mut [u8], value: u16) {
    archive_le16enc(p, value);
    archive_be16enc(&mut p[2..], value);
}

/// C: `set_num_731`.
#[inline]
pub(super) fn set_num_731(p: &mut [u8], value: u32) {
    archive_le32enc(p, value);
}

/// C: `set_num_732`.
#[inline]
pub(super) fn set_num_732(p: &mut [u8], value: u32) {
    archive_be32enc(p, value);
}

/// C: `set_num_733`.
#[inline]
pub(super) fn set_num_733(p: &mut [u8], value: u32) {
    archive_le32enc(p, value);
    archive_be32enc(&mut p[4..], value);
}

/// C: `set_digit`.
fn set_digit(p: &mut [u8], s: usize, mut value: i32) {
    let mut s = s;
    while s > 0 {
        s -= 1;
        p[s] = b'0'.wrapping_add((value % 10) as u8);
        value /= 10;
    }
}

/// `localtime_r` result, or an all-zero `tm` when the year does not fit.
fn get_tmfromtime(t: i64) -> crate::time::Tm {
    localtime(t).unwrap_or_default()
}

/// C: `set_date_time` (ISO9660 8.4.26.1).
pub(super) fn set_date_time(p: &mut [u8], t: i64) {
    let tm = get_tmfromtime(t);
    set_digit(p, 4, tm.tm_year.wrapping_add(1900));
    set_digit(&mut p[4..], 2, tm.tm_mon + 1);
    set_digit(&mut p[6..], 2, tm.tm_mday);
    set_digit(&mut p[8..], 2, tm.tm_hour);
    set_digit(&mut p[10..], 2, tm.tm_min);
    set_digit(&mut p[12..], 2, tm.tm_sec);
    set_digit(&mut p[14..], 2, 0);
    set_num_712(&mut p[16..], (tm.tm_gmtoff / (60 * 15)) as i8);
}

/// C: `set_date_time_null`.
pub(super) fn set_date_time_null(p: &mut [u8]) {
    for b in &mut p[..16] {
        *b = b'0';
    }
    p[16] = 0;
}

/// C: `set_time_915` (ISO9660 9.1.5).
pub(super) fn set_time_915(p: &mut [u8], t: i64) {
    let tm = get_tmfromtime(t);
    set_num_711(&mut p[0..], tm.tm_year as u8);
    set_num_711(&mut p[1..], (tm.tm_mon + 1) as u8);
    set_num_711(&mut p[2..], tm.tm_mday as u8);
    set_num_711(&mut p[3..], tm.tm_hour as u8);
    set_num_711(&mut p[4..], tm.tm_min as u8);
    set_num_711(&mut p[5..], tm.tm_sec as u8);
    set_num_712(&mut p[6..], (tm.tm_gmtoff / (60 * 15)) as i8);
}

/// `ctime_r(3)` of `t` (local time), including the trailing newline.
pub(super) fn ctime_string(t: i64) -> Vec<u8> {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let tm = get_tmfromtime(t);
    format!(
        "{} {} {:2} {:02}:{:02}:{:02} {}\n",
        DAYS[(tm.tm_wday.rem_euclid(7)) as usize],
        MONS[(tm.tm_mon.rem_euclid(12)) as usize],
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        tm.tm_year as i64 + 1900
    )
    .into_bytes()
}

/// `getuid()` (the owner of `/proc/self`; 0 when unavailable).
pub(super) fn getuid() -> i64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.uid() as i64)
        .unwrap_or(0)
}

/// `getgid()`.
pub(super) fn getgid() -> i64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.gid() as i64)
        .unwrap_or(0)
}
