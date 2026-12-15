#![cfg(have_c_oracle)]
//! Differential tests: endian, crc32, time conversions.

mod common;
use archive_util_difftest::{crc32, endian::*, time};
use common::{set_c_tz, Rng};
use std::ffi::{c_int, c_ulong, c_void};

extern "C" {
    fn shim_be16dec(p: *const u8) -> u16;
    fn shim_be32dec(p: *const u8) -> u32;
    fn shim_be64dec(p: *const u8) -> u64;
    fn shim_le16dec(p: *const u8) -> u16;
    fn shim_le32dec(p: *const u8) -> u32;
    fn shim_le64dec(p: *const u8) -> u64;
    fn shim_be16enc(p: *mut u8, v: u16);
    fn shim_be32enc(p: *mut u8, v: u32);
    fn shim_be64enc(p: *mut u8, v: u64);
    fn shim_le16enc(p: *mut u8, v: u16);
    fn shim_le32enc(p: *mut u8, v: u32);
    fn shim_le64enc(p: *mut u8, v: u64);
    fn shim_intree_crc32(crc: c_ulong, p: *const c_void, len: usize) -> c_ulong;
    fn shim_mktime_utcfields(y: c_int, mo: c_int, d: c_int, h: c_int, mi: c_int, s: c_int, isdst: *mut c_int) -> i64;
    fn dos_to_unix(dos: u32) -> i64;
    fn unix_to_dos(t: i64) -> u32;
    fn ntfs_to_unix(ntfs: u64, secs: *mut i64, nsecs: *mut u32);
    fn unix_to_ntfs(secs: i64, nsecs: u32) -> u64;
}

#[test]
fn endian_matches_c() {
    let mut r = Rng::new(0xe1);
    for _ in 0..20_000 {
        let mut b = [0u8; 8];
        for x in &mut b {
            *x = r.next() as u8;
        }
        // SAFETY: b has 8 readable bytes.
        unsafe {
            assert_eq!(archive_be16dec(&b), shim_be16dec(b.as_ptr()));
            assert_eq!(archive_be32dec(&b), shim_be32dec(b.as_ptr()));
            assert_eq!(archive_be64dec(&b), shim_be64dec(b.as_ptr()));
            assert_eq!(archive_le16dec(&b), shim_le16dec(b.as_ptr()));
            assert_eq!(archive_le32dec(&b), shim_le32dec(b.as_ptr()));
            assert_eq!(archive_le64dec(&b), shim_le64dec(b.as_ptr()));
        }
        let v = r.next();
        let (mut a, mut c) = ([0u8; 8], [0u8; 8]);
        // SAFETY: 8 writable bytes.
        unsafe {
            archive_be16enc(&mut a, v as u16);
            shim_be16enc(c.as_mut_ptr(), v as u16);
            assert_eq!(a, c);
            archive_be32enc(&mut a, v as u32);
            shim_be32enc(c.as_mut_ptr(), v as u32);
            assert_eq!(a, c);
            archive_be64enc(&mut a, v);
            shim_be64enc(c.as_mut_ptr(), v);
            assert_eq!(a, c);
            archive_le16enc(&mut a, v as u16);
            shim_le16enc(c.as_mut_ptr(), v as u16);
            assert_eq!(a, c);
            archive_le32enc(&mut a, v as u32);
            shim_le32enc(c.as_mut_ptr(), v as u32);
            assert_eq!(a, c);
            archive_le64enc(&mut a, v);
            shim_le64enc(c.as_mut_ptr(), v);
            assert_eq!(a, c);
        }
    }
}

#[test]
fn crc32_matches_c_and_known_values() {
    assert_eq!(crc32::crc32(0, b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32::crc32(0, b""), 0);
    assert_eq!(crc32::crc32_intree(0, Some(b"123456789")), 0xCBF4_3926);
    assert_eq!(crc32::crc32_intree(5, None), 0);
    let mut r = Rng::new(0xc3c);
    for _ in 0..3000 {
        let n = r.below(600) as usize;
        let data: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        let start = r.next() as u32;
        // SAFETY: data is valid for n bytes.
        let c = unsafe { shim_intree_crc32(c_ulong::from(start), data.as_ptr().cast(), n) } as u64;
        assert_eq!(crc32::crc32_intree(u64::from(start), Some(&data)), c);
        assert_eq!(u64::from(crc32::crc32(start, &data)), c);
        // chunked continuation
        let k = if n == 0 { 0 } else { r.below(n as u64) as usize };
        let part = crc32::crc32(crc32::crc32(start, &data[..k]), &data[k..]);
        assert_eq!(u64::from(part), c);
    }
}

const ZONES: &[Option<&str>] = &[
    Some("UTC"),
    Some(":America/New_York"),
    Some("Europe/Madrid"),
    Some("Asia/Kolkata"),
    Some("Australia/Lord_Howe"),
    Some("Pacific/Auckland"),
    Some("America/Sao_Paulo"),
    Some("EST5EDT"),
    Some("PST8PDT,M3.2.0,M11.1.0"),
    Some("CET-1CEST,M3.5.0,M10.5.0/3"),
    Some("<+03>-3"),
    Some("XYZ5"),
    Some("IST-5:30"),
    Some("AEST-10AEDT,M10.1.0,M4.1.0/3"),
    Some(""),
    None,
];

#[test]
fn dos_and_ntfs_match_c_in_many_zones() {
    for tz in ZONES {
        set_c_tz(*tz);
        let z = time::TimeZone::from_tz(*tz);
        let mut r = Rng::new(0xd05);
        for i in 0..12_000u32 {
            let dos = match i % 4 {
                0 => r.next() as u32,
                // plausible dates: year 1980..2107, valid-ish fields
                1 => {
                    let y = r.below(128) as u32;
                    let mo = 1 + r.below(12) as u32;
                    let d = 1 + r.below(31) as u32;
                    let h = r.below(24) as u32;
                    let mi = r.below(60) as u32;
                    let s = r.below(30) as u32;
                    ((y << 9 | mo << 5 | d) << 16) | (h << 11 | mi << 5 | s)
                }
                // around DST transitions: spring/autumn dates at night hours
                2 => {
                    let y = 20 + r.below(30) as u32;
                    let mo = *r.pick(&[3u32, 4, 9, 10, 11]);
                    let d = 1 + r.below(31) as u32;
                    let h = r.below(5) as u32 + 1;
                    ((y << 9 | mo << 5 | d) << 16) | (h << 11 | (r.below(60) as u32) << 5)
                }
                _ => 0x0021_0000 + r.below(0x1_0000) as u32,
            };
            // SAFETY: plain FFI calls.
            let c = unsafe { dos_to_unix(dos) };
            assert_eq!(time::dos_to_unix_tz(&z, dos), c, "dos_to_unix tz={tz:?} dos={dos:#x}");
        }
        for _ in 0..12_000 {
            let t = match r.below(3) {
                0 => r.range(-3_000_000_000, 5_000_000_000),
                1 => r.range(0, 4_200_000_000),
                _ => r.next() as i64 >> r.below(40),
            };
            // SAFETY: plain FFI.
            let c = unsafe { unix_to_dos(t) };
            assert_eq!(time::unix_to_dos_tz(&z, t), c, "unix_to_dos tz={tz:?} t={t}");
        }
    }
    set_c_tz(None);
}

#[test]
fn ntfs_conversions_match_c() {
    let mut r = Rng::new(0x47f5);
    let check_n2u = |n: u64| {
        let (mut s, mut ns) = (0i64, 0u32);
        // SAFETY: valid out pointers.
        unsafe { ntfs_to_unix(n, &mut s, &mut ns) };
        assert_eq!(time::ntfs_to_unix(n), (s, ns), "ntfs_to_unix({n})");
    };
    for n in [0u64, 1, 116_444_736_000_000_000, 116_444_735_999_999_999, i64::MAX as u64, i64::MAX as u64 + 1, u64::MAX, 1 << 63] {
        check_n2u(n);
    }
    for _ in 0..50_000 {
        check_n2u(r.next() >> r.below(64));
    }
    let check_u2n = |s: i64, ns: u32| {
        // SAFETY: plain FFI.
        let c = unsafe { unix_to_ntfs(s, ns) };
        assert_eq!(time::unix_to_ntfs(s, ns), c, "unix_to_ntfs({s}, {ns})");
    };
    for s in [0i64, -1, -11_644_473_600, -11_644_473_601, i64::MIN, i64::MAX, 1 << 40, 1_800_000_000_000, 1_844_674_407_000] {
        for ns in [0u32, 99, 100, 999_999_999, u32::MAX] {
            check_u2n(s, ns);
        }
    }
    for _ in 0..50_000 {
        check_u2n(r.next() as i64 >> r.below(64), r.next() as u32);
    }
}

#[test]
fn mktime_and_localtime_match_libc() {
    let mut count = 0u64;
    for tz in ZONES {
        set_c_tz(*tz);
        let z = time::TimeZone::from_tz(*tz);
        let mut r = Rng::new(0x77);
        for _ in 0..20_000 {
            let tm_year = 70 + r.below(100) as i32;
            let mut tm = time::Tm {
                tm_year,
                tm_mon: r.below(12) as i32,
                tm_mday: 1 + r.below(31) as i32,
                tm_hour: r.below(24) as i32,
                tm_min: r.below(60) as i32,
                tm_sec: r.below(60) as i32,
                tm_isdst: -1,
                ..Default::default()
            };
            let mut isdst = 0;
            // SAFETY: plain FFI.
            let c = unsafe { shim_mktime_utcfields(tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, &mut isdst) };
            let rs = z.mktime(&mut tm);
            assert_eq!(rs, Some(c), "mktime tz={tz:?} {tm:?}");
            assert_eq!(tm.tm_isdst, isdst, "isdst tz={tz:?}");
            count += 1;
        }
    }
    eprintln!("mktime: {count} conversions compared");
    set_c_tz(None);
}
