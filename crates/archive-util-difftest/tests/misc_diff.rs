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
    fn shim_mktime_utcfields(
        y: c_int,
        mo: c_int,
        d: c_int,
        h: c_int,
        mi: c_int,
        s: c_int,
        isdst: *mut c_int,
    ) -> i64;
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
        let k = if n == 0 {
            0
        } else {
            r.below(n as u64) as usize
        };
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
    let _g = common::tz_lock();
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
            assert_eq!(
                time::dos_to_unix_tz(&z, dos),
                c,
                "dos_to_unix tz={tz:?} dos={dos:#x}"
            );
        }
        for _ in 0..12_000 {
            let t = match r.below(3) {
                0 => r.range(-3_000_000_000, 5_000_000_000),
                1 => r.range(0, 4_200_000_000),
                _ => r.next() as i64 >> r.below(40),
            };
            // SAFETY: plain FFI.
            let c = unsafe { unix_to_dos(t) };
            assert_eq!(
                time::unix_to_dos_tz(&z, t),
                c,
                "unix_to_dos tz={tz:?} t={t}"
            );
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
    for n in [
        0u64,
        1,
        116_444_736_000_000_000,
        116_444_735_999_999_999,
        i64::MAX as u64,
        i64::MAX as u64 + 1,
        u64::MAX,
        1 << 63,
    ] {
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
    for s in [
        0i64,
        -1,
        -11_644_473_600,
        -11_644_473_601,
        i64::MIN,
        i64::MAX,
        1 << 40,
        1_800_000_000_000,
        1_844_674_407_000,
    ] {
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
    let _g = common::tz_lock();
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
            let c = unsafe {
                shim_mktime_utcfields(
                    tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, &mut isdst,
                )
            };
            let rs = z.mktime(&mut tm);
            assert_eq!(rs, Some(c), "mktime tz={tz:?} {tm:?}");
            assert_eq!(tm.tm_isdst, isdst, "isdst tz={tz:?}");
            count += 1;
        }
    }
    eprintln!("mktime: {count} conversions compared");
    set_c_tz(None);
}

extern "C" {
    fn shim_mktime_full(f: *mut c_int, gmtoff: *mut i64, result: *mut i64) -> c_int;
    fn shim_localtime(t: i64, f: *mut c_int, gmtoff: *mut i64) -> c_int;
    fn shim_gmtime(t: i64, f: *mut c_int) -> c_int;
}

fn tm_from(f: &[c_int; 9], gmtoff: i64) -> time::Tm {
    time::Tm {
        tm_sec: f[0],
        tm_min: f[1],
        tm_hour: f[2],
        tm_mday: f[3],
        tm_mon: f[4],
        tm_year: f[5],
        tm_wday: f[6],
        tm_yday: f[7],
        tm_isdst: f[8],
        tm_gmtoff: gmtoff,
    }
}

#[test]
fn localtime_gmtime_match_libc() {
    let _g = common::tz_lock();
    let mut count = 0u64;
    let mut r = Rng::new(0x10ca1);
    for t in [
        i64::from(i32::MIN),
        -1,
        0,
        1,
        i64::from(i32::MAX),
        i64::from(i32::MAX) + 1,
        4_102_444_800,
        32_503_680_000,
        -2_208_988_800,
        -62_135_596_800,
    ] {
        let mut f = [0; 9];
        // SAFETY: f has 9 ints.
        assert_eq!(
            unsafe { shim_gmtime(t, f.as_mut_ptr()) } != 0,
            time::gmtime(t).is_some()
        );
        assert_eq!(
            Some(tm_from(&f, 0)).map(|mut x| {
                x.tm_gmtoff = 0;
                x
            }),
            time::gmtime(t).map(|mut x| {
                x.tm_gmtoff = 0;
                x
            }),
            "gmtime {t}"
        );
    }
    for _ in 0..40_000 {
        let t = match r.below(3) {
            0 => r.range(-4_000_000_000, 6_000_000_000),
            1 => r.next() as i64 >> r.below(34),
            _ => r.range(-70_000_000_000, 70_000_000_000),
        };
        let mut f = [0; 9];
        // SAFETY: as above.
        let ok = unsafe { shim_gmtime(t, f.as_mut_ptr()) } != 0;
        let g = time::gmtime(t);
        assert_eq!(ok, g.is_some(), "gmtime ok {t}");
        if let Some(mut g) = g {
            g.tm_gmtoff = 0;
            assert_eq!(tm_from(&f, 0), g, "gmtime {t}");
        }
        count += 1;
    }
    for tz in ZONES {
        set_c_tz(*tz);
        let z = time::TimeZone::from_tz(*tz);
        for _ in 0..30_000 {
            let t = match r.below(3) {
                0 => r.range(-3_000_000_000, 4_500_000_000),
                1 => r.range(0, 2_300_000_000),
                _ => r.next() as i64 >> r.below(34),
            };
            let mut f = [0; 9];
            let mut off = 0i64;
            // SAFETY: valid out pointers.
            let ok = unsafe { shim_localtime(t, f.as_mut_ptr(), &mut off) } != 0;
            let l = z.localtime(t);
            assert_eq!(ok, l.is_some(), "localtime ok tz={tz:?} t={t}");
            if let Some(l) = l {
                assert_eq!(tm_from(&f, off), l, "localtime tz={tz:?} t={t}");
            }
            count += 1;
        }
    }
    eprintln!("localtime/gmtime: {count} conversions compared");
    set_c_tz(None);
}

#[test]
fn mktime_denormalised_fields_match_libc() {
    let _g = common::tz_lock();
    let mut count = 0u64;
    for tz in ZONES {
        set_c_tz(*tz);
        let z = time::TimeZone::from_tz(*tz);
        let mut r = Rng::new(0x3a1);
        for _ in 0..25_000 {
            let base_year = if r.chance(1, 2) {
                70 + r.below(70) as i32
            } else {
                r.range(-100, 400) as i32
            };
            let isdst = *r.pick(&[-1, -1, 0, 1]);
            let f_in: [c_int; 9] = [
                r.range(-100, 160) as i32,
                r.range(-100, 160) as i32,
                r.range(-50, 80) as i32,
                r.range(-40, 80) as i32,
                r.range(-30, 40) as i32,
                base_year,
                0,
                0,
                isdst,
            ];
            let mut f = f_in;
            let (mut off, mut res) = (0i64, 0i64);
            // SAFETY: valid pointers.
            unsafe { shim_mktime_full(f.as_mut_ptr(), &mut off, &mut res) };
            let mut tm = tm_from(&f_in, 0);
            let rs = z.mktime(&mut tm);
            assert_eq!(
                rs,
                if res == -1
                    && f[0] == f_in[0]
                    && f[3] == f_in[3]
                    && f[4] == f_in[4]
                    && f[5] == f_in[5]
                    && f[2] == f_in[2]
                {
                    None
                } else {
                    Some(res)
                },
                "mktime tz={tz:?} in={f_in:?}"
            );
            if rs.is_some() {
                assert_eq!(tm, tm_from(&f, off), "mktime fields tz={tz:?} in={f_in:?}");
            }
            count += 1;
        }
    }
    eprintln!("mktime (denormalised): {count} conversions compared");
    set_c_tz(None);
}
