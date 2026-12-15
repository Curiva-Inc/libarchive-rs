//! Time helpers: broken-down time, time zones, DOS / NTFS conversions.
//!
//! C: libarchive/archive_time.c, archive_time_private.h, plus the parts of
//! libc (`gmtime_r`, `localtime_r`, `mktime`, `tzset`) that libarchive relies
//! on.  libc's time-zone machinery is reproduced in safe Rust so the library
//! needs neither `unsafe` nor libc for it:
//!
//! * `TZ` is interpreted like glibc's `tzset`: unset reads `/etc/localtime`,
//!   empty means UTC, a leading `:` or any value naming a file under
//!   `$TZDIR` (default `/usr/share/zoneinfo`) loads a TZif file (v1 data or
//!   the v2+ 64-bit block plus its POSIX footer), otherwise the value is a
//!   POSIX TZ string (`EST5EDT,M3.2.0,M11.1.0`, `<+03>-3`, ...).
//! * [`mktime`] follows the gnulib/glibc probing algorithm (including the
//!   remembered offset between calls), so ambiguous and skipped local times
//!   resolve the way glibc resolves them.
//!
//! DEVIATION: a POSIX TZ string with a DST name but no rule uses the US rules
//! (`M3.2.0,M11.1.0`, 02:00) for every year; glibc loads `posixrules`, which
//! on current systems is the same thing except for years before 2007.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

const NTFS_EPOC_TIME: u64 = 11_644_473_600;
const NTFS_TICKS: u64 = 10_000_000;
const NTFS_EPOC_TICKS: u64 = NTFS_EPOC_TIME * NTFS_TICKS;
const DOS_MIN_TIME: u32 = 0x0021_0000;
const DOS_MAX_TIME: u32 = 0xff9f_bf7d;

const SECS_PER_DAY: i64 = 86_400;

/// `struct tm` (plus `tm_gmtoff`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tm {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    /// 0..=11
    pub tm_mon: i32,
    /// Years since 1900.
    pub tm_year: i32,
    /// Days since Sunday, 0..=6.
    pub tm_wday: i32,
    /// Days since January 1, 0..=365.
    pub tm_yday: i32,
    /// >0 if daylight saving time is in effect, 0 if not, <0 unknown (input).
    pub tm_isdst: i32,
    /// Seconds east of UTC.
    pub tm_gmtoff: i64,
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (`m` in 1..=12).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`]: (year, month 1..=12, day 1..=31).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `gmtime_r`: `None` if the year does not fit in `int` (glibc's EOVERFLOW).
pub fn gmtime(t: i64) -> Option<Tm> {
    gmtime_off(t, 0)
}

fn gmtime_off(t: i64, off: i64) -> Option<Tm> {
    let lt = t.checked_add(off)?;
    let days = lt.div_euclid(SECS_PER_DAY);
    let rem = lt.rem_euclid(SECS_PER_DAY);
    let (y, m, d) = civil_from_days(days);
    let year = i32::try_from(y - 1900).ok()?;
    let yday = days - days_from_civil(y, 1, 1);
    Some(Tm {
        tm_sec: (rem % 60) as i32,
        tm_min: ((rem / 60) % 60) as i32,
        tm_hour: (rem / 3600) as i32,
        tm_mday: d as i32,
        tm_mon: (m - 1) as i32,
        tm_year: year,
        tm_wday: (days + 4).rem_euclid(7) as i32,
        tm_yday: yday as i32,
        tm_isdst: 0,
        tm_gmtoff: off,
    })
}

/// Seconds since the epoch of the fields of `tm` read as UTC, normalising
/// out-of-range fields like `timegm` does.  Returns `None` on overflow.
pub fn timegm(tm: &Tm) -> Option<i64> {
    let mon = i64::from(tm.tm_mon);
    let y = i64::from(tm.tm_year) + 1900 + mon.div_euclid(12);
    let m = mon.rem_euclid(12) + 1;
    let days = days_from_civil(y, m, 1).checked_add(i64::from(tm.tm_mday) - 1)?;
    days.checked_mul(SECS_PER_DAY)?.checked_add(
        i64::from(tm.tm_hour) * 3600 + i64::from(tm.tm_min) * 60 + i64::from(tm.tm_sec),
    )
}

// ---------------------------------------------------------------------------
// POSIX TZ rules
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleKind {
    /// `Jn`: 1..=365, February 29 is never counted.
    J1,
    /// `n`: 0..=365, February 29 counted.
    J0,
    /// `Mm.w.d`
    M,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rule {
    kind: RuleKind,
    m: i32,
    n: i32,
    d: i32,
    /// Seconds after local midnight (may be negative or exceed a day).
    secs: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PosixTz {
    /// East-positive offset of standard time.
    std_off: i64,
    dst: Option<PosixDst>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PosixDst {
    off: i64,
    start: Rule,
    end: Rule,
}

const MON_YDAY: [[i64; 13]; 2] = [
    [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365],
    [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335, 366],
];

/// glibc `compute_change`: UTC time at which `rule` fires in `year`, where
/// `off` is the (east-positive) offset in force before the change.
// C: glibc time/tzset.c compute_change
fn compute_change(rule: &Rule, year: i64, off: i64) -> i64 {
    // glibc: for years <= 1970 the base is 0 (rules are then evaluated
    // relative to 1970-01-01, so a POSIX rule never fires for earlier times);
    // otherwise the day count is computed in `int` and wraps for
    // year > ~5.88M.
    let mut t = if year > 1970 {
        let y = year as i32;
        let days = y.wrapping_sub(1970).wrapping_mul(365).wrapping_add(
            ((y - 1 - 1968) / 4)
                .wrapping_sub((y - 1 - 1900) / 100)
                .wrapping_add((y - 1 - 1600) / 400),
        );
        i64::from(days) * SECS_PER_DAY
    } else {
        0
    };
    match rule.kind {
        RuleKind::J1 => {
            t += i64::from(rule.d - 1) * SECS_PER_DAY;
            if rule.d >= 60 && is_leap(year) {
                t += SECS_PER_DAY;
            }
        }
        RuleKind::J0 => t += i64::from(rule.d) * SECS_PER_DAY,
        RuleKind::M => {
            let leap = usize::from(is_leap(year));
            let m = rule.m as usize;
            let myday = &MON_YDAY[leap];
            // Days in months before M.
            t += myday[m - 1] * SECS_PER_DAY;
            // Zeller's congruence for the weekday of the first of the month.
            let m1 = i64::from((rule.m + 9) % 12 + 1);
            let yy0 = if rule.m <= 2 { year - 1 } else { year };
            let yy1 = yy0 / 100;
            let yy2 = yy0 % 100;
            let mut dow = ((26 * m1 - 2) / 10 + 1 + yy2 + yy2 / 4 + yy1 / 4 - 2 * yy1) % 7;
            if dow < 0 {
                dow += 7;
            }
            let mut d = i64::from(rule.d) - dow;
            if d < 0 {
                d += 7;
            }
            for _ in 1..rule.n {
                if d + 7 >= myday[m] - myday[m - 1] {
                    break;
                }
                d += 7;
            }
            t += d * SECS_PER_DAY;
        }
    }
    t - off + i64::from(rule.secs)
}

impl PosixTz {
    /// Offset (east-positive seconds) and DST flag at UTC time `t`.
    // C: glibc time/tzset.c __tz_compute (use_localtime = 1)
    fn at(&self, t: i64) -> Option<(i64, bool)> {
        let Some(dst) = &self.dst else {
            return Some((self.std_off, false));
        };
        let year = gmtime(t)?.tm_year as i64 + 1900;
        let start = compute_change(&dst.start, year, self.std_off);
        let end = compute_change(&dst.end, year, dst.off);
        let isdst = if start > end {
            t < end || t >= start
        } else {
            t >= start && t < end
        };
        Some(if isdst {
            (dst.off, true)
        } else {
            (self.std_off, false)
        })
    }
}

struct Cur<'a> {
    s: &'a [u8],
    i: usize,
}

impl Cur<'_> {
    fn peek(&self) -> u8 {
        self.s.get(self.i).copied().unwrap_or(0)
    }
    fn num(&mut self, max_digits: usize) -> Option<i64> {
        let st = self.i;
        let mut v = 0i64;
        while self.i - st < max_digits && self.peek().is_ascii_digit() {
            v = v * 10 + i64::from(self.peek() - b'0');
            self.i += 1;
        }
        (self.i > st).then_some(v)
    }
}

/// Zone name: alphabetic run of >= 3 letters, or `<...>`.
fn parse_tz_name(c: &mut Cur) -> Option<()> {
    if c.peek() == b'<' {
        c.i += 1;
        let st = c.i;
        while c.peek() != b'>' && c.peek() != 0 {
            c.i += 1;
        }
        if c.peek() != b'>' || c.i == st {
            return None;
        }
        c.i += 1;
        Some(())
    } else {
        let st = c.i;
        while c.peek().is_ascii_alphabetic() {
            c.i += 1;
        }
        (c.i - st >= 3).then_some(())
    }
}

/// `[+-]hh[:mm[:ss]]` in seconds (as written, west-positive for zone offsets).
fn parse_tz_offset(c: &mut Cur) -> Option<i64> {
    let mut neg = false;
    match c.peek() {
        b'+' => c.i += 1,
        b'-' => {
            neg = true;
            c.i += 1;
        }
        _ => {}
    }
    let h = c.num(3)?;
    let mut secs = h * 3600;
    if c.peek() == b':' {
        c.i += 1;
        secs += c.num(2)? * 60;
        if c.peek() == b':' {
            c.i += 1;
            secs += c.num(2)?;
        }
    }
    Some(if neg { -secs } else { secs })
}

fn parse_rule(c: &mut Cur) -> Option<Rule> {
    let (kind, m, n, d);
    match c.peek() {
        b'J' => {
            c.i += 1;
            kind = RuleKind::J1;
            d = c.num(3)? as i32;
            m = 0;
            n = 0;
            if !(1..=365).contains(&d) {
                return None;
            }
        }
        b'M' => {
            c.i += 1;
            kind = RuleKind::M;
            m = c.num(2)? as i32;
            if c.peek() != b'.' {
                return None;
            }
            c.i += 1;
            n = c.num(1)? as i32;
            if c.peek() != b'.' {
                return None;
            }
            c.i += 1;
            d = c.num(1)? as i32;
            if !(1..=12).contains(&m) || !(1..=5).contains(&n) || d > 6 {
                return None;
            }
        }
        b'0'..=b'9' => {
            kind = RuleKind::J0;
            d = c.num(3)? as i32;
            m = 0;
            n = 0;
            if d > 365 {
                return None;
            }
        }
        _ => return None,
    }
    let mut secs = 7200;
    if c.peek() == b'/' {
        c.i += 1;
        secs = parse_tz_offset(c)? as i32;
    }
    Some(Rule {
        kind,
        m,
        n,
        d,
        secs,
    })
}

const DEFAULT_START: Rule = Rule {
    kind: RuleKind::M,
    m: 3,
    n: 2,
    d: 0,
    secs: 7200,
};
const DEFAULT_END: Rule = Rule {
    kind: RuleKind::M,
    m: 11,
    n: 1,
    d: 0,
    secs: 7200,
};

/// Parse a POSIX TZ string.  glibc falls back to UTC on a syntax error.
fn parse_posix_tz(s: &str) -> Option<PosixTz> {
    let mut c = Cur {
        s: s.as_bytes(),
        i: 0,
    };
    parse_tz_name(&mut c)?;
    let std_off = -parse_tz_offset(&mut c)?;
    if c.peek() == 0 {
        return Some(PosixTz { std_off, dst: None });
    }
    parse_tz_name(&mut c)?;
    let mut dst_off = std_off + 3600;
    if c.peek() != b',' && c.peek() != 0 {
        dst_off = -parse_tz_offset(&mut c)?;
    }
    let (start, end);
    if c.peek() == 0 || (c.peek() == b',' && c.s.get(c.i + 1).is_none()) {
        start = DEFAULT_START;
        end = DEFAULT_END;
    } else {
        if c.peek() != b',' {
            return None;
        }
        c.i += 1;
        start = parse_rule(&mut c)?;
        if c.peek() != b',' {
            return None;
        }
        c.i += 1;
        end = parse_rule(&mut c)?;
        if c.peek() != 0 {
            return None;
        }
    }
    Some(PosixTz {
        std_off,
        dst: Some(PosixDst {
            off: dst_off,
            start,
            end,
        }),
    })
}

// ---------------------------------------------------------------------------
// TZif files
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TType {
    gmtoff: i64,
    isdst: bool,
}

#[derive(Debug, Clone)]
struct TzFile {
    trans: Vec<i64>,
    idx: Vec<u8>,
    types: Vec<TType>,
    footer: Option<PosixTz>,
}

fn be32(b: &[u8], o: usize) -> Option<i64> {
    let s = b.get(o..o + 4)?;
    Some(i64::from(i32::from_be_bytes([s[0], s[1], s[2], s[3]])))
}

fn be64(b: &[u8], o: usize) -> Option<i64> {
    let s = b.get(o..o + 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(i64::from_be_bytes(a))
}

fn parse_tzif(d: &[u8]) -> Option<TzFile> {
    if d.get(..4)? != b"TZif" {
        return None;
    }
    let version = *d.get(4)?;
    let counts = |o: usize| -> Option<[usize; 6]> {
        let mut c = [0usize; 6];
        for (k, item) in c.iter_mut().enumerate() {
            *item = usize::try_from(be32(d, o + 20 + 4 * k)?).ok()?;
        }
        Some(c)
    };
    let c1 = counts(0)?;
    let [isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt] = c1;
    let v1len = timecnt * 4 + timecnt + typecnt * 6 + charcnt + leapcnt * 8 + isstdcnt + isutcnt;
    let (base, tsize, c, footer_at) = if version >= b'2' {
        let o2 = 44 + v1len;
        if d.get(o2..o2 + 4)? != b"TZif" {
            return None;
        }
        let c2 = counts(o2)?;
        let len2 = c2[3] * 8 + c2[3] + c2[4] * 6 + c2[5] + c2[2] * 12 + c2[1] + c2[0];
        (o2 + 44, 8usize, c2, Some(o2 + 44 + len2))
    } else {
        (44, 4usize, c1, None)
    };
    let [_, _, _, timecnt, typecnt, _] = c;
    if typecnt == 0 {
        return None;
    }
    let mut trans = Vec::with_capacity(timecnt);
    for i in 0..timecnt {
        trans.push(if tsize == 8 {
            be64(d, base + 8 * i)?
        } else {
            be32(d, base + 4 * i)?
        });
    }
    let idx_at = base + tsize * timecnt;
    let idx = d.get(idx_at..idx_at + timecnt)?.to_vec();
    let ty_at = idx_at + timecnt;
    let mut types = Vec::with_capacity(typecnt);
    for i in 0..typecnt {
        let o = ty_at + 6 * i;
        types.push(TType {
            gmtoff: be32(d, o)?,
            isdst: *d.get(o + 4)? != 0,
        });
    }
    if idx.iter().any(|&i| usize::from(i) >= typecnt) {
        return None;
    }
    let footer = footer_at.and_then(|f| {
        let rest = d.get(f..)?;
        if rest.first() != Some(&b'\n') {
            return None;
        }
        let end = rest[1..].iter().position(|&b| b == b'\n')?;
        let s = std::str::from_utf8(&rest[1..1 + end]).ok()?;
        if s.is_empty() {
            None
        } else {
            parse_posix_tz(s)
        }
    });
    Some(TzFile {
        trans,
        idx,
        types,
        footer,
    })
}

impl TzFile {
    // C: glibc time/tzfile.c __tzfile_compute
    fn at(&self, t: i64) -> Option<(i64, bool)> {
        let n = self.trans.len();
        let ty = if n == 0 || t < self.trans[0] {
            // Before any transition: the first non-DST type (or the first).
            let i = self.types.iter().position(|x| !x.isdst).unwrap_or(0);
            &self.types[i]
        } else if t >= self.trans[n - 1] {
            if let Some(f) = &self.footer {
                return f.at(t);
            }
            &self.types[usize::from(self.idx[n - 1])]
        } else {
            let i = self.trans.partition_point(|&x| x <= t) - 1;
            &self.types[usize::from(self.idx[i])]
        };
        Some((ty.gmtoff, ty.isdst))
    }
}

// ---------------------------------------------------------------------------
// TimeZone
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Repr {
    Utc,
    Posix(PosixTz),
    File(Box<TzFile>),
}

/// A time zone, resolved the way glibc's `tzset` resolves `TZ`.
#[derive(Debug, Clone)]
pub struct TimeZone {
    repr: Repr,
}

fn read_zone_file(name: &str) -> Option<TzFile> {
    let path = if name.starts_with('/') {
        std::path::PathBuf::from(name)
    } else {
        let dir = std::env::var("TZDIR").unwrap_or_else(|_| "/usr/share/zoneinfo".to_string());
        std::path::Path::new(&dir).join(name)
    };
    let data = std::fs::read(path).ok()?;
    parse_tzif(&data)
}

impl TimeZone {
    /// UTC.
    pub fn utc() -> TimeZone {
        TimeZone { repr: Repr::Utc }
    }

    /// Resolve a `TZ` value (`None` = variable unset).
    // C: glibc time/tzset.c tzset_internal
    pub fn from_tz(tz: Option<&str>) -> TimeZone {
        let Some(tz) = tz else {
            return match read_zone_file("/etc/localtime") {
                Some(f) => TimeZone {
                    repr: Repr::File(Box::new(f)),
                },
                None => TimeZone::utc(),
            };
        };
        let tz = if tz.is_empty() { "Universal" } else { tz };
        let tz = tz.strip_prefix(':').unwrap_or(tz);
        if let Some(f) = read_zone_file(tz) {
            return TimeZone {
                repr: Repr::File(Box::new(f)),
            };
        }
        match parse_posix_tz(tz) {
            Some(p) => TimeZone {
                repr: Repr::Posix(p),
            },
            None => TimeZone::utc(),
        }
    }

    /// The process's local zone (`TZ` read from the environment, parsed
    /// results cached until the value changes).
    pub fn local() -> Arc<TimeZone> {
        static CACHE: Mutex<Option<(Option<String>, Arc<TimeZone>)>> = Mutex::new(None);
        let cur = std::env::var("TZ").ok();
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((k, z)) = g.as_ref() {
            if *k == cur {
                return Arc::clone(z);
            }
        }
        let z = Arc::new(TimeZone::from_tz(cur.as_deref()));
        *g = Some((cur, Arc::clone(&z)));
        z
    }

    /// East-positive offset in seconds and DST flag in force at UTC time `t`.
    pub fn offset_at(&self, t: i64) -> Option<(i64, bool)> {
        match &self.repr {
            Repr::Utc => Some((0, false)),
            Repr::Posix(p) => p.at(t),
            Repr::File(f) => f.at(t),
        }
    }

    /// `localtime_r`
    pub fn localtime(&self, t: i64) -> Option<Tm> {
        let (off, dst) = self.offset_at(t)?;
        let mut tm = gmtime_off(t, off)?;
        tm.tm_isdst = i32::from(dst);
        Some(tm)
    }

    /// `mktime`: interpret `tm` as local time.  Fixes up `tm` (normalised
    /// fields, `tm_wday`, `tm_yday`, `tm_isdst`, `tm_gmtoff`) and returns the
    /// epoch time, or `None` (C: `(time_t)-1` with `EOVERFLOW`).  A
    /// non-negative input `tm_isdst` is honoured the way glibc honours it.
    // C: glibc time/mktime.c __mktime_internal (gnulib)
    pub fn mktime(&self, tm: &mut Tm) -> Option<i64> {
        static LOCALTIME_OFFSET: AtomicI64 = AtomicI64::new(0);
        let isdst = tm.tm_isdst;
        // `isdst_differ`: both known and unequal as booleans.
        let isdst_differ = |a: i32, b: i32| (a != 0) != (b != 0) && a >= 0 && b >= 0;
        // Seconds the fields describe, read as if they were UTC.
        let l = timegm(tm)?;
        let guessed_offset = LOCALTIME_OFFSET.load(Ordering::Relaxed);
        let t0 = l.checked_add(guessed_offset)?;
        let mut t = t0;
        let mut t1 = t0;
        let mut t2 = t0;
        let mut remaining = 6;
        let mut dst2 = false;
        let mut ldst;
        let matched;
        loop {
            let (off, dst) = self.offset_at(t)?;
            ldst = dst;
            // guess_time_tm: t + (target - local(t)) = l - off.
            let gt = l.checked_sub(off)?;
            if gt == t {
                matched = true;
                break;
            }
            let lcur = i32::from(ldst);
            if t == t1
                && t != t2
                && (if isdst < 0 {
                    i32::from(dst2) <= lcur
                } else {
                    (isdst != 0) != ldst
                })
            {
                // Oscillating between two guesses (a skipped local time):
                // accept the current one.
                matched = false;
                break;
            }
            remaining -= 1;
            if remaining == 0 {
                return None;
            }
            t1 = t2;
            t2 = t;
            t = gt;
            dst2 = ldst;
        }
        if matched && isdst_differ(isdst, i32::from(ldst)) {
            // tm_isdst has the wrong value: look for a neighbouring time with
            // the right one and use its UTC offset.
            let dst_difference = i64::from(isdst == 0) - i64::from(!ldst);
            let stride: i64 = 601_200;
            // Empirical fit: the probe window of the glibc 2.39
            // build we compare against stops between 381 and 382 strides
            // (measured with Australia/Lord_Howe), not at gnulib's
            // 536454000/2 + stride.
            let delta_bound: i64 = 229_300_000;
            let mut found = false;
            let mut delta = stride;
            'search: while delta < delta_bound {
                for direction in [-1i64, 1] {
                    if let Some(ot) = t.checked_add(delta * direction) {
                        let (ooff, odst) = self.offset_at(ot)?;
                        if !isdst_differ(isdst, i32::from(odst)) {
                            // Extrapolate back to the desired time.
                            if let Some(gt) = l.checked_sub(ooff) {
                                if self.offset_at(gt).is_some() {
                                    t = gt;
                                    found = true;
                                    break 'search;
                                }
                            }
                        }
                    }
                }
                delta += stride;
            }
            if !found {
                // No unusual DST offset was found nearby.  Assume one-hour DST.
                t = t.checked_add(3600 * dst_difference)?;
                self.offset_at(t)?;
            }
        }
        LOCALTIME_OFFSET.store(t.wrapping_sub(l), Ordering::Relaxed);
        let out = self.localtime(t)?;
        *tm = out;
        Some(t)
    }
}

/// `localtime_r` in the process's local zone.
pub fn localtime(t: i64) -> Option<Tm> {
    TimeZone::local().localtime(t)
}

/// `mktime` in the process's local zone.
pub fn mktime(tm: &mut Tm) -> Option<i64> {
    TimeZone::local().mktime(tm)
}

// ---------------------------------------------------------------------------
// archive_time.c
// ---------------------------------------------------------------------------

/// Convert an MSDOS-style date/time into Unix-style time (local zone `tz`).
// C: libarchive/archive_time.c:52 (dos_to_unix)
pub fn dos_to_unix_tz(tz: &TimeZone, dos_time: u32) -> i64 {
    let ms_time = (dos_time & 0xFFFF) as u16;
    let ms_date = (dos_time >> 16) as u16;
    let mut ts = Tm {
        tm_year: i32::from((ms_date >> 9) & 0x7f) + 80, // Years since 1900.
        tm_mon: i32::from((ms_date >> 5) & 0x0f) - 1,   // Month number.
        tm_mday: i32::from(ms_date & 0x1f),             // Day of month.
        tm_hour: i32::from((ms_time >> 11) & 0x1f),
        tm_min: i32::from((ms_time >> 5) & 0x3f),
        tm_sec: (i32::from(ms_time) << 1) & 0x3e,
        tm_isdst: -1,
        ..Tm::default()
    };
    match tz.mktime(&mut ts) {
        Some(-1) | None => i64::from(i32::MAX),
        Some(t) => t,
    }
}

/// [`dos_to_unix_tz`] in the process's local zone.
pub fn dos_to_unix(dos_time: u32) -> i64 {
    dos_to_unix_tz(&TimeZone::local(), dos_time)
}

/// Convert into MSDOS-style date/time (local zone `tz`).
// C: libarchive/archive_time.c:79 (unix_to_dos)
pub fn unix_to_dos_tz(tz: &TimeZone, unix_time: i64) -> u32 {
    let mut dt: u32 = 0;
    if let Some(t) = tz.localtime(unix_time) {
        let year = t.tm_year - 80;
        if year & !0x7f != 0 {
            dt = if year > 0 { DOS_MAX_TIME } else { DOS_MIN_TIME };
        } else {
            dt = dt.wrapping_add(((year & 0x7f) as u32) << 9);
            dt = dt.wrapping_add((((t.tm_mon + 1) & 0x0f) as u32) << 5);
            dt = dt.wrapping_add((t.tm_mday & 0x1f) as u32);
            dt <<= 16;
            dt = dt.wrapping_add(((t.tm_hour & 0x1f) as u32) << 11);
            dt = dt.wrapping_add(((t.tm_min & 0x3f) as u32) << 5);
            // Only counting every 2 seconds.
            dt = dt.wrapping_add(((t.tm_sec & 0x3e) >> 1) as u32);
        }
    }
    dt = dt.clamp(DOS_MIN_TIME, DOS_MAX_TIME);
    dt
}

/// [`unix_to_dos_tz`] in the process's local zone.
pub fn unix_to_dos(unix_time: i64) -> u32 {
    unix_to_dos_tz(&TimeZone::local(), unix_time)
}

/// Convert NTFS time to Unix sec/nsec.
// C: libarchive/archive_time.c:124 (ntfs_to_unix)
pub fn ntfs_to_unix(ntfs: u64) -> (i64, u32) {
    if ntfs > i64::MAX as u64 {
        let ntfs = ntfs - NTFS_EPOC_TICKS;
        (
            (ntfs / NTFS_TICKS) as i64,
            (100 * (ntfs % NTFS_TICKS)) as u32,
        )
    } else {
        let value = (ntfs as i64).wrapping_sub(NTFS_EPOC_TICKS as i64);
        let ticks = NTFS_TICKS as i64;
        // lldiv: quotient truncated toward zero, remainder has the dividend's sign.
        let (quot, rem) = (value / ticks, value % ticks);
        (quot, rem.wrapping_mul(100) as u32)
    }
}

/// Convert Unix sec/nsec to NTFS time.
// C: libarchive/archive_time.c:145 (unix_to_ntfs)
pub fn unix_to_ntfs(secs: i64, nsecs: u32) -> u64 {
    if secs < -(NTFS_EPOC_TIME as i64) {
        return 0;
    }
    let mut ntfs = (secs as u64).wrapping_add(NTFS_EPOC_TIME);
    if ntfs > u64::MAX / NTFS_TICKS {
        return u64::MAX;
    }
    ntfs *= NTFS_TICKS;
    if ntfs > u64::MAX - u64::from(nsecs / 100) {
        return u64::MAX;
    }
    ntfs + u64::from(nsecs / 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip() {
        for d in [-800_000i64, -1, 0, 1, 59, 60, 11_016, 2_932_896] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        let tm = gmtime(1_235_353_106).unwrap();
        assert_eq!((tm.tm_year, tm.tm_mon, tm.tm_mday), (109, 1, 23));
        assert_eq!(timegm(&tm), Some(1_235_353_106));
    }

    #[test]
    fn posix_zone() {
        let z = TimeZone::from_tz(Some("EST5EDT,M3.2.0,M11.1.0"));
        // 2009-07-01 12:00 UTC is EDT (UTC-4).
        assert_eq!(z.offset_at(1_246_449_600), Some((-4 * 3600, true)));
        assert_eq!(z.offset_at(1_231_113_600), Some((-5 * 3600, false)));
        let z = TimeZone::from_tz(Some("<+0530>-5:30"));
        assert_eq!(z.offset_at(0), Some((5 * 3600 + 1800, false)));
    }

    #[test]
    fn dos_and_ntfs() {
        let utc = TimeZone::utc();
        let d = unix_to_dos_tz(&utc, 1_235_353_106);
        assert_eq!(dos_to_unix_tz(&utc, d), 1_235_353_106 & !1);
        assert_eq!(unix_to_dos_tz(&utc, 0), DOS_MIN_TIME);
        let n = unix_to_ntfs(1_235_353_106, 500_000_000);
        assert_eq!(ntfs_to_unix(n), (1_235_353_106, 500_000_000));
    }
}
