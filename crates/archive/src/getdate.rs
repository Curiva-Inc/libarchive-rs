//! Date parser behind `archive_match_include_date` and tar's `--newer-*`.
//!
//! C: libarchive/archive_parse_date.c (`archive_parse_date`; in 3.8.4 the
//! old yacc `getdate.y` is a hand-written recursive-descent parser, which is
//! ported here statement by statement).
//!
//! Local-time lookups (`localtime_r`, `gmtime_r`) go through
//! [`crate::time`]; the `_tz` entry point takes the zone explicitly so tests
//! can pin it, [`archive_parse_date`] uses the process's `TZ`.
//!
//! DEVIATIONS (all in cases where the C dereferences a NULL `struct tm *`
//! or loops for billions of iterations):
//! * a failing `localtime`/`gmtime` (year outside `int`) makes the parse
//!   return -1 instead of crashing;
//! * `Convert`'s "add 365/366 days per year since 1970" loop is evaluated in
//!   closed form (same value, including the wrap-around of huge years).

use crate::time::{gmtime, TimeZone, Tm};

const EPOCH: i64 = 1970;
const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DstMode {
    On,
    Off,
    Maybe,
}

const T_AM: i64 = 0;
const T_PM: i64 = 1;

// Token types returned by nexttoken(); single characters are returned as
// themselves.
const T_AGO: i32 = 260;
const T_DAY: i32 = 261;
const T_DAYZONE: i32 = 262;
const T_AMPM: i32 = 263;
const T_MONTH: i32 = 264;
const T_MONTH_UNIT: i32 = 265;
const T_SEC_UNIT: i32 = 266;
const T_UNUMBER: i32 = 267;
const T_ZONE: i32 = 268;
const T_DST: i32 = 269;

#[derive(Clone, Copy, Default)]
struct Token {
    token: i32,
    value: i64,
}

/// Parser state.
struct GdState {
    /// Index of the next token.
    tokenp: usize,
    have_year: i32,
    have_month: i32,
    have_day: i32,
    have_week_day: i32,
    have_time: i32,
    have_zone: i32,
    have_rel: i32,
    timezone: i64,
    day: i64,
    hour: i64,
    minutes: i64,
    month: i64,
    seconds: i64,
    year: i64,
    dst_mode: DstMode,
    day_ordinal: i64,
    day_number: i64,
    rel_month: i64,
    rel_seconds: i64,
}

const TOKEN_SLOTS: usize = 256 + 8;

impl GdState {
    fn t(&self, tokens: &[Token; TOKEN_SLOTS], k: usize) -> Token {
        tokens[self.tokenp + k]
    }
}

/// `hour:minute` or `hour:minute:second` with optional AM, PM, or numeric
/// timezone offset.
// C: libarchive/archive_parse_date.c:92 (timephrase)
fn timephrase(g: &mut GdState, tk: &[Token; TOKEN_SLOTS]) -> bool {
    let colon = i32::from(b':');
    if g.t(tk, 0).token == T_UNUMBER
        && g.t(tk, 1).token == colon
        && g.t(tk, 2).token == T_UNUMBER
        && g.t(tk, 3).token == colon
        && g.t(tk, 4).token == T_UNUMBER
    {
        // "12:14:18" or "22:08:07"
        g.have_time += 1;
        g.hour = g.t(tk, 0).value;
        g.minutes = g.t(tk, 2).value;
        g.seconds = g.t(tk, 4).value;
        g.tokenp += 5;
    } else if g.t(tk, 0).token == T_UNUMBER
        && g.t(tk, 1).token == colon
        && g.t(tk, 2).token == T_UNUMBER
    {
        // "12:14" or "22:08"
        g.have_time += 1;
        g.hour = g.t(tk, 0).value;
        g.minutes = g.t(tk, 2).value;
        g.seconds = 0;
        g.tokenp += 3;
    } else if g.t(tk, 0).token == T_UNUMBER && g.t(tk, 1).token == T_AMPM {
        // "7" is a time if it's followed by "am" or "pm"
        g.have_time += 1;
        g.hour = g.t(tk, 0).value;
        g.minutes = 0;
        g.seconds = 0;
        // We'll handle the AM/PM below.
        g.tokenp += 1;
    } else {
        // We can't handle this.
        return false;
    }

    if g.t(tk, 0).token == T_AMPM {
        // "7:12pm", "12:20:13am"
        if g.hour == 12 {
            g.hour = 0;
        }
        if g.t(tk, 0).value == T_PM {
            g.hour = g.hour.wrapping_add(12);
        }
        g.tokenp += 1;
    }
    if g.t(tk, 0).token == i32::from(b'+') && g.t(tk, 1).token == T_UNUMBER {
        // "7:14+0700"
        g.have_zone += 1;
        g.dst_mode = DstMode::Off;
        let v = g.t(tk, 1).value;
        g.timezone = -((v / 100)
            .wrapping_mul(HOUR)
            .wrapping_add((v % 100).wrapping_mul(MINUTE)));
        g.tokenp += 2;
    }
    if g.t(tk, 0).token == i32::from(b'-') && g.t(tk, 1).token == T_UNUMBER {
        // "19:14:12-0530"
        g.have_zone += 1;
        g.dst_mode = DstMode::Off;
        let v = g.t(tk, 1).value;
        g.timezone = (v / 100)
            .wrapping_mul(HOUR)
            .wrapping_add((v % 100).wrapping_mul(MINUTE));
        g.tokenp += 2;
    }
    true
}

/// Timezone name, possibly including DST.
// C: libarchive/archive_parse_date.c:164 (zonephrase)
fn zonephrase(g: &mut GdState, tk: &[Token; TOKEN_SLOTS]) -> bool {
    if g.t(tk, 0).token == T_ZONE && g.t(tk, 1).token == T_DST {
        g.have_zone += 1;
        g.timezone = g.t(tk, 0).value;
        g.dst_mode = DstMode::On;
        g.tokenp += 1;
        return true;
    }
    if g.t(tk, 0).token == T_ZONE {
        g.have_zone += 1;
        g.timezone = g.t(tk, 0).value;
        g.dst_mode = DstMode::Off;
        g.tokenp += 1;
        return true;
    }
    if g.t(tk, 0).token == T_DAYZONE {
        g.have_zone += 1;
        g.timezone = g.t(tk, 0).value;
        g.dst_mode = DstMode::On;
        g.tokenp += 1;
        return true;
    }
    false
}

/// Year/month/day in various combinations.
// C: libarchive/archive_parse_date.c:197 (datephrase)
fn datephrase(g: &mut GdState, tk: &[Token; TOKEN_SLOTS]) -> bool {
    let slash = i32::from(b'/');
    let dash = i32::from(b'-');
    if g.t(tk, 0).token == T_UNUMBER
        && g.t(tk, 1).token == slash
        && g.t(tk, 2).token == T_UNUMBER
        && g.t(tk, 3).token == slash
        && g.t(tk, 4).token == T_UNUMBER
    {
        g.have_year += 1;
        g.have_month += 1;
        g.have_day += 1;
        if g.t(tk, 0).value >= 13 {
            // First number is big:  2004/01/29, 99/02/17
            g.year = g.t(tk, 0).value;
            g.month = g.t(tk, 2).value;
            g.day = g.t(tk, 4).value;
        } else if g.t(tk, 4).value >= 13 || g.t(tk, 2).value >= 13 {
            // Last number is big:  01/07/98
            // Middle number is big:  01/29/04
            g.month = g.t(tk, 0).value;
            g.day = g.t(tk, 2).value;
            g.year = g.t(tk, 4).value;
        } else {
            // No significant clues: 02/03/04
            g.month = g.t(tk, 0).value;
            g.day = g.t(tk, 2).value;
            g.year = g.t(tk, 4).value;
        }
        g.tokenp += 5;
        return true;
    }

    if g.t(tk, 0).token == T_UNUMBER && g.t(tk, 1).token == slash && g.t(tk, 2).token == T_UNUMBER {
        // "1/15"
        g.have_month += 1;
        g.have_day += 1;
        g.month = g.t(tk, 0).value;
        g.day = g.t(tk, 2).value;
        g.tokenp += 3;
        return true;
    }

    if g.t(tk, 0).token == T_UNUMBER
        && g.t(tk, 1).token == dash
        && g.t(tk, 2).token == T_UNUMBER
        && g.t(tk, 3).token == dash
        && g.t(tk, 4).token == T_UNUMBER
    {
        // ISO 8601 format.  yyyy-mm-dd.
        g.have_year += 1;
        g.have_month += 1;
        g.have_day += 1;
        g.year = g.t(tk, 0).value;
        g.month = g.t(tk, 2).value;
        g.day = g.t(tk, 4).value;
        g.tokenp += 5;
        return true;
    }

    if g.t(tk, 0).token == T_UNUMBER
        && g.t(tk, 1).token == dash
        && g.t(tk, 2).token == T_MONTH
        && g.t(tk, 3).token == dash
        && g.t(tk, 4).token == T_UNUMBER
    {
        g.have_year += 1;
        g.have_month += 1;
        g.have_day += 1;
        if g.t(tk, 0).value > 31 {
            // e.g. 1992-Jun-17
            g.year = g.t(tk, 0).value;
            g.month = g.t(tk, 2).value;
            g.day = g.t(tk, 4).value;
        } else {
            // e.g. 17-JUN-1992.
            g.day = g.t(tk, 0).value;
            g.month = g.t(tk, 2).value;
            g.year = g.t(tk, 4).value;
        }
        g.tokenp += 5;
        return true;
    }

    if g.t(tk, 0).token == T_MONTH
        && g.t(tk, 1).token == T_UNUMBER
        && g.t(tk, 2).token == i32::from(b',')
        && g.t(tk, 3).token == T_UNUMBER
    {
        // "June 17, 2001"
        g.have_year += 1;
        g.have_month += 1;
        g.have_day += 1;
        g.month = g.t(tk, 0).value;
        g.day = g.t(tk, 1).value;
        g.year = g.t(tk, 3).value;
        g.tokenp += 4;
        return true;
    }

    if g.t(tk, 0).token == T_MONTH && g.t(tk, 1).token == T_UNUMBER {
        // "May 3"
        g.have_month += 1;
        g.have_day += 1;
        g.month = g.t(tk, 0).value;
        g.day = g.t(tk, 1).value;
        g.tokenp += 2;
        return true;
    }

    if g.t(tk, 0).token == T_UNUMBER && g.t(tk, 1).token == T_MONTH && g.t(tk, 2).token == T_UNUMBER
    {
        // "12 Sept 1997"
        g.have_year += 1;
        g.have_month += 1;
        g.have_day += 1;
        g.day = g.t(tk, 0).value;
        g.month = g.t(tk, 1).value;
        g.year = g.t(tk, 2).value;
        g.tokenp += 3;
        return true;
    }

    if g.t(tk, 0).token == T_UNUMBER && g.t(tk, 1).token == T_MONTH {
        // "12 Sept"
        g.have_month += 1;
        g.have_day += 1;
        g.day = g.t(tk, 0).value;
        g.month = g.t(tk, 1).value;
        g.tokenp += 2;
        return true;
    }

    false
}

/// Relative time phrase: "tomorrow", "yesterday", "+1 hour", etc.
// C: libarchive/archive_parse_date.c:325 (relunitphrase)
fn relunitphrase(g: &mut GdState, tk: &[Token; TOKEN_SLOTS]) -> bool {
    let minus = i32::from(b'-');
    let plus = i32::from(b'+');
    if g.t(tk, 0).token == minus && g.t(tk, 1).token == T_UNUMBER && g.t(tk, 2).token == T_SEC_UNIT
    {
        // "-3 hours"
        g.have_rel += 1;
        g.rel_seconds = g
            .rel_seconds
            .wrapping_sub(g.t(tk, 1).value.wrapping_mul(g.t(tk, 2).value));
        g.tokenp += 3;
        return true;
    }
    if g.t(tk, 0).token == plus && g.t(tk, 1).token == T_UNUMBER && g.t(tk, 2).token == T_SEC_UNIT {
        // "+1 minute"
        g.have_rel += 1;
        g.rel_seconds = g
            .rel_seconds
            .wrapping_add(g.t(tk, 1).value.wrapping_mul(g.t(tk, 2).value));
        g.tokenp += 3;
        return true;
    }
    if g.t(tk, 0).token == T_UNUMBER && g.t(tk, 1).token == T_SEC_UNIT {
        // "1 day"
        g.have_rel += 1;
        g.rel_seconds = g
            .rel_seconds
            .wrapping_add(g.t(tk, 0).value.wrapping_mul(g.t(tk, 1).value));
        g.tokenp += 2;
        return true;
    }
    if g.t(tk, 0).token == minus
        && g.t(tk, 1).token == T_UNUMBER
        && g.t(tk, 2).token == T_MONTH_UNIT
    {
        // "-3 months"
        g.have_rel += 1;
        g.rel_month = g
            .rel_month
            .wrapping_sub(g.t(tk, 1).value.wrapping_mul(g.t(tk, 2).value));
        g.tokenp += 3;
        return true;
    }
    if g.t(tk, 0).token == plus && g.t(tk, 1).token == T_UNUMBER && g.t(tk, 2).token == T_MONTH_UNIT
    {
        // "+5 years"
        g.have_rel += 1;
        g.rel_month = g
            .rel_month
            .wrapping_add(g.t(tk, 1).value.wrapping_mul(g.t(tk, 2).value));
        g.tokenp += 3;
        return true;
    }
    if g.t(tk, 0).token == T_UNUMBER && g.t(tk, 1).token == T_MONTH_UNIT {
        // "2 years"
        g.have_rel += 1;
        g.rel_month = g
            .rel_month
            .wrapping_add(g.t(tk, 0).value.wrapping_mul(g.t(tk, 1).value));
        g.tokenp += 2;
        return true;
    }
    if g.t(tk, 0).token == T_SEC_UNIT {
        // "now", "tomorrow"
        g.have_rel += 1;
        g.rel_seconds = g.rel_seconds.wrapping_add(g.t(tk, 0).value);
        g.tokenp += 1;
        return true;
    }
    if g.t(tk, 0).token == T_MONTH_UNIT {
        // "month"
        g.have_rel += 1;
        g.rel_month = g.rel_month.wrapping_add(g.t(tk, 0).value);
        g.tokenp += 1;
        return true;
    }
    false
}

/// Day of the week specification.
// C: libarchive/archive_parse_date.c:415 (dayphrase)
fn dayphrase(g: &mut GdState, tk: &[Token; TOKEN_SLOTS]) -> bool {
    if g.t(tk, 0).token == T_DAY {
        // "tues", "wednesday,"
        g.have_week_day += 1;
        g.day_ordinal = 1;
        g.day_number = g.t(tk, 0).value;
        g.tokenp += 1;
        if g.t(tk, 0).token == i32::from(b',') {
            g.tokenp += 1;
        }
        return true;
    }
    if g.t(tk, 0).token == T_UNUMBER && g.t(tk, 1).token == T_DAY {
        // "second tues" "3 wed"
        g.have_week_day += 1;
        g.day_ordinal = g.t(tk, 0).value;
        g.day_number = g.t(tk, 1).value;
        g.tokenp += 2;
        return true;
    }
    false
}

/// Try to match a phrase using one of the above functions.  This layer also
/// deals with a couple of generic issues.
// C: libarchive/archive_parse_date.c:442 (phrase)
fn phrase(g: &mut GdState, tk: &[Token; TOKEN_SLOTS]) -> bool {
    if timephrase(g, tk) {
        return true;
    }
    if zonephrase(g, tk) {
        return true;
    }
    if datephrase(g, tk) {
        return true;
    }
    if dayphrase(g, tk) {
        return true;
    }
    if relunitphrase(g, tk) {
        if g.t(tk, 0).token == T_AGO {
            g.rel_seconds = g.rel_seconds.wrapping_neg();
            g.rel_month = g.rel_month.wrapping_neg();
            g.tokenp += 1;
        }
        return true;
    }

    // Bare numbers sometimes have meaning.
    if g.t(tk, 0).token == T_UNUMBER {
        let v = g.t(tk, 0).value;
        if g.have_time != 0 && g.have_year == 0 && g.have_rel == 0 {
            g.have_year += 1;
            g.year = v;
            g.tokenp += 1;
            return true;
        }

        if v > 10000 {
            // "20040301"
            g.have_year += 1;
            g.have_month += 1;
            g.have_day += 1;
            g.day = v % 100;
            g.month = (v / 100) % 100;
            g.year = v / 10000;
            g.tokenp += 1;
            return true;
        }

        if v < 24 {
            g.have_time += 1;
            g.hour = v;
            g.minutes = 0;
            g.seconds = 0;
            g.tokenp += 1;
            return true;
        }

        if v / 100 < 24 && v % 100 < 60 {
            // "513" is same as "5:13"
            g.hour = v / 100;
            g.minutes = v % 100;
            g.seconds = 0;
            g.tokenp += 1;
            return true;
        }
    }

    false
}

/// An entry of the dictionary of time words.
struct Lexicon {
    abbrev: usize,
    name: &'static str,
    typ: i32,
    value: i64,
}

macro_rules! lx {
    ($a:expr, $n:expr, $t:expr, $v:expr) => {
        Lexicon {
            abbrev: $a,
            name: $n,
            typ: $t,
            value: $v,
        }
    };
}

// C: libarchive/archive_parse_date.c:520 (TimeWords)
static TIME_WORDS: &[Lexicon] = &[
    // am/pm
    lx!(0, "am", T_AMPM, T_AM),
    lx!(0, "pm", T_AMPM, T_PM),
    // Month names.
    lx!(3, "january", T_MONTH, 1),
    lx!(3, "february", T_MONTH, 2),
    lx!(3, "march", T_MONTH, 3),
    lx!(3, "april", T_MONTH, 4),
    lx!(3, "may", T_MONTH, 5),
    lx!(3, "june", T_MONTH, 6),
    lx!(3, "july", T_MONTH, 7),
    lx!(3, "august", T_MONTH, 8),
    lx!(3, "september", T_MONTH, 9),
    lx!(3, "october", T_MONTH, 10),
    lx!(3, "november", T_MONTH, 11),
    lx!(3, "december", T_MONTH, 12),
    // Days of the week.
    lx!(2, "sunday", T_DAY, 0),
    lx!(3, "monday", T_DAY, 1),
    lx!(2, "tuesday", T_DAY, 2),
    lx!(3, "wednesday", T_DAY, 3),
    lx!(2, "thursday", T_DAY, 4),
    lx!(2, "friday", T_DAY, 5),
    lx!(2, "saturday", T_DAY, 6),
    // Timezones: Offsets are in seconds.
    lx!(0, "gmt", T_ZONE, 0),
    lx!(0, "ut", T_ZONE, 0),
    lx!(0, "utc", T_ZONE, 0),
    lx!(0, "wet", T_ZONE, 0),
    lx!(0, "bst", T_DAYZONE, 0),
    lx!(0, "wat", T_ZONE, HOUR),
    lx!(0, "at", T_ZONE, 2 * HOUR),
    lx!(0, "nft", T_ZONE, 3 * HOUR + 30 * MINUTE),
    lx!(0, "nst", T_ZONE, 3 * HOUR + 30 * MINUTE),
    lx!(0, "ndt", T_DAYZONE, 3 * HOUR + 30 * MINUTE),
    lx!(0, "ast", T_ZONE, 4 * HOUR),
    lx!(0, "adt", T_DAYZONE, 4 * HOUR),
    lx!(0, "est", T_ZONE, 5 * HOUR),
    lx!(0, "edt", T_DAYZONE, 5 * HOUR),
    lx!(0, "cst", T_ZONE, 6 * HOUR),
    lx!(0, "cdt", T_DAYZONE, 6 * HOUR),
    lx!(0, "mst", T_ZONE, 7 * HOUR),
    lx!(0, "mdt", T_DAYZONE, 7 * HOUR),
    lx!(0, "pst", T_ZONE, 8 * HOUR),
    lx!(0, "pdt", T_DAYZONE, 8 * HOUR),
    lx!(0, "yst", T_ZONE, 9 * HOUR),
    lx!(0, "ydt", T_DAYZONE, 9 * HOUR),
    lx!(0, "hst", T_ZONE, 10 * HOUR),
    lx!(0, "hdt", T_DAYZONE, 10 * HOUR),
    lx!(0, "cat", T_ZONE, 10 * HOUR),
    lx!(0, "ahst", T_ZONE, 10 * HOUR),
    lx!(0, "nt", T_ZONE, 11 * HOUR),
    lx!(0, "idlw", T_ZONE, 12 * HOUR),
    lx!(0, "cet", T_ZONE, -HOUR),
    lx!(0, "met", T_ZONE, -HOUR),
    lx!(0, "mewt", T_ZONE, -HOUR),
    lx!(0, "mest", T_DAYZONE, -HOUR),
    lx!(0, "swt", T_ZONE, -HOUR),
    lx!(0, "sst", T_DAYZONE, -HOUR),
    lx!(0, "fwt", T_ZONE, -HOUR),
    lx!(0, "fst", T_DAYZONE, -HOUR),
    lx!(0, "eet", T_ZONE, -2 * HOUR),
    lx!(0, "bt", T_ZONE, -3 * HOUR),
    lx!(0, "it", T_ZONE, -3 * HOUR - 30 * MINUTE),
    lx!(0, "zp4", T_ZONE, -4 * HOUR),
    lx!(0, "zp5", T_ZONE, -5 * HOUR),
    lx!(0, "ist", T_ZONE, -5 * HOUR - 30 * MINUTE),
    lx!(0, "zp6", T_ZONE, -6 * HOUR),
    lx!(0, "wast", T_ZONE, -7 * HOUR),
    lx!(0, "wadt", T_DAYZONE, -7 * HOUR),
    lx!(0, "jt", T_ZONE, -7 * HOUR - 30 * MINUTE),
    lx!(0, "cct", T_ZONE, -8 * HOUR),
    lx!(0, "jst", T_ZONE, -9 * HOUR),
    lx!(0, "cast", T_ZONE, -9 * HOUR - 30 * MINUTE),
    lx!(0, "cadt", T_DAYZONE, -9 * HOUR - 30 * MINUTE),
    lx!(0, "east", T_ZONE, -10 * HOUR),
    lx!(0, "eadt", T_DAYZONE, -10 * HOUR),
    lx!(0, "gst", T_ZONE, -10 * HOUR),
    lx!(0, "nzt", T_ZONE, -12 * HOUR),
    lx!(0, "nzst", T_ZONE, -12 * HOUR),
    lx!(0, "nzdt", T_DAYZONE, -12 * HOUR),
    lx!(0, "idle", T_ZONE, -12 * HOUR),
    lx!(0, "dst", T_DST, 0),
    // Time units.
    lx!(4, "years", T_MONTH_UNIT, 12),
    lx!(5, "months", T_MONTH_UNIT, 1),
    lx!(9, "fortnights", T_SEC_UNIT, 14 * DAY),
    lx!(4, "weeks", T_SEC_UNIT, 7 * DAY),
    lx!(3, "days", T_SEC_UNIT, DAY),
    lx!(4, "hours", T_SEC_UNIT, HOUR),
    lx!(3, "minutes", T_SEC_UNIT, MINUTE),
    lx!(3, "seconds", T_SEC_UNIT, 1),
    // Relative-time words.
    lx!(0, "tomorrow", T_SEC_UNIT, DAY),
    lx!(0, "yesterday", T_SEC_UNIT, -DAY),
    lx!(0, "today", T_SEC_UNIT, 0),
    lx!(0, "now", T_SEC_UNIT, 0),
    lx!(0, "last", T_UNUMBER, -1),
    lx!(0, "this", T_SEC_UNIT, 0),
    lx!(0, "next", T_UNUMBER, 2),
    lx!(0, "first", T_UNUMBER, 1),
    lx!(0, "1st", T_UNUMBER, 1),
    lx!(0, "2nd", T_UNUMBER, 2),
    lx!(0, "third", T_UNUMBER, 3),
    lx!(0, "3rd", T_UNUMBER, 3),
    lx!(0, "fourth", T_UNUMBER, 4),
    lx!(0, "4th", T_UNUMBER, 4),
    lx!(0, "fifth", T_UNUMBER, 5),
    lx!(0, "5th", T_UNUMBER, 5),
    lx!(0, "sixth", T_UNUMBER, 6),
    lx!(0, "seventh", T_UNUMBER, 7),
    lx!(0, "eighth", T_UNUMBER, 8),
    lx!(0, "ninth", T_UNUMBER, 9),
    lx!(0, "tenth", T_UNUMBER, 10),
    lx!(0, "eleventh", T_UNUMBER, 11),
    lx!(0, "twelfth", T_UNUMBER, 12),
    lx!(0, "ago", T_AGO, 1),
    // Military timezones.
    lx!(0, "a", T_ZONE, HOUR),
    lx!(0, "b", T_ZONE, 2 * HOUR),
    lx!(0, "c", T_ZONE, 3 * HOUR),
    lx!(0, "d", T_ZONE, 4 * HOUR),
    lx!(0, "e", T_ZONE, 5 * HOUR),
    lx!(0, "f", T_ZONE, 6 * HOUR),
    lx!(0, "g", T_ZONE, 7 * HOUR),
    lx!(0, "h", T_ZONE, 8 * HOUR),
    lx!(0, "i", T_ZONE, 9 * HOUR),
    lx!(0, "k", T_ZONE, 10 * HOUR),
    lx!(0, "l", T_ZONE, 11 * HOUR),
    lx!(0, "m", T_ZONE, 12 * HOUR),
    lx!(0, "n", T_ZONE, -HOUR),
    lx!(0, "o", T_ZONE, -2 * HOUR),
    lx!(0, "p", T_ZONE, -3 * HOUR),
    lx!(0, "q", T_ZONE, -4 * HOUR),
    lx!(0, "r", T_ZONE, -5 * HOUR),
    lx!(0, "s", T_ZONE, -6 * HOUR),
    lx!(0, "t", T_ZONE, -7 * HOUR),
    lx!(0, "u", T_ZONE, -8 * HOUR),
    lx!(0, "v", T_ZONE, -9 * HOUR),
    lx!(0, "w", T_ZONE, -10 * HOUR),
    lx!(0, "x", T_ZONE, -11 * HOUR),
    lx!(0, "y", T_ZONE, -12 * HOUR),
    lx!(0, "z", T_ZONE, 0),
];

/// Year is either a number from 0 to 99 (1970 to 2069) or the actual year.
/// `None` stands for the C's NULL `localtime` result in the DST test.
// C: libarchive/archive_parse_date.c:690 (Convert)
#[allow(clippy::too_many_arguments)]
fn convert(
    tz: &TimeZone,
    month: i64,
    day: i64,
    mut year: i64,
    hours: i64,
    minutes: i64,
    seconds: i64,
    timezone: i64,
    dst_mode: DstMode,
) -> Option<i64> {
    let mut days_in_month: [i64; 12] = [31, 0, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

    if year < 69 {
        year = year.wrapping_add(2000);
    } else if year < 100 {
        year = year.wrapping_add(1900);
    }
    days_in_month[1] = if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
        29
    } else {
        28
    };
    if year < EPOCH
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month[(month - 1) as usize]
        || !(0..=23).contains(&hours)
        || !(0..=59).contains(&minutes)
        || !(0..=59).contains(&seconds)
    {
        return Some(-1);
    }
    let month = month - 1;

    let mut julian = day - 1;
    for dim in days_in_month.iter().take(month as usize) {
        julian += dim;
    }
    // for (i = EPOCH; i < Year; i++) Julian += 365 + (i % 4 == 0);
    let nyears = year - EPOCH;
    let leaps = (year - 1).div_euclid(4) - (EPOCH - 1).div_euclid(4);
    julian = julian
        .wrapping_add(nyears.wrapping_mul(365))
        .wrapping_add(leaps);
    julian = julian.wrapping_mul(DAY);
    julian = julian.wrapping_add(timezone);
    julian = julian.wrapping_add(hours * HOUR + minutes * MINUTE + seconds);
    if dst_mode == DstMode::On
        || (dst_mode == DstMode::Maybe && tz.localtime(julian)?.tm_isdst != 0)
    {
        julian = julian.wrapping_sub(HOUR);
    }
    Some(julian)
}

// C: libarchive/archive_parse_date.c:742 (DSTcorrect)
fn dst_correct(tz: &TimeZone, start: i64, future: i64) -> Option<i64> {
    let start_day = (i64::from(tz.localtime(start)?.tm_hour) + 1) % 24;
    let future_day = (i64::from(tz.localtime(future)?.tm_hour) + 1) % 24;
    Some(
        future
            .wrapping_sub(start)
            .wrapping_add((start_day - future_day).wrapping_mul(HOUR)),
    )
}

// C: libarchive/archive_parse_date.c:774 (RelativeDate)
fn relative_date(
    tz: &TimeZone,
    start: i64,
    zone: i64,
    dst_mode: DstMode,
    day_ordinal: i64,
    day_number: i64,
) -> Option<i64> {
    let t = start.wrapping_sub(zone);
    let tm = gmtime(t)?;
    let mut now = start;
    now = now.wrapping_add(DAY.wrapping_mul((day_number - i64::from(tm.tm_wday) + 7) % 7));
    now = now.wrapping_add((7 * DAY).wrapping_mul(if day_ordinal <= 0 {
        day_ordinal
    } else {
        day_ordinal - 1
    }));
    if dst_mode == DstMode::Maybe {
        return dst_correct(tz, start, now);
    }
    Some(now.wrapping_sub(start))
}

// C: libarchive/archive_parse_date.c:800 (RelativeMonth)
fn relative_month(tz: &TimeZone, start: i64, timezone: i64, rel_month: i64) -> Option<i64> {
    if rel_month == 0 {
        return Some(0);
    }
    let tm = tz.localtime(start)?;
    let month = 12i64
        .wrapping_mul(i64::from(tm.tm_year) + 1900)
        .wrapping_add(i64::from(tm.tm_mon))
        .wrapping_add(rel_month);
    let year = month / 12;
    let month = month % 12 + 1;
    let conv = convert(
        tz,
        month,
        i64::from(tm.tm_mday),
        year,
        i64::from(tm.tm_hour),
        i64::from(tm.tm_min),
        i64::from(tm.tm_sec),
        timezone,
        DstMode::Maybe,
    )?;
    dst_correct(tz, start, conv)
}

#[inline]
fn c_isspace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Parses and consumes an unsigned number.  Returns `Some(value)` if any
/// number is parsed (advancing `*pos`), otherwise `None`.
// C: libarchive/archive_parse_date.c:826 (consume_unsigned_number)
fn consume_unsigned_number(s: &[u8], pos: &mut usize) -> Option<i64> {
    if s.get(*pos).is_some_and(u8::is_ascii_digit) {
        let mut v = 0i64;
        while let Some(&c) = s.get(*pos) {
            if !c.is_ascii_digit() {
                break;
            }
            v = v.wrapping_mul(10).wrapping_add(i64::from(c - b'0'));
            *pos += 1;
        }
        Some(v)
    } else {
        None
    }
}

#[inline]
fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

/// Tokenizer.  Returns the token type (0 at the end of input).
// C: libarchive/archive_parse_date.c:843 (nexttoken)
fn nexttoken(s: &[u8], pos: &mut usize, value: &mut i64) -> i32 {
    loop {
        while c_isspace(at(s, *pos)) {
            *pos += 1;
        }

        // Skip parenthesized comments.
        if at(s, *pos) == b'(' {
            let mut count = 0i32;
            loop {
                let c = at(s, *pos);
                *pos += 1;
                if c == 0 {
                    return 0;
                }
                if c == b'(' {
                    count += 1;
                } else if c == b')' {
                    count -= 1;
                }
                if count <= 0 {
                    break;
                }
            }
            continue;
        }

        // Try the next token in the word table first.  This allows us to
        // match "2nd", for example.
        {
            let mut src = *pos;
            let mut buff = [0u8; 64];
            let mut i = 0usize;

            // Force to lowercase and strip '.' characters.
            while at(s, src) != 0
                && (at(s, src).is_ascii_alphanumeric() || at(s, src) == b'.')
                && i < buff.len() - 1
            {
                if at(s, src) != b'.' {
                    buff[i] = at(s, src).to_ascii_lowercase();
                    i += 1;
                }
                src += 1;
            }
            let word = &buff[..i];

            // Find the first match.  If the word can be abbreviated, make
            // sure we match at least the minimum abbreviation.
            for tp in TIME_WORDS {
                let abbrev = if tp.abbrev == 0 {
                    tp.name.len()
                } else {
                    tp.abbrev
                };
                if word.len() >= abbrev && tp.name.as_bytes().starts_with(word) {
                    // Skip over token.
                    *pos = src;
                    *value = tp.value;
                    return tp.typ;
                }
            }
        }

        // Not in the word table, maybe it's a number.  Note: Because '-' and
        // '+' have other special meanings, I don't deal with signed numbers
        // here.
        if let Some(v) = consume_unsigned_number(s, pos) {
            *value = v;
            return T_UNUMBER;
        }

        let c = at(s, *pos);
        *pos += 1;
        // C: `return *(*in)++;` on a plain `char`.
        return i32::from(c as CChar);
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
type CChar = i8;
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
type CChar = u8;

const TM_YEAR_ORIGIN: i64 = 1900;

/// Yield A - B, measured in seconds.
// C: libarchive/archive_parse_date.c:931 (difftm)
fn difftm(a: &Tm, b: &Tm) -> i64 {
    let ay = i64::from(a.tm_year) + (TM_YEAR_ORIGIN - 1);
    let by = i64::from(b.tm_year) + (TM_YEAR_ORIGIN - 1);
    let days = i64::from(a.tm_yday) - i64::from(b.tm_yday) + ((ay >> 2) - (by >> 2))
        - (ay / 100 - by / 100)
        + (((ay / 100) >> 2) - ((by / 100) >> 2))
        + (ay - by) * 365;
    days * DAY
        + i64::from(a.tm_hour - b.tm_hour) * HOUR
        + i64::from(a.tm_min - b.tm_min) * MINUTE
        + i64::from(a.tm_sec - b.tm_sec)
}

/// Parses a Unix epoch timestamp (seconds).  This supports a subset of what
/// GNU tar accepts from black box testing, but covers common use cases.
// C: libarchive/archive_parse_date.c:956 (parse_unix_epoch)
fn parse_unix_epoch(s: &[u8]) -> i64 {
    let mut p = 0usize;
    // may begin with +
    if at(s, p) == b'+' {
        p += 1;
    }
    // followed by some number
    let Some(epoch) = consume_unsigned_number(s, &mut p) else {
        return -1;
    };
    // ...and nothing else
    if at(s, p) != 0 {
        return -1;
    }
    epoch
}

/// Parse a date/time string relative to `now` in the process's local time
/// zone (`TZ`).  Returns -1 if the string cannot be parsed.
// C: libarchive/archive_parse_date.c:983 (archive_parse_date)
pub fn archive_parse_date(now: i64, p: &[u8]) -> i64 {
    archive_parse_date_tz(&TimeZone::local(), now, p)
}

/// [`archive_parse_date`] with an explicit local time zone.
// C: libarchive/archive_parse_date.c:983 (archive_parse_date)
pub fn archive_parse_date_tz(tz: &TimeZone, mut now: i64, p: &[u8]) -> i64 {
    // The input is a C string.
    let p = match p.iter().position(|&c| c == 0) {
        Some(n) => &p[..n],
        None => p,
    };

    // @-prefixed Unix epoch timestamps (seconds).  Skip the complex
    // tokenizer - We do not want to accept strings like "@tenth".
    if at(p, 0) == b'@' {
        return parse_unix_epoch(&p[1..]);
    }

    let mut tokens = [Token::default(); TOKEN_SLOTS];
    let mut gds = GdState {
        tokenp: 0,
        have_year: 0,
        have_month: 0,
        have_day: 0,
        have_week_day: 0,
        have_time: 0,
        have_zone: 0,
        have_rel: 0,
        timezone: 0,
        day: 0,
        hour: 0,
        minutes: 0,
        month: 0,
        seconds: 0,
        year: 0,
        dst_mode: DstMode::On,
        day_ordinal: 0,
        day_number: 0,
        rel_month: 0,
        rel_seconds: 0,
    };

    // Look up the current time.
    let Some(mut local) = tz.localtime(now) else {
        return -1;
    };

    // Look up UTC if we can and use that to determine the current timezone
    // offset.
    let gmt_ptr = gmtime(now);
    let mut tzone = match &gmt_ptr {
        Some(gmt) => difftm(gmt, &local),
        // This system doesn't understand timezones; fake it.
        None => 0,
    };
    if local.tm_isdst != 0 {
        tzone += HOUR;
    }

    // Tokenize the input string.
    let mut pos = 0usize;
    let mut last = 0usize;
    loop {
        let mut v = 0i64;
        let t = nexttoken(p, &mut pos, &mut v);
        tokens[last].token = t;
        tokens[last].value = v;
        if t == 0 {
            break;
        }
        last += 1;
        if last > 255 {
            return -1;
        }
    }
    gds.tokenp = 0;

    // Match phrases until we run out of input tokens.
    while gds.tokenp < last {
        if !phrase(&mut gds, &tokens) {
            return -1;
        }
    }

    // Use current local timezone if none was specified.
    if gds.have_zone == 0 {
        gds.timezone = tzone;
        gds.dst_mode = DstMode::Maybe;
    }

    // If a timezone was specified, use that for generating the default time
    // components instead of the local timezone.
    if gds.have_zone != 0 && gmt_ptr.is_some() {
        now = now.wrapping_sub(gds.timezone);
        if let Some(g) = gmtime(now) {
            local = g;
        }
        now = now.wrapping_add(gds.timezone);
    }

    if gds.have_year == 0 {
        gds.year = i64::from(local.tm_year) + 1900;
    }
    if gds.have_month == 0 {
        gds.month = i64::from(local.tm_mon) + 1;
    }
    if gds.have_day == 0 {
        gds.day = i64::from(local.tm_mday);
    }
    // Note: No default for hour/min/sec; a specifier that just gives date
    // always refers to 00:00 on that date.

    // If we saw more than one time, timezone, weekday, year, month, or day,
    // then give up.
    if gds.have_time > 1
        || gds.have_zone > 1
        || gds.have_week_day > 1
        || gds.have_year > 1
        || gds.have_month > 1
        || gds.have_day > 1
    {
        return -1;
    }

    // Compute an absolute time based on whatever absolute information we
    // collected.
    let mut start;
    if gds.have_year != 0
        || gds.have_month != 0
        || gds.have_day != 0
        || gds.have_time != 0
        || gds.have_week_day != 0
    {
        start = match convert(
            tz,
            gds.month,
            gds.day,
            gds.year,
            gds.hour,
            gds.minutes,
            gds.seconds,
            gds.timezone,
            gds.dst_mode,
        ) {
            Some(v) => v,
            None => return -1,
        };
        if start < 0 {
            return -1;
        }
    } else {
        start = now;
        if gds.have_rel == 0 {
            start = start.wrapping_sub(
                i64::from(local.tm_hour) * HOUR
                    + i64::from(local.tm_min) * MINUTE
                    + i64::from(local.tm_sec),
            );
        }
    }

    // Add the relative offset.
    start = start.wrapping_add(gds.rel_seconds);
    match relative_month(tz, start, gds.timezone, gds.rel_month) {
        Some(m) => start = start.wrapping_add(m),
        None => return -1,
    }

    // Adjust for day-of-week offsets.
    if gds.have_week_day != 0 && !(gds.have_year != 0 || gds.have_month != 0 || gds.have_day != 0) {
        match relative_date(
            tz,
            start,
            gds.timezone,
            gds.dst_mode,
            gds.day_ordinal,
            gds.day_number,
        ) {
            Some(tod) => start = start.wrapping_add(tod),
            None => return -1,
        }
    }

    // -1 is an error indicator, so return 0 instead of -1 if that's the
    // actual time.
    if start == -1 {
        0
    } else {
        start
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_vectors() {
        let tz = TimeZone::from_tz(Some("UTC"));
        let now = 1_231_113_600;
        let g = |n: i64, s: &str| archive_parse_date_tz(&tz, n, s.as_bytes());
        assert_eq!(g(now, "Jan 1, 1970 UTC"), 0);
        assert_eq!(g(now, "7:12:18-0530 4 May 1983"), 420_900_138);
        assert_eq!(g(now, "2004/01/29 513 mest"), 1_075_345_980);
        assert_eq!(g(now, "2038-06-01 00:01:02 UTC"), 2_158_963_262);
        assert_eq!(g(now, "99/02/17 7pm utc"), 919_278_000);
        assert_eq!(g(now, "02/17/99 7:11am est"), 919_253_460);
        assert_eq!(g(now, "Sun Feb 22 17:38:26 PST 2009"), 1_235_353_106);
        assert_eq!(g(0, "tomorrow"), 86_400);
        assert_eq!(g(now, "monday UTC"), now);
        assert_eq!(g(now, "@12345"), 12_345);
        assert_eq!(g(now, "garbage"), -1);
    }
}
