//! Option-string parsing and dispatch shared by the read and write sides.
//!
//! C: libarchive/archive_options.c, archive_options_private.h

use std::ops::DerefMut;

use crate::check_magic::archive_check_magic;
use crate::error::*;
use crate::util::*;

/// `option_handler`: `(archive, module, option, value) -> status`. Returns a raw
/// `i32` because the special "unknown module" result is `ARCHIVE_WARN - 1`.
pub type OptionHandler<T> = fn(&mut T, Option<&str>, Option<&str>, Option<&str>) -> i32;

/// Return code meaning "the module name matched nothing" (`ARCHIVE_WARN - 1`).
pub const ARCHIVE_WARN_UNKNOWN_MODULE: i32 = ARCHIVE_WARN - 1;

/// `_archive_set_option`.
pub fn archive_set_option<T: DerefMut<Target = Archive>>(
    a: &mut T,
    m: Option<&str>,
    o: Option<&str>,
    v: Option<&str>,
    magic: u32,
    func: &str,
    use_option: OptionHandler<T>,
) -> Status {
    if archive_check_magic(a, magic, ARCHIVE_STATE_NEW, func) == Status::Fatal {
        return Status::Fatal;
    }

    let mp = m.filter(|s| !s.is_empty());
    let op = o.filter(|s| !s.is_empty());
    let vp = v.filter(|s| !s.is_empty());

    if op.is_none() && vp.is_none() {
        return Status::Ok;
    }
    let op = match op {
        None => {
            a.set_error(ARCHIVE_ERRNO_MISC, "Empty option");
            return Status::Failed;
        }
        Some(o) => o,
    };

    let r = use_option(a, mp, Some(op), vp);
    if r == ARCHIVE_WARN_UNKNOWN_MODULE {
        a.set_error(
            ARCHIVE_ERRNO_MISC,
            format!("Unknown module name: `{}'", mp.unwrap_or("(null)")),
        );
        return Status::Failed;
    }
    if r == ARCHIVE_WARN {
        a.set_error(
            ARCHIVE_ERRNO_MISC,
            format!(
                "Undefined option: `{}{}{}{}{}{}'",
                if vp.is_some() { "" } else { "!" },
                mp.unwrap_or(""),
                if mp.is_some() { ":" } else { "" },
                op,
                if vp.is_some() { "=" } else { "" },
                vp.unwrap_or("")
            ),
        );
        return Status::Failed;
    }
    Status::from_code(r)
}

/// `_archive_set_either_option`: try the format handler and the filter handler.
pub fn archive_set_either_option<T: DerefMut<Target = Archive>>(
    a: &mut T,
    m: Option<&str>,
    o: Option<&str>,
    v: Option<&str>,
    use_format_option: OptionHandler<T>,
    use_filter_option: OptionHandler<T>,
) -> i32 {
    if o.is_none() && v.is_none() {
        return ARCHIVE_OK;
    }
    if o.is_none() {
        return ARCHIVE_FAILED;
    }

    let r1 = use_format_option(a, m, o, v);
    if r1 == ARCHIVE_FATAL {
        return ARCHIVE_FATAL;
    }

    let r2 = use_filter_option(a, m, o, v);
    if r2 == ARCHIVE_FATAL {
        return ARCHIVE_FATAL;
    }

    if r2 == ARCHIVE_WARN_UNKNOWN_MODULE {
        return r1;
    }
    if r1 > r2 {
        r1
    } else {
        r2
    }
}

/// One parsed element of an options string: `(module, option, value)`.
/// `option == None` (and value `None`) is the empty element.
type Parsed<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>);

/// C `parse_option`: parses the next comma-separated element starting at `*s`;
/// returns the element and the rest of the string (`None` at the end).
fn parse_option<'a>(s: &'a str) -> (Parsed<'a>, Option<&'a str>) {
    let mut end: Option<&str> = None;
    let mut opt = s;
    let mut val: Option<&str> = Some("1");

    if let Some(p) = opt.find(',') {
        end = Some(&opt[p + 1..]);
        opt = &opt[..p];
    }

    if opt.is_empty() {
        return ((None, None, None), end);
    }

    let mut module: Option<&str> = None;
    if let Some(p) = opt.find(':') {
        module = Some(&opt[..p]);
        opt = &opt[p + 1..];
    }

    if let Some(p) = opt.find('=') {
        val = Some(&opt[p + 1..]);
        opt = &opt[..p];
    } else if opt.starts_with('!') {
        opt = &opt[1..];
        val = None;
    }

    ((module, Some(opt), val), end)
}

/// `_archive_set_options`: apply a comma-separated option string.
pub fn archive_set_options<T: DerefMut<Target = Archive>>(
    a: &mut T,
    options: Option<&str>,
    magic: u32,
    func: &str,
    use_option: OptionHandler<T>,
) -> Status {
    if archive_check_magic(a, magic, ARCHIVE_STATE_NEW, func) == Status::Fatal {
        return Status::Fatal;
    }
    let options = match options {
        None => return Status::Ok,
        Some(o) if o.is_empty() => return Status::Ok,
        Some(o) => o,
    };

    let mut allok = true;
    let mut anyok = false;
    let mut ignore_mod_err = false;
    let mut s: Option<&str> = Some(options);

    // do { ... } while (s != NULL)
    loop {
        let cur = s.expect("loop invariant");
        let ((module, opt, val), rest) = parse_option(cur);
        s = rest;

        let ignore_wrong_module =
            module.is_none() && opt.map_or(false, |o| o == "__ignore_wrong_module_name__");
        if ignore_wrong_module {
            // Ignore module name error.
            if val.is_some() {
                ignore_mod_err = true;
                anyok = true;
            }
            if s.is_none() {
                break;
            }
            continue;
        }

        // An empty element (`opt == NULL`) is passed through to the handler
        // as the C does.
        let r = use_option(a, module, opt, val);
        if r == ARCHIVE_FATAL {
            return Status::Fatal;
        }
        if r == ARCHIVE_FAILED && module.is_some() {
            return Status::Failed;
        }
        if r == ARCHIVE_WARN_UNKNOWN_MODULE {
            if ignore_mod_err {
                if s.is_none() {
                    break;
                }
                continue;
            }
            // The module name is wrong.
            a.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("Unknown module name: `{}'", module.unwrap_or("(null)")),
            );
            return Status::Failed;
        }
        if r == ARCHIVE_WARN {
            // The option name is wrong. No-one used this.
            a.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Undefined option: `{}{}{}'",
                    module.unwrap_or(""),
                    if module.is_some() { ":" } else { "" },
                    opt.unwrap_or("")
                ),
            );
            return Status::Failed;
        }
        if r == ARCHIVE_OK {
            anyok = true;
        } else {
            allok = false;
        }
        if s.is_none() {
            break;
        }
    }

    if allok {
        Status::Ok
    } else if anyok {
        Status::Warn
    } else {
        Status::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic() {
        let ((m, o, v), rest) = parse_option("mod:opt=val,next");
        assert_eq!((m, o, v), (Some("mod"), Some("opt"), Some("val")));
        assert_eq!(rest, Some("next"));
        let ((m, o, v), rest) = parse_option("!flag");
        assert_eq!((m, o, v), (None, Some("flag"), None));
        assert_eq!(rest, None);
        let ((m, o, v), rest) = parse_option("flag");
        assert_eq!((m, o, v), (None, Some("flag"), Some("1")));
        assert_eq!(rest, None);
        let ((m, o, v), rest) = parse_option(",x");
        assert_eq!((m, o, v), (None, None, None));
        assert_eq!(rest, Some("x"));
    }
}
