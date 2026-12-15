//! The API-misuse state machine: magic and state validation.
//!
//! C: libarchive/archive_check_magic.c

use crate::error::*;
use crate::util::*;

fn state_name(s: u32) -> &'static str {
    match s {
        ARCHIVE_STATE_NEW => "new",
        ARCHIVE_STATE_HEADER => "header",
        ARCHIVE_STATE_DATA => "data",
        ARCHIVE_STATE_EOF => "eof",
        ARCHIVE_STATE_CLOSED => "closed",
        ARCHIVE_STATE_FATAL => "fatal",
        _ => "??",
    }
}

fn archive_handle_type_name(m: u32) -> Option<&'static str> {
    match m {
        ARCHIVE_WRITE_MAGIC => Some("archive_write"),
        ARCHIVE_READ_MAGIC => Some("archive_read"),
        ARCHIVE_WRITE_DISK_MAGIC => Some("archive_write_disk"),
        ARCHIVE_READ_DISK_MAGIC => Some("archive_read_disk"),
        ARCHIVE_MATCH_MAGIC => Some("archive_match"),
        _ => None,
    }
}

/// Render a state mask as `new/header/data` (lowest bit first).
fn write_all_states(mut states: u32) -> String {
    let mut buff = String::new();
    loop {
        let lowbit = states & (1u32.wrapping_add(!states));
        if lowbit == 0 {
            break;
        }
        states &= !lowbit;
        buff.push_str(state_name(lowbit));
        if states != 0 {
            buff.push('/');
        }
    }
    buff
}

/// `__archive_check_magic`: check magic value and current state.
///
/// * an unknown magic prints `PROGRAMMER ERROR: Function <f> invoked with
///   invalid archive handle.` to stderr and aborts the process (as in C);
/// * a magic of the wrong archive kind, or a state not in `state`, sets the
///   exact C message, forces the archive into `ARCHIVE_STATE_FATAL` and returns
///   `Fatal` (an archive that is already FATAL keeps its first error);
/// * otherwise `Ok`.
pub fn archive_check_magic(a: &mut Archive, magic: u32, state: u32, function: &str) -> Status {
    let handle_type = match archive_handle_type_name(a.magic) {
        Some(t) => t,
        None => {
            eprintln!("PROGRAMMER ERROR: Function {function} invoked with invalid archive handle.");
            std::process::abort();
        }
    };

    if a.magic != magic {
        a.set_error(
            -1,
            format!(
                "PROGRAMMER ERROR: Function '{function}' invoked on '{handle_type}' archive object, which is not supported."
            ),
        );
        a.state = ARCHIVE_STATE_FATAL;
        return Status::Fatal;
    }

    if (a.state & state) == 0 {
        // If we're already FATAL, don't overwrite the error.
        if a.state != ARCHIVE_STATE_FATAL {
            let states1 = write_all_states(a.state);
            let states2 = write_all_states(state);
            a.set_error(
                -1,
                format!(
                    "INTERNAL ERROR: Function '{function}' invoked with archive structure in state '{states1}', should be in state '{states2}'"
                ),
            );
        }
        a.state = ARCHIVE_STATE_FATAL;
        return Status::Fatal;
    }
    Status::Ok
}

/// `archive_check_magic!(a, magic, states, "fn")`: the C macro; returns
/// `Status::Fatal` from the enclosing function on failure.
#[macro_export]
macro_rules! check_magic {
    ($a:expr, $magic:expr, $states:expr, $func:expr) => {
        if $crate::check_magic::archive_check_magic(&mut $a.archive, $magic, $states, $func)
            == $crate::error::Status::Fatal
        {
            return $crate::error::Status::Fatal;
        }
    };
}

/// Like [`check_magic!`] for functions that do not return a bare `Status`:
/// evaluates to `Err(Status::Fatal)`'s early return through `$on_fatal`.
#[macro_export]
macro_rules! check_magic_or {
    ($a:expr, $magic:expr, $states:expr, $func:expr, $on_fatal:expr) => {
        if $crate::check_magic::archive_check_magic(&mut $a.archive, $magic, $states, $func)
            == $crate::error::Status::Fatal
        {
            return $on_fatal;
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_names_render_lowest_bit_first() {
        assert_eq!(write_all_states(ARCHIVE_STATE_NEW), "new");
        assert_eq!(
            write_all_states(ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA),
            "header/data"
        );
        assert_eq!(
            write_all_states(
                ARCHIVE_STATE_NEW | ARCHIVE_STATE_EOF | ARCHIVE_STATE_CLOSED | ARCHIVE_STATE_FATAL
            ),
            "new/eof/closed/fatal"
        );
        // Unnamed bits render as "??", exactly as state_name() does in C.
        assert_eq!(write_all_states(0x40 | ARCHIVE_STATE_DATA), "data/??");
    }

    #[test]
    fn wrong_state_sets_exact_message_and_fatal() {
        let mut a = Archive::new(ARCHIVE_READ_MAGIC);
        let r = archive_check_magic(
            &mut a,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_DATA,
            "archive_read_data_skip",
        );
        assert_eq!(r, Status::Fatal);
        assert_eq!(a.state, ARCHIVE_STATE_FATAL);
        assert_eq!(a.errno(), -1);
        assert_eq!(
            a.error_string().unwrap(),
            "INTERNAL ERROR: Function 'archive_read_data_skip' invoked with archive structure in state 'new', should be in state 'data'"
        );
        // Already fatal: the first message is kept.
        let r = archive_check_magic(&mut a, ARCHIVE_READ_MAGIC, ARCHIVE_STATE_NEW, "other");
        assert_eq!(r, Status::Fatal);
        assert!(a.error_string().unwrap().contains("archive_read_data_skip"));
    }

    #[test]
    fn wrong_kind_sets_programmer_error() {
        let mut a = Archive::new(ARCHIVE_WRITE_MAGIC);
        let r = archive_check_magic(
            &mut a,
            ARCHIVE_READ_MAGIC,
            ARCHIVE_STATE_ANY,
            "archive_read_close",
        );
        assert_eq!(r, Status::Fatal);
        assert_eq!(
            a.error_string().unwrap(),
            "PROGRAMMER ERROR: Function 'archive_read_close' invoked on 'archive_write' archive object, which is not supported."
        );
    }
}
