//! `lafe_err` (C: libarchive_fe/lafe_err.c): program name, warnc/errc formatting and exit codes.
//! Output is observed through child processes (re-executions of this test binary).

use libarchive_fe::err::{getprogname, setprogname, strerror};
use libarchive_fe::{lafe_errc, lafe_warnc};
use std::process::Command;

fn child(mode: &str) -> std::process::Output {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("FE_ERR_CHILD", mode)
        .output()
        .unwrap()
}

#[test]
fn child_entry() {
    let Ok(mode) = std::env::var("FE_ERR_CHILD") else {
        return;
    };
    setprogname(Some("/usr/local/bin/tool"), "dflt");
    match mode.as_str() {
        "warn0" => lafe_warnc!(0, "plain {}", 42),
        "warn_enoent" => lafe_warnc!(libc::ENOENT, "Couldn't open {}", "x.txt"),
        "errc" => {
            print!("before-exit");
            lafe_errc!(7, libc::EACCES, "fatal {}", "boom")
        }
        _ => unreachable!(),
    }
}

fn stderr_of(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr)
        .lines()
        .filter(|l| l.starts_with("tool:"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn progname() {
    setprogname(Some("/a/b/c"), "d");
    assert_eq!(getprogname(), "c");
    setprogname(Some("plain"), "d");
    assert_eq!(getprogname(), "plain");
    setprogname(None, "dflt");
    assert_eq!(getprogname(), "dflt");
    setprogname(Some("dir/"), "d");
    assert_eq!(getprogname(), "");
}

#[test]
fn strerror_text() {
    assert_eq!(strerror(libc::ENOENT), "No such file or directory");
    assert_eq!(strerror(libc::EACCES), "Permission denied");
    assert_eq!(strerror(libc::EINVAL), "Invalid argument");
}

#[test]
fn warnc_formats() {
    let o = child("warn0");
    assert_eq!(stderr_of(&o), "tool: plain 42");
    let o = child("warn_enoent");
    assert_eq!(
        stderr_of(&o),
        "tool: Couldn't open x.txt: No such file or directory"
    );
}

#[test]
fn errc_exits_with_code_and_flushes_stdout() {
    let o = child("errc");
    assert_eq!(o.status.code(), Some(7));
    assert_eq!(stderr_of(&o), "tool: fatal boom: Permission denied");
    assert!(String::from_utf8_lossy(&o.stdout).contains("before-exit"));
}
