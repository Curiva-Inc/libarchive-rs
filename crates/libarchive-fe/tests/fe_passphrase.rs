//! `lafe_readpassphrase` fallback path (no controlling terminal): prompt on stderr, read stdin.

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn child_entry() {
    let Ok(n) = std::env::var("FE_PW_CHILD") else {
        return;
    };
    let bufsiz: usize = n.parse().unwrap();
    let r = libarchive_fe::passphrase::readpassphrase("Enter: ", bufsiz);
    println!(
        "RESULT={:?}",
        r.map(|v| String::from_utf8_lossy(&v).into_owned())
    );
}

fn run(input: &[u8], bufsiz: usize) -> (String, String) {
    let mut c = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env("FE_PW_CHILD", bufsiz.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input).unwrap();
    let o = c.wait_with_output().unwrap();
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn reads_a_line_and_truncates_to_bufsiz() {
    // Without a controlling tty (CI) the prompt goes to stderr and the answer comes from stdin.
    // With one, /dev/tty is used instead; only assert when no tty is available.
    if std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
    {
        return;
    }
    let (out, err) = run(b"secret\nrest\n", 1024);
    assert!(out.contains("RESULT=Some(\"secret\")"), "{out}");
    assert!(err.contains("Enter: "), "{err}");
    let (out, _) = run(b"secret\n", 4);
    assert!(out.contains("RESULT=Some(\"sec\")"), "{out}");
    let (out, _) = run(b"", 1024);
    assert!(out.contains("RESULT=Some(\"\")"), "{out}");
    let (out, _) = run(b"cr\r\n", 1024);
    assert!(out.contains("RESULT=Some(\"cr\")"), "{out}");
}
