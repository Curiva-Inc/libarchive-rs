//! bsdcat: decompress and print files to standard output.
//!
//! C: libarchive/cat/bsdcat.c

mod cmdline;

use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;

use archive::read::format::{empty, raw};
use libarchive_fe::api::*;
use libarchive_fe::err::{exit, getprogname, setprogname};
use libarchive_fe::lafe_warnc;

use cmdline::{Bsdcat, OPTION_VERSION};

const BYTES_PER_BLOCK: usize = 20 * 512;

/// `BSDCAT_VERSION_STRING` (CMake `${VERSION}`).
const BSDCAT_VERSION_STRING: &str = "3.8.4";

struct State {
    a: Option<ArchiveRead>,
    current_path: String,
    exit_status: i32,
}

/// `usage(stream, eval)`.
fn usage(to_stdout: bool, eval: i32) -> ! {
    // C: libarchive/cat/bsdcat.c:56
    let msg = format!(
        "Usage: {} [-h] [--help] [--version] [--] [filenames...]\n",
        getprogname()
    );
    if to_stdout {
        let _ = std::io::stdout().write_all(msg.as_bytes());
    } else {
        let _ = std::io::stderr().write_all(msg.as_bytes());
    }
    exit(eval)
}

/// `version()`.
fn version() -> ! {
    // C: libarchive/cat/bsdcat.c:68
    let _ = writeln!(
        std::io::stdout(),
        "bsdcat {} - {} ",
        BSDCAT_VERSION_STRING,
        archive_version_details()
    );
    exit(0)
}

impl State {
    /// `bsdcat_print_error`.
    fn print_error(&mut self) {
        // C: libarchive/cat/bsdcat.c:77
        let msg = match &self.a {
            Some(a) => a.error_string().unwrap_or("(null)").to_string(),
            None => "(null)".to_string(),
        };
        lafe_warnc!(0, "{}: {}", self.current_path, msg);
        self.exit_status = 1;
    }

    /// `bsdcat_next`.
    fn next(&mut self) {
        // C: libarchive/cat/bsdcat.c:86
        if let Some(mut a) = self.a.take() {
            let r = a.close();
            self.a = Some(a);
            if r != Status::Ok {
                self.print_error();
            }
            if let Some(a) = self.a.take() {
                a.free();
            }
        }

        let mut a = ArchiveRead::new();
        a.support_filter_all();
        empty::support(&mut a);
        raw::support(&mut a);
        self.a = Some(a);
    }

    /// `bsdcat_read_to_stdout`.
    fn read_to_stdout(&mut self, filename: Option<&str>) {
        // C: libarchive/cat/bsdcat.c:105
        let a = self.a.as_mut().expect("archive");
        if a.open_filename(filename, BYTES_PER_BLOCK) != Status::Ok {
            self.print_error();
        } else {
            let mut ae = Entry::new();
            let r = a.next_header2(&mut ae);
            if r != Status::Ok && r != Status::Eof {
                self.print_error();
            } else if r == Status::Eof {
                // for empty payloads don't try and read data
            } else {
                // `archive_read_data_into_fd(a, 1)`: a duplicate of fd 1 shares the file offset.
                let mut out: File = match std::io::stdout().as_fd().try_clone_to_owned() {
                    Ok(fd) => File::from(fd),
                    Err(_) => {
                        // DEVIATION: fd 1 cannot be duplicated (closed); C would fail in write(2).
                        std::fs::OpenOptions::new()
                            .write(true)
                            .open("/dev/null")
                            .expect("/dev/null")
                    }
                };
                if a.data_into_fd(&mut out) != Status::Ok {
                    self.print_error();
                }
            }
        }
        if self.a.as_mut().expect("archive").close() != Status::Ok {
            self.print_error();
        }
        if let Some(a) = self.a.take() {
            a.free();
        }
    }
}

fn main() {
    // C: libarchive/cat/bsdcat.c:130
    let argv: Vec<Vec<u8>> = std::env::args_os().map(|a| a.as_bytes().to_vec()).collect();
    // SIGCHLD is left at its default disposition by Rust's runtime.

    let arg0 = argv
        .first()
        .map(|a| String::from_utf8_lossy(a).into_owned());
    setprogname(arg0.as_deref(), "bsdcat");

    let mut bsdcat = Bsdcat::new(argv);
    // The C `while` loop never iterates twice: every case ends in exit().
    let c = bsdcat.getopt();
    if c != -1 {
        match c {
            c if c == b'h' as i32 => usage(true, 0),
            OPTION_VERSION => version(),
            _ => usage(false, 1),
        }
    }

    let mut st = State {
        a: None,
        current_path: String::new(),
        exit_status: 0,
    };
    st.next();
    let rest: Vec<Vec<u8>> = bsdcat.rest().to_vec();
    if rest.is_empty() {
        st.current_path = "<stdin>".to_string();
        st.read_to_stdout(None);
    } else {
        for p in &rest {
            let path = String::from_utf8_lossy(p).into_owned();
            st.current_path = path.clone();
            st.read_to_stdout(Some(&path));
            st.next();
        }
        if let Some(a) = st.a.take() {
            a.free(); // Help valgrind & friends
        }
    }

    exit(st.exit_status);
}
