//! Create an archive file. The format and compression are chosen from the file name.
//!
//! ```text
//! cargo run --release -p curiva-libarchive --example create [output [input-file ...]]
//! ```
//!
//! `output` may end in `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.zip`, `.jar`, `.7z`, `.cpio`, `.iso`,
//! `.a` or `.ar`. Without arguments, a few generated files are packed into `example.tar.gz` in a temporary
//! directory, which is removed again.

use std::time::UNIX_EPOCH;

use archive::entry::{Entry, AE_IFDIR, AE_IFREG};
use archive::error::Status;
use archive::ArchiveWrite;

/// Stops with the library's own message when a call fails. `Warn` means "done, with a remark".
fn check(a: &ArchiveWrite, status: Status, what: &str) {
    if status < Status::Warn {
        eprintln!("{what}: {}", a.error_string().unwrap_or("unknown error"));
        std::process::exit(1);
    }
}

fn add_file(a: &mut ArchiveWrite, name: &str, mtime: i64, contents: &[u8]) {
    let mut entry = Entry::new();
    entry.set_pathname(name);
    entry.set_mode(AE_IFREG | 0o644);
    entry.set_size(contents.len() as i64);
    entry.set_mtime(mtime, 0);
    let r = a.write_header(&mut entry);
    check(a, r, name);
    // Large files can be handed over in as many pieces as convenient.
    for chunk in contents.chunks(1 << 16) {
        if a.write_data(chunk) < 0 {
            check(a, Status::Fatal, name);
        }
    }
    let r = a.finish_entry();
    check(a, r, name);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let temp = std::env::temp_dir().join(format!("archive-example-create-{}", std::process::id()));
    let output = match args.first() {
        Some(path) => path.clone(),
        None => {
            std::fs::create_dir_all(&temp).expect("create temporary directory");
            temp.join("example.tar.gz")
                .to_str()
                .expect("UTF-8 temporary path")
                .to_string()
        }
    };

    let mut a = ArchiveWrite::new();
    let r = a.set_format_filter_by_ext(&output);
    check(&a, r, &output);
    let r = a.open_filename(Some(&output));
    check(&a, r, &output);

    if args.len() > 1 {
        for path in &args[1..] {
            let contents = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
            let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
            let mtime = modified
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64);
            // Store relative names: readers refuse or rewrite absolute ones.
            add_file(&mut a, path.trim_start_matches('/'), mtime, &contents);
        }
    } else {
        let mut dir = Entry::new();
        dir.set_pathname("example/");
        dir.set_mode(AE_IFDIR | 0o755);
        dir.set_mtime(1_700_000_000, 0);
        let r = a.write_header(&mut dir);
        check(&a, r, "example/");
        add_file(
            &mut a,
            "example/hello.txt",
            1_700_000_000,
            b"Hello, world!\n",
        );
        let numbers: String = (0..20_000).map(|i| format!("{i}\n")).collect();
        add_file(
            &mut a,
            "example/numbers.txt",
            1_700_000_000,
            numbers.as_bytes(),
        );
        add_file(&mut a, "example/empty", 1_700_000_000, b"");
    }

    let (entries, format) = (a.file_count(), a.format_name().unwrap_or("?").to_string());
    // `close` writes the end of the archive and flushes the compressor: its result matters.
    let r = a.close();
    check(&a, r, &output);
    let size = std::fs::metadata(&output).map(|m| m.len()).unwrap_or(0);
    println!("{output}: {entries} entries, {size} bytes, {format}");

    if args.is_empty() {
        std::fs::remove_dir_all(&temp).expect("remove temporary directory");
    }
}
