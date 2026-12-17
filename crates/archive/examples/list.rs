//! List the contents of an archive of any supported format and compression, like `bsdtar -tv`.
//!
//! ```text
//! cargo run --release -p curiva-libarchive --example list [archive]
//! ```
//!
//! Without an argument, a small zip archive is made in a temporary directory, listed and removed.

use archive::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFREG};
use archive::error::Status;
use archive::{ArchiveRead, ArchiveWrite};

fn make_sample(path: &str) {
    let mut a = ArchiveWrite::new();
    assert_eq!(a.set_format_by_name("zip"), Status::Ok);
    assert_eq!(
        a.open_filename(Some(path)),
        Status::Ok,
        "{:?}",
        a.error_string()
    );
    let members: [(&str, u32, &[u8], Option<&str>); 4] = [
        ("project/", AE_IFDIR | 0o755, b"", None),
        ("project/README", AE_IFREG | 0o644, b"A sample.\n", None),
        (
            "project/build.sh",
            AE_IFREG | 0o755,
            b"#!/bin/sh\necho built\n",
            None,
        ),
        ("project/latest", AE_IFLNK | 0o777, b"", Some("README")),
    ];
    for (name, mode, contents, link) in members {
        let mut entry = Entry::new();
        entry.set_pathname(name);
        entry.set_mode(mode);
        entry.set_size(contents.len() as i64);
        entry.set_mtime(1_700_000_000, 0);
        if let Some(target) = link {
            entry.set_symlink(target);
        }
        assert_eq!(
            a.write_header(&mut entry),
            Status::Ok,
            "{:?}",
            a.error_string()
        );
        assert_eq!(a.write_data(contents), contents.len() as isize);
    }
    assert_eq!(a.close(), Status::Ok, "{:?}", a.error_string());
}

fn main() {
    let temp = std::env::temp_dir().join(format!("archive-example-list-{}", std::process::id()));
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            std::fs::create_dir_all(&temp).expect("create temporary directory");
            let path = temp
                .join("sample.zip")
                .to_str()
                .expect("UTF-8 temporary path")
                .to_string();
            make_sample(&path);
            path
        }
    };

    let mut a = ArchiveRead::new();
    a.support_filter_all();
    a.support_format_all();
    // The second argument is the size of the blocks read from the file.
    if a.open_filename(Some(&path), 64 * 1024) != Status::Ok {
        eprintln!("{path}: {}", a.error_string().unwrap_or("cannot open"));
        std::process::exit(1);
    }

    let mut entry = Entry::new();
    let mut total = 0i64;
    loop {
        match a.next_header2(&mut entry) {
            Status::Eof => break,
            Status::Ok => {}
            // A warning still delivers the entry; anything worse ends the listing.
            Status::Warn => eprintln!("warning: {}", a.error_string().unwrap_or("")),
            _ => {
                eprintln!("{path}: {}", a.error_string().unwrap_or("read error"));
                std::process::exit(1);
            }
        }
        // Names are bytes: an archive may hold names that are not UTF-8.
        let name = String::from_utf8_lossy(entry.pathname().unwrap_or(b"")).into_owned();
        let link = match (entry.symlink(), entry.hardlink()) {
            (Some(target), _) => format!(" -> {}", String::from_utf8_lossy(target)),
            (_, Some(target)) => format!(" link to {}", String::from_utf8_lossy(target)),
            _ => String::new(),
        };
        let (size, mtime) = (entry.size(), entry.mtime());
        let mode = String::from_utf8_lossy(entry.strmode()).into_owned(); // "-rw-r--r-- "
        println!("{mode}{size:>10} {mtime:>11} {name}{link}");
        total += size;
        // No need to read or skip the data: the next `next_header2` moves past it.
    }
    let filters: Vec<&str> = (0..a.filter_count())
        .filter_map(|i| a.filter_name(i))
        .collect();
    println!(
        "{} entries, {total} bytes; format: {}; filters: {}",
        a.file_count(),
        a.format_name().unwrap_or("?"),
        filters.join(", ")
    );
    a.close();

    let _ = std::fs::remove_dir_all(&temp);
}
