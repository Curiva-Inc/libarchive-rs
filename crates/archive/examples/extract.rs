//! Extract an archive of any supported format into a directory.
//!
//! ```text
//! cargo run --release -p curiva-libarchive --example extract [archive [destination]]
//! ```
//!
//! Without arguments, a small `.tar.xz` is made in memory and unpacked into a temporary directory, which is
//! removed again. Files and directories are written with `std::fs`, so this runs on every platform; names
//! that would leave the destination (`../x`, `/etc/x`) are refused. On Linux, `ArchiveRead::extract` does the
//! same job with ownership, permissions, times, links and extended attributes (that is what `bsdtar -x` uses).

use std::path::{Component, Path, PathBuf};

use archive::entry::{Entry, AE_IFDIR, AE_IFREG};
use archive::error::Status;
use archive::write::MemoryOutput;
use archive::{ArchiveRead, ArchiveWrite};

fn make_sample() -> Vec<u8> {
    let mut a = ArchiveWrite::new();
    assert_eq!(a.set_format_by_name("ustar"), Status::Ok);
    assert_eq!(a.add_filter_by_name("xz"), Status::Ok);
    let out = MemoryOutput::with_capacity(1 << 20);
    assert_eq!(a.open_memory(&out), Status::Ok);
    let members: [(&str, u32, &[u8]); 4] = [
        ("site/", AE_IFDIR | 0o755, b""),
        ("site/index.html", AE_IFREG | 0o644, b"<h1>It works</h1>\n"),
        ("site/css/", AE_IFDIR | 0o755, b""),
        (
            "site/css/style.css",
            AE_IFREG | 0o644,
            b"h1 { color: teal }\n",
        ),
    ];
    for (name, mode, contents) in members {
        let mut entry = Entry::new();
        entry.set_pathname(name);
        entry.set_mode(mode);
        entry.set_size(contents.len() as i64);
        entry.set_mtime(1_700_000_000, 0);
        assert_eq!(
            a.write_header(&mut entry),
            Status::Ok,
            "{:?}",
            a.error_string()
        );
        assert_eq!(a.write_data(contents), contents.len() as isize);
    }
    assert_eq!(a.close(), Status::Ok);
    out.to_vec()
}

/// The place for `name` under `dest`, or `None` if the name is absolute or climbs out with `..`.
fn target(dest: &Path, name: &[u8]) -> Option<PathBuf> {
    let name = std::str::from_utf8(name).ok()?;
    let mut path = dest.to_path_buf();
    for part in Path::new(name).components() {
        match part {
            Component::Normal(p) => path.push(p),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(path)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let archive = args.next();
    let temp = std::env::temp_dir().join(format!("archive-example-extract-{}", std::process::id()));
    let dest = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| temp.clone());
    std::fs::create_dir_all(&dest).expect("create destination");

    let mut a = ArchiveRead::new();
    a.support_filter_all();
    a.support_format_all();
    let opened = match &archive {
        Some(path) => a.open_filename(Some(path), 64 * 1024),
        None => a.open_memory(make_sample()),
    };
    if opened != Status::Ok {
        eprintln!("{}", a.error_string().unwrap_or("cannot open the archive"));
        std::process::exit(1);
    }

    let mut entry = Entry::new();
    let (mut files, mut bytes) = (0u32, 0u64);
    loop {
        match a.next_header2(&mut entry) {
            Status::Eof => break,
            Status::Ok | Status::Warn => {}
            _ => {
                eprintln!("{}", a.error_string().unwrap_or("read error"));
                std::process::exit(1);
            }
        }
        let name = entry.pathname().unwrap_or(b"").to_vec();
        let Some(path) = target(&dest, &name) else {
            eprintln!("skipping unsafe name {:?}", String::from_utf8_lossy(&name));
            continue; // the entry's data is skipped by the next `next_header2`
        };
        match entry.filetype() {
            AE_IFDIR => std::fs::create_dir_all(&path).expect("create directory"),
            AE_IFREG => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).expect("create directory");
                }
                // Blocks arrive with their offset in the file; a sparse file has gaps between them.
                let mut contents = Vec::new();
                loop {
                    let (status, block, offset) = a.read_data_block();
                    if status == Status::Eof {
                        break;
                    }
                    if status < Status::Warn {
                        eprintln!(
                            "{}: {}",
                            path.display(),
                            a.error_string().unwrap_or("read error")
                        );
                        std::process::exit(1);
                    }
                    let block = block.to_vec();
                    contents.resize(offset as usize, 0);
                    contents.extend_from_slice(&block);
                }
                std::fs::write(&path, &contents).expect("write file");
                files += 1;
                bytes += contents.len() as u64;
                println!("x {}", path.display());
            }
            _ => eprintln!(
                "skipping {} (not a file or directory)",
                String::from_utf8_lossy(&name)
            ),
        }
    }
    println!(
        "{files} files, {bytes} bytes extracted from a {} archive",
        a.format_name().unwrap_or("?")
    );
    a.close();

    if archive.is_none() {
        let page = std::fs::read_to_string(dest.join("site/index.html")).expect("extracted file");
        assert_eq!(page, "<h1>It works</h1>\n");
        std::fs::remove_dir_all(&temp).expect("remove temporary directory");
    }
}
