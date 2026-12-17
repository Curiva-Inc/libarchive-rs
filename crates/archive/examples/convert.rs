//! Convert an archive from one format to another without unpacking it to disk, e.g. `.tar.gz` to `.zip`.
//!
//! ```text
//! cargo run --release -p curiva-libarchive --example convert [input output]
//! ```
//!
//! The input format is detected; the output format follows the output file name (`.zip`, `.7z`, `.tar.xz`,
//! `.cpio`, ...). Without arguments, a tar.bz2 archive made in memory is converted to zip and to 7zip in
//! memory and the results are compared.

use archive::entry::{Entry, AE_IFREG};
use archive::error::Status;
use archive::write::MemoryOutput;
use archive::{ArchiveRead, ArchiveWrite};

/// Copies every entry (header and data) from `input` to `output`; returns the number of entries.
fn copy_entries(input: &mut ArchiveRead, output: &mut ArchiveWrite) -> Result<u32, String> {
    let mut entry = Entry::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut count = 0;
    loop {
        match input.next_header2(&mut entry) {
            Status::Eof => return Ok(count),
            Status::Ok | Status::Warn => {}
            _ => return Err(format!("read: {}", input.error_string().unwrap_or("error"))),
        }
        // The entry read from one archive is the header for the other: name, type, size, times, owner.
        if output.write_header(&mut entry) < Status::Warn {
            return Err(format!(
                "write: {}",
                output.error_string().unwrap_or("error")
            ));
        }
        loop {
            let n = input.read_data(&mut buf);
            if n < 0 {
                return Err(format!("read: {}", input.error_string().unwrap_or("error")));
            }
            if n == 0 {
                break;
            }
            if output.write_data(&buf[..n as usize]) < 0 {
                return Err(format!(
                    "write: {}",
                    output.error_string().unwrap_or("error")
                ));
            }
        }
        count += 1;
    }
}

fn reader() -> ArchiveRead {
    let mut a = ArchiveRead::new();
    a.support_filter_all();
    a.support_format_all();
    a
}

fn convert_files(input_path: &str, output_path: &str) -> Result<u32, String> {
    let mut input = reader();
    if input.open_filename(Some(input_path), 64 * 1024) != Status::Ok {
        return Err(format!(
            "{input_path}: {}",
            input.error_string().unwrap_or("cannot open")
        ));
    }
    let mut output = ArchiveWrite::new();
    if output.set_format_filter_by_ext(output_path) != Status::Ok
        || output.open_filename(Some(output_path)) != Status::Ok
    {
        return Err(format!(
            "{output_path}: {}",
            output.error_string().unwrap_or("cannot create")
        ));
    }
    let count = copy_entries(&mut input, &mut output)?;
    if output.close() != Status::Ok {
        return Err(format!(
            "{output_path}: {}",
            output.error_string().unwrap_or("cannot finish")
        ));
    }
    Ok(count)
}

fn convert_memory(archive: &[u8], format: &str) -> Result<Vec<u8>, String> {
    let mut input = reader();
    if input.open_memory(archive) != Status::Ok {
        return Err(input.error_string().unwrap_or("cannot open").to_string());
    }
    let mut output = ArchiveWrite::new();
    let out = MemoryOutput::with_capacity(1 << 24);
    if output.set_format_by_name(format) != Status::Ok || output.open_memory(&out) != Status::Ok {
        return Err(output.error_string().unwrap_or("cannot create").to_string());
    }
    copy_entries(&mut input, &mut output)?;
    if output.close() != Status::Ok {
        return Err(output.error_string().unwrap_or("cannot finish").to_string());
    }
    Ok(out.to_vec())
}

/// Names and contents, sorted by name (7zip lists empty files last).
fn contents(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut a = reader();
    assert_eq!(a.open_memory(archive), Status::Ok, "{:?}", a.error_string());
    let mut entry = Entry::new();
    let mut list = Vec::new();
    while a.next_header2(&mut entry) == Status::Ok {
        let mut data = vec![0u8; entry.size() as usize];
        assert_eq!(a.read_data(&mut data), data.len() as isize);
        list.push((
            String::from_utf8_lossy(entry.pathname().unwrap()).into_owned(),
            data,
        ));
    }
    list.sort();
    list
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [input, output] = &args[..] {
        match convert_files(input, output) {
            Ok(count) => println!("{input} -> {output}: {count} entries"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // Demo: tar.bz2 -> zip -> 7zip, all in memory.
    let mut a = ArchiveWrite::new();
    assert_eq!(a.set_format_by_name("pax"), Status::Ok);
    assert_eq!(a.add_filter_by_name("bzip2"), Status::Ok);
    let out = MemoryOutput::with_capacity(1 << 24);
    assert_eq!(a.open_memory(&out), Status::Ok);
    for i in 0..5 {
        let text: String = (0..i * 1000).map(|n| format!("line {n}\n")).collect();
        let mut entry = Entry::new();
        entry.set_pathname(format!("logs/day-{i}.log"));
        entry.set_mode(AE_IFREG | 0o644);
        entry.set_size(text.len() as i64);
        entry.set_mtime(1_700_000_000 + 86_400 * i as i64, 0);
        assert_eq!(a.write_header(&mut entry), Status::Ok);
        assert_eq!(a.write_data(text.as_bytes()), text.len() as isize);
    }
    assert_eq!(a.close(), Status::Ok);
    let tar_bz2 = out.to_vec();

    let zip = convert_memory(&tar_bz2, "zip").expect("to zip");
    let seven = convert_memory(&zip, "7zip").expect("to 7zip");
    println!(
        "tar.bz2: {} bytes, zip: {} bytes, 7zip: {} bytes",
        tar_bz2.len(),
        zip.len(),
        seven.len()
    );
    assert_eq!(contents(&zip), contents(&tar_bz2));
    assert_eq!(contents(&seven), contents(&tar_bz2));
    println!("all three hold the same {} files", contents(&seven).len());
}
