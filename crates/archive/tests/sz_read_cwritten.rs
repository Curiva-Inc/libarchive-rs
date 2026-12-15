//! 7zip reader vs the C oracle on archives produced by the C 7zip writer.
mod sz_common;
use archive_oracle::{write_archive, EntrySpec, Timespec, WriteOptions};
use sz_common::*;

fn entries(seed: u64) -> Vec<EntrySpec> {
    let mut rng = Rng(seed | 1);
    let mut rnd = |n: usize| -> Vec<u8> { (0..n).map(|_| (rng.next() & 0xff) as u8).collect() };
    let text: Vec<u8> = "the quick brown fox jumps over the lazy dog\n"
        .repeat(3000)
        .into_bytes();
    let mut v = vec![
        EntrySpec::dir("d"),
        EntrySpec::file("d/empty", b""),
        EntrySpec::file("d/small.txt", b"hello 7zip\n"),
        EntrySpec::file("text.txt", &text),
        EntrySpec::file("random.bin", &rnd(70_000)),
        EntrySpec::symlink("link", "text.txt"),
        EntrySpec::file("z/zeros", &vec![0u8; 300_000]),
    ];
    for (i, e) in v.iter_mut().enumerate() {
        e.mtime = Some(Timespec {
            sec: 1_000_000_000 + i as i64 * 12345,
            nsec: 0,
        });
        e.atime = Some(Timespec {
            sec: 1_100_000_000 + i as i64,
            nsec: 0,
        });
        e.ctime = Some(Timespec {
            sec: 1_200_000_000 + i as i64,
            nsec: 0,
        });
    }
    v.push(EntrySpec::file("last", b"x"));
    v
}

fn write(seed: u64, opts: &[&str]) -> Vec<u8> {
    let mut o = WriteOptions::new("7zip");
    o.options = opts.iter().map(|s| s.to_string()).collect();
    write_archive(&entries(seed), &o).bytes
}

#[test]
fn c_written_archives_read_identically() {
    let mut bad = Vec::new();
    let mut n = 0;
    for comp in ["copy", "deflate", "bzip2", "lzma1", "lzma2", "ppmd", "zstd"] {
        for lvl in ["0", "1", "5", "9"] {
            let a = write(
                7,
                &[
                    &format!("7zip:compression={comp}"),
                    &format!("7zip:compression-level={lvl}"),
                ],
            );
            if a.len() < 32 {
                continue; // unsupported in this oracle build
            }
            n += 1;
            for o in [
                archive_oracle::ReadOptions::default(),
                archive_oracle::ReadOptions {
                    chunk_size: Some(13),
                    ..Default::default()
                },
                archive_oracle::ReadOptions {
                    chunk_size: Some(5000),
                    header2: true,
                    data_mode: archive_oracle::DataMode::None,
                    ..Default::default()
                },
            ] {
                if let Some(d) = diff_read(&a, &o) {
                    bad.push(format!("{comp}/{lvl}: {}", &d[..d.len().min(600)]));
                }
            }
        }
    }
    assert!(n >= 20, "only {n} archives written");
    assert!(
        bad.is_empty(),
        "{} diffs:\n{}",
        bad.len(),
        bad.join("\n---\n")
    );
}

#[test]
fn c_written_mutations_read_identically() {
    let mut rng = Rng(0x5eed_7a11);
    let mut bad = Vec::new();
    let mut n = 0;
    for comp in ["copy", "deflate", "bzip2", "lzma1", "lzma2", "ppmd"] {
        let a = write(3, &[&format!("7zip:compression={comp}")]);
        // shrink payload for speed: keep small archives only
        let small = {
            let mut o = WriteOptions::new("7zip");
            o.options = vec![format!("7zip:compression={comp}")];
            let es = vec![
                EntrySpec::dir("d"),
                EntrySpec::file("d/a", b"hello hello hello hello"),
                EntrySpec::file("b", &b"abcdefgh".repeat(500)),
                EntrySpec::file("e", b""),
            ];
            write_archive(&es, &o).bytes
        };
        for src in [&a, &small] {
            if src.len() < 32 || src.len() > 400_000 {
                continue;
            }
            for _ in 0..220 {
                let m = mutate(src, &mut rng);
                n += 1;
                if let Some(d) = diff_read(&m, &archive_oracle::ReadOptions::default()) {
                    if let Ok(dir) = std::env::var("SZ_DUMP_DIR") {
                        let _ = std::fs::write(format!("{dir}/fail{}.7z", bad.len()), &m);
                    }
                    bad.push(format!("{comp}: {}", &d[..d.len().min(600)]));
                    if bad.len() > 5 {
                        break;
                    }
                }
            }
        }
    }
    assert!(n >= 2000, "only {n}");
    assert!(
        bad.is_empty(),
        "{} diffs of {n}:\n{}",
        bad.len(),
        bad.join("\n---\n")
    );
}
