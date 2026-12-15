//! Fixed-seed random entry sets through every method, Rust writer vs C writer.
mod sz_write_common;
use archive_oracle::{EntrySpec, Timespec, WriteMode, WriteOptions};
use sz_write_common::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const NAMES: [&str; 9] = [
    "a",
    "b/c",
    "b",
    "b/",
    "dir/x",
    "dir",
    "dir/sub/y",
    "long/long/long/name.txt",
    "z z",
];

fn gen(rng: &mut Rng) -> Vec<EntrySpec> {
    let n = 1 + rng.below(10);
    let mut v = Vec::new();
    for _ in 0..n {
        let name = NAMES[rng.below(NAMES.len())];
        let kind = rng.below(10);
        let mut e = EntrySpec {
            pathname: Some(name.into()),
            perm: [0o644, 0o755, 0o444, 0o000, 0o7777][rng.below(5)],
            ..Default::default()
        };
        match kind {
            0 | 1 => e.filetype = 0o040000,
            2 => {
                e.filetype = 0o120000;
                if rng.below(4) != 0 {
                    e.symlink = Some(NAMES[rng.below(NAMES.len())].into());
                }
            }
            3 => e.filetype = 0o010000,
            4 => e.filetype = 0o020000,
            5 => {
                e.filetype = 0o100000;
                e.hardlink = Some("a".into());
            }
            _ => e.filetype = 0o100000,
        }
        if e.filetype == 0o100000 {
            let len = [0usize, 0, 1, 17, 1000, 65_000][rng.below(6)];
            let d = data(rng.next(), len, rng.below(3) as u8);
            e.size = match rng.below(6) {
                0 => None,
                1 => Some(len as i64 + rng.below(40) as i64),
                2 => Some(len as i64 / 2),
                _ => Some(len as i64),
            };
            e.data = d;
            if rng.below(3) == 0 {
                e.write_mode = WriteMode::Chunked(1 + rng.below(5000));
            }
        } else {
            e.size = if rng.below(2) == 0 { Some(77) } else { None };
        }
        for slot in 0..3 {
            if rng.below(3) != 0 {
                let t = Some(Timespec {
                    sec: [0, 1, -5, 1_300_000_000, 4_000_000_000, i64::MIN / 4][rng.below(6)],
                    nsec: rng.below(1_000_000_000) as i64,
                });
                match slot {
                    0 => e.mtime = t,
                    1 => e.atime = t,
                    _ => e.ctime = t,
                }
            }
        }
        v.push(e);
    }
    v
}

#[test]
fn random_entry_sets() {
    let methods = ["copy", "deflate", "bzip2", "lzma1", "lzma2", "ppmd", "zstd"];
    let mut rng = Rng(0x7a1b_2c3d_4e5f_6071);
    let mut total = 0;
    for it in 0..350 {
        let es = gen(&mut rng);
        let m = methods[it % methods.len()];
        let lvl = rng.below(10);
        let mut o = WriteOptions::new("7zip").option(&format!("7zip:compression={m}"));
        if m != "ppmd" && rng.below(2) == 0 {
            o = o.option(&format!(
                "7zip:compression-level={}",
                if m == "bzip2" { lvl.max(1) } else { lvl }
            ));
        }
        compare_write(&format!("iter {it} {m} lvl {lvl}"), &es, &o);
        total += 1;
    }
    eprintln!("compared {total} random archives");
}
