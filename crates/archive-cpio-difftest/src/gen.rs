//! Deterministic entry-set generators and a fixed-seed mutator.

use archive_oracle::{Bytes, EntrySpec, Timespec, WriteMode};

/// xorshift64* with a fixed seed: reproducible across runs and hosts.
pub struct Rng(pub u64);
impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }
}

/// Flip, overwrite, insert, delete or truncate a few bytes of `src`.
pub fn mutate(rng: &mut Rng, src: &[u8]) -> Vec<u8> {
    let mut v = src.to_vec();
    if v.is_empty() {
        return v;
    }
    let n = 1 + rng.below(4);
    for _ in 0..n {
        if v.is_empty() {
            break;
        }
        let pos = rng.below(v.len() as u64) as usize;
        match rng.below(8) {
            0 => v[pos] ^= 1 << rng.below(8),
            1 => v[pos] = rng.next_u64() as u8,
            2 => v[pos] = [0u8, 0xff, b'0', b'7', b'9', b'/', b' ', b'\n'][rng.below(8) as usize],
            3 => v.insert(pos, rng.next_u64() as u8),
            4 => {
                v.remove(pos);
            }
            5 => v.truncate(pos),
            6 => {
                let l = (rng.below(16) as usize).min(v.len() - pos);
                for b in &mut v[pos..pos + l] {
                    *b = rng.next_u64() as u8;
                }
            }
            _ => {
                let l = (rng.below(32) as usize).min(v.len() - pos);
                let chunk: Vec<u8> = v[pos..pos + l].to_vec();
                let at = rng.below(v.len() as u64) as usize;
                for (i, b) in chunk.into_iter().enumerate() {
                    v.insert(at + i, b);
                }
            }
        }
    }
    v
}

fn fixed(mut e: EntrySpec, uid: i64, gid: i64, mtime: i64) -> EntrySpec {
    e.uid = uid;
    e.gid = gid;
    e.mtime = Some(Timespec {
        sec: mtime,
        nsec: 0,
    });
    e
}

/// A varied entry set with fixed ownership and times: all file types, long names, unicode,
/// hardlinks (with matching ino/nlink), big sizes, zero-size files.
pub fn entry_set(seed: u64, n: usize, binary_safe: bool, big: bool) -> Vec<EntrySpec> {
    let mut rng = Rng(seed | 1);
    let mut v = Vec::new();
    let names = [
        "a",
        "dir/file.txt",
        "dir/sub/deep/name with spaces",
        "t\u{e9}st-\u{4e2d}\u{6587}.txt",
        "x/y/z/",
        "name'quote",
        "a$b`c",
        "line\nbreak",
        "./dot",
        "very/long/",
    ];
    let mut ino = 100i64;
    for i in 0..n {
        let kind = rng.below(10);
        let mut name = names[rng.below(names.len() as u64) as usize].to_string();
        if rng.below(4) == 0 {
            name.push_str(&"n".repeat(rng.below(260) as usize));
        }
        name = format!("{i}-{name}");
        let uid = rng.below(70000) as i64;
        let gid = rng.below(70000) as i64;
        let mtime = rng.below(2_000_000_000) as i64;
        ino += 1;
        let mut e = match kind {
            0..=3 => {
                let len = match rng.below(5) {
                    0 => 0,
                    1 => rng.below(10) as usize,
                    2 => rng.below(600) as usize,
                    3 => rng.below(if big { 20000 } else { 300 }) as usize,
                    _ => 1 + rng.below(if big { 70000 } else { 200 }) as usize,
                };
                let mut data = rng.bytes(len);
                if !binary_safe {
                    for b in &mut data {
                        if *b == 0 {
                            *b = b'x';
                        }
                    }
                }
                let mut e = EntrySpec::file(&name, &data);
                e.perm = [0o644, 0o755, 0o600, 0o4755, 0o1777][rng.below(5) as usize];
                if rng.below(3) == 0 {
                    e.write_mode = WriteMode::Chunked(1 + rng.below(5000) as usize);
                }
                e
            }
            4 => EntrySpec::dir(&name),
            5 => EntrySpec::symlink(
                &name,
                &format!("target/{}", "t".repeat(rng.below(200) as usize)),
            ),
            6 => {
                let mut e = EntrySpec::file(&name, b"");
                e.filetype = 0o020000; // AE_IFCHR
                e.perm = 0o600;
                e.rdevmajor = rng.below(200);
                e.rdevminor = rng.below(300);
                e
            }
            7 => {
                let mut e = EntrySpec::file(&name, b"");
                e.filetype = 0o060000; // AE_IFBLK
                e.perm = 0o660;
                e.rdevmajor = rng.below(200);
                e.rdevminor = rng.below(300);
                e
            }
            8 => {
                let mut e = EntrySpec::file(&name, b"");
                e.filetype = 0o010000; // AE_IFIFO
                e.perm = 0o644;
                e
            }
            _ => {
                let mut e = EntrySpec::file(&name, b"hardlinked content");
                e.nlink = Some(2);
                e
            }
        };
        e.ino = Some(ino);
        e.dev = Some(0x0801);
        if e.nlink.is_none() {
            e.nlink = Some(1);
        }
        e.uname = Some(Bytes::from("user"));
        e.gname = Some(Bytes::from("group"));
        v.push(fixed(e, uid, gid, mtime));
    }
    v
}
