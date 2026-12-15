//! Throughput of rs-digest vs libcrypto, plain std::time (no criterion).
//! Run: cargo bench -p digest-oracle

use digest_oracle::*;
use rs_digest::aes::{Aes, AesCtrLe};
use rs_digest::blake2::{Blake2s, Blake2sp};
use rs_digest::pbkdf2::pbkdf2_hmac;
use rs_digest::{Digest, HmacSha1, Md5, Rmd160, Sha1, Sha256, Sha512};
use std::hint::black_box;
use std::time::Instant;

const SIZE: usize = 32 << 20;

fn mbps(bytes: usize, secs: f64) -> f64 {
    bytes as f64 / secs / 1e6
}

/// Best of `reps` runs of `f`, in MB/s for `bytes` processed per run.
fn best(bytes: usize, reps: usize, mut f: impl FnMut()) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..reps {
        let t = Instant::now();
        f();
        best = best.min(t.elapsed().as_secs_f64());
    }
    mbps(bytes, best)
}

fn row(name: &str, rust: f64, c: Option<f64>) {
    match c {
        Some(c) => println!(
            "{name:<22} rust {rust:>9.1} MB/s   libcrypto {c:>9.1} MB/s   ratio {:>5.2}x",
            rust / c
        ),
        None => println!("{name:<22} rust {rust:>9.1} MB/s"),
    }
}

fn main() {
    let data = Rng(1).bytes(SIZE);
    println!("buffer {} MiB, best of 5\n", SIZE >> 20);

    macro_rules! dig {
        ($name:expr, $ty:ty, $alg:expr) => {{
            let r = best(SIZE, 5, || {
                let mut d = <$ty>::new();
                for c in data.chunks(1 << 16) {
                    d.update(black_box(c));
                }
                black_box(d.finalize());
            });
            let c = best(SIZE, 5, || {
                black_box(digest($alg, black_box(&data)));
            });
            row($name, r, Some(c));
        }};
    }
    dig!("md5", Md5, Alg::Md5);
    dig!("sha1", Sha1, Alg::Sha1);
    dig!("sha256", Sha256, Alg::Sha256);
    dig!("sha512", Sha512, Alg::Sha512);
    dig!("rmd160", Rmd160, Alg::Rmd160);

    let r = best(SIZE, 5, || {
        let mut s = Blake2s::new(32).unwrap();
        for c in data.chunks(1 << 16) {
            s.update(black_box(c));
        }
        let mut o = [0u8; 32];
        s.finalize(&mut o).unwrap();
        black_box(o);
    });
    row(
        "blake2s (vs libcrypto)",
        r,
        Some(best(SIZE, 5, || {
            black_box(digest(Alg::Blake2s256, &data));
        })),
    );
    let r = best(SIZE, 5, || {
        let mut s = Blake2sp::new(32).unwrap();
        for c in data.chunks(1 << 16) {
            s.update(black_box(c));
        }
        let mut o = [0u8; 32];
        s.finalize(&mut o).unwrap();
        black_box(o);
    });
    // original C reference code, scalar (what libarchive itself runs)
    let c = best(SIZE, 5, || {
        black_box(c_blake2sp_stream(32, &[], &data, &[1 << 16]));
    });
    println!(
        "{:<22} rust {r:>9.1} MB/s   C reference {c:>7.1} MB/s   ratio {:>5.2}x",
        "blake2sp (vs C ref)",
        r / c
    );

    let key16 = Rng(2).bytes(16);
    let key32 = Rng(3).bytes(32);
    let iv = [7u8; 16];
    for (name, key) in [("aes128", &key16), ("aes256", &key32)] {
        let ctx = Aes::new(key).unwrap();
        let mut buf = data.clone();
        let r = best(SIZE, 5, || {
            ctx.ecb_encrypt(black_box(&mut buf));
        });
        let c = best(SIZE, 3, || {
            black_box(aes(Mode::Ecb, true, key, &iv, &data));
        });
        row(&format!("{name}-ecb enc"), r, Some(c));
        let r = best(SIZE, 5, || {
            ctx.ecb_decrypt(black_box(&mut buf));
        });
        let c = best(SIZE, 3, || {
            black_box(aes(Mode::Ecb, false, key, &iv, &data));
        });
        row(&format!("{name}-ecb dec"), r, Some(c));
        let r = best(SIZE, 5, || {
            let mut v = iv;
            ctx.cbc_encrypt(&mut v, black_box(&mut buf));
        });
        let c = best(SIZE, 3, || {
            black_box(aes(Mode::Cbc, true, key, &iv, &data));
        });
        row(&format!("{name}-cbc enc"), r, Some(c));
        let r = best(SIZE, 5, || {
            let mut v = iv;
            ctx.cbc_decrypt(&mut v, black_box(&mut buf));
        });
        let c = best(SIZE, 3, || {
            black_box(aes(Mode::Cbc, false, key, &iv, &data));
        });
        row(&format!("{name}-cbc dec"), r, Some(c));
        // WinZip CTR: libcrypto has no equivalent; compare with its ECB
        // encryption of the same number of counter blocks.
        let r = best(SIZE, 5, || {
            let mut c = AesCtrLe::new(key).unwrap();
            c.apply(black_box(&mut buf));
        });
        row(
            &format!("{name}-ctr (winzip)"),
            r,
            Some(c_ecb_ref(key, &data)),
        );
    }

    let mut buf = [0u8; 64];
    let t = Instant::now();
    pbkdf2_hmac::<Sha1>(b"password", b"salt", 100_000, &mut buf[..20]);
    let r = t.elapsed().as_secs_f64();
    let t = Instant::now();
    black_box(pbkdf2(Alg::Sha1, b"password", b"salt", 100_000, 20));
    let c = t.elapsed().as_secs_f64();
    println!(
        "{:<22} rust {:>7.1} ms        libcrypto {:>7.1} ms        ratio {:>5.2}x (time)",
        "pbkdf2-sha1 100k",
        r * 1e3,
        c * 1e3,
        r / c
    );
    let t = Instant::now();
    pbkdf2_hmac::<Sha256>(b"password", b"salt", 100_000, &mut buf[..32]);
    let r = t.elapsed().as_secs_f64();
    let t = Instant::now();
    black_box(pbkdf2(Alg::Sha256, b"password", b"salt", 100_000, 32));
    let c = t.elapsed().as_secs_f64();
    println!(
        "{:<22} rust {:>7.1} ms        libcrypto {:>7.1} ms        ratio {:>5.2}x (time)",
        "pbkdf2-sha256 100k",
        r * 1e3,
        c * 1e3,
        r / c
    );
    let r = best(SIZE, 3, || {
        black_box(HmacSha1::mac(b"key", black_box(&data)));
    });
    let c = best(SIZE, 3, || {
        black_box(hmac(Alg::Sha1, b"key", black_box(&data)));
    });
    row("hmac-sha1", r, Some(c));
}

fn c_ecb_ref(key: &[u8], data: &[u8]) -> f64 {
    let iv = [0u8; 16];
    best(data.len(), 3, || {
        black_box(aes(Mode::Ecb, true, key, &iv, data));
    })
}
