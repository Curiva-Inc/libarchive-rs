//! Differential tests of rs-digest against system libcrypto.so.3 and the
//! original libarchive BLAKE2 C code.

use digest_oracle::*;
use rs_digest::aes::{Aes, AesCtrLe};
use rs_digest::blake2::{self, Blake2s, Blake2sParam, Blake2sp};
use rs_digest::hmac::Hmac;
use rs_digest::pbkdf2::pbkdf2_hmac;
use rs_digest::{Digest, Md5, Rmd160, Sha1, Sha224, Sha256, Sha384, Sha512};

const MB: usize = 1 << 20;

fn stream<D: Digest>(data: &[u8], chunk: usize) -> Vec<u8> {
    let mut d = D::new();
    for c in data.chunks(chunk) {
        d.update(c);
    }
    d.finalize().as_ref().to_vec()
}

fn stream_random<D: Digest>(data: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut d = D::new();
    let mut pos = 0;
    while pos < data.len() {
        let n = (1 + rng.below(300)).min(data.len() - pos);
        d.update(&data[pos..pos + n]);
        pos += n;
    }
    d.finalize().as_ref().to_vec()
}

fn lengths_all<D: Digest>(alg: Alg, seed: u64) {
    let mut rng = Rng(seed);
    for len in 0..=300 {
        let data = rng.bytes(len);
        let want = digest(alg, &data);
        assert_eq!(D::digest(&data).as_ref(), &want[..], "{alg:?} len {len}");
        for chunk in [1, 7, 63, 64, 65, 128, 129] {
            assert_eq!(
                stream::<D>(&data, chunk),
                want,
                "{alg:?} len {len} chunk {chunk}"
            );
        }
        assert_eq!(
            stream_random::<D>(&data, &mut rng),
            want,
            "{alg:?} len {len} random chunks"
        );
    }
}

fn big_sizes<D: Digest>(alg: Alg, seed: u64) {
    let mut rng = Rng(seed);
    let mut sizes = vec![
        MB,
        MB - 1,
        MB - 65,
        65_535,
        65_536,
        65_537,
        4095,
        4096,
        4097,
    ];
    for _ in 0..12 {
        sizes.push(rng.below(MB + 1));
    }
    for size in sizes {
        let data = rng.bytes(size);
        let want = digest(alg, &data);
        assert_eq!(D::digest(&data).as_ref(), &want[..], "{alg:?} size {size}");
        for chunk in [1, 7, 63, 64, 65] {
            assert_eq!(
                stream::<D>(&data, chunk),
                want,
                "{alg:?} size {size} chunk {chunk}"
            );
        }
        assert_eq!(
            stream_random::<D>(&data, &mut rng),
            want,
            "{alg:?} size {size} random chunks"
        );
    }
}

macro_rules! digest_tests {
    ($($name:ident: $ty:ty, $alg:expr, $seed:expr;)*) => {$(
        mod $name {
            use super::*;
            #[test]
            fn all_lengths_0_to_300() { lengths_all::<$ty>($alg, $seed); }
            #[test]
            fn random_sizes_up_to_1mb() { big_sizes::<$ty>($alg, $seed + 1000); }
        }
    )*};
}

digest_tests! {
    md5: Md5, Alg::Md5, 1;
    sha1: Sha1, Alg::Sha1, 2;
    sha224: Sha224, Alg::Sha224, 3;
    sha256: Sha256, Alg::Sha256, 4;
    sha384: Sha384, Alg::Sha384, 5;
    sha512: Sha512, Alg::Sha512, 6;
    rmd160: Rmd160, Alg::Rmd160, 7;
}

#[test]
fn digest_reinit_and_clone() {
    let mut rng = Rng(77);
    let data = rng.bytes(1000);
    let mut d = Sha256::new();
    d.update(&data[..500]);
    let mut forked = d.clone();
    d.update(&data[500..]);
    forked.update(&data[500..]);
    assert_eq!(d.finalize(), forked.finalize());
    d.init();
    d.update(&data);
    assert_eq!(d.finalize().to_vec(), digest(Alg::Sha256, &data));
}

// ---- HMAC ----

fn hmac_check<D: Digest>(alg: Alg, seed: u64) {
    let mut rng = Rng(seed);
    for klen in (0..=200).chain([255, 256, 1000]) {
        let key = rng.bytes(klen);
        for mlen in [0, 1, 63, 64, 65, 127, 128, 129, 300, rng.below(5000)] {
            let msg = rng.bytes(mlen);
            let want = hmac(alg, &key, &msg);
            assert_eq!(
                Hmac::<D>::mac(&key, &msg).as_ref(),
                &want[..],
                "{alg:?} klen {klen} mlen {mlen}"
            );
            let mut h = Hmac::<D>::new(&key);
            for c in msg.chunks(13) {
                h.update(c);
            }
            assert_eq!(h.finalize().as_ref(), &want[..]);
        }
    }
}

#[test]
fn hmac_sha1_vs_libcrypto() {
    hmac_check::<Sha1>(Alg::Sha1, 11);
}
#[test]
fn hmac_sha256_vs_libcrypto() {
    hmac_check::<Sha256>(Alg::Sha256, 12);
}
#[test]
fn hmac_other_digests_vs_libcrypto() {
    hmac_check::<Md5>(Alg::Md5, 13);
    hmac_check::<Sha512>(Alg::Sha512, 14);
    hmac_check::<Sha384>(Alg::Sha384, 15);
}

// ---- PBKDF2 ----

fn pbkdf2_check<D: Digest>(alg: Alg, seed: u64, iters: &[u32], cases: usize) {
    let mut rng = Rng(seed);
    for &it in iters {
        for case in 0..cases {
            let pw = rng.rbytes(100);
            let salt = rng.rbytes(40);
            // include the WinZip derived length (2*keylen+2) and block edges
            let dklen = [
                1,
                2,
                18,
                20,
                21,
                32,
                33,
                34,
                40,
                50,
                64,
                66,
                130,
                1 + rng.below(200),
            ][case % 14];
            let want = pbkdf2(alg, &pw, &salt, it, dklen);
            let mut got = vec![0u8; dklen];
            assert!(pbkdf2_hmac::<D>(&pw, &salt, it, &mut got));
            assert_eq!(got, want, "{alg:?} iter {it} dklen {dklen}");
        }
    }
}

#[test]
fn pbkdf2_sha1_vs_libcrypto() {
    pbkdf2_check::<Sha1>(Alg::Sha1, 21, &[1, 1000, 10_000], 28);
}
#[test]
fn pbkdf2_sha256_vs_libcrypto() {
    pbkdf2_check::<Sha256>(Alg::Sha256, 22, &[1, 1000, 10_000], 28);
}
#[test]
fn pbkdf2_sha512_vs_libcrypto() {
    pbkdf2_check::<Sha512>(Alg::Sha512, 23, &[1, 1000], 14);
}

// ---- AES ----

#[test]
fn aes_blocks_all_key_sizes() {
    let mut rng = Rng(31);
    for klen in [16, 24, 32] {
        for _ in 0..500 {
            let key = rng.bytes(klen);
            let pt = rng.bytes(16);
            let aes = Aes::new(&key).unwrap();
            let mut b = [0u8; 16];
            b.copy_from_slice(&pt);
            aes.encrypt_block(&mut b);
            assert_eq!(&b[..], &self::aes(Mode::Ecb, true, &key, &[0; 16], &pt)[..]);
            aes.decrypt_block(&mut b);
            assert_eq!(&b[..], &pt[..]);
        }
    }
}

#[test]
fn aes_ecb_cbc_random_data() {
    let mut rng = Rng(32);
    for klen in [16, 24, 32] {
        let mut sizes: Vec<usize> = (0..=40).map(|b| b * 16).collect();
        sizes.push(MB);
        sizes.push(MB - 16);
        for _ in 0..6 {
            sizes.push(rng.below(MB / 16) * 16);
        }
        for size in sizes {
            let key = rng.bytes(klen);
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&rng.bytes(16));
            let data = rng.bytes(size);
            let ctx = Aes::new(&key).unwrap();

            for (mode, name) in [(Mode::Ecb, "ecb"), (Mode::Cbc, "cbc")] {
                // encrypt
                let want = aes(mode, true, &key, &iv, &data);
                let mut got = data.clone();
                let mut civ = iv;
                let ok = if mode == Mode::Ecb {
                    ctx.ecb_encrypt(&mut got)
                } else {
                    ctx.cbc_encrypt(&mut civ, &mut got)
                };
                assert!(ok);
                assert_eq!(got, want, "{name} enc k{klen} size {size}");
                // decrypt random data too (not just round-trips)
                let want = aes(mode, false, &key, &iv, &data);
                let mut got = data.clone();
                let mut civ = iv;
                let ok = if mode == Mode::Ecb {
                    ctx.ecb_decrypt(&mut got)
                } else {
                    ctx.cbc_decrypt(&mut civ, &mut got)
                };
                assert!(ok);
                assert_eq!(got, want, "{name} dec k{klen} size {size}");
            }
        }
    }
}

#[test]
fn aes_cbc_piecewise_chaining() {
    let mut rng = Rng(33);
    for klen in [16, 24, 32] {
        let key = rng.bytes(klen);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&rng.bytes(16));
        let data = rng.bytes(16 * 500);
        let ctx = Aes::new(&key).unwrap();
        let want = aes(Mode::Cbc, true, &key, &iv, &data);
        let mut got = data.clone();
        let mut civ = iv;
        let mut pos = 0;
        while pos < got.len() {
            let n = (1 + rng.below(20)) * 16;
            let n = n.min(got.len() - pos);
            assert!(ctx.cbc_encrypt(&mut civ, &mut got[pos..pos + n]));
            pos += n;
        }
        assert_eq!(got, want);
        let mut civ = iv;
        let mut pos = 0;
        while pos < got.len() {
            let n = ((1 + rng.below(20)) * 16).min(got.len() - pos);
            assert!(ctx.cbc_decrypt(&mut civ, &mut got[pos..pos + n]));
            pos += n;
        }
        assert_eq!(got, data);
    }
}

/// The libarchive OpenSSL aes_ctr_update, transcribed literally, with the
/// per-counter-block encryption done by libcrypto's AES-ECB.
struct CModelCtr {
    key: Vec<u8>,
    nonce: [u8; 16],
    encr_buf: [u8; 16],
    encr_pos: usize,
}

impl CModelCtr {
    fn new(key: &[u8]) -> Self {
        CModelCtr {
            key: key.to_vec(),
            nonce: [0; 16],
            encr_buf: [0; 16],
            encr_pos: 16,
        }
    }
    #[allow(clippy::needless_range_loop)] // literal transcription of the C loop
    fn inc(&mut self) {
        for j in 0..8 {
            self.nonce[j] = self.nonce[j].wrapping_add(1);
            if self.nonce[j] != 0 {
                break;
            }
        }
    }
    fn enc_counter(&mut self) {
        let o = aes(Mode::Ecb, true, &self.key, &[0; 16], &self.nonce);
        self.encr_buf.copy_from_slice(&o);
    }
    fn update(&mut self, inp: &[u8], out: &mut [u8]) -> usize {
        let max = inp.len().min(out.len());
        let mut pos = self.encr_pos;
        let mut i = 0;
        while i < max {
            if pos == 16 {
                self.inc();
                self.enc_counter();
                while max - i >= 16 {
                    for p in 0..16 {
                        out[i + p] = inp[i + p] ^ self.encr_buf[p];
                    }
                    i += 16;
                    self.inc();
                    self.enc_counter();
                }
                pos = 0;
                if i >= max {
                    break;
                }
            }
            out[i] = inp[i] ^ self.encr_buf[pos];
            pos += 1;
            i += 1;
        }
        self.encr_pos = pos;
        i
    }
}

#[test]
fn aes_ctr_le_matches_c_construction() {
    let mut rng = Rng(34);
    for klen in [16, 24, 32] {
        for round in 0..40 {
            let key = rng.bytes(klen);
            let total = if round == 0 { 0 } else { rng.below(6000) };
            let data = rng.bytes(total);
            let mut ours = AesCtrLe::new(&key).unwrap();
            let mut model = CModelCtr::new(&key);
            let mut got = vec![0u8; total];
            let mut want = vec![0u8; total];
            let mut pos = 0;
            while pos < total {
                let n = (1 + rng.below(100)).min(total - pos);
                // sometimes offer an output buffer shorter than the input
                let outn = if rng.below(4) == 0 {
                    1 + rng.below(n)
                } else {
                    n
                };
                let a = ours.update(&data[pos..pos + n], &mut got[pos..pos + outn]);
                let b = model.update(&data[pos..pos + n], &mut want[pos..pos + outn]);
                assert_eq!(a, b);
                assert_eq!(a, outn);
                assert_eq!(got[pos..pos + a], want[pos..pos + a]);
                // only `a` bytes were consumed; the rest is offered again
                pos += a;
            }
            assert_eq!(got, want);
        }
    }
}

#[test]
fn aes_ctr_le_whole_stream_and_counter_carry() {
    // 1.2 MB crosses the carry from counter byte 1 into byte 2 (65536 blocks)
    let mut rng = Rng(35);
    for klen in [16, 24, 32] {
        let key = rng.bytes(klen);
        let total = MB + MB / 5 + 7;
        let data = rng.bytes(total);
        // independent model: keystream block n = ECB(le64(n)), n starting at 1
        let blocks = total.div_ceil(16);
        let mut ctrs = Vec::with_capacity(blocks * 16);
        for n in 1..=blocks as u64 {
            ctrs.extend_from_slice(&n.to_le_bytes());
            ctrs.extend_from_slice(&[0u8; 8]);
        }
        let ks = aes(Mode::Ecb, true, &key, &[0; 16], &ctrs);
        let want: Vec<u8> = data.iter().zip(&ks).map(|(a, b)| a ^ b).collect();

        let mut ours = AesCtrLe::new(&key).unwrap();
        let mut got = data.clone();
        ours.apply(&mut got);
        assert_eq!(got, want, "one-shot k{klen}");

        // random chunking, in/out distinct buffers
        let mut ours = AesCtrLe::new(&key).unwrap();
        let mut got = vec![0u8; total];
        let mut pos = 0;
        while pos < total {
            let n = (1 + rng.below(5000)).min(total - pos);
            assert_eq!(ours.update(&data[pos..pos + n], &mut got[pos..pos + n]), n);
            pos += n;
        }
        assert_eq!(got, want, "chunked k{klen}");
        // decrypting is the same operation
        let mut dec = AesCtrLe::new(&key).unwrap();
        dec.apply(&mut got);
        assert_eq!(got, data);
    }
}

// ---- BLAKE2 ----

fn b2s_rust(outlen: usize, key: &[u8], data: &[u8], chunk: usize) -> Option<Vec<u8>> {
    let mut s = if key.is_empty() {
        Blake2s::new(outlen)
    } else {
        Blake2s::new_keyed(outlen, key)
    }
    .ok()?;
    for c in data.chunks(chunk.max(1)) {
        s.update(c);
    }
    let mut out = vec![0u8; outlen];
    s.finalize(&mut out).ok()?;
    Some(out)
}

fn b2sp_rust(outlen: usize, key: &[u8], data: &[u8], chunk: usize) -> Option<Vec<u8>> {
    let mut s = if key.is_empty() {
        Blake2sp::new(outlen)
    } else {
        Blake2sp::new_keyed(outlen, key)
    }
    .ok()?;
    for c in data.chunks(chunk.max(1)) {
        s.update(c);
    }
    let mut out = vec![0u8; outlen];
    s.finalize(&mut out).ok()?;
    Some(out)
}

#[test]
fn blake2s_vs_libcrypto_and_c() {
    let mut rng = Rng(41);
    for len in 0..=300 {
        let data = rng.bytes(len);
        let want = digest(Alg::Blake2s256, &data);
        assert_eq!(
            b2s_rust(32, &[], &data, 1 << 20).unwrap(),
            want,
            "len {len}"
        );
        assert_eq!(c_blake2s(32, &data, &[]).unwrap(), want);
        for chunk in [1, 7, 63, 64, 65] {
            assert_eq!(
                b2s_rust(32, &[], &data, chunk).unwrap(),
                want,
                "len {len} chunk {chunk}"
            );
        }
    }
}

#[test]
fn blake2s_vs_c_all_params() {
    let mut rng = Rng(42);
    let mut lens: Vec<usize> = (0..=300).collect();
    lens.extend([511, 512, 513, 1023, 1024, 1025, 4096]);
    for len in lens {
        let data = rng.bytes(len);
        for outlen in [1usize, 7, 16, 32, 0, 33] {
            for keylen in [0usize, 1, 16, 32, 33] {
                let key = rng.bytes(keylen);
                let c = c_blake2s(outlen, &data, &key);
                let mut out = vec![0u8; outlen];
                let r = blake2::blake2s(&mut out, &data, &key).ok().map(|_| out);
                assert_eq!(r, c, "oneshot len {len} outlen {outlen} keylen {keylen}");
                for chunk in [1usize, 7, 63, 64, 65, 200] {
                    if len > 1100 && chunk < 7 {
                        continue;
                    }
                    let cs = c_blake2s_stream(outlen, &key, &data, &[chunk]);
                    let rs = b2s_rust(outlen, &key, &data, chunk);
                    assert_eq!(
                        rs, cs,
                        "stream len {len} outlen {outlen} keylen {keylen} chunk {chunk}"
                    );
                }
            }
        }
    }
}

#[test]
fn blake2sp_vs_c_all_params() {
    let mut rng = Rng(43);
    let mut lens: Vec<usize> = (0..=300).collect();
    lens.extend([
        383, 384, 511, 512, 513, 575, 576, 577, 1023, 1024, 1025, 1535, 1536, 1537, 2048, 4095,
        4096, 4097,
    ]);
    for len in lens {
        let data = rng.bytes(len);
        for outlen in [1usize, 16, 32, 0, 33] {
            for keylen in [0usize, 1, 32, 33] {
                let key = rng.bytes(keylen);
                let c = c_blake2sp(outlen, &data, &key);
                let mut out = vec![0u8; outlen];
                let r = blake2::blake2sp(&mut out, &data, &key).ok().map(|_| out);
                assert_eq!(r, c, "oneshot len {len} outlen {outlen} keylen {keylen}");
                for chunk in [1usize, 7, 63, 64, 65, 511, 512, 513, 1000] {
                    let cs = c_blake2sp_stream(outlen, &key, &data, &[chunk]);
                    let rs = b2sp_rust(outlen, &key, &data, chunk);
                    assert_eq!(
                        rs, cs,
                        "stream len {len} outlen {outlen} keylen {keylen} chunk {chunk}"
                    );
                    if let (Some(rs), Some(c)) = (&rs, &c) {
                        assert_eq!(rs, c, "streaming != one-shot");
                    }
                }
            }
        }
    }
}

#[test]
fn blake2_random_sizes_up_to_1mb_random_chunks() {
    let mut rng = Rng(44);
    let mut sizes = vec![MB, MB - 1, MB - 17];
    for _ in 0..8 {
        sizes.push(rng.below(MB + 1));
    }
    for size in sizes {
        let data = rng.bytes(size);
        let klen = if rng.below(2) == 0 {
            0
        } else {
            1 + rng.below(32)
        };
        let key = rng.bytes(klen);
        let chunks: Vec<usize> = (0..7).map(|_| 1 + rng.below(3000)).collect();
        assert_eq!(
            c_blake2s(32, &data, &key),
            c_blake2s_stream(32, &key, &data, &chunks)
        );
        assert_eq!(
            c_blake2sp(32, &data, &key),
            c_blake2sp_stream(32, &key, &data, &chunks)
        );
        // Rust with the same random chunk pattern
        let mut s = if key.is_empty() {
            Blake2s::new(32)
        } else {
            Blake2s::new_keyed(32, &key)
        }
        .unwrap();
        let mut sp = if key.is_empty() {
            Blake2sp::new(32)
        } else {
            Blake2sp::new_keyed(32, &key)
        }
        .unwrap();
        let mut pos = 0;
        let mut i = 0;
        while pos < size {
            let n = chunks[i % chunks.len()].min(size - pos);
            s.update(&data[pos..pos + n]);
            sp.update(&data[pos..pos + n]);
            pos += n;
            i += 1;
        }
        let (mut o1, mut o2) = ([0u8; 32], [0u8; 32]);
        s.finalize(&mut o1).unwrap();
        sp.finalize(&mut o2).unwrap();
        assert_eq!(
            Some(o1.to_vec()),
            c_blake2s(32, &data, &key),
            "blake2s size {size}"
        );
        assert_eq!(
            Some(o2.to_vec()),
            c_blake2sp(32, &data, &key),
            "blake2sp size {size}"
        );
        for chunk in [1usize, 63, 64, 65] {
            if chunk == 1 && size > MB / 2 {
                continue;
            }
            assert_eq!(b2s_rust(32, &key, &data, chunk), c_blake2s(32, &data, &key));
            assert_eq!(
                b2sp_rust(32, &key, &data, chunk),
                c_blake2sp(32, &data, &key)
            );
        }
    }
}

#[test]
fn blake2s_init_param_and_double_final_vs_c() {
    let mut rng = Rng(45);
    for _ in 0..200 {
        let p = Blake2sParam {
            digest_length: 1 + rng.below(32) as u8,
            key_length: 0,
            fanout: rng.below(256) as u8,
            depth: rng.below(256) as u8,
            leaf_length: rng.next_u64() as u32,
            node_offset: rng.next_u64() as u32,
            xof_length: rng.next_u64() as u16,
            node_depth: rng.below(256) as u8,
            inner_length: rng.below(256) as u8,
            salt: rng.bytes(8).try_into().unwrap(),
            personal: rng.bytes(8).try_into().unwrap(),
        };
        // C struct layout (packed, LE host)
        let mut raw = [0u8; 32];
        raw[0] = p.digest_length;
        raw[1] = p.key_length;
        raw[2] = p.fanout;
        raw[3] = p.depth;
        raw[4..8].copy_from_slice(&p.leaf_length.to_le_bytes());
        raw[8..12].copy_from_slice(&p.node_offset.to_le_bytes());
        raw[12..14].copy_from_slice(&p.xof_length.to_le_bytes());
        raw[14] = p.node_depth;
        raw[15] = p.inner_length;
        raw[16..24].copy_from_slice(&p.salt);
        raw[24..32].copy_from_slice(&p.personal);
        let data = rng.rbytes(400);

        let mut st = CState::new();
        let mut c_out = vec![0u8; p.digest_length as usize];
        let c_second;
        // SAFETY: valid state/param/buffers.
        unsafe {
            assert_eq!(blake2s_init_param(&mut *st, raw.as_ptr().cast()), 0);
            blake2s_update(&mut *st, data.as_ptr().cast(), data.len());
            assert_eq!(
                blake2s_final(&mut *st, c_out.as_mut_ptr().cast(), c_out.len()),
                0
            );
            c_second = blake2s_final(&mut *st, c_out.as_mut_ptr().cast(), c_out.len());
        }
        let mut s = Blake2s::init_param(&p);
        s.update(&data);
        let mut out = vec![0u8; p.digest_length as usize];
        s.finalize(&mut out).unwrap();
        assert_eq!(out, c_out);
        assert_eq!(c_second, -1);
        assert!(s.finalize(&mut out).is_err());
    }
}
