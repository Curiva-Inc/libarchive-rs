//! Oracle-free API tests for rs-digest: standard check values (RFC 1321, FIPS 180-4, RFC 2202/4231/6070,
//! FIPS 197, RFC 7693) plus API properties: streaming equals one-shot at every split, `init` resets, clones fork a
//! running state, and every cipher mode decrypts what it encrypts.

use rs_digest::blake2::{blake2s, blake2sp, Blake2s, Blake2sp};
use rs_digest::pbkdf2::{pbkdf2_hmac, pbkdf2_sha1, pbkdf2_sha256};
use rs_digest::{
    ct_eq, Aes, AesCtrLe, Digest, Hmac, HmacSha1, HmacSha256, Md5, Rmd160, Sha1, Sha224, Sha256,
    Sha384, Sha512,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Deterministic pseudo-random bytes (64-bit LCG, high byte).
fn lcg(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 56) as u8
        })
        .collect()
}

/// Streaming in two pieces at every split point equals the one-shot digest.
fn split_invariant<D: Digest>() {
    let data = lcg(300, 1);
    let want = D::digest(&data);
    for cut in 0..=data.len() {
        let mut d = D::new();
        d.update(&data[..cut]);
        d.update(&data[cut..]);
        assert_eq!(d.finalize().as_ref(), want.as_ref(), "cut {cut}");
    }
    assert_eq!(want.as_ref().len(), D::OUTPUT_LEN);
}

#[test]
fn md5_known_values() {
    assert_eq!(hex(&Md5::digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(
        hex(&Md5::digest(b"abc")),
        "900150983cd24fb0d6963f7d28e17f72"
    );
}

#[test]
fn sha1_known_value() {
    assert_eq!(
        hex(&Sha1::digest(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
}

#[test]
fn sha2_known_values() {
    assert_eq!(
        hex(&Sha256::digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&Sha256::digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&Sha224::digest(b"abc")),
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
    );
    assert_eq!(
        hex(&Sha384::digest(b"abc")),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        hex(&Sha512::digest(b"abc")),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
}

#[test]
fn sha256_million_a_streamed() {
    let mut d = Sha256::new();
    let chunk = [b'a'; 1000];
    for _ in 0..1000 {
        d.update(&chunk);
    }
    assert_eq!(
        hex(&d.finalize()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn ripemd160_known_values() {
    assert_eq!(
        hex(&Rmd160::digest(b"")),
        "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    );
    assert_eq!(
        hex(&Rmd160::digest(b"abc")),
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    );
}

#[test]
fn streaming_equals_one_shot_for_every_digest() {
    split_invariant::<Md5>();
    split_invariant::<Sha1>();
    split_invariant::<Sha224>();
    split_invariant::<Sha256>();
    split_invariant::<Sha384>();
    split_invariant::<Sha512>();
    split_invariant::<Rmd160>();
}

#[test]
fn output_and_block_lengths() {
    assert_eq!((Md5::OUTPUT_LEN, Md5::BLOCK_LEN), (16, 64));
    assert_eq!((Sha1::OUTPUT_LEN, Sha1::BLOCK_LEN), (20, 64));
    assert_eq!((Sha224::OUTPUT_LEN, Sha224::BLOCK_LEN), (28, 64));
    assert_eq!((Sha256::OUTPUT_LEN, Sha256::BLOCK_LEN), (32, 64));
    assert_eq!((Sha384::OUTPUT_LEN, Sha384::BLOCK_LEN), (48, 128));
    assert_eq!((Sha512::OUTPUT_LEN, Sha512::BLOCK_LEN), (64, 128));
    assert_eq!((Rmd160::OUTPUT_LEN, Rmd160::BLOCK_LEN), (20, 64));
}

#[test]
fn init_resets_and_clone_forks() {
    let mut d = Sha256::new();
    d.update(b"garbage that must be forgotten");
    d.init();
    d.update(b"abc");
    assert_eq!(d.finalize(), Sha256::digest(b"abc"));

    let mut base = Sha1::new();
    base.update(b"common ");
    let mut a = base.clone();
    let mut b = base;
    a.update(b"left");
    b.update(b"right");
    assert_eq!(a.finalize(), Sha1::digest(b"common left"));
    assert_eq!(b.finalize(), Sha1::digest(b"common right"));
}

#[test]
fn hmac_known_values() {
    // RFC 2202 test case 2 / RFC 4231 test case 2
    let data = b"what do ya want for nothing?";
    assert_eq!(
        hex(&HmacSha1::mac(b"Jefe", data)),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    assert_eq!(
        hex(&HmacSha256::mac(b"Jefe", data)),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn hmac_streaming_reset_and_long_keys() {
    let key = lcg(200, 2); // longer than the block: hashed first (RFC 2104)
    let data = lcg(1000, 3);
    let want = Hmac::<Sha512>::mac(&key, &data);
    let mut h = Hmac::<Sha512>::new(&key);
    for c in data.chunks(77) {
        h.update(c);
    }
    assert_eq!(h.finalize(), want);
    h.reset();
    h.update(&data);
    assert_eq!(h.finalize(), want);
    // a long key is equivalent to its digest as the key
    assert_eq!(Hmac::<Sha512>::mac(&Sha512::digest(&key), &data), want);
    // different key, different MAC
    assert_ne!(Hmac::<Sha512>::mac(b"other", &data), want);
}

#[test]
fn pbkdf2_known_values_and_zero_rounds() {
    // RFC 6070
    let mut out = [0u8; 20];
    assert!(pbkdf2_sha1(b"password", b"salt", 1, &mut out));
    assert_eq!(hex(&out), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
    assert!(pbkdf2_sha1(b"password", b"salt", 2, &mut out));
    assert_eq!(hex(&out), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    // zero rounds is refused and leaves the output untouched
    let mut untouched = [0xAAu8; 20];
    assert!(!pbkdf2_sha256(b"p", b"s", 0, &mut untouched));
    assert_eq!(untouched, [0xAA; 20]);
    // a longer output's prefix is the shorter output (block-wise construction)
    let mut long = [0u8; 70];
    let mut short = [0u8; 32];
    assert!(pbkdf2_hmac::<Sha256>(b"pw", b"salt", 3, &mut long));
    assert!(pbkdf2_sha256(b"pw", b"salt", 3, &mut short));
    assert_eq!(long[..32], short);
}

#[test]
fn aes_fips197_blocks() {
    let key128: Vec<u8> = (0u8..16).collect();
    let key256: Vec<u8> = (0u8..32).collect();
    let pt: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    let aes = Aes::new(&key128).unwrap();
    let mut b = pt;
    aes.encrypt_block(&mut b);
    assert_eq!(hex(&b), "69c4e0d86a7b0430d8cdb78070b4c55a");
    aes.decrypt_block(&mut b);
    assert_eq!(b, pt);

    let aes = Aes::new(&key256).unwrap();
    let mut b = pt;
    aes.encrypt_block(&mut b);
    assert_eq!(hex(&b), "8ea2b7ca516745bfeafc49904b496089");
    aes.decrypt_block(&mut b);
    assert_eq!(b, pt);
}

#[test]
fn aes_rejects_bad_key_lengths() {
    for n in [0, 1, 15, 17, 23, 25, 31, 33, 64] {
        assert!(Aes::new(&vec![0u8; n]).is_err(), "len {n}");
        assert!(AesCtrLe::new(&vec![0u8; n]).is_err(), "len {n}");
    }
    for n in [16, 24, 32] {
        assert!(Aes::new(&vec![0u8; n]).is_ok());
    }
}

#[test]
fn aes_ecb_cbc_roundtrip() {
    let key = lcg(24, 4);
    let aes = Aes::new(&key).unwrap();
    let plain = lcg(16 * 20, 5);

    let mut data = plain.clone();
    assert!(aes.ecb_encrypt(&mut data));
    assert_ne!(data, plain);
    assert!(aes.ecb_decrypt(&mut data));
    assert_eq!(data, plain);

    // CBC in one go equals CBC in two pieces (the IV carries the chain)
    let iv0 = [7u8; 16];
    let mut one = plain.clone();
    let mut iv = iv0;
    assert!(aes.cbc_encrypt(&mut iv, &mut one));
    let mut two = plain.clone();
    let mut iv2 = iv0;
    let (a, b) = two.split_at_mut(16 * 7);
    assert!(aes.cbc_encrypt(&mut iv2, a));
    assert!(aes.cbc_encrypt(&mut iv2, b));
    assert_eq!(one, two);
    assert_eq!(iv, iv2);
    let mut iv = iv0;
    assert!(aes.cbc_decrypt(&mut iv, &mut one));
    assert_eq!(one, plain);

    // lengths that are not a multiple of 16 are refused and untouched
    let mut odd = vec![1u8; 17];
    assert!(!aes.ecb_encrypt(&mut odd));
    assert!(!aes.cbc_encrypt(&mut [0u8; 16], &mut odd));
    assert_eq!(odd, vec![1u8; 17]);
}

#[test]
fn aes_ctr_is_its_own_inverse_and_chunking_independent() {
    let key = lcg(32, 6);
    let plain = lcg(1000, 7);
    let mut whole = plain.clone();
    AesCtrLe::new(&key).unwrap().apply(&mut whole);
    assert_ne!(whole, plain);

    let mut ctr = AesCtrLe::new(&key).unwrap();
    let mut pieces = vec![0u8; plain.len()];
    let mut pos = 0;
    for n in [1, 15, 16, 17, 100, 3] {
        let done = ctr.update(&plain[pos..pos + n], &mut pieces[pos..pos + n]);
        assert_eq!(done, n);
        pos += n;
    }
    ctr.update(&plain[pos..], &mut pieces[pos..]);
    assert_eq!(pieces, whole);

    // first keystream block is AES_k(counter = 1, little endian)
    let mut ctr_block = [0u8; 16];
    ctr_block[0] = 1;
    Aes::new(&key).unwrap().encrypt_block(&mut ctr_block);
    let ks: Vec<u8> = whole[..16]
        .iter()
        .zip(&plain[..16])
        .map(|(c, p)| c ^ p)
        .collect();
    assert_eq!(ks, ctr_block);

    AesCtrLe::new(&key).unwrap().apply(&mut whole);
    assert_eq!(whole, plain);
}

#[test]
fn blake2s_known_values_and_streaming() {
    // RFC 7693 Appendix B ("abc") and the BLAKE2s-256 of the empty string
    let mut out = [0u8; 32];
    blake2s(&mut out, b"abc", &[]).unwrap();
    assert_eq!(
        hex(&out),
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    );
    blake2s(&mut out, b"", &[]).unwrap();
    assert_eq!(
        hex(&out),
        "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
    );

    let data = lcg(1000, 8);
    let mut one = [0u8; 32];
    blake2s(&mut one, &data, b"key").unwrap();
    let mut s = Blake2s::new_keyed(32, b"key").unwrap();
    for c in data.chunks(63) {
        s.update(c);
    }
    let mut two = [0u8; 32];
    s.finalize(&mut two).unwrap();
    assert_eq!(one, two);

    let mut sp1 = [0u8; 32];
    blake2sp(&mut sp1, &data, &[]).unwrap();
    let mut sp = Blake2sp::new(32).unwrap();
    for c in data.chunks(129) {
        sp.update(c);
    }
    let mut sp2 = [0u8; 32];
    sp.finalize(&mut sp2).unwrap();
    assert_eq!(sp1, sp2);
    assert_ne!(sp1, one);
}

#[test]
fn blake2s_parameter_errors() {
    assert!(Blake2s::new(0).is_err());
    assert!(Blake2s::new(33).is_err());
    assert!(Blake2s::new_keyed(32, &[]).is_err());
    assert!(Blake2s::new_keyed(32, &[0u8; 33]).is_err());
    assert!(Blake2sp::new(0).is_err());
    assert_eq!(Blake2s::new(20).unwrap().outlen(), 20);
}

#[test]
fn ct_eq_semantics() {
    assert!(ct_eq(b"", b""));
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
    let a = Sha256::digest(b"x");
    assert!(ct_eq(&a, &Sha256::digest(b"x")));
}
