//! Published test vectors (RFC 1321, FIPS 180-4 / NIST, RIPEMD-160 paper,
//! RFC 2202, RFC 4231, RFC 6070, RFC 7914, FIPS 197, BLAKE2 reference).

use rs_digest::blake2::{blake2s, blake2sp, Blake2s, Blake2sp};
use rs_digest::pbkdf2::{pbkdf2_sha1, pbkdf2_sha256};
use rs_digest::{
    ct_eq, Aes, AesCtrLe, Digest, HmacSha1, HmacSha256, Md5, Rmd160, Sha1, Sha224, Sha256, Sha384,
    Sha512,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn check<D: Digest>(input: &[u8], want: &str) {
    assert_eq!(hex(D::digest(input).as_ref()), want);
    // and streamed byte by byte through init/update/final
    let mut d = D::new();
    for b in input {
        d.update(std::slice::from_ref(b));
    }
    assert_eq!(hex(d.finalize().as_ref()), want);
}

const ABC448: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const ABC896: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

#[test]
fn md5_rfc1321() {
    check::<Md5>(b"", "d41d8cd98f00b204e9800998ecf8427e");
    check::<Md5>(b"a", "0cc175b9c0f1b6a831c399e269772661");
    check::<Md5>(b"abc", "900150983cd24fb0d6963f7d28e17f72");
    check::<Md5>(b"message digest", "f96b697d7cb7938d525a2f31aaf161d0");
    check::<Md5>(
        b"abcdefghijklmnopqrstuvwxyz",
        "c3fcd3d76192e4007dfb496cca67e13b",
    );
    check::<Md5>(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "d174ab98d277d9f5a5611c2c9f419d9f",
    );
    check::<Md5>(&b"1234567890".repeat(8), "57edf4a22be3c955ac49da2e2107b67a");
}

#[test]
fn sha1_nist() {
    check::<Sha1>(b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    check::<Sha1>(b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d");
    check::<Sha1>(ABC448, "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    check::<Sha1>(
        &vec![b'a'; 1_000_000],
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
    );
}

#[test]
fn sha2_nist() {
    check::<Sha224>(
        b"",
        "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
    );
    check::<Sha224>(
        b"abc",
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    );
    check::<Sha224>(
        ABC448,
        "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525",
    );
    check::<Sha256>(
        b"",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    check::<Sha256>(
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    check::<Sha256>(
        ABC448,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    );
    check::<Sha256>(
        &vec![b'a'; 1_000_000],
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
    );
    check::<Sha384>(
        b"",
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
    );
    check::<Sha384>(
        b"abc",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    );
    check::<Sha384>(
        ABC896,
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
    );
    check::<Sha512>(
        b"",
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    );
    check::<Sha512>(
        b"abc",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    check::<Sha512>(
        ABC896,
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    );
    check::<Sha512>(
        &vec![b'a'; 1_000_000],
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
    );
}

#[test]
fn rmd160_reference() {
    check::<Rmd160>(b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31");
    check::<Rmd160>(b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe");
    check::<Rmd160>(b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
    check::<Rmd160>(
        b"message digest",
        "5d0689ef49d2fae572b881b123a85ffa21595f36",
    );
    check::<Rmd160>(
        b"abcdefghijklmnopqrstuvwxyz",
        "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
    );
    check::<Rmd160>(ABC448, "12a053384a9c0c88e405a06c27dcf49ada62eb2b");
    check::<Rmd160>(
        &vec![b'a'; 1_000_000],
        "52783243c1697bdbe16d37f97f68f08325dc1528",
    );
}

#[test]
fn hmac_rfc2202_rfc4231() {
    assert_eq!(
        hex(&HmacSha1::mac(&[0x0b; 20], b"Hi There")),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    assert_eq!(
        hex(&HmacSha1::mac(b"Jefe", b"what do ya want for nothing?")),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    // key longer than the block size
    assert_eq!(
        hex(&HmacSha1::mac(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "aa4ae5e15272d00e95705637ce8a3b55ed402112"
    );
    assert_eq!(
        hex(&HmacSha256::mac(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hex(&HmacSha256::mac(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // reusing the context after finalize gives the same MAC
    let mut h = HmacSha1::new(b"Jefe");
    h.update(b"what do ya want for nothing?");
    let a = h.finalize();
    h.update(b"what do ya want for nothing?");
    assert_eq!(a, h.finalize());
}

#[test]
fn pbkdf2_rfc6070_rfc7914() {
    let mut dk = [0u8; 20];
    assert!(pbkdf2_sha1(b"password", b"salt", 1, &mut dk));
    assert_eq!(hex(&dk), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
    assert!(pbkdf2_sha1(b"password", b"salt", 2, &mut dk));
    assert_eq!(hex(&dk), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    assert!(pbkdf2_sha1(b"password", b"salt", 4096, &mut dk));
    assert_eq!(hex(&dk), "4b007901b765489abead49d926f721d065a429c1");
    let mut dk25 = [0u8; 25];
    assert!(pbkdf2_sha1(
        b"passwordPASSWORDpassword",
        b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
        4096,
        &mut dk25
    ));
    assert_eq!(
        hex(&dk25),
        "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"
    );
    let mut dk64 = [0u8; 64];
    assert!(pbkdf2_sha256(b"passwd", b"salt", 1, &mut dk64));
    assert_eq!(
        hex(&dk64),
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
    );
    assert!(!pbkdf2_sha1(b"p", b"s", 0, &mut dk));
}

#[test]
fn aes_fips197() {
    let pt = unhex("00112233445566778899aabbccddeeff");
    for (key, ct) in [
        (
            "000102030405060708090a0b0c0d0e0f",
            "69c4e0d86a7b0430d8cdb78070b4c55a",
        ),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "dda97ca4864cdfe06eaf70a0ec0d7191",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ] {
        let aes = Aes::new(&unhex(key)).unwrap();
        let mut b = [0u8; 16];
        b.copy_from_slice(&pt);
        aes.encrypt_block(&mut b);
        assert_eq!(hex(&b), ct);
        aes.decrypt_block(&mut b);
        assert_eq!(&b[..], &pt[..]);
    }
    assert!(Aes::new(&[0u8; 15]).is_err());
    assert!(Aes::new(&[0u8; 17]).is_err());
    assert!(AesCtrLe::new(&[0u8; 20]).is_err());
}

#[test]
fn aes_sp800_38a_cbc() {
    let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&unhex("000102030405060708090a0b0c0d0e0f"));
    let pt = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    let mut data = pt.clone();
    let aes = Aes::new(&key).unwrap();
    let mut civ = iv;
    assert!(aes.cbc_encrypt(&mut civ, &mut data));
    assert_eq!(
        hex(&data),
        "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
    );
    let mut civ = iv;
    assert!(aes.cbc_decrypt(&mut civ, &mut data));
    assert_eq!(data, pt);
    assert!(!aes.cbc_encrypt(&mut civ, &mut data[..17]));
    assert!(!aes.ecb_encrypt(&mut data[..31]));
}

#[test]
fn blake2s_reference() {
    let mut out = [0u8; 32];
    blake2s(&mut out, b"", b"").unwrap();
    assert_eq!(
        hex(&out),
        "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
    );
    blake2s(&mut out, b"abc", b"").unwrap();
    assert_eq!(
        hex(&out),
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    );
    blake2sp(&mut out, b"", b"").unwrap();
    assert_eq!(
        hex(&out),
        "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"
    );
    // keyed: key = 00..1f, empty message (first keyed KAT entry)
    let key: Vec<u8> = (0u8..32).collect();
    blake2s(&mut out, b"", &key).unwrap();
    assert_eq!(
        hex(&out),
        "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49"
    );
    // parameter checks and streaming object API
    assert!(Blake2s::new(0).is_err());
    assert!(Blake2s::new(33).is_err());
    assert!(Blake2s::new_keyed(32, b"").is_err());
    assert!(Blake2s::new_keyed(32, &[0u8; 33]).is_err());
    assert!(Blake2sp::new(0).is_err());
    let mut s = Blake2s::new(32).unwrap();
    s.update(b"abc");
    s.finalize(&mut out).unwrap();
    assert!(s.finalize(&mut out).is_err());
    let mut short = [0u8; 16];
    assert!(Blake2s::new(32).unwrap().finalize(&mut short).is_err());
}

#[test]
fn ct_eq_works() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
    assert!(ct_eq(b"", b""));
}
