//! C: libarchive/archive_write_set_format_zip.c
//!
//! ZIP writer: store, deflate, bzip2, lzma, xz and zstd; ZIP64; traditional PKWARE
//! encryption and WinZip AES (128/256).
//!
//! DEVIATION: the xz method always uses the single-threaded `lzma_stream_encoder`, even when
//! the `threads` option asks for more than one thread (the C library then uses
//! `lzma_stream_encoder_mt`, whose block layout differs).  Both produce valid xz streams.

#![allow(clippy::large_enum_variant)]

use crate::crc32::crc32;
use crate::endian::*;
use crate::entry::*;
use crate::error::*;
use crate::string::locale_charset;
use crate::string::sconv::StringConv;
use crate::time::unix_to_dos;
use crate::util::*;
use crate::write::format::entry_filetype_unsupported;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};
use rs_digest::{pbkdf2::pbkdf2_sha1, AesCtrLe, HmacSha1};
use rs_lzma::common::stream::Stream as LzmaStream;
use rs_lzma::common::types::{
    Action, Check, Filter, FilterOptions, LzmaOptions, Ret, LZMA_FILTER_LZMA1, LZMA_FILTER_LZMA2,
    LZMA_PRESET_EXTREME,
};
use rs_zstd::enc::ctx::CCtx;

const ZIP_ENTRY_FLAG_ENCRYPTED: i32 = 1 << 0;
const ZIP_ENTRY_FLAG_LZMA_EOPM: i32 = 1 << 1;
const ZIP_ENTRY_FLAG_DEFLATE_MAX: i32 = 1 << 1;
const ZIP_ENTRY_FLAG_DEFLATE_FAST: i32 = 1 << 2;
const ZIP_ENTRY_FLAG_DEFLATE_SUPER_FAST: i32 = (1 << 1) | (1 << 2);
const ZIP_ENTRY_FLAG_LENGTH_AT_END: i32 = 1 << 3;
const ZIP_ENTRY_FLAG_UTF8_NAME: i32 = 1 << 11;

const ZIP_4GB_MAX: i64 = 0xffff_ffff;
const ZIP_4GB_MAX_UNCOMPRESSED: i64 = 0xff00_0000;

const COMPRESSION_UNSPECIFIED: i32 = -1;
const COMPRESSION_STORE: i32 = 0;
const COMPRESSION_DEFLATE: i32 = 8;
const COMPRESSION_BZIP2: i32 = 12;
const COMPRESSION_LZMA: i32 = 14;
const COMPRESSION_ZSTD: i32 = 93;
const COMPRESSION_XZ: i32 = 95;
const COMPRESSION_DEFAULT: i32 = COMPRESSION_DEFLATE;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encryption {
    None,
    Traditional,
    WinzipAes128,
    WinzipAes256,
}

const TRAD_HEADER_SIZE: usize = 12;
const WINZIP_AES_ENCRYPTION: u16 = 99;
const WINZIP_AES128_HEADER_SIZE: i64 = 8 + 2;
const WINZIP_AES256_HEADER_SIZE: i64 = 16 + 2;
const AES_VENDOR_AE_1: u32 = 0x0001;
const AES_VENDOR_AE_2: u32 = 0x0002;
const AUTH_CODE_SIZE: usize = 10;

const ZIP_FLAG_AVOID_ZIP64: i32 = 1;
const ZIP_FLAG_FORCE_ZIP64: i32 = 2;
const ZIP_FLAG_EXPERIMENT_XL: i32 = 4;

/// liblzma 5.4.5 `LZMA_VERSION_MAJOR` / `LZMA_VERSION_MINOR`.
const LZMA_VERSION_MAJOR: u8 = 5;
const LZMA_VERSION_MINOR: u8 = 4;

/// `struct trad_enc_ctx`.
struct TradEncCtx {
    keys: [u32; 3],
}

impl TradEncCtx {
    // C: trad_enc_update_keys (archive_write_set_format_zip.c:2218)
    fn update_keys(&mut self, c: u8) {
        let crc = |c: u32, b: u8| crc32(c ^ 0xffff_ffff, &[b]) ^ 0xffff_ffff;
        self.keys[0] = crc(self.keys[0], c);
        self.keys[1] = self.keys[1]
            .wrapping_add(self.keys[0] & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        let t = ((self.keys[1] >> 24) & 0xff) as u8;
        self.keys[2] = crc(self.keys[2], t);
    }

    // C: trad_enc_decrypt_byte (archive_write_set_format_zip.c:2234)
    fn decrypt_byte(&self) -> u8 {
        let temp = self.keys[2] | 2;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }

    // C: trad_enc_encrypt_update (archive_write_set_format_zip.c:2241)
    fn encrypt_update(&mut self, input: &[u8], output: &mut [u8]) -> usize {
        let max = input.len().min(output.len());
        for i in 0..max {
            let t = input[i];
            output[i] = t ^ self.decrypt_byte();
            self.update_keys(t);
        }
        max
    }

    // C: archive_write_set_format_zip.c:2349 trad_enc_encrypt_update (Rust helper / trait glue)
    /// `trad_enc_encrypt_update` with `in == out`.
    fn encrypt_in_place(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            let t = *b;
            *b = t ^ self.decrypt_byte();
            self.update_keys(t);
        }
    }

    // C: trad_enc_init (archive_write_set_format_zip.c:2258)
    fn new(pw: &[u8]) -> TradEncCtx {
        let mut c = TradEncCtx {
            keys: [305_419_896, 591_751_049, 878_082_192],
        };
        for &b in pw {
            c.update_keys(b);
        }
        c
    }
}

/// The compression stream of the current entry (`zip->stream`).
enum Stream {
    None,
    Deflate(rs_zlib::Deflater),
    Bzip2(rs_bzip2::Compressor),
    Zstd(Box<CCtx>),
    Lzma(Box<LzmaStream>),
}

/// `struct zip` plus the `archive_write` glue.
struct ZipWriter {
    entry_offset: i64,
    entry_compressed_size: i64,
    entry_uncompressed_size: i64,
    entry_compressed_written: i64,
    entry_uncompressed_written: i64,
    entry_uncompressed_limit: i64,
    entry: Option<Entry>,
    entry_crc32: u32,
    entry_compression: i32,
    entry_encryption: Encryption,
    entry_flags: i32,
    tctx: Option<TradEncCtx>,
    trad_chkdat: u8,
    aes_vendor: u32,
    cctx: Option<AesCtrLe>,
    hctx: Option<HmacSha1>,

    /// Offset of the current central directory file header inside `cd`.
    file_header: usize,
    file_header_extra_offset: usize,
    fake_crc32: bool,

    /// The whole central directory (C keeps it in 64 KiB segments).
    cd: Vec<u8>,
    central_directory_entries: usize,

    written_bytes: i64,

    opt_sconv: Option<StringConv>,
    requested_compression: i32,
    compression_level: i16,
    encryption_type: Encryption,
    threads: i16,
    flags: i32,

    stream: Stream,
    /// The 64 KiB compression / encryption buffer (`zip->buf`, `zip->len_buf`).
    buf: Vec<u8>,
    /// `avail_out` bookkeeping: bytes already used in `buf` by the compressor.
    out_pos: usize,
    lzma_headers_to_write: bool,
    lzma_options: LzmaOptions,
}

// C: archive_write_set_format_zip.c:339 archive_write_zip_options (Rust helper / trait glue)
/// `strtoul(val, &endptr, 10)`: `(value, erange, endptr_at_end)`.
fn strtoul10(val: &str) -> (u64, bool, bool) {
    let b = val.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: u64 = 0;
    let mut over = false;
    while i < b.len() && b[i].is_ascii_digit() {
        match v
            .checked_mul(10)
            .and_then(|x| x.checked_add(u64::from(b[i] - b'0')))
        {
            Some(n) => v = n,
            None => over = true,
        }
        i += 1;
    }
    if i == start {
        // No digits: endptr = nptr.
        return (0, false, b.is_empty());
    }
    if over {
        return (u64::MAX, true, i == b.len());
    }
    if neg {
        v = v.wrapping_neg();
    }
    (v, false, i == b.len())
}

// C: archive_write_set_format_zip.c:777 is_all_ascii (Rust helper / trait glue)
/// `zip:` option names for `archive_write_zip_set_compression_*`.
fn is_all_ascii(p: &[u8]) -> bool {
    p.iter().all(|&c| c <= 127)
}

// C: archive_write_set_format_zip.c:2244 path_length (Rust helper / trait glue)
/// C string view: bytes up to the first NUL.
fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(n) => &b[..n],
        None => b,
    }
}

impl ZipWriter {
    // C: archive_write_set_format_zip (archive_write_set_format_zip.c:720)
    fn new() -> ZipWriter {
        ZipWriter {
            entry_offset: 0,
            entry_compressed_size: 0,
            entry_uncompressed_size: 0,
            entry_compressed_written: 0,
            entry_uncompressed_written: 0,
            entry_uncompressed_limit: 0,
            entry: None,
            entry_crc32: 0,
            entry_compression: 0,
            entry_encryption: Encryption::None,
            entry_flags: 0,
            tctx: None,
            trad_chkdat: 0,
            aes_vendor: 0,
            cctx: None,
            hctx: None,
            file_header: 0,
            file_header_extra_offset: 0,
            fake_crc32: false,
            cd: Vec::new(),
            central_directory_entries: 0,
            written_bytes: 0,
            opt_sconv: None,
            requested_compression: COMPRESSION_UNSPECIFIED,
            compression_level: 6,
            encryption_type: Encryption::None,
            threads: 1,
            flags: 0,
            stream: Stream::None,
            buf: vec![0u8; 65536],
            out_pos: 0,
            lzma_headers_to_write: false,
            lzma_options: LzmaOptions::default(),
        }
    }

    // C: real_crc32 / fake_crc32 (archive_write_set_format_zip.c:323)
    fn crc32func(&self, crc: u32, buf: &[u8]) -> u32 {
        if self.fake_crc32 {
            0
        } else {
            crc32(crc, buf)
        }
    }

    // C: archive_write_set_format_zip.c:289 cd_alloc (Rust helper / trait glue)
    /// `cd_alloc`: append `length` zero bytes to the central directory and return their offset.
    fn cd_alloc(&mut self, length: usize) -> usize {
        let at = self.cd.len();
        self.cd.resize(at + length, 0);
        at
    }

    // C: archive_write_set_format_zip.c:289 cd_alloc (Rust helper / trait glue)
    fn fh(&mut self) -> &mut [u8] {
        let at = self.file_header;
        &mut self.cd[at..at + 46]
    }

    // C: archive_write_set_format_zip.c:1477 archive_write_zip_data (Rust helper / trait glue)
    /// Encrypt `buf[..n]` in place with the active cipher (the repeated
    /// `if (tctx_valid) ... else if (cctx_valid) ...` blocks of the C).
    fn encrypt_buf(&mut self, n: usize) {
        if let Some(t) = self.tctx.as_mut() {
            t.encrypt_in_place(&mut self.buf[..n]);
        } else if let Some(c) = self.cctx.as_mut() {
            c.apply(&mut self.buf[..n]);
            if let Some(h) = self.hctx.as_mut() {
                h.update(&self.buf[..n]);
            }
        }
    }

    // C: archive_write_set_format_zip.c:1477 archive_write_zip_data (Rust helper / trait glue)
    /// Encrypt `input` into `buf` (the STORE / header paths); returns bytes produced.
    fn encrypt_into_buf(&mut self, input: &[u8]) -> usize {
        if let Some(t) = self.tctx.as_mut() {
            t.encrypt_update(input, &mut self.buf)
        } else {
            let c = self.cctx.as_mut().expect("cipher");
            let l = c.update(input, &mut self.buf);
            if let Some(h) = self.hctx.as_mut() {
                h.update(&self.buf[..l]);
            }
            l
        }
    }

    // C: init_traditional_pkware_encryption (archive_write_set_format_zip.c:2285)
    fn init_traditional_pkware_encryption(&mut self, ar: &mut ArchiveWrite) -> Status {
        let passphrase = match ar.get_passphrase() {
            Some(p) => p,
            None => {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Encryption needs passphrase");
                return Status::Failed;
            }
        };
        let mut key = [0u8; TRAD_HEADER_SIZE];
        if crate::random::archive_random(&mut key[..TRAD_HEADER_SIZE - 1]) != ARCHIVE_OK {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Can't generate random number for encryption",
            );
            return Status::Fatal;
        }
        let mut t = TradEncCtx::new(cstr(passphrase.as_bytes()));
        // Set the last key code which will be used as a check code
        // for verifying passphrase in decryption.
        key[TRAD_HEADER_SIZE - 1] = self.trad_chkdat;
        let mut key_encrypted = [0u8; TRAD_HEADER_SIZE];
        t.encrypt_update(&key, &mut key_encrypted);
        self.tctx = Some(t);
        // Write encrypted keys in the top of the file content.
        let ret = ar.write_output(&key_encrypted);
        if ret != Status::Ok {
            return ret;
        }
        self.written_bytes += TRAD_HEADER_SIZE as i64;
        self.entry_compressed_written += TRAD_HEADER_SIZE as i64;
        ret
    }

    // C: init_winzip_aes_encryption (archive_write_set_format_zip.c:2321)
    fn init_winzip_aes_encryption(&mut self, ar: &mut ArchiveWrite) -> Status {
        let passphrase = match ar.get_passphrase() {
            Some(p) => p,
            None => {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Encryption needs passphrase");
                return Status::Failed;
            }
        };
        let (salt_len, key_len) = if self.entry_encryption == Encryption::WinzipAes128 {
            (8usize, 16usize)
        } else {
            (16, 32)
        };
        let mut salt = [0u8; 16 + 2];
        if crate::random::archive_random(&mut salt[..salt_len]) != ARCHIVE_OK {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Can't generate random number for encryption",
            );
            return Status::Fatal;
        }
        let mut derived = [0u8; 32 * 2 + 2];
        let dk = &mut derived[..key_len * 2 + 2];
        if !pbkdf2_sha1(cstr(passphrase.as_bytes()), &salt[..salt_len], 1000, dk) {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Failed to process passphrase");
            return Status::Failed;
        }
        match AesCtrLe::new(&derived[..key_len]) {
            Ok(c) => self.cctx = Some(c),
            Err(_) => {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Failed to initialize AES CTR mode");
                return Status::Failed;
            }
        }
        self.hctx = Some(HmacSha1::new(&derived[key_len..key_len * 2]));

        // Set a password verification value after the 'salt'.
        salt[salt_len] = derived[key_len * 2];
        salt[salt_len + 1] = derived[key_len * 2 + 1];

        // Write encrypted keys in the top of the file content.
        let ret = ar.write_output(&salt[..salt_len + 2]);
        if ret != Status::Ok {
            return ret;
        }
        self.written_bytes += (salt_len + 2) as i64;
        self.entry_compressed_written += (salt_len + 2) as i64;
        Status::Ok
    }

    // C: archive_write_set_format_zip.c:1477 archive_write_zip_data (Rust helper / trait glue)
    /// Flush the full `buf` after the compressor filled it (the common body of the
    /// `avail_out == 0` branches in `archive_write_zip_data`).
    fn flush_full_buf(&mut self, ar: &mut ArchiveWrite) -> Status {
        let n = self.buf.len();
        self.encrypt_buf(n);
        let ret = ar.write_output(&self.buf);
        if ret != Status::Ok {
            return ret;
        }
        self.entry_compressed_written += n as i64;
        self.written_bytes += n as i64;
        self.out_pos = 0;
        Status::Ok
    }

    // C: archive_write_set_format_zip.c:1822 archive_write_zip_finish_entry (Rust helper / trait glue)
    /// The final partial buffer flush of `archive_write_zip_finish_entry`.
    fn flush_partial_buf(&mut self, ar: &mut ArchiveWrite, remainder: usize) -> Status {
        self.encrypt_buf(remainder);
        let ret = ar.write_output(&self.buf[..remainder]);
        if ret != Status::Ok {
            return ret;
        }
        self.entry_compressed_written += remainder as i64;
        self.written_bytes += remainder as i64;
        Status::Ok
    }

    // C: archive_write_set_format_zip.c:1477 archive_write_zip_data (Rust helper / trait glue)
    /// Write `data` through the encryption layer (STORE data, LZMA header).
    fn write_encrypted_store(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> Status {
        let mut rb = 0;
        while rb < data.len() {
            let l = self.encrypt_into_buf(&data[rb..]);
            let ret = ar.write_output(&self.buf[..l]);
            if ret != Status::Ok {
                return ret;
            }
            self.entry_compressed_written += l as i64;
            self.written_bytes += l as i64;
            rb += l;
        }
        Status::Ok
    }

    // C: copy_path (archive_write_set_format_zip.c:2161) / path_length (:2105)
    fn entry_path(&self) -> Option<Vec<u8>> {
        self.entry
            .as_ref()
            .and_then(|e| e.pathname())
            .map(|p| cstr(p).to_vec())
    }

    // C: path_length (archive_write_set_format_zip.c:2105)
    fn path_length(&self) -> usize {
        let e = self.entry.as_ref().expect("entry");
        match self.entry_path() {
            None => 0,
            Some(p) => {
                let mut len = p.len();
                if e.filetype() == AE_IFDIR && (p.is_empty() || p[len - 1] != b'/') {
                    len += 1; // Space for the trailing /
                }
                len
            }
        }
    }

    // C: write_path (archive_write_set_format_zip.c:2124)
    fn write_path(&self, ar: &mut ArchiveWrite) -> i64 {
        let e = self.entry.as_ref().expect("entry");
        let path = match self.entry_path() {
            None => return i64::from(ARCHIVE_FATAL),
            Some(p) => p,
        };
        let mut written = 0i64;
        if ar.write_output(&path) != Status::Ok {
            return i64::from(ARCHIVE_FATAL);
        }
        written += path.len() as i64;
        // Folders are recognized by a trailing slash.
        if e.filetype() == AE_IFDIR && (path.is_empty() || path[path.len() - 1] != b'/') {
            if ar.write_output(b"/") != Status::Ok {
                return i64::from(ARCHIVE_FATAL);
            }
            written += 1;
        }
        written
    }

    // C: archive_write_set_format_zip.c:789 archive_write_zip_header (Rust helper / trait glue)
    fn set_deflate_flags(&mut self) {
        match self.compression_level {
            1 | 2 => self.entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_SUPER_FAST,
            3 | 4 => self.entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_FAST,
            8 | 9 => self.entry_flags |= ZIP_ENTRY_FLAG_DEFLATE_MAX,
            _ => {}
        }
    }

    // C: archive_write_zip_header (archive_write_set_format_zip.c:788)
    fn header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        let mut local_header = [0u8; 32];
        let mut local_extra = [0u8; 144];
        let mut version_needed: u16 = 10;
        let mut ret2 = Status::Ok;
        let sconv = self.opt_sconv.as_ref().map(|_| ()); // get_sconv: default is NULL here
        let _ = sconv;

        // Ignore types of entries that we don't support.
        let etype = entry.filetype();
        if etype != AE_IFREG && etype != AE_IFDIR && etype != AE_IFLNK {
            entry_filetype_unsupported(ar, entry, "zip");
            return Status::Failed;
        }

        // If we're not using Zip64, reject large files.
        if self.flags & ZIP_FLAG_AVOID_ZIP64 != 0 {
            // Reject entries over 4GB.
            if entry.size_is_set() && entry.size() > ZIP_4GB_MAX {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Files > 4GB require Zip64 extensions");
                return Status::Failed;
            }
            // Reject entries if archive is > 4GB.
            if self.written_bytes > ZIP_4GB_MAX {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Archives > 4GB require Zip64 extensions",
                );
                return Status::Failed;
            }
        }

        // Only regular files can have size > 0.
        if etype != AE_IFREG {
            entry.set_size(0);
        }

        // Reset information from last entry.
        self.entry_offset = self.written_bytes;
        self.entry_uncompressed_limit = i64::MAX;
        // Zero size values implies that we're using a trailing data descriptor
        self.entry_compressed_size = 0;
        self.entry_uncompressed_size = 0;
        self.entry_compressed_written = 0;
        self.entry_uncompressed_written = 0;
        self.entry_flags = 0;
        self.entry_crc32 = self.crc32func(0, &[]);
        self.entry_encryption = Encryption::None;
        self.entry = None;

        self.tctx = None;
        self.cctx = None;
        self.hctx = None;

        if etype == AE_IFREG && (!entry.size_is_set() || entry.size() > 0) {
            match self.encryption_type {
                Encryption::Traditional | Encryption::WinzipAes128 | Encryption::WinzipAes256 => {
                    self.entry_flags |= ZIP_ENTRY_FLAG_ENCRYPTED;
                    self.entry_encryption = self.encryption_type;
                }
                Encryption::None => {}
            }
        }

        self.entry = Some(entry.clone());

        if let Some(sc) = self.opt_sconv.as_ref() {
            let ze = self.entry.as_mut().expect("entry");
            let (r, p) = ze.pathname_l(Some(sc));
            let p: Option<Vec<u8>> = p.map(|c| c.into_owned());
            if r != 0 {
                let name = String::from_utf8_lossy(ze.pathname().map_or(&b"(null)"[..], |p| p))
                    .into_owned();
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Can't translate Pathname '{}' to {}",
                        name,
                        sc.charset_name()
                    ),
                );
                ret2 = Status::Warn;
            }
            if let Some(p) = p.as_deref() {
                if !p.is_empty() {
                    ze.set_pathname(p);
                }
            }

            // There is no standard for symlink handling; we convert
            // it using the same character-set translation that we use
            // for filename.
            if etype == AE_IFLNK {
                let (r, p) = ze.symlink_l(Some(sc));
                let p: Option<Vec<u8>> = p.map(|c| c.into_owned());
                if r != 0 {
                    // No error if we can't convert.
                } else if let Some(p) = p.as_deref() {
                    if !p.is_empty() {
                        ze.set_symlink(p);
                    }
                }
            }
        }

        // If filename isn't ASCII and we can use UTF-8, set the UTF-8 flag.
        let path = match self.entry_path() {
            Some(p) => p,
            // DEVIATION: the C dereferences a NULL pathname here (crash); fail instead.
            None => {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Entry has no pathname");
                return Status::Fatal;
            }
        };
        if !is_all_ascii(&path) {
            if let Some(sc) = self.opt_sconv.as_ref() {
                if sc.charset_name() == "UTF-8" {
                    self.entry_flags |= ZIP_ENTRY_FLAG_UTF8_NAME;
                }
            } else if locale_charset() == "UTF-8" {
                self.entry_flags |= ZIP_ENTRY_FLAG_UTF8_NAME;
            }
        }
        let filename_length = self.path_length();

        // Determine appropriate compression and size for this entry.
        let mut slink: Option<Vec<u8>> = None;
        if etype == AE_IFLNK {
            let sl = self
                .entry
                .as_ref()
                .and_then(|e| e.symlink())
                .map(|s| cstr(s).to_vec());
            let slink_size = sl.as_ref().map_or(0, |s| s.len()) as i64;
            self.entry_uncompressed_limit = slink_size;
            self.entry_compressed_size = slink_size;
            self.entry_uncompressed_size = slink_size;
            self.entry_crc32 = self.crc32func(self.entry_crc32, sl.as_deref().unwrap_or(&[]));
            self.entry_compression = COMPRESSION_STORE;
            version_needed = version_needed.max(20);
            slink = sl;
        } else if etype != AE_IFREG {
            self.entry_compression = COMPRESSION_STORE;
            self.entry_uncompressed_limit = 0;
            version_needed = version_needed.max(20);
        } else if self.entry.as_ref().expect("entry").size_is_set() {
            let size = self.entry.as_ref().expect("entry").size();
            let mut additional_size: i64 = 0;

            self.entry_uncompressed_limit = size;
            self.entry_compression = self.requested_compression;
            if self.entry_compression == COMPRESSION_UNSPECIFIED {
                self.entry_compression = COMPRESSION_DEFAULT;
            }
            match self.entry_compression {
                COMPRESSION_STORE => {
                    self.entry_compressed_size = size;
                    self.entry_uncompressed_size = size;
                    version_needed = version_needed.max(10);
                }
                COMPRESSION_ZSTD => {
                    self.entry_uncompressed_size = size;
                    version_needed = version_needed.max(63);
                }
                COMPRESSION_LZMA => {
                    self.entry_uncompressed_size = size;
                    self.entry_flags |= ZIP_ENTRY_FLAG_LZMA_EOPM;
                    version_needed = version_needed.max(63);
                }
                COMPRESSION_XZ => {
                    self.entry_uncompressed_size = size;
                    version_needed = version_needed.max(63);
                }
                COMPRESSION_BZIP2 => {
                    self.entry_uncompressed_size = size;
                    version_needed = version_needed.max(46);
                }
                _ => {
                    // i.e. deflate compression
                    self.entry_uncompressed_size = size;
                    self.set_deflate_flags();
                    version_needed = version_needed.max(20);
                }
            }

            if self.entry_flags & ZIP_ENTRY_FLAG_ENCRYPTED != 0 {
                match self.entry_encryption {
                    Encryption::Traditional => {
                        additional_size = TRAD_HEADER_SIZE as i64;
                        version_needed = version_needed.max(20);
                    }
                    Encryption::WinzipAes128 => {
                        additional_size = WINZIP_AES128_HEADER_SIZE + AUTH_CODE_SIZE as i64;
                        version_needed = version_needed.max(20);
                    }
                    Encryption::WinzipAes256 => {
                        additional_size = WINZIP_AES256_HEADER_SIZE + AUTH_CODE_SIZE as i64;
                        version_needed = version_needed.max(20);
                    }
                    Encryption::None => {}
                }
                if self.entry_compression == COMPRESSION_STORE {
                    self.entry_compressed_size += additional_size;
                }
            }

            // Set Zip64 extension in any of the following cases
            // (this was suggested by discussion on info-zip-dev
            // mailing list):
            //  = Zip64 is being forced by user
            //  = File is over 4GiB uncompressed
            //    (including encryption header, if any)
            //  = File is close to 4GiB and is being compressed
            //    (compression might make file larger)
            if (self.flags & ZIP_FLAG_FORCE_ZIP64 != 0)
                || (self.entry_uncompressed_size + additional_size > ZIP_4GB_MAX)
                || (self.entry_uncompressed_size > ZIP_4GB_MAX_UNCOMPRESSED
                    && self.entry_compression != COMPRESSION_STORE)
            {
                version_needed = version_needed.max(45);
            }

            // We may know the size, but never the CRC.
            self.entry_flags |= ZIP_ENTRY_FLAG_LENGTH_AT_END;
        } else {
            // We don't know the size. Use the default
            // compression unless specified otherwise.
            self.entry_compression = self.requested_compression;
            if self.entry_compression == COMPRESSION_UNSPECIFIED {
                self.entry_compression = COMPRESSION_DEFAULT;
            }

            self.entry_flags |= ZIP_ENTRY_FLAG_LENGTH_AT_END;
            if self.flags & ZIP_FLAG_AVOID_ZIP64 == 0 {
                // We might use zip64 extensions, so require 4.5
                version_needed = version_needed.max(45);
            }
            match self.entry_compression {
                COMPRESSION_STORE => version_needed = version_needed.max(10),
                COMPRESSION_ZSTD => version_needed = version_needed.max(63),
                COMPRESSION_LZMA => {
                    self.entry_flags |= ZIP_ENTRY_FLAG_LZMA_EOPM;
                    version_needed = version_needed.max(63);
                }
                COMPRESSION_XZ => version_needed = version_needed.max(63),
                COMPRESSION_BZIP2 => version_needed = version_needed.max(46),
                _ => {
                    // i.e. deflate compression
                    self.set_deflate_flags();
                    version_needed = version_needed.max(20);
                }
            }

            if self.entry_flags & ZIP_ENTRY_FLAG_ENCRYPTED != 0
                && self.entry_encryption != Encryption::None
            {
                version_needed = version_needed.max(20);
            }
        }

        let ze_mtime = self.entry.as_ref().expect("entry").mtime();
        let aes = matches!(
            self.entry_encryption,
            Encryption::WinzipAes128 | Encryption::WinzipAes256
        );

        // Format the local header.
        local_header[..4].copy_from_slice(b"PK\x03\x04");
        archive_le16enc(&mut local_header[4..], version_needed);
        archive_le16enc(&mut local_header[6..], self.entry_flags as u16);
        if aes {
            archive_le16enc(&mut local_header[8..], WINZIP_AES_ENCRYPTION);
        } else {
            archive_le16enc(&mut local_header[8..], self.entry_compression as u16);
        }
        archive_le32enc(&mut local_header[10..], unix_to_dos(ze_mtime));
        if self.entry_flags & ZIP_ENTRY_FLAG_LENGTH_AT_END == 0 {
            archive_le32enc(&mut local_header[14..], self.entry_crc32);
            archive_le32enc(&mut local_header[18..], self.entry_compressed_size as u32);
            archive_le32enc(&mut local_header[22..], self.entry_uncompressed_size as u32);
        }
        archive_le16enc(&mut local_header[26..], filename_length as u16);

        if self.entry_encryption == Encryption::Traditional {
            if self.entry_flags & ZIP_ENTRY_FLAG_LENGTH_AT_END != 0 {
                self.trad_chkdat = local_header[11];
            } else {
                self.trad_chkdat = local_header[17];
            }
        }

        // Format as much of central directory file header as we can:
        self.file_header = self.cd_alloc(46);
        self.central_directory_entries += 1;
        let mode = self.entry.as_ref().expect("entry").mode();
        let entry_compression = self.entry_compression;
        let entry_flags = self.entry_flags;
        {
            let fh = self.fh();
            fh[..4].copy_from_slice(b"PK\x01\x02");
            // "Made by PKZip 2.0 on Unix."
            archive_le16enc(&mut fh[4..], 3 * 256 + version_needed);
            archive_le16enc(&mut fh[6..], version_needed);
            archive_le16enc(&mut fh[8..], entry_flags as u16);
            if aes {
                archive_le16enc(&mut fh[10..], WINZIP_AES_ENCRYPTION);
            } else {
                archive_le16enc(&mut fh[10..], entry_compression as u16);
            }
            archive_le32enc(&mut fh[12..], unix_to_dos(ze_mtime));
            archive_le16enc(&mut fh[28..], filename_length as u16);
            // Following Info-Zip, store mode in the "external attributes" field.
            archive_le32enc(&mut fh[38..], mode << 16);
        }
        let e_off = self.cd_alloc(filename_length);
        {
            // C: archive_write_set_format_zip.c:2293 copy_path
            let mut p = path.clone();
            if etype == AE_IFDIR && (p.is_empty() || p[p.len() - 1] != b'/') {
                p.push(b'/');
            }
            self.cd[e_off..e_off + p.len()].copy_from_slice(&p);
        }

        // Format extra data.
        let mut e = 0usize;

        // First, extra blocks that are the same between
        // the local file header and the central directory.
        // We format them once and then duplicate them.

        // ux Unix extra data, length 11, version 1
        if entry.uid_is_set() || entry.gid_is_set() {
            // TODO: If uid < 64k, use 2 bytes, ditto for gid.
            local_extra[e..e + 5].copy_from_slice(b"ux\x0b\x00\x01");
            e += 5;
            local_extra[e] = 4; // Length of following UID
            e += 1;
            archive_le32enc(&mut local_extra[e..], entry.uid() as u32);
            e += 4;
            local_extra[e] = 4; // Length of following GID
            e += 1;
            archive_le32enc(&mut local_extra[e..], entry.gid() as u32);
            e += 4;
        }

        // AES extra data field: WinZIP AES information, ID=0x9901
        if self.entry_flags & ZIP_ENTRY_FLAG_ENCRYPTED != 0 && aes {
            local_extra[e..e + 8].copy_from_slice(b"\x01\x99\x07\x00\x01\x00AE");
            // AES vendor version AE-2 does not store a CRC.
            // WinZip 11 uses AE-1, which does store the CRC,
            // but it does not store the CRC when the file size
            // is less than 20 bytes. So we simulate what
            // WinZip 11 does.
            // NOTE: WinZip 9.0 and 10.0 uses AE-2 by default.
            let ze = self.entry.as_ref().expect("entry");
            if ze.size_is_set() && ze.size() < 20 {
                archive_le16enc(&mut local_extra[e + 4..], AES_VENDOR_AE_2 as u16);
                self.aes_vendor = AES_VENDOR_AE_2; // no CRC.
            } else {
                self.aes_vendor = AES_VENDOR_AE_1;
            }
            e += 8;
            // AES encryption strength.
            local_extra[e] = if self.entry_encryption == Encryption::WinzipAes128 {
                1
            } else {
                3
            };
            e += 1;
            // Actual compression method.
            archive_le16enc(&mut local_extra[e..], self.entry_compression as u16);
            e += 2;
        }

        // Copy ux, AES-extra into central directory as well.
        self.file_header_extra_offset = self.cd.len();
        let cd_extra = self.cd_alloc(e);
        self.cd[cd_extra..cd_extra + e].copy_from_slice(&local_extra[..e]);

        // Following extra blocks vary between local header and
        // central directory. These are the local header versions.
        // Central directory versions get formatted in
        // archive_write_zip_finish_entry() below.

        // UT timestamp: length depends on what timestamps are set.
        // This header appears in the Central Directory also, but
        // according to Info-Zip specification, the CD form
        // only holds mtime, so we format it separately.
        if entry.mtime_is_set() || entry.atime_is_set() || entry.ctime_is_set() {
            let ut = e;
            local_extra[e..e + 4].copy_from_slice(b"UT\x00\x00");
            e += 4;
            local_extra[e] = u8::from(entry.mtime_is_set())
                | (u8::from(entry.atime_is_set()) << 1)
                | (u8::from(entry.ctime_is_set()) << 2);
            e += 1;
            if entry.mtime_is_set() {
                archive_le32enc(&mut local_extra[e..], entry.mtime() as u32);
                e += 4;
            }
            if entry.atime_is_set() {
                archive_le32enc(&mut local_extra[e..], entry.atime() as u32);
                e += 4;
            }
            if entry.ctime_is_set() {
                archive_le32enc(&mut local_extra[e..], entry.ctime() as u32);
                e += 4;
            }
            archive_le16enc(&mut local_extra[ut + 2..], (e - ut - 4) as u16);
        }

        // Note about Zip64 Extended Information Extra Field:
        // Because libarchive always writes in a streaming
        // fashion, we never know the CRC when we're writing
        // the local header.  So we have to use length-at-end, which
        // prevents us from putting size information into a Zip64
        // extra field.  However, apparently some readers find it
        // a helpful clue to have an empty such field so they
        // can expect a 64-bit length-at-end marker.
        if self.entry.as_ref().expect("entry").size_is_set()
            && (self.entry_uncompressed_size > ZIP_4GB_MAX
                || self.entry_compressed_size > ZIP_4GB_MAX)
        {
            // Header ID 0x0001, size 0
            local_extra[e..e + 4].copy_from_slice(b"\x01\x00\x00\x00");
            e += 4;
        }

        if self.flags & ZIP_FLAG_EXPERIMENT_XL != 0 {
            // Experimental 'xl' extension to improve streaming.
            let external_info = e;
            let included = 7u8;
            local_extra[e..e + 4].copy_from_slice(b"xl\x00\x00"); // 0x6c65 + 2-byte length
            e += 4;
            local_extra[e] = included; // bitmap of included fields
            e += 1;
            if included & 1 != 0 {
                // "Version created by"
                archive_le16enc(&mut local_extra[e..], 3 * 256 + version_needed);
                e += 2;
            }
            if included & 2 != 0 {
                archive_le16enc(&mut local_extra[e..], 0); // internal file attributes
                e += 2;
            }
            if included & 4 != 0 {
                // external file attributes
                archive_le32enc(&mut local_extra[e..], mode << 16);
                e += 4;
            }
            archive_le16enc(
                &mut local_extra[external_info + 2..],
                (e - (external_info + 4)) as u16,
            );
        }

        // Update local header with size of extra data and write it all out:
        archive_le16enc(&mut local_header[28..], e as u16);

        if ar.write_output(&local_header[..30]) != Status::Ok {
            return Status::Fatal;
        }
        self.written_bytes += 30;

        let ret = self.write_path(ar);
        if ret <= i64::from(ARCHIVE_OK) {
            return Status::Fatal;
        }
        self.written_bytes += ret;

        if ar.write_output(&local_extra[..e]) != Status::Ok {
            return Status::Fatal;
        }
        self.written_bytes += e as i64;

        // For symlinks, write the body now.
        if let Some(sl) = slink.as_deref() {
            if ar.write_output(sl) != Status::Ok {
                return Status::Fatal;
            }
            self.entry_compressed_written += sl.len() as i64;
            self.entry_uncompressed_written += sl.len() as i64;
            self.written_bytes += sl.len() as i64;
        }

        self.out_pos = 0;
        match self.entry_compression {
            COMPRESSION_DEFLATE => {
                match rs_zlib::Deflater::new(
                    i32::from(self.compression_level),
                    rs_zlib::Z_DEFLATED,
                    -15,
                    8,
                    rs_zlib::Z_DEFAULT_STRATEGY,
                ) {
                    Ok(d) => self.stream = Stream::Deflate(d),
                    Err(_) => {
                        ar.set_error(ENOMEM, "Can't init deflate compressor");
                        return Status::Fatal;
                    }
                }
            }
            COMPRESSION_BZIP2 => {
                match rs_bzip2::Compressor::new(i32::from(self.compression_level), 0, 0) {
                    Ok(c) => self.stream = Stream::Bzip2(c),
                    Err(_) => {
                        ar.set_error(ENOMEM, "Can't init bzip2 compressor");
                        return Status::Fatal;
                    }
                }
            }
            COMPRESSION_ZSTD => {
                // Libzstd, contrary to many compression libraries, doesn't use
                // zlib's 0 to 9 scale and its negative scale is way bigger than
                // its positive one. So setting 1 as the lowest allowed compression
                // level and rescaling to 2 to 9 to libzstd's positive scale.
                let lvl = i32::from(self.compression_level);
                let zstd_level = if lvl == 1 {
                    rs_zstd::enc::params::zstd_min_clevel()
                } else {
                    (lvl - 1) * rs_zstd::enc::params::ZSTD_MAX_CLEVEL / 8
                };
                let mut c = Box::new(CCtx::new());
                if c.init_cstream(zstd_level).is_err() {
                    ar.set_error(ENOMEM, "Can't init zstd compressor");
                    return Status::Fatal;
                }
                // Asking for the multi-threaded compressor is a no-op in zstd if
                // it's not supported, so no need to explicitly check for it
                let _ =
                    c.set_parameter(rs_zstd::enc::params::C_NB_WORKERS, i32::from(self.threads));
                self.stream = Stream::Zstd(c);
            }
            COMPRESSION_LZMA => {
                // Set compression level 9 as the no-holds barred one
                let preset = if self.compression_level == 9 {
                    LZMA_PRESET_EXTREME | self.compression_level as u32
                } else {
                    self.compression_level as u32
                };
                // Forcibly setting up the encoder to use the LZMA1 variant, as
                // it is the one LZMA Alone uses.
                let mut opts = LzmaOptions::default();
                rs_lzma::common::presets::lzma_lzma_preset(&mut opts, preset);
                self.lzma_options = opts.clone();
                let filters = [Filter {
                    id: LZMA_FILTER_LZMA1,
                    options: FilterOptions::Lzma(opts),
                }];
                self.lzma_headers_to_write = true;
                // We'll be writing the headers ourselves, so using the raw encoder
                let mut s = Box::new(LzmaStream::new());
                if s.raw_encoder(&filters) != Ret::Ok {
                    ar.set_error(ENOMEM, "Can't init lzma compressor");
                    return Status::Fatal;
                }
                self.stream = Stream::Lzma(s);
            }
            COMPRESSION_XZ => {
                let preset = if self.compression_level == 9 {
                    LZMA_PRESET_EXTREME | self.compression_level as u32
                } else {
                    self.compression_level as u32
                };
                let mut opts = LzmaOptions::default();
                rs_lzma::common::presets::lzma_lzma_preset(&mut opts, preset);
                self.lzma_options = opts.clone();
                // XZ uses LZMA2. The XZ check will be arbitrarily set to none: ZIP already
                // has a CRC-32 check of its own.
                let filters = [Filter {
                    id: LZMA_FILTER_LZMA2,
                    options: FilterOptions::Lzma(opts),
                }];
                let mut s = Box::new(LzmaStream::new());
                if s.stream_encoder(&filters, Check(0)) != Ret::Ok {
                    ar.set_error(ENOMEM, "Can't init xz compressor");
                    return Status::Fatal;
                }
                self.stream = Stream::Lzma(s);
            }
            _ => {}
        }

        ret2
    }

    // C: archive_write_zip_data (archive_write_set_format_zip.c:1476)
    fn data(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let mut s = buff.len();
        if s as i64 > self.entry_uncompressed_limit {
            s = self.entry_uncompressed_limit as usize;
        }
        self.entry_uncompressed_written += s as i64;

        if s == 0 {
            return 0;
        }
        let buff = &buff[..s];

        if self.entry_flags & ZIP_ENTRY_FLAG_ENCRYPTED != 0 {
            match self.entry_encryption {
                Encryption::Traditional => {
                    // Initialize traditional PKWARE encryption context.
                    if self.tctx.is_none() {
                        let ret = self.init_traditional_pkware_encryption(ar);
                        if ret != Status::Ok {
                            return ret.code() as isize;
                        }
                    }
                }
                Encryption::WinzipAes128 | Encryption::WinzipAes256 => {
                    if self.cctx.is_none() {
                        let ret = self.init_winzip_aes_encryption(ar);
                        if ret != Status::Ok {
                            return ret.code() as isize;
                        }
                    }
                }
                Encryption::None => {}
            }
        }

        match self.entry_compression {
            COMPRESSION_STORE => {
                if self.tctx.is_some() || self.cctx.is_some() {
                    let ret = self.write_encrypted_store(ar, buff);
                    if ret != Status::Ok {
                        return ret.code() as isize;
                    }
                } else {
                    let ret = ar.write_output(buff);
                    if ret != Status::Ok {
                        return ret.code() as isize;
                    }
                    self.written_bytes += s as i64;
                    self.entry_compressed_written += s as i64;
                }
            }
            COMPRESSION_DEFLATE => {
                let mut input = buff;
                loop {
                    let (r, cin, cout) = match &mut self.stream {
                        Stream::Deflate(d) => {
                            d.deflate(input, &mut self.buf[self.out_pos..], rs_zlib::Z_NO_FLUSH)
                        }
                        _ => return ARCHIVE_FATAL as isize,
                    };
                    input = &input[cin..];
                    self.out_pos += cout;
                    if r == rs_zlib::Z_STREAM_ERROR {
                        return ARCHIVE_FATAL as isize;
                    }
                    if self.out_pos == self.buf.len() {
                        let ret = self.flush_full_buf(ar);
                        if ret != Status::Ok {
                            return ret.code() as isize;
                        }
                    }
                    if input.is_empty() {
                        break;
                    }
                }
            }
            COMPRESSION_ZSTD => {
                let mut inp = rs_zstd::common::buffer::InBuffer::new(buff);
                loop {
                    let full = {
                        let c = match &mut self.stream {
                            Stream::Zstd(c) => c,
                            _ => return ARCHIVE_FATAL as isize,
                        };
                        let mut out = rs_zstd::common::buffer::OutBuffer {
                            dst: &mut self.buf[..],
                            pos: self.out_pos,
                        };
                        let r = c.compress_stream(&mut out, &mut inp);
                        self.out_pos = out.pos;
                        if r.is_err() {
                            return ARCHIVE_FATAL as isize;
                        }
                        self.out_pos == self.buf.len()
                    };
                    if full {
                        let ret = self.flush_full_buf(ar);
                        if ret != Status::Ok {
                            return ret.code() as isize;
                        }
                    }
                    if inp.pos == inp.src.len() {
                        break;
                    }
                }
            }
            COMPRESSION_BZIP2 => {
                let mut input = buff;
                loop {
                    let r = match &mut self.stream {
                        Stream::Bzip2(c) => {
                            c.compress(input, &mut self.buf[self.out_pos..], rs_bzip2::BZ_RUN)
                        }
                        _ => return ARCHIVE_FATAL as isize,
                    };
                    input = &input[r.consumed..];
                    self.out_pos += r.produced;
                    if r.status != rs_bzip2::BZ_RUN_OK {
                        return ARCHIVE_FATAL as isize;
                    }
                    if self.out_pos == self.buf.len() {
                        let ret = self.flush_full_buf(ar);
                        if ret != Status::Ok {
                            return ret.code() as isize;
                        }
                    }
                    if input.is_empty() {
                        break;
                    }
                }
            }
            COMPRESSION_LZMA | COMPRESSION_XZ => {
                if self.entry_compression == COMPRESSION_LZMA && self.lzma_headers_to_write {
                    // LZMA Alone and ZIP's LZMA format (i.e. id 14) are almost the same;
                    // ZIP's format has two version bytes, the size of the lzma_params (5)
                    // and the 5-byte params blob, but no uncompressed_size field.
                    let mut hb = [0u8; 9];
                    hb[0] = LZMA_VERSION_MAJOR;
                    hb[1] = LZMA_VERSION_MINOR;
                    hb[2] = 5;
                    let o = &self.lzma_options;
                    hb[4] = ((o.pb * 5 + o.lp) * 9 + o.lc) as u8;
                    archive_le32enc(&mut hb[5..], o.dict_size);
                    if self.tctx.is_some() || self.cctx.is_some() {
                        let ret = self.write_encrypted_store(ar, &hb);
                        if ret != Status::Ok {
                            return ret.code() as isize;
                        }
                    } else {
                        let ret = ar.write_output(&hb);
                        if ret != Status::Ok {
                            return ret.code() as isize;
                        }
                        self.written_bytes += 9;
                        self.entry_compressed_written += 9;
                    }
                    self.lzma_headers_to_write = false;
                }
                let mut input = buff;
                loop {
                    let (r, cin, cout) = match &mut self.stream {
                        Stream::Lzma(s) => {
                            s.code(Action::Run, input, &mut self.buf[self.out_pos..])
                        }
                        _ => return ARCHIVE_FATAL as isize,
                    };
                    input = &input[cin..];
                    self.out_pos += cout;
                    if r == Ret::MemError {
                        return ARCHIVE_FATAL as isize;
                    }
                    if self.out_pos == self.buf.len() {
                        let ret = self.flush_full_buf(ar);
                        if ret != Status::Ok {
                            return ret.code() as isize;
                        }
                    }
                    if input.is_empty() {
                        break;
                    }
                }
            }
            _ => {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid ZIP compression type");
                return ARCHIVE_FATAL as isize;
            }
        }

        self.entry_uncompressed_limit -= s as i64;
        if self.cctx.is_none() || self.aes_vendor != AES_VENDOR_AE_2 {
            self.entry_crc32 = self.crc32func(self.entry_crc32, buff);
        }
        s as isize
    }

    // C: archive_write_zip_finish_entry (archive_write_set_format_zip.c:1821)
    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        let len_buf = self.buf.len();
        match self.entry_compression {
            COMPRESSION_DEFLATE => loop {
                let (r, _cin, cout) = match &mut self.stream {
                    Stream::Deflate(d) => {
                        d.deflate(&[], &mut self.buf[self.out_pos..], rs_zlib::Z_FINISH)
                    }
                    _ => return Status::Fatal,
                };
                self.out_pos += cout;
                if r == rs_zlib::Z_STREAM_ERROR {
                    return Status::Fatal;
                }
                let remainder = self.out_pos;
                let ret = self.flush_partial_buf(ar, remainder);
                if ret != Status::Ok {
                    self.stream = Stream::None;
                    return ret;
                }
                let avail_out = len_buf - self.out_pos;
                self.out_pos = 0;
                if avail_out != 0 {
                    break;
                }
            },
            COMPRESSION_BZIP2 => {
                let mut finishing = true;
                while finishing {
                    let r = match &mut self.stream {
                        Stream::Bzip2(c) => {
                            c.compress(&[], &mut self.buf[self.out_pos..], rs_bzip2::BZ_FINISH)
                        }
                        _ => return Status::Fatal,
                    };
                    self.out_pos += r.produced;
                    if r.status == rs_bzip2::BZ_STREAM_END {
                        finishing = false;
                    } else if r.status != rs_bzip2::BZ_RUN_OK && r.status != rs_bzip2::BZ_FINISH_OK
                    {
                        return Status::Fatal;
                    }
                    let remainder = self.out_pos;
                    let ret = self.flush_partial_buf(ar, remainder);
                    if ret != Status::Ok {
                        self.stream = Stream::None;
                        return ret;
                    }
                    if len_buf - self.out_pos != 0 {
                        finishing = false;
                    }
                    self.out_pos = 0;
                }
                self.stream = Stream::None;
            }
            COMPRESSION_ZSTD => {
                let mut finishing = true;
                while finishing {
                    let (zret, pos) = {
                        let c = match &mut self.stream {
                            Stream::Zstd(c) => c,
                            _ => return Status::Fatal,
                        };
                        let mut out = rs_zstd::common::buffer::OutBuffer {
                            dst: &mut self.buf[..],
                            pos: self.out_pos,
                        };
                        let r = c.end_stream(&mut out);
                        (r, out.pos)
                    };
                    self.out_pos = pos;
                    match zret {
                        Ok(0) => finishing = false,
                        Ok(_) => {}
                        Err(_) => return Status::Fatal,
                    }
                    let remainder = self.out_pos;
                    let ret = self.flush_partial_buf(ar, remainder);
                    if ret != Status::Ok {
                        self.stream = Stream::None;
                        return ret;
                    }
                    if self.out_pos != len_buf {
                        finishing = false;
                    }
                    self.out_pos = 0;
                }
                self.stream = Stream::None;
            }
            COMPRESSION_LZMA | COMPRESSION_XZ => {
                // XZ and LZMA share clean-up code
                let mut finishing = true;
                while finishing {
                    let (r, _cin, cout) = match &mut self.stream {
                        Stream::Lzma(s) => {
                            s.code(Action::Finish, &[], &mut self.buf[self.out_pos..])
                        }
                        _ => return Status::Fatal,
                    };
                    self.out_pos += cout;
                    if r == Ret::StreamEnd {
                        finishing = false;
                    } else if r == Ret::MemError {
                        return Status::Fatal;
                    }
                    let remainder = self.out_pos;
                    let ret = self.flush_partial_buf(ar, remainder);
                    if ret != Status::Ok {
                        self.stream = Stream::None;
                        return ret;
                    }
                    if len_buf - self.out_pos != 0 {
                        finishing = false;
                    }
                    self.out_pos = 0;
                }
                self.stream = Stream::None;
            }
            _ => {}
        }
        if let Some(h) = self.hctx.as_mut() {
            let hmac = h.finalize();
            let ret = ar.write_output(&hmac[..AUTH_CODE_SIZE]);
            if ret != Status::Ok {
                return ret;
            }
            self.entry_compressed_written += AUTH_CODE_SIZE as i64;
            self.written_bytes += AUTH_CODE_SIZE as i64;
        }

        // Write trailing data descriptor.
        if self.entry_flags & ZIP_ENTRY_FLAG_LENGTH_AT_END != 0 {
            let mut d = [0u8; 24];
            d[..4].copy_from_slice(b"PK\x07\x08");
            if self.cctx.is_some() && self.aes_vendor == AES_VENDOR_AE_2 {
                archive_le32enc(&mut d[4..], 0); // no CRC.
            } else {
                archive_le32enc(&mut d[4..], self.entry_crc32);
            }
            let ret;
            if self.entry_compressed_written > ZIP_4GB_MAX
                || self.entry_uncompressed_written > ZIP_4GB_MAX
                || self.flags & ZIP_FLAG_FORCE_ZIP64 != 0
            {
                archive_le64enc(&mut d[8..], self.entry_compressed_written as u64);
                archive_le64enc(&mut d[16..], self.entry_uncompressed_written as u64);
                ret = ar.write_output(&d[..24]);
                self.written_bytes += 24;
            } else {
                archive_le32enc(&mut d[8..], self.entry_compressed_written as u32);
                archive_le32enc(&mut d[12..], self.entry_uncompressed_written as u32);
                ret = ar.write_output(&d[..16]);
                self.written_bytes += 16;
            }
            if ret != Status::Ok {
                return Status::Fatal;
            }
        }

        // UT timestamp: Info-Zip specifies that _only_ the mtime should
        // be recorded here; ctime and atime are also included in the
        // local file descriptor.
        let (mtime_set, mtime) = {
            let ze = self.entry.as_ref().expect("entry");
            (ze.mtime_is_set(), ze.mtime())
        };
        if mtime_set {
            let mut ut = [0u8; 9];
            ut[..5].copy_from_slice(b"UT\x05\x00\x01");
            archive_le32enc(&mut ut[5..], mtime as u32);
            let ud = self.cd_alloc(9);
            self.cd[ud..ud + 9].copy_from_slice(&ut);
        }

        // Fill in size information in the central directory entry.
        // Fix up central directory file header.
        let no_crc = self.cctx.is_some() && self.aes_vendor == AES_VENDOR_AE_2;
        let crc = if no_crc { 0 } else { self.entry_crc32 };
        let (cw, uw, eo) = (
            self.entry_compressed_written,
            self.entry_uncompressed_written,
            self.entry_offset,
        );
        let extra_len = (self.cd.len() - self.file_header_extra_offset) as u16;
        {
            let fh = self.fh();
            archive_le32enc(&mut fh[16..], crc);
            // Truncate to 32 bits; we'll fix up below.
            archive_le32enc(&mut fh[20..], cw as u32);
            archive_le32enc(&mut fh[24..], uw as u32);
            archive_le16enc(&mut fh[30..], extra_len);
            archive_le32enc(&mut fh[42..], eo as u32);
        }

        // If any of the values immediately above are too large, we'll
        // need to put the corresponding value in a Zip64 extra field
        // and set the central directory value to 0xffffffff as a flag.
        if cw >= ZIP_4GB_MAX || uw >= ZIP_4GB_MAX || eo > ZIP_4GB_MAX {
            let mut zip64 = [0u8; 32];
            let mut z = 0usize;
            zip64[..4].copy_from_slice(b"\x01\x00\x00\x00");
            z += 4;
            if uw >= ZIP_4GB_MAX {
                archive_le32enc(&mut self.fh()[24..], ZIP_4GB_MAX as u32);
                archive_le64enc(&mut zip64[z..], uw as u64);
                z += 8;
            }
            if cw >= ZIP_4GB_MAX {
                archive_le32enc(&mut self.fh()[20..], ZIP_4GB_MAX as u32);
                archive_le64enc(&mut zip64[z..], cw as u64);
                z += 8;
            }
            if eo >= ZIP_4GB_MAX {
                archive_le32enc(&mut self.fh()[42..], ZIP_4GB_MAX as u32);
                archive_le64enc(&mut zip64[z..], eo as u64);
                z += 8;
            }
            archive_le16enc(&mut zip64[2..], (z - 4) as u16);
            let zd = self.cd_alloc(z);
            self.cd[zd..zd + z].copy_from_slice(&zip64[..z]);
            // Zip64 means version needs to be set to at least 4.5
            if archive_le16dec(&self.fh()[6..]) < 45 {
                archive_le16enc(&mut self.fh()[6..], 45);
            }
        }

        // Fix up central directory file header.
        let extra_len = (self.cd.len() - self.file_header_extra_offset) as u16;
        let fh = self.fh();
        archive_le32enc(&mut fh[16..], crc);
        archive_le32enc(&mut fh[20..], cw.min(ZIP_4GB_MAX) as u32);
        archive_le32enc(&mut fh[24..], uw.min(ZIP_4GB_MAX) as u32);
        archive_le16enc(&mut fh[30..], extra_len);
        archive_le32enc(&mut fh[42..], eo.min(ZIP_4GB_MAX) as u32);

        Status::Ok
    }

    // C: archive_write_zip_close (archive_write_set_format_zip.c:2124)
    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        let mut buff = [0u8; 64];

        let offset_start = self.written_bytes;
        let cd = std::mem::take(&mut self.cd);
        // The C writes the central directory segment by segment (64 KiB each); the byte
        // stream is the same.
        if !cd.is_empty() && ar.write_output(&cd) != Status::Ok {
            return Status::Fatal;
        }
        self.written_bytes += cd.len() as i64;
        let offset_end = self.written_bytes;

        // If central dir info is too large, write Zip64 end-of-cd
        if offset_end - offset_start > ZIP_4GB_MAX
            || offset_start > ZIP_4GB_MAX
            || self.central_directory_entries > 0xffff
            || self.flags & ZIP_FLAG_FORCE_ZIP64 != 0
        {
            // Zip64 end-of-cd record
            buff[..56].fill(0);
            buff[..4].copy_from_slice(b"PK\x06\x06");
            archive_le64enc(&mut buff[4..], 44);
            archive_le16enc(&mut buff[12..], 45);
            archive_le16enc(&mut buff[14..], 45);
            // This is disk 0 of 0.
            archive_le64enc(&mut buff[24..], self.central_directory_entries as u64);
            archive_le64enc(&mut buff[32..], self.central_directory_entries as u64);
            archive_le64enc(&mut buff[40..], (offset_end - offset_start) as u64);
            archive_le64enc(&mut buff[48..], offset_start as u64);
            if ar.write_output(&buff[..56]) != Status::Ok {
                return Status::Fatal;
            }
            self.written_bytes += 56;

            // Zip64 end-of-cd locator record.
            buff[..20].fill(0);
            buff[..4].copy_from_slice(b"PK\x06\x07");
            archive_le32enc(&mut buff[4..], 0);
            archive_le64enc(&mut buff[8..], offset_end as u64);
            archive_le32enc(&mut buff[16..], 1);
            if ar.write_output(&buff[..20]) != Status::Ok {
                return Status::Fatal;
            }
            self.written_bytes += 20;
        }

        // Format and write end of central directory.
        buff.fill(0);
        buff[..4].copy_from_slice(b"PK\x05\x06");
        let n = self.central_directory_entries.min(0xffff) as u16;
        archive_le16enc(&mut buff[8..], n);
        archive_le16enc(&mut buff[10..], n);
        archive_le32enc(
            &mut buff[12..],
            ZIP_4GB_MAX.min(offset_end - offset_start) as u32,
        );
        archive_le32enc(&mut buff[16..], ZIP_4GB_MAX.min(offset_start) as u32);
        if ar.write_output(&buff[..22]) != Status::Ok {
            return Status::Fatal;
        }
        self.written_bytes += 22;
        Status::Ok
    }

    // C: archive_write_zip_options (archive_write_set_format_zip.c:338)
    fn set_option(&mut self, ar: &mut ArchiveWrite, key: &str, val: Option<&str>) -> Status {
        let mut ret = Status::Failed;
        match key {
            "compression" => {
                // Set compression to use on all future entries.
                // This only affects regular files.
                match val {
                    None | Some("") => ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "zip: compression option needs a compression name",
                    ),
                    Some("deflate") => {
                        self.requested_compression = COMPRESSION_DEFLATE;
                        ret = Status::Ok;
                    }
                    Some("store") => {
                        self.requested_compression = COMPRESSION_STORE;
                        ret = Status::Ok;
                    }
                    Some("bzip2") => {
                        self.requested_compression = COMPRESSION_BZIP2;
                        ret = Status::Ok;
                    }
                    Some("lzma") => {
                        self.requested_compression = COMPRESSION_LZMA;
                        ret = Status::Ok;
                    }
                    Some("xz") => {
                        self.requested_compression = COMPRESSION_XZ;
                        ret = Status::Ok;
                    }
                    Some("zstd") => {
                        self.requested_compression = COMPRESSION_ZSTD;
                        ret = Status::Ok;
                    }
                    Some(_) => {}
                }
                ret
            }
            "compression-level" => {
                let val = match val {
                    None => return Status::Warn,
                    Some(v) => v,
                };
                let (v, erange, at_end) = strtoul10(val);
                self.compression_level = v as i16;
                if erange || !at_end || self.compression_level < 0 || self.compression_level > 9 {
                    self.compression_level = 6; // set to default
                    return Status::Warn;
                }
                if self.compression_level == 0 {
                    self.requested_compression = COMPRESSION_STORE;
                    Status::Ok
                } else {
                    // Not forcing an already specified compression algorithm
                    if self.requested_compression == COMPRESSION_UNSPECIFIED {
                        self.requested_compression = COMPRESSION_DEFLATE;
                    }
                    Status::Ok
                }
            }
            "threads" => {
                let val = match val {
                    None => return Status::Failed,
                    Some(v) => v,
                };
                let (v, erange, at_end) = strtoul10(val);
                self.threads = v as i16;
                if erange || !at_end {
                    self.threads = 1;
                    ar.set_error(ARCHIVE_ERRNO_MISC, format!("Illegal value `{val}'"));
                    return Status::Failed;
                }
                if self.threads == 0 {
                    self.threads = std::thread::available_parallelism()
                        .map_or(1, |n| n.get().min(i16::MAX as usize) as i16);
                }
                Status::Ok
            }
            "encryption" => {
                match val {
                    None => {
                        self.encryption_type = Encryption::None;
                        ret = Status::Ok;
                    }
                    Some(v)
                        if v.starts_with('1')
                            || v == "traditional"
                            || v == "zipcrypt"
                            || v == "ZipCrypt" =>
                    {
                        self.encryption_type = Encryption::Traditional;
                        ret = Status::Ok;
                    }
                    Some("aes128") => {
                        self.encryption_type = Encryption::WinzipAes128;
                        ret = Status::Ok;
                    }
                    Some("aes256") => {
                        self.encryption_type = Encryption::WinzipAes256;
                        ret = Status::Ok;
                    }
                    Some(v) => {
                        ar.set_error(ARCHIVE_ERRNO_MISC, format!("zip: unknown encryption '{v}'"))
                    }
                }
                ret
            }
            "experimental" => {
                if val.is_none_or(str::is_empty) {
                    self.flags &= !ZIP_FLAG_EXPERIMENT_XL;
                } else {
                    self.flags |= ZIP_FLAG_EXPERIMENT_XL;
                }
                Status::Ok
            }
            "fakecrc32" => {
                // FOR TESTING ONLY:  disable CRC calculation to speed up
                // certain complex tests.
                self.fake_crc32 = !val.is_none_or(str::is_empty);
                Status::Ok
            }
            "hdrcharset" => {
                // Set the character set used in translating filenames.
                match val {
                    None | Some("") => {
                        ar.set_error(
                            ARCHIVE_ERRNO_MISC,
                            "zip: hdrcharset option needs a character-set name",
                        );
                        ret
                    }
                    Some(v) => match StringConv::to_charset(v, false) {
                        Ok(sc) => {
                            self.opt_sconv = Some(sc);
                            Status::Ok
                        }
                        Err(e) => {
                            ar.set_error(e.errno, e.message);
                            Status::Fatal
                        }
                    },
                }
            }
            "zip64" => {
                // Bias decisions about Zip64: force them to be
                // generated in certain cases where they are not
                // forbidden or avoid them in certain cases where they
                // are not strictly required.
                if val.is_some_and(|v| !v.is_empty()) {
                    self.flags |= ZIP_FLAG_FORCE_ZIP64;
                    self.flags &= !ZIP_FLAG_AVOID_ZIP64;
                } else {
                    self.flags &= !ZIP_FLAG_FORCE_ZIP64;
                    self.flags |= ZIP_FLAG_AVOID_ZIP64;
                }
                Status::Ok
            }
            // Note: The "warn" return is just to inform the options
            // supervisor that we didn't handle it.  It will generate
            // a suitable error if no one used this option.
            _ => Status::Warn,
        }
    }
}

impl FormatWriter for ZipWriter {
    // C: archive_write_set_format_zip.c:339 archive_write_zip_options (Rust helper / trait glue)
    fn options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Option<Status> {
        Some(self.set_option(ar, key, value))
    }

    // C: archive_write_set_format_zip.c:789 archive_write_zip_header (Rust helper / trait glue)
    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        self.header(ar, entry)
    }

    // C: archive_write_set_format_zip.c:1477 archive_write_zip_data (Rust helper / trait glue)
    fn write_data(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> isize {
        self.data(ar, data)
    }

    // C: archive_write_set_format_zip.c:1822 archive_write_zip_finish_entry (Rust helper / trait glue)
    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        ZipWriter::finish_entry(self, ar)
    }

    // C: archive_write_set_format_zip.c:2146 archive_write_zip_close (Rust helper / trait glue)
    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        ZipWriter::close(self, ar)
    }

    // C: archive_write_zip_free (archive_write_set_format_zip.c:2268)
    fn free(&mut self, _ar: &mut ArchiveWrite) -> Status {
        self.cd = Vec::new();
        self.entry = None;
        self.cctx = None;
        self.hctx = None;
        Status::Ok
    }
}

/// C: `archive_write_set_format_zip`
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_zip"
    );
    ar.install_format(
        FormatInfo {
            name: "zip",
            format: ARCHIVE_FORMAT_ZIP,
            format_name: "ZIP",
        },
        Box::new(ZipWriter::new()),
    );
    Status::Ok
}

/// Shared body of `archive_write_zip_set_compression_*` (C: lines 558-718).
fn set_compression(ar: &mut ArchiveWrite, fn_name: &str, method: &str) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW | ARCHIVE_STATE_HEADER | ARCHIVE_STATE_DATA,
        fn_name
    );
    if ar.archive.archive_format != ARCHIVE_FORMAT_ZIP {
        ar.set_error(
            ARCHIVE_ERRNO_MISC,
            format!("Can only use {fn_name} with zip format"),
        );
        return Status::Fatal;
    }
    match ar.run_format_options("compression", Some(method)) {
        Some(Status::Ok) => Status::Ok,
        _ => Status::Failed,
    }
}

/// C: `archive_write_zip_set_compression_deflate`
pub fn set_compression_deflate(ar: &mut ArchiveWrite) -> Status {
    set_compression(ar, "archive_write_zip_set_compression_deflate", "deflate")
}

/// C: `archive_write_zip_set_compression_bzip2`
pub fn set_compression_bzip2(ar: &mut ArchiveWrite) -> Status {
    set_compression(ar, "archive_write_zip_set_compression_bzip2", "bzip2")
}

/// C: `archive_write_zip_set_compression_zstd`
pub fn set_compression_zstd(ar: &mut ArchiveWrite) -> Status {
    set_compression(ar, "archive_write_zip_set_compression_zstd", "zstd")
}

/// C: `archive_write_zip_set_compression_lzma`
pub fn set_compression_lzma(ar: &mut ArchiveWrite) -> Status {
    set_compression(ar, "archive_write_zip_set_compression_lzma", "lzma")
}

/// C: `archive_write_zip_set_compression_xz`
pub fn set_compression_xz(ar: &mut ArchiveWrite) -> Status {
    set_compression(ar, "archive_write_zip_set_compression_xz", "xz")
}

/// C: `archive_write_zip_set_compression_store`
pub fn set_compression_store(ar: &mut ArchiveWrite) -> Status {
    set_compression(ar, "archive_write_zip_set_compression_store", "store")
}
