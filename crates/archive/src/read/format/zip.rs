//! C: libarchive/archive_read_support_format_zip.c
//!
//! Streaming and seekable Zip readers.  The two C readers register two format
//! descriptors under the same name ("zip"); the Rust framework identifies a
//! format by its module name, so both readers live in one [`Zip`] object that
//! bids twice (streamable first, seekable second, exactly as the C bidders are
//! called in registration order) and remembers which one won.
// These mirror the C control flow one-to-one; keep it that way.
#![allow(
    clippy::collapsible_if,
    clippy::manual_range_patterns,
    clippy::while_let_loop,
    clippy::if_same_then_else
)]

//
// DEVIATION: `support_streamable()` followed by a separate `support_seekable()`
// call registers only the first one (the framework rejects a second format named
// "zip" with `Warn`; the C function returns `ARCHIVE_OK` in that case too).
// `support()` (and therefore `support_format_all`) registers both readers.

use std::borrow::Cow;
use std::rc::Rc;

use rs_digest::{AesCtrLe, HmacSha1};

use crate::endian::{archive_le16dec, archive_le32dec, archive_le64dec};
use crate::entry::{Entry, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG};
use crate::error::*;
use crate::ppmd8::Ppmd8;
use crate::ppmd_util::ByteIn;
use crate::rb::{NodeId, RbTree, RbTreeOps, ARCHIVE_RB_DIR_RIGHT};
use crate::read::{ArchiveRead, DataBlock, FormatReader};
use crate::string::sconv::StringConv;
use crate::time::dos_to_unix;
use crate::util::*;

/// Length of the local file header, not including filename and extra.
const ZIP_LOCHDR_LEN: usize = 30;

/// Maximum length of Mac metadata in MiB.
const ZIP_MAX_METADATA: u32 = 10;

// Bits used in zip_flags.
const ZIP_ENCRYPTED: u16 = 1 << 0;
const ZIP_LENGTH_AT_END: u16 = 1 << 3;
const ZIP_STRONG_ENCRYPTED: u16 = 1 << 6;
const ZIP_UTF8_NAME: u16 = 1 << 11;
const ZIP_CENTRAL_DIRECTORY_ENCRYPTED: u16 = 1 << 13;

// Bits used in flags.
const LA_USED_ZIP64: u8 = 1 << 0;
const LA_FROM_CENTRAL_DIRECTORY: u8 = 1 << 1;

const WINZIP_AES_ENCRYPTION: u8 = 99;
const AUTH_CODE_SIZE: usize = 10;
const AES_VENDOR_AE_2: u32 = 0x0002;

/// `struct zip_entry`.
#[derive(Clone, Default)]
struct ZipEntry {
    local_header_offset: i64,
    compressed_size: i64,
    uncompressed_size: i64,
    gid: i64,
    uid: i64,
    /// `rsrcname.s` (`None` is a NULL `s`).
    rsrcname: Option<Vec<u8>>,
    mtime: i64,
    atime: i64,
    ctime: i64,
    crc32: u32,
    mode: u16,
    zip_flags: u16,
    compression: u8,
    system: u8,
    flags: u8,
    decdat: u8,
    aes_vendor: u32,
    aes_strength: u32,
    aes_compression: u8,
}

/// Node of `zip->tree` (ordered by local header offset).
struct OffNode {
    off: i64,
    idx: usize,
}

/// Node of `zip->tree_rsrc` (ordered by resource-fork name).
struct RsrcNode {
    name: Vec<u8>,
    idx: usize,
}

// C: archive_read_support_format_zip.c:3785 cmp_node (Rust helper / trait glue)
fn cmp_node(a: &OffNode, b: &OffNode) -> i32 {
    // C: archive_read_support_format_zip.c:3785 cmp_node
    if a.off > b.off {
        return -1;
    }
    if a.off < b.off {
        return 1;
    }
    0
}

// C: archive_read_support_format_zip.c:3798 cmp_key (Rust helper / trait glue)
fn cmp_key(_n: &OffNode, _key: &i64) -> i32 {
    // C: archive_read_support_format_zip.c:3798 cmp_key (never called)
    1
}

fn strcmp(a: &[u8], b: &[u8]) -> i32 {
    // Both operands are C strings without embedded NUL (built with archive_strncat).
    match a.cmp(b) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

// C: archive_read_support_format_zip.c:3811 rsrc_cmp_node (Rust helper / trait glue)
fn rsrc_cmp_node(n1: &RsrcNode, n2: &RsrcNode) -> i32 {
    strcmp(&n2.name, &n1.name)
}

// C: archive_read_support_format_zip.c:3821 rsrc_cmp_key (Rust helper / trait glue)
fn rsrc_cmp_key(n: &RsrcNode, key: &[u8]) -> i32 {
    strcmp(key, &n.name)
}

/// `struct trad_enc_ctx`
#[derive(Default, Clone, Copy)]
struct TradEncCtx {
    keys: [u32; 3],
}

const fn make_crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[n] = c;
        n += 1;
    }
    t
}

static CRC_TABLE: [u32; 256] = make_crc_table();

// C: archive_read_support_format_zip.c:344 trad_enc_init (Rust helper / trait glue)
/// `CRC32(c, b)` of `trad_enc_update_keys`: one byte of the raw CRC register.
#[inline]
fn crc32_byte(c: u32, b: u8) -> u32 {
    CRC_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8)
}

impl TradEncCtx {
    // C: archive_read_support_format_zip.c:309 trad_enc_update_keys
    fn update_keys(&mut self, c: u8) {
        self.keys[0] = crc32_byte(self.keys[0], c);
        self.keys[1] = self.keys[1]
            .wrapping_add(self.keys[0] & 0xff)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        let t = ((self.keys[1] >> 24) & 0xff) as u8;
        self.keys[2] = crc32_byte(self.keys[2], t);
    }

    // C: archive_read_support_format_zip.c:322 trad_enc_decrypt_byte
    fn decrypt_byte(&self) -> u8 {
        let temp = self.keys[2] | 2;
        (temp.wrapping_mul(temp ^ 1) >> 8) as u8
    }

    // C: archive_read_support_format_zip.c:329 trad_enc_decrypt_update
    fn decrypt_update(&mut self, input: &[u8], out: &mut [u8]) {
        let max = input.len().min(out.len());
        for i in 0..max {
            let t = input[i] ^ self.decrypt_byte();
            out[i] = t;
            self.update_keys(t);
        }
    }

    // C: archive_read_support_format_zip.c:344 trad_enc_init
    fn init(&mut self, pw: &[u8], key: &[u8], crcchk: &mut u8) -> i32 {
        if key.len() < 12 {
            *crcchk = 0xff;
            return -1;
        }
        self.keys = [305_419_896, 591_751_049, 878_082_192];
        for &c in pw {
            self.update_keys(c);
        }
        let mut header = [0u8; 12];
        self.decrypt_update(&key[..12], &mut header);
        *crcchk = header[11];
        0
    }
}

const COMPRESSION_METHODS: &[(i32, &str)] = &[
    (0, "uncompressed"),
    (1, "shrinking"),
    (2, "reduced-1"),
    (3, "reduced-2"),
    (4, "reduced-3"),
    (5, "reduced-4"),
    (6, "imploded"),
    (7, "reserved"),
    (8, "deflation"),
    (9, "deflation-64-bit"),
    (10, "ibm-terse"),
    (11, "reserved"),
    (12, "bzip"),
    (13, "reserved"),
    (14, "lzma"),
    (15, "reserved"),
    (16, "reserved"),
    (17, "reserved"),
    (18, "ibm-terse-new"),
    (19, "ibm-lz777"),
    (93, "zstd"),
    (95, "xz"),
    (96, "jpeg"),
    (97, "wav-pack"),
    (98, "ppmd-1"),
    (99, "aes"),
];

// C: archive_read_support_format_zip.c:461 compression_name
fn compression_name(compression: i32) -> &'static str {
    if compression >= 0 {
        for (id, name) in COMPRESSION_METHODS {
            if *id == compression {
                return name;
            }
        }
    }
    "??"
}

// C: archive_read_support_format_zip.c:1599 zip_read_data_none (Rust helper / trait glue)
/// Bytes of `s` up to (not including) the first NUL: what a C string function sees.
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

// C: archive_read_support_format_zip.c:912 zip_read_local_file_header (Rust helper / trait glue)
/// `archive_strncat`: append at most `n` bytes of `s`, stopping at a NUL.
fn strncat(dst: &mut Vec<u8>, s: &[u8]) {
    dst.extend_from_slice(cstr(s));
}

// C: archive_read_support_format_zip.c:912 zip_read_local_file_header (Rust helper / trait glue)
/// Copy `n` bytes of look-ahead (None where `__archive_read_ahead` gives NULL).
fn peek(ar: &mut ArchiveRead, n: usize) -> Option<Vec<u8>> {
    let a = ar.read_ahead(n);
    a.data.map(|d| d[..n].to_vec())
}

/// `ppmd_read`: the `IByteIn` fed from the archive stream.
struct PpmdIn<'a> {
    ar: &'a mut ArchiveRead,
    failed: &'a mut bool,
    read_compressed: &'a mut i64,
}

impl ByteIn for PpmdIn<'_> {
    // C: archive_read_support_format_zip.c:280 ppmd_read
    fn read_byte(&mut self) -> u8 {
        let a = self.ar.read_ahead(1);
        let byte = match a.data {
            Some(d) if a.avail >= 1 => d[0],
            _ => {
                *self.failed = true;
                return 0;
            }
        };
        self.ar.read_consume(1);
        *self.read_compressed += 1;
        byte
    }
}

/// The Zip format reader (both the streaming and the seeking variant).
pub struct Zip {
    /// Variants registered by `support*`.
    streamable: bool,
    seekable: bool,
    /// Which variant won the bid (`true` = seekable).
    use_seekable: bool,

    central_directory_offset: i64,
    central_directory_offset_adjusted: i64,
    central_directory_entries_total: usize,
    has_encrypted_entries: i32,

    zip_entries: Vec<ZipEntry>,
    tree: RbTree<OffNode, i64>,
    tree_rsrc: RbTree<RsrcNode, [u8]>,
    cur_node: Option<NodeId>,

    unconsumed: usize,

    entry: Option<usize>,
    entry_bytes_remaining: i64,
    entry_compressed_bytes_read: i64,
    entry_uncompressed_bytes_read: i64,

    computed_crc32: u32,
    ignore_crc32: bool,

    decompress_init: bool,
    end_of_entry: bool,

    /// `uncompressed_buffer_size` (0 = `uncompressed_buffer == NULL`).
    ubuf_size: usize,

    inflater: Option<rs_zlib::Inflater>,
    lzma: Option<rs_lzma::common::stream::Stream>,
    bzstream: Option<rs_bzip2::Decompressor>,
    zstdstream: Option<Box<rs_zstd::dec::ctx::DCtx>>,

    ppmd8: Box<Ppmd8>,
    ppmd8_valid: bool,
    ppmd8_stream_failed: bool,
    zipx_ppmd_read_compressed: i64,

    sconv: Option<Rc<StringConv>>,
    sconv_default: Option<Rc<StringConv>>,
    sconv_utf8: Option<Rc<StringConv>>,
    init_default_conversion: bool,
    process_mac_extensions: bool,

    init_decryption: bool,

    decrypted_buffer: Vec<u8>,
    decrypted_ptr: usize,
    decrypted_buffer_size: usize,
    decrypted_bytes_remaining: usize,

    tctx: TradEncCtx,
    tctx_valid: bool,
    cctx: Option<AesCtrLe>,
    hctx: Option<HmacSha1>,

    iv_size: u32,
    alg_id: u32,
    bit_len: u32,
    flags: u32,
    erd_size: u32,
    v_size: u32,
    v_crc32: u32,
}

// C: archive_read_support_format_zip.c:4366 archive_read_support_format_zip_seekable (Rust helper / trait glue)
fn new_tree() -> RbTree<OffNode, i64> {
    RbTree::new(RbTreeOps {
        compare_nodes: cmp_node,
        compare_key: cmp_key,
    })
}

// C: archive_read_support_format_zip.c:4366 archive_read_support_format_zip_seekable (Rust helper / trait glue)
fn new_rsrc_tree() -> RbTree<RsrcNode, [u8]> {
    RbTree::new(RbTreeOps {
        compare_nodes: rsrc_cmp_node,
        compare_key: rsrc_cmp_key,
    })
}

impl Zip {
    // C: archive_read_support_format_zip.c:3574 archive_read_support_format_zip_streamable (Rust helper / trait glue)
    fn new(streamable: bool, seekable: bool) -> Zip {
        Zip {
            streamable,
            seekable,
            use_seekable: seekable && !streamable,
            central_directory_offset: 0,
            central_directory_offset_adjusted: 0,
            central_directory_entries_total: 0,
            has_encrypted_entries: ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW,
            zip_entries: Vec::new(),
            tree: new_tree(),
            tree_rsrc: new_rsrc_tree(),
            cur_node: None,
            unconsumed: 0,
            entry: None,
            entry_bytes_remaining: 0,
            entry_compressed_bytes_read: 0,
            entry_uncompressed_bytes_read: 0,
            computed_crc32: 0,
            ignore_crc32: false,
            decompress_init: false,
            end_of_entry: false,
            ubuf_size: 0,
            inflater: None,
            lzma: None,
            bzstream: None,
            zstdstream: None,
            ppmd8: Box::new(Ppmd8::new()),
            ppmd8_valid: false,
            ppmd8_stream_failed: false,
            zipx_ppmd_read_compressed: 0,
            sconv: None,
            sconv_default: None,
            sconv_utf8: None,
            init_default_conversion: false,
            process_mac_extensions: false,
            init_decryption: false,
            decrypted_buffer: Vec::new(),
            decrypted_ptr: 0,
            decrypted_buffer_size: 0,
            decrypted_bytes_remaining: 0,
            tctx: TradEncCtx::default(),
            tctx_valid: false,
            cctx: None,
            hctx: None,
            iv_size: 0,
            alg_id: 0,
            bit_len: 0,
            flags: 0,
            erd_size: 0,
            v_size: 0,
            v_crc32: 0,
        }
    }

    // C: archive_read_support_format_zip.c:412 real_crc32 (Rust helper / trait glue)
    /// `zip->crc32func` (real or the `ignorecrc32` fake).
    fn crc32func(&self, crc: u32, buf: &[u8]) -> u32 {
        if self.ignore_crc32 {
            0
        } else {
            crate::crc32::crc32(crc, buf)
        }
    }

    // C: archive_read_support_format_zip.c:912 zip_read_local_file_header (Rust helper / trait glue)
    fn ei(&self) -> usize {
        self.entry.unwrap_or(0)
    }

    // C: archive_read_support_format_zip.c:3078 zip_read_data (Rust helper / trait glue)
    fn drop_crypto(&mut self) {
        self.cctx = None;
        self.hctx = None;
        self.tctx_valid = false;
    }

    // C: archive_read_support_format_zip.c:481 process_extra
    fn process_extra(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        p: &[u8],
        zip_entry: &mut ZipEntry,
    ) -> Status {
        let extra_length = p.len();
        let mut offset: usize = 0;

        if extra_length == 0 {
            return Status::Ok;
        }

        if extra_length < 4 {
            // Some ZIP files may have trailing 0 bytes: tolerate them.
            for &b in p {
                if b != 0 {
                    ar.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Too-small extra data: Need at least 4 bytes, but only found {} bytes",
                            extra_length as i32
                        ),
                    );
                    return Status::Failed;
                }
            }
            return Status::Ok;
        }

        while offset <= extra_length - 4 {
            let headerid = archive_le16dec(&p[offset..]);
            let mut datasize = archive_le16dec(&p[offset + 2..]) as usize;

            offset += 4;
            if offset + datasize > extra_length {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Extra data overflow: Need {} bytes but only found {} bytes",
                        datasize as i32,
                        (extra_length - offset) as i32
                    ),
                );
                return Status::Failed;
            }
            match headerid {
                0x0001 => {
                    // Zip64 extended information extra field.
                    zip_entry.flags |= LA_USED_ZIP64;
                    if zip_entry.uncompressed_size == 0xffff_ffff {
                        let t = if datasize < 8 {
                            None
                        } else {
                            Some(archive_le64dec(&p[offset..]))
                        };
                        let t = match t {
                            Some(t) if t <= i64::MAX as u64 => t,
                            _ => {
                                ar.set_error(
                                    ARCHIVE_ERRNO_FILE_FORMAT,
                                    "Malformed 64-bit uncompressed size",
                                );
                                return Status::Failed;
                            }
                        };
                        zip_entry.uncompressed_size = t as i64;
                        offset += 8;
                        datasize -= 8;
                    }
                    if zip_entry.compressed_size == 0xffff_ffff {
                        let t = if datasize < 8 {
                            None
                        } else {
                            Some(archive_le64dec(&p[offset..]))
                        };
                        let t = match t {
                            Some(t) if t <= i64::MAX as u64 => t,
                            _ => {
                                ar.set_error(
                                    ARCHIVE_ERRNO_FILE_FORMAT,
                                    "Malformed 64-bit compressed size",
                                );
                                return Status::Failed;
                            }
                        };
                        zip_entry.compressed_size = t as i64;
                        offset += 8;
                        datasize -= 8;
                    }
                    if zip_entry.local_header_offset == 0xffff_ffff {
                        let t = if datasize < 8 {
                            None
                        } else {
                            Some(archive_le64dec(&p[offset..]))
                        };
                        let t = match t {
                            Some(t) if t <= i64::MAX as u64 => t,
                            _ => {
                                ar.set_error(
                                    ARCHIVE_ERRNO_FILE_FORMAT,
                                    "Malformed 64-bit local header offset",
                                );
                                return Status::Failed;
                            }
                        };
                        zip_entry.local_header_offset = t as i64;
                        offset += 8;
                        datasize -= 8;
                    }
                    // The disk number is ignored: multi-volume Zip files are not handled.
                }
                0x5455 => {
                    // Extended time field "UT".
                    if datasize == 0 {
                        ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Incomplete extended time field");
                        return Status::Failed;
                    }
                    let flags = p[offset];
                    offset += 1;
                    datasize -= 1;
                    'ut: {
                        if flags & 0x01 != 0 {
                            if datasize < 4 {
                                break 'ut;
                            }
                            zip_entry.mtime = i64::from(archive_le32dec(&p[offset..]));
                            offset += 4;
                            datasize -= 4;
                        }
                        if flags & 0x02 != 0 {
                            if datasize < 4 {
                                break 'ut;
                            }
                            zip_entry.atime = i64::from(archive_le32dec(&p[offset..]));
                            offset += 4;
                            datasize -= 4;
                        }
                        if flags & 0x04 != 0 {
                            if datasize < 4 {
                                break 'ut;
                            }
                            zip_entry.ctime = i64::from(archive_le32dec(&p[offset..]));
                            offset += 4;
                            datasize -= 4;
                        }
                    }
                }
                0x5855 => {
                    // Info-ZIP Unix Extra Field (old version) "UX".
                    if datasize >= 8 {
                        zip_entry.atime = i64::from(archive_le32dec(&p[offset..]));
                        zip_entry.mtime = i64::from(archive_le32dec(&p[offset + 4..]));
                    }
                    if datasize >= 12 {
                        zip_entry.uid = i64::from(archive_le16dec(&p[offset + 8..]));
                        zip_entry.gid = i64::from(archive_le16dec(&p[offset + 10..]));
                    }
                }
                0x6c78 => {
                    // Experimental 'xl' field.
                    'xl: {
                        if datasize < 1 {
                            break 'xl;
                        }
                        let mut bitmap_last = p[offset];
                        let bitmap = bitmap_last;
                        offset += 1;
                        datasize -= 1;

                        // We only support first 7 bits of bitmap; skip rest.
                        while (bitmap_last & 0x80) != 0 && datasize >= 1 {
                            bitmap_last = p[offset];
                            offset += 1;
                            datasize -= 1;
                        }

                        if bitmap & 1 != 0 {
                            // 2 byte "version made by"
                            if datasize < 2 {
                                break 'xl;
                            }
                            zip_entry.system = (archive_le16dec(&p[offset..]) >> 8) as u8;
                            offset += 2;
                            datasize -= 2;
                        }
                        if bitmap & 2 != 0 {
                            // 2 byte "internal file attributes"
                            if datasize < 2 {
                                break 'xl;
                            }
                            offset += 2;
                            datasize -= 2;
                        }
                        if bitmap & 4 != 0 {
                            // 4 byte "external file attributes"
                            if datasize < 4 {
                                break 'xl;
                            }
                            let external_attributes = archive_le32dec(&p[offset..]);
                            if zip_entry.system == 3 {
                                zip_entry.mode = (external_attributes >> 16) as u16;
                            } else if zip_entry.system == 0 {
                                // Interpret MSDOS directory bit
                                if 0x10 == (external_attributes & 0x10) {
                                    zip_entry.mode = (AE_IFDIR | 0o775) as u16;
                                } else {
                                    zip_entry.mode = (AE_IFREG | 0o664) as u16;
                                }
                                if 0x01 == (external_attributes & 0x01) {
                                    // Read-only bit; strip write permissions
                                    zip_entry.mode &= 0o555;
                                }
                            } else {
                                zip_entry.mode = 0;
                            }
                            offset += 4;
                            datasize -= 4;
                        }
                        if bitmap & 8 != 0 {
                            // 2 byte comment length + comment
                            if datasize < 2 {
                                break 'xl;
                            }
                            let comment_length = archive_le16dec(&p[offset..]) as usize;
                            offset += 2;
                            datasize -= 2;

                            if datasize < comment_length {
                                break 'xl;
                            }
                            // Comment is not supported by libarchive
                            offset += comment_length;
                            datasize -= comment_length;
                        }
                    }
                }
                0x7075 => {
                    // Info-ZIP Unicode Path Extra Field.
                    'up: {
                        if datasize < 5 {
                            break 'up;
                        }
                        offset += 5;
                        datasize -= 5;

                        // The path name in this field is always encoded in UTF-8.
                        if self.sconv_utf8.is_none() {
                            match StringConv::from_charset("UTF-8", true) {
                                Ok(sc) => self.sconv_utf8 = Some(Rc::new(sc)),
                                Err(e) => {
                                    ar.set_error(e.errno, e.message);
                                    // If the converter from UTF-8 is not available, then the
                                    // path name from the main field will more likely be correct.
                                    break 'up;
                                }
                            }
                        }

                        // Make sure the CRC32 of the filename matches.
                        if !self.ignore_crc32 {
                            if let Some(cp) = entry.pathname() {
                                let file_crc = self.crc32func(0, cstr(cp));
                                let utf_crc = archive_le32dec(&p[offset - 4..]);
                                if file_crc != utf_crc {
                                    break 'up;
                                }
                            }
                        }

                        // Ignore the error, and fall back to the path name from the main field.
                        let _ = entry.copy_pathname_l(
                            Some(&p[offset..offset + datasize]),
                            self.sconv_utf8.as_deref(),
                        );
                    }
                }
                0x7855 => {
                    // Info-ZIP Unix Extra Field (type 2) "Ux".
                    if datasize >= 2 {
                        zip_entry.uid = i64::from(archive_le16dec(&p[offset..]));
                    }
                    if datasize >= 4 {
                        zip_entry.gid = i64::from(archive_le16dec(&p[offset + 2..]));
                    }
                }
                0x7875 => {
                    // Info-Zip Unix Extra Field (type 3) "ux".
                    let mut uidsize = 0usize;
                    // TODO (C): support arbitrary uidsize/gidsize.
                    if datasize >= 1 && p[offset] == 1 {
                        // version=1
                        if datasize >= 4 {
                            // get a uid size.
                            uidsize = usize::from(p[offset + 1]);
                            if uidsize == 2 {
                                zip_entry.uid = i64::from(archive_le16dec(&p[offset + 2..]));
                            } else if uidsize == 4 && datasize >= 6 {
                                zip_entry.uid = i64::from(archive_le32dec(&p[offset + 2..]));
                            }
                        }
                        if datasize >= (2 + uidsize + 3) {
                            // get a gid size.
                            let gidsize = usize::from(p[offset + 2 + uidsize]);
                            if gidsize == 2 {
                                zip_entry.gid =
                                    i64::from(archive_le16dec(&p[offset + 2 + uidsize + 1..]));
                            } else if gidsize == 4 && datasize >= (2 + uidsize + 5) {
                                zip_entry.gid =
                                    i64::from(archive_le32dec(&p[offset + 2 + uidsize + 1..]));
                            }
                        }
                    }
                }
                0x9901 => {
                    // WinZip AES extra data field.
                    if datasize < 6 {
                        ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Incomplete AES field");
                        return Status::Failed;
                    }
                    if p[offset + 2] == b'A' && p[offset + 3] == b'E' {
                        // Vendor version.
                        zip_entry.aes_vendor = u32::from(archive_le16dec(&p[offset..]));
                        // AES encryption strength.
                        zip_entry.aes_strength = u32::from(p[offset + 4]);
                        // Actual compression method.
                        zip_entry.aes_compression = p[offset + 5];
                    }
                }
                _ => {}
            }
            offset += datasize;
        }
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:912 zip_read_local_file_header (Rust helper / trait glue)
    /// The charset converter chosen for a header name (`zip_read_local_file_header`).
    fn name_sconv(&self, zip_flags: u16) -> Result<Option<Rc<StringConv>>, ()> {
        if zip_flags & ZIP_UTF8_NAME != 0 {
            // The filename is stored to be UTF-8.
            match &self.sconv_utf8 {
                Some(s) => Ok(Some(s.clone())),
                None => Err(()),
            }
        } else if self.sconv.is_some() {
            Ok(self.sconv.clone())
        } else {
            Ok(self.sconv_default.clone())
        }
    }

    // C: archive_read_support_format_zip.c:912 zip_read_local_file_header
    // Assumes file pointer is at beginning of local file header.
    fn zip_read_local_file_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        let ei = self.ei();
        let mut ret = Status::Ok;

        // Save a copy of the original for consistency checks.
        let zip_entry_central_dir = self.zip_entries[ei].clone();

        self.decompress_init = false;
        self.end_of_entry = false;
        self.entry_uncompressed_bytes_read = 0;
        self.entry_compressed_bytes_read = 0;
        self.computed_crc32 = self.crc32func(0, &[]);

        // Setup default conversion.
        if self.sconv.is_none() && !self.init_default_conversion {
            // archive_string_default_conversion_for_read() is NULL outside Windows.
            self.sconv_default = None;
            self.init_default_conversion = true;
        }

        let Some(p) = peek(ar, ZIP_LOCHDR_LEN) else {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
            return Status::Fatal;
        };

        if &p[..4] != b"PK\x03\x04" {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Damaged Zip archive");
            return Status::Fatal;
        }
        let version = p[4];
        {
            let ze = &mut self.zip_entries[ei];
            ze.system = p[5];
            ze.zip_flags = archive_le16dec(&p[6..]);
        }
        let zip_flags = self.zip_entries[ei].zip_flags;
        if zip_flags & (ZIP_ENCRYPTED | ZIP_STRONG_ENCRYPTED) != 0 {
            self.has_encrypted_entries = 1;
            entry.set_is_data_encrypted(true);
            if zip_flags & ZIP_CENTRAL_DIRECTORY_ENCRYPTED != 0
                && zip_flags & ZIP_ENCRYPTED != 0
                && zip_flags & ZIP_STRONG_ENCRYPTED != 0
            {
                entry.set_is_metadata_encrypted(true);
                return Status::Fatal;
            }
        }
        self.init_decryption = zip_flags & ZIP_ENCRYPTED != 0;
        {
            let ze = &mut self.zip_entries[ei];
            ze.compression = archive_le16dec(&p[8..]) as u8;
            ze.mtime = dos_to_unix(archive_le32dec(&p[10..]));
            ze.crc32 = archive_le32dec(&p[14..]);
            if ze.zip_flags & ZIP_LENGTH_AT_END != 0 {
                ze.decdat = p[11];
            } else {
                ze.decdat = p[17];
            }
            ze.compressed_size = i64::from(archive_le32dec(&p[18..]));
            ze.uncompressed_size = i64::from(archive_le32dec(&p[22..]));
        }
        let filename_length = archive_le16dec(&p[26..]) as usize;
        let extra_length = archive_le16dec(&p[28..]) as usize;

        ar.read_consume(ZIP_LOCHDR_LEN as i64);

        // Read the filename.
        let Some(h) = peek(ar, filename_length) else {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
            return Status::Fatal;
        };
        if zip_flags & ZIP_UTF8_NAME != 0 && self.sconv_utf8.is_none() {
            match StringConv::from_charset("UTF-8", true) {
                Ok(sc) => self.sconv_utf8 = Some(Rc::new(sc)),
                Err(e) => {
                    ar.set_error(e.errno, e.message);
                    return Status::Fatal;
                }
            }
        }
        let sconv = match self.name_sconv(zip_flags) {
            Ok(s) => s,
            Err(()) => return Status::Fatal,
        };

        if entry.copy_pathname_l(Some(&h[..]), sconv.as_deref()) != 0 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Pathname cannot be converted from {} to current locale.",
                    sconv.as_deref().map_or("", |s| s.charset_name())
                ),
            );
            ret = Status::Warn;
        }
        ar.read_consume(filename_length as i64);

        // Read the extra data.
        let Some(h) = peek(ar, extra_length) else {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
            return Status::Fatal;
        };

        let mut ze_tmp = std::mem::take(&mut self.zip_entries[ei]);
        let r = self.process_extra(ar, entry, &h[..], &mut ze_tmp);
        self.zip_entries[ei] = ze_tmp;
        if Status::Ok != r {
            return Status::Fatal;
        }
        ar.read_consume(extra_length as i64);

        // Work around a bug in Info-Zip: When reading from a pipe, it stats the
        // pipe instead of synthesizing a file entry.
        {
            let ze = &mut self.zip_entries[ei];
            if (u32::from(ze.mode) & AE_IFMT) == AE_IFIFO {
                ze.mode &= !(AE_IFMT as u16);
                ze.mode |= AE_IFREG as u16;
            }

            // If the mode is totally empty, set some sane default.
            if ze.mode == 0 {
                ze.mode |= 0o664;
            }
        }

        // Windows archivers sometimes use backslash as the directory separator.
        // Normalize to slash.
        if self.zip_entries[ei].system == 0 {
            let fixed = match entry.pathname_w() {
                Some(wp) => {
                    let wp = wide_cstr(wp);
                    if !wp.contains(&(b'/' as u32)) && wp.contains(&(b'\\' as u32)) {
                        Some(
                            wp.iter()
                                .map(|&c| if c == b'\\' as u32 { b'/' as u32 } else { c })
                                .collect::<Vec<u32>>(),
                        )
                    } else {
                        None
                    }
                }
                None => None,
            };
            if let Some(s) = fixed {
                entry.copy_pathname_w(&s);
            }
        }

        // Make sure that entries with a trailing '/' are marked as directories even
        // if the External File Attributes contains bogus values.  If this is not a
        // directory and there is no type, assume a regular file.
        if (u32::from(self.zip_entries[ei].mode) & AE_IFMT) != AE_IFDIR {
            let has_slash = match entry.pathname_w() {
                Some(wp) => {
                    let wp = wide_cstr(wp);
                    !wp.is_empty() && wp[wp.len() - 1] == b'/' as u32
                }
                None => {
                    let cp = entry.pathname().map(cstr).unwrap_or(&[]);
                    !cp.is_empty() && cp[cp.len() - 1] == b'/'
                }
            };
            let ze = &mut self.zip_entries[ei];
            // Correct file type as needed.
            if has_slash {
                ze.mode &= !(AE_IFMT as u16);
                ze.mode |= AE_IFDIR as u16;
                ze.mode |= 0o111;
            } else if (u32::from(ze.mode) & AE_IFMT) == 0 {
                ze.mode |= AE_IFREG as u16;
            }
        }

        // Make sure directories end in '/'
        if (u32::from(self.zip_entries[ei].mode) & AE_IFMT) == AE_IFDIR {
            // None: no wide form; Some(None): nothing to do; Some(Some(s)): the new name.
            let wfix: Option<Option<Vec<u32>>> = match entry.pathname_w() {
                Some(wp) => {
                    let wp = wide_cstr(wp);
                    if !wp.is_empty() && wp[wp.len() - 1] != b'/' as u32 {
                        let mut s = wp.to_vec();
                        s.push(b'/' as u32);
                        Some(Some(s))
                    } else {
                        Some(None)
                    }
                }
                None => None,
            };
            match wfix {
                Some(Some(s)) => entry.copy_pathname_w(&s),
                Some(None) => {}
                None => {
                    let cp = entry.pathname().map(cstr).unwrap_or(&[]);
                    if !cp.is_empty() && cp[cp.len() - 1] != b'/' {
                        let mut s = cp.to_vec();
                        s.push(b'/');
                        entry.set_pathname(&s[..]);
                    }
                }
            }
        }

        if self.zip_entries[ei].flags & LA_FROM_CENTRAL_DIRECTORY != 0 {
            // If this came from the central dir, its size info is definitive, so
            // ignore the length-at-end flag.
            self.zip_entries[ei].zip_flags &= !ZIP_LENGTH_AT_END;
            // If local header is missing a value, use the one from the central
            // directory.  If both have it, warn about mismatches.
            if self.zip_entries[ei].crc32 == 0 {
                self.zip_entries[ei].crc32 = zip_entry_central_dir.crc32;
            } else if !self.ignore_crc32
                && self.zip_entries[ei].crc32 != zip_entry_central_dir.crc32
            {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Inconsistent CRC32 values");
                ret = Status::Warn;
            }
            let cs = self.zip_entries[ei].compressed_size;
            if cs == 0 || cs == 0xffff_ffff {
                self.zip_entries[ei].compressed_size = zip_entry_central_dir.compressed_size;
            } else if cs != zip_entry_central_dir.compressed_size {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Inconsistent compressed size: {} in central directory, {} in local header",
                        zip_entry_central_dir.compressed_size, cs
                    ),
                );
                ret = Status::Warn;
            }
            let us = self.zip_entries[ei].uncompressed_size;
            if us == 0 || us == 0xffff_ffff {
                self.zip_entries[ei].uncompressed_size = zip_entry_central_dir.uncompressed_size;
            } else if us != zip_entry_central_dir.uncompressed_size {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Inconsistent uncompressed size: {} in central directory, {} in local header",
                        zip_entry_central_dir.uncompressed_size, us
                    ),
                );
                ret = Status::Warn;
            }
        }

        // Populate some additional entry fields:
        {
            let ze = &self.zip_entries[ei];
            entry.set_mode(u32::from(ze.mode));
            entry.set_uid(ze.uid);
            entry.set_gid(ze.gid);
            entry.set_mtime(ze.mtime, 0);
            entry.set_ctime(ze.ctime, 0);
            entry.set_atime(ze.atime, 0);
        }

        if (u32::from(self.zip_entries[ei].mode) & AE_IFMT) == AE_IFLNK {
            if self.zip_entries[ei].compressed_size > 64 * 1024 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Zip file with oversized link entry");
                return Status::Fatal;
            }

            let linkname_length = self.zip_entries[ei].compressed_size as usize;

            entry.set_size(0);

            // take into account link compression if any
            let mut linkname_full_length = linkname_length;
            let link: Vec<u8>;
            if self.zip_entries[ei].compression != 0 {
                // symlink target string appeared to be compressed
                let mut status = Status::Fatal;
                let mut buf: Vec<u8> = Vec::new();

                match self.zip_entries[ei].compression {
                    8 => {
                        // Deflate compression.
                        self.entry_bytes_remaining = self.zip_entries[ei].compressed_size;
                        status = self.zip_read_data_deflate(ar, &mut buf);
                        linkname_full_length = buf.len();
                    }
                    14 => {
                        // ZIPx LZMA compression.
                        self.entry_bytes_remaining = self.zip_entries[ei].compressed_size;
                        status = self.zip_read_data_zipx_lzma_alone(ar, &mut buf);
                        linkname_full_length = buf.len();
                    }
                    _ => {}
                }
                if status == Status::Ok {
                    link = buf;
                } else {
                    let c = i32::from(self.zip_entries[ei].compression);
                    ar.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Unsupported ZIP compression method during decompression of link entry ({}: {})",
                            c,
                            compression_name(c)
                        ),
                    );
                    return Status::Failed;
                }
            } else {
                match peek(ar, linkname_length) {
                    Some(v) => link = v,
                    None => {
                        ar.set_error(ARCHIVE_ERRNO_MISC, "Truncated Zip file");
                        return Status::Fatal;
                    }
                }
            }

            let utf8_name = self.zip_entries[ei].zip_flags & ZIP_UTF8_NAME != 0;
            let mut sconv = self.sconv.clone();
            if sconv.is_none() && utf8_name {
                sconv = self.sconv_utf8.clone();
            }
            if sconv.is_none() {
                sconv = self.sconv_default.clone();
            }
            let link_slice = &link[..linkname_full_length.min(link.len())];
            if entry.copy_symlink_l(Some(link_slice), sconv.as_deref()) != 0 {
                let is_utf8 = match (&sconv, &self.sconv_utf8) {
                    (Some(a), Some(b)) => Rc::ptr_eq(a, b),
                    (None, None) => true,
                    _ => false,
                };
                if is_utf8 && utf8_name {
                    let _ = entry.copy_symlink_l(Some(link_slice), None);
                }
                // Since there is no character-set regulation for symlink name, do not
                // report the conversion error in an automatic conversion.
                if !is_utf8 || !utf8_name {
                    ar.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Symlink cannot be converted from {} to current locale.",
                            sconv.as_deref().map_or("", |s| s.charset_name())
                        ),
                    );
                    ret = Status::Warn;
                }
            }
            {
                let ze = &mut self.zip_entries[ei];
                ze.uncompressed_size = 0;
                ze.compressed_size = 0;
            }

            if ar.read_consume(linkname_length as i64) < 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Read error skipping symlink target name",
                );
                return Status::Fatal;
            }
        } else if 0 == (self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END)
            || (self.zip_entries[ei].uncompressed_size > 0
                && self.zip_entries[ei].uncompressed_size != 0xffff_ffff)
        {
            // Set the size only if it's meaningful.
            entry.set_size(self.zip_entries[ei].uncompressed_size);
        }
        self.entry_bytes_remaining = self.zip_entries[ei].compressed_size;

        // If there's no body, force read_data() to return EOF immediately.
        if 0 == (self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END)
            && self.entry_bytes_remaining < 1
        {
            self.end_of_entry = true;
        }

        // Set up a more descriptive format name.
        let name = format!(
            "ZIP {}.{} ({})",
            version / 10,
            version % 10,
            compression_name(i32::from(self.zip_entries[ei].compression))
        );
        ar.archive.archive_format_name = Some(Cow::Owned(name));

        ret
    }

    // C: archive_read_support_format_zip.c:1296 check_authentication_code
    fn check_authentication_code(
        &mut self,
        ar: &mut ArchiveRead,
        given: Option<[u8; AUTH_CODE_SIZE]>,
    ) -> Status {
        // Check authentication code.
        if let Some(h) = self.hctx.as_mut() {
            let hmac = h.finalize();
            let p: [u8; AUTH_CODE_SIZE] = match given {
                None => {
                    // Read authentication code.
                    match peek(ar, AUTH_CODE_SIZE) {
                        Some(v) => {
                            let mut a = [0u8; AUTH_CODE_SIZE];
                            a.copy_from_slice(&v);
                            a
                        }
                        None => {
                            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file data");
                            return Status::Fatal;
                        }
                    }
                }
                Some(a) => a,
            };
            let cmp = hmac.as_ref()[..AUTH_CODE_SIZE] != p;
            ar.read_consume(AUTH_CODE_SIZE as i64);
            if cmp {
                ar.set_error(ARCHIVE_ERRNO_MISC, "ZIP bad Authentication code");
                return Status::Warn;
            }
        }
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:1401 consume_end_of_file_marker
    fn consume_end_of_file_marker(&mut self, ar: &mut ArchiveRead) {
        const PK78: u32 = 0x0807_4B50;
        let ei = self.ei();

        // If there shouldn't be a marker, don't consume it.
        if self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END == 0 {
            return;
        }

        // The longest Zip end-of-file record is 24 bytes.
        let Some(marker) = peek(ar, 24) else {
            return;
        };
        let p = &marker[..];

        // CRC32 checking can be tricky:
        //  * Test suites sometimes ignore the CRC32
        //  * AES AE-2 always writes zero for the CRC32
        //  * AES AE-1 sometimes writes zero for the CRC32
        let crc32_ignored = self.ignore_crc32;
        let mut crc32_may_be_zero = false;
        let mut crc32_actual = self.computed_crc32;
        if self.hctx.is_some() {
            match self.zip_entries[ei].aes_vendor {
                AES_VENDOR_AE_2 => crc32_actual = 0,
                _ => crc32_may_be_zero = true,
            }
        }

        // Values computed from the actual data in the archive.
        let compressed_actual = self.entry_compressed_bytes_read as u64;
        let uncompressed_actual = self.entry_uncompressed_bytes_read as u64;

        // Longest: PK78 marker, all 64-bit fields (24 bytes total)
        if archive_le32dec(p) == PK78
            && (archive_le32dec(&p[4..]) == crc32_actual
                || (crc32_may_be_zero && archive_le32dec(&p[4..]) == 0)
                || crc32_ignored)
            && archive_le64dec(&p[8..]) == compressed_actual
            && archive_le64dec(&p[16..]) == uncompressed_actual
        {
            let ze = &mut self.zip_entries[ei];
            if !crc32_ignored {
                ze.crc32 = crc32_actual;
            }
            ze.compressed_size = compressed_actual as i64;
            ze.uncompressed_size = uncompressed_actual as i64;
            self.unconsumed += 24;
            return;
        }

        // No PK78 marker, 64-bit fields (20 bytes total)
        if (archive_le32dec(p) == crc32_actual
            || (crc32_may_be_zero && archive_le32dec(&p[4..]) == 0)
            || crc32_ignored)
            && archive_le64dec(&p[4..]) == compressed_actual
            && archive_le64dec(&p[12..]) == uncompressed_actual
        {
            let ze = &mut self.zip_entries[ei];
            if !crc32_ignored {
                ze.crc32 = crc32_actual;
            }
            ze.compressed_size = compressed_actual as i64;
            ze.uncompressed_size = uncompressed_actual as i64;
            self.unconsumed += 20;
            return;
        }

        // PK78 marker and 32-bit fields (16 bytes total)
        if archive_le32dec(p) == PK78
            && (archive_le32dec(&p[4..]) == crc32_actual
                || (crc32_may_be_zero && archive_le32dec(&p[4..]) == 0)
                || crc32_ignored)
            && u64::from(archive_le32dec(&p[8..])) == compressed_actual
            && u64::from(archive_le32dec(&p[12..])) == uncompressed_actual
        {
            let ze = &mut self.zip_entries[ei];
            if !crc32_ignored {
                ze.crc32 = crc32_actual;
            }
            ze.compressed_size = compressed_actual as i64;
            ze.uncompressed_size = uncompressed_actual as i64;
            self.unconsumed += 16;
            return;
        }

        // Shortest: No PK78 marker, all 32-bit fields (12 bytes total)
        if (archive_le32dec(p) == crc32_actual
            || (crc32_may_be_zero && archive_le32dec(&p[4..]) == 0)
            || crc32_ignored)
            && u64::from(archive_le32dec(&p[4..])) == compressed_actual
            && u64::from(archive_le32dec(&p[8..])) == uncompressed_actual
        {
            let ze = &mut self.zip_entries[ei];
            if !crc32_ignored {
                ze.crc32 = crc32_actual;
            }
            ze.compressed_size = compressed_actual as i64;
            ze.uncompressed_size = uncompressed_actual as i64;
            self.unconsumed += 12;
            return;
        }

        // If none of the above patterns gives us a full exact match, then there's
        // something definitely amiss.  Parse out some plausible values for error
        // reporting purposes; this doesn't consume anything.
        let mut off = 0usize;
        if archive_le32dec(p) == PK78 {
            off += 4; // Ignore PK78 if it appears to be present
        }
        self.zip_entries[ei].crc32 = archive_le32dec(&p[off..]); // Parse CRC32
        off += 4;

        // Consider both 32- and 64-bit interpretations
        let compressed32 = u64::from(archive_le32dec(&p[off..]));
        let uncompressed32 = u64::from(archive_le32dec(&p[off + 4..]));
        let compressed64 = archive_le64dec(&p[off..]);
        let uncompressed64 = archive_le64dec(&p[off + 8..]);

        let ze = &mut self.zip_entries[ei];
        if compressed32 == compressed_actual && uncompressed32 == uncompressed_actual {
            // Both 32-bit fields match
            ze.compressed_size = compressed32 as i64;
            ze.uncompressed_size = uncompressed32 as i64;
        } else if compressed64 == compressed_actual || uncompressed64 == uncompressed_actual {
            // One or both 64-bit fields match
            ze.compressed_size = compressed64 as i64;
            ze.uncompressed_size = uncompressed64 as i64;
        } else {
            // Zero or one 32-bit fields match
            ze.compressed_size = compressed32 as i64;
            ze.uncompressed_size = uncompressed32 as i64;
        }
    }

    // C: archive_read_support_format_zip.c:1599 zip_read_data_none
    fn zip_read_data_none(&mut self, ar: &mut ArchiveRead, out: &mut Vec<u8>) -> Status {
        let ei = self.ei();
        let trailing_extra: isize = if self.hctx.is_some() {
            AUTH_CODE_SIZE as isize
        } else {
            0
        };
        let mut buff: Vec<u8>;
        let bytes_avail: isize;

        if self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END != 0 {
            let grabbing_bytes = 24 + trailing_extra;

            // Grab at least 24 bytes.
            let a = ar.read_ahead(grabbing_bytes as usize);
            let avail = a.avail;
            if avail < grabbing_bytes {
                // Zip archives have end-of-archive markers that are longer than
                // this, so a failure to get at least 24 bytes really does
                // indicate a truncated file.
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file data");
                return Status::Fatal;
            }
            let b = a.data.unwrap_or(&[]);
            // Check for a complete PK\007\010 signature, followed by the correct
            // 4-byte CRC.
            let t = trailing_extra as usize;
            let aes2 = self.hctx.is_some() && self.zip_entries[ei].aes_vendor == AES_VENDOR_AE_2;
            if &b[t..t + 4] == b"PK\x07\x08"
                && (archive_le32dec(&b[t + 4..]) == self.computed_crc32
                    || self.ignore_crc32
                    || aes2)
            {
                let given = if self.hctx.is_some() {
                    let mut c = [0u8; AUTH_CODE_SIZE];
                    c.copy_from_slice(&b[..AUTH_CODE_SIZE]);
                    Some(c)
                } else {
                    None
                };
                self.end_of_entry = true;
                if self.hctx.is_some() {
                    let r = self.check_authentication_code(ar, given);
                    if r != Status::Ok {
                        return r;
                    }
                }
                return Status::Ok;
            }
            // If not at EOF, ensure we consume at least one byte.
            let mut p: isize = trailing_extra + 1;

            // Scan forward until we see where a PK\007\010 signature might be.
            // Return bytes up until that point.  On the next call, the code above
            // will verify the data descriptor.
            while p < avail - 4 {
                let pu = p as usize;
                if b[pu + 3] == b'P' {
                    p += 3;
                } else if b[pu + 3] == b'K' {
                    p += 2;
                } else if b[pu + 3] == 7 {
                    p += 1;
                } else if b[pu + 3] == 8 && b[pu + 2] == 7 && b[pu + 1] == b'K' && b[pu] == b'P' {
                    break;
                } else {
                    p += 4;
                }
            }
            p -= trailing_extra;
            bytes_avail = p;
            buff = b[..p as usize].to_vec();
        } else {
            if self.entry_bytes_remaining == 0 {
                self.end_of_entry = true;
                if self.hctx.is_some() {
                    let r = self.check_authentication_code(ar, None);
                    if r != Status::Ok {
                        return r;
                    }
                }
                return Status::Ok;
            }
            // Grab a bunch of bytes.
            let a = ar.read_ahead(1);
            let mut avail = a.avail;
            if avail <= 0 {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file data");
                return Status::Fatal;
            }
            if avail as i64 > self.entry_bytes_remaining {
                avail = self.entry_bytes_remaining as isize;
            }
            bytes_avail = avail;
            buff = a.data.unwrap_or(&[])[..avail as usize].to_vec();
        }
        let mut bytes_avail = bytes_avail;
        if self.tctx_valid || self.cctx.is_some() {
            let mut dec_size = bytes_avail as usize;

            if dec_size > self.decrypted_buffer_size {
                dec_size = self.decrypted_buffer_size;
            }
            if self.tctx_valid {
                self.tctx
                    .decrypt_update(&buff[..dec_size], &mut self.decrypted_buffer[..dec_size]);
            } else {
                if let Some(h) = self.hctx.as_mut() {
                    h.update(&buff[..dec_size]);
                }
                if let Some(c) = self.cctx.as_mut() {
                    c.update(&buff[..dec_size], &mut self.decrypted_buffer[..dec_size]);
                }
            }
            bytes_avail = dec_size as isize;
            buff = self.decrypted_buffer[..dec_size].to_vec();
        }
        self.entry_bytes_remaining -= bytes_avail as i64;
        self.entry_uncompressed_bytes_read += bytes_avail as i64;
        self.entry_compressed_bytes_read += bytes_avail as i64;
        self.unconsumed += bytes_avail as usize;
        out.clear();
        out.extend_from_slice(&buff[..bytes_avail as usize]);
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:1886 zip_read_data_zipx_xz (Rust helper / trait glue)
    /// (Re)allocate the uncompressed buffer at a new size (`free` + `malloc`).
    fn ubuf_realloc(&mut self, size: usize) {
        self.ubuf_size = size;
    }

    // C: archive_read_support_format_zip.c:1716 zipx_xz_init
    fn zipx_xz_init(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.lzma.is_some() {
            self.lzma = None;
        }

        let mut strm = rs_lzma::common::stream::Stream::new();
        let r = strm.stream_decoder(u64::MAX, 0);
        if r != rs_lzma::common::types::Ret::Ok {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("xz initialization failed({})", r as i32),
            );
            return Status::Failed;
        }

        self.lzma = Some(strm);

        self.ubuf_realloc(256 * 1024);

        self.decompress_init = true;
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:1752 zipx_lzma_alone_init
    fn zipx_lzma_alone_init(&mut self, ar: &mut ArchiveRead) -> Status {
        use rs_lzma::common::types::{Action, Ret};

        if self.lzma.is_some() {
            self.lzma = None;
        }

        let mut strm = rs_lzma::common::stream::Stream::new();
        let r = strm.alone_decoder(u64::MAX);
        if r != Ret::Ok {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("lzma initialization failed({})", r as i32),
            );
            return Status::Failed;
        }

        // Flag the cleanup function that we want our lzma-related structures to be
        // freed later.
        self.lzma = Some(strm);

        // Read magic1,magic2,lzma_params from the ZIPX stream.
        let p = if self.entry_bytes_remaining < 9 {
            None
        } else {
            peek(ar, 9)
        };
        let Some(p) = p else {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated lzma data");
            return Status::Fatal;
        };

        if p[2] != 0x05 || p[3] != 0x00 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid lzma data");
            return Status::Fatal;
        }

        // Prepare an lzma alone header: copy the lzma_params blob into a proper
        // place into the lzma alone header, with an unknown uncompressed size.
        let mut alone_header = [0u8; 13];
        alone_header[..5].copy_from_slice(&p[4..9]);
        alone_header[5..].copy_from_slice(&u64::MAX.to_le_bytes());

        if self.ubuf_size == 0 {
            self.ubuf_size = 256 * 1024;
        }

        // Feed only the header into the lzma alone decoder. This will effectively
        // initialize the decoder, and will not produce any output bytes yet.
        let mut scratch = vec![0u8; self.ubuf_size];
        let (r, _, _) = self
            .lzma
            .as_mut()
            .map(|s| s.code(Action::Run, &alone_header, &mut scratch))
            .unwrap_or((Ret::ProgError, 0, 0));
        if r != Ret::Ok {
            ar.set_error(ARCHIVE_ERRNO_PROGRAMMER, "lzma stream initialization error");
            return Status::Fatal;
        }

        // We've already consumed some bytes, so take this into account.
        ar.read_consume(9);
        self.entry_bytes_remaining -= 9;
        self.entry_compressed_bytes_read += 9;

        self.decompress_init = true;
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:1886 zip_read_data_zipx_xz
    fn zip_read_data_zipx_xz(&mut self, ar: &mut ArchiveRead, out: &mut Vec<u8>) -> Status {
        use rs_lzma::common::types::{Action, Ret};

        // Initialize decompressor if not yet initialized.
        if !self.decompress_init {
            let ret = self.zipx_xz_init(ar);
            if ret != Status::Ok {
                return ret;
            }
        }

        let a = ar.read_ahead(1);
        if a.avail < 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated xz file body");
            return Status::Fatal;
        }
        let bytes_avail = a.avail;
        let input = a.data.unwrap_or(&[]);

        // DEVIATION: a negative `entry_bytes_remaining` (AES + length-at-end) makes the C pass a
        // huge `avail_in` (undefined behaviour beyond the buffer); use all available bytes.
        let in_bytes = if self.entry_bytes_remaining < 0 {
            bytes_avail as usize
        } else {
            self.entry_bytes_remaining.min(bytes_avail as i64) as usize
        };
        out.clear();
        out.resize(self.ubuf_size, 0);
        let Some(strm) = self.lzma.as_mut() else {
            return Status::Fatal;
        };
        // Perform the decompression.
        let (lz_ret, used_in, used_out) = strm.code(Action::Run, &input[..in_bytes], &mut out[..]);
        let mut end_of_entry = false;
        match lz_ret {
            Ret::DataError => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("xz data error (error {})", lz_ret as i32),
                );
                return Status::Fatal;
            }
            Ret::NoCheck | Ret::Ok => {}
            Ret::StreamEnd => {
                self.lzma = None;
                if used_in as i64 != self.entry_bytes_remaining {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "xz premature end of stream");
                    return Status::Fatal;
                }
                end_of_entry = true;
            }
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("xz unknown error {}", lz_ret as i32),
                );
                return Status::Fatal;
            }
        }
        if end_of_entry {
            self.end_of_entry = true;
        }

        let to_consume = used_in as i64;

        ar.read_consume(to_consume);
        self.entry_bytes_remaining -= to_consume;
        self.entry_compressed_bytes_read += to_consume;
        self.entry_uncompressed_bytes_read += used_out as i64;

        out.truncate(used_out);
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:271 zip_read_data_zipx_lzma_alone
    fn zip_read_data_zipx_lzma_alone(&mut self, ar: &mut ArchiveRead, out: &mut Vec<u8>) -> Status {
        use rs_lzma::common::types::{Action, Ret};

        // Initialize decompressor if not yet initialized.
        if !self.decompress_init {
            let ret = self.zipx_lzma_alone_init(ar);
            if ret != Status::Ok {
                return ret;
            }
        }

        let a = ar.read_ahead(1);
        if a.avail < 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated lzma file body");
            return Status::Fatal;
        }
        let bytes_avail = a.avail;
        let input = a.data.unwrap_or(&[]);

        // Set decompressor parameters.
        // DEVIATION: a negative `entry_bytes_remaining` (AES + length-at-end) makes the C pass a
        // huge `avail_in` (undefined behaviour beyond the buffer); use all available bytes.
        let in_bytes = if self.entry_bytes_remaining < 0 {
            bytes_avail as usize
        } else {
            self.entry_bytes_remaining.min(bytes_avail as i64) as usize
        };

        // These lzma_alone streams lack end of stream marker, so let's make sure the
        // unpacker won't try to unpack more than it's supposed to.
        let ei = self.ei();
        let want = (self.ubuf_size as i64)
            .min(self.zip_entries[ei].uncompressed_size - self.entry_uncompressed_bytes_read);
        let avail_out = (want as usize).min(self.ubuf_size);
        out.clear();
        out.resize(avail_out, 0);

        let Some(strm) = self.lzma.as_mut() else {
            return Status::Fatal;
        };
        // Perform the decompression.
        let (lz_ret, used_in, used_out) = strm.code(Action::Run, &input[..in_bytes], &mut out[..]);
        match lz_ret {
            Ret::DataError => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("lzma data error (error {})", lz_ret as i32),
                );
                return Status::Fatal;
            }
            // This case is optional in lzma alone format. It can happen, but most of
            // the files don't have it. (GitHub #1257)
            Ret::StreamEnd => {
                if used_in as i64 != self.entry_bytes_remaining {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "lzma alone premature end of stream");
                    return Status::Fatal;
                }
                self.end_of_entry = true;
            }
            Ret::Ok => {}
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("lzma unknown error {}", lz_ret as i32),
                );
                return Status::Fatal;
            }
        }

        let to_consume = used_in as i64;

        // Update pointers.
        ar.read_consume(to_consume);
        self.entry_bytes_remaining -= to_consume;
        self.entry_compressed_bytes_read += to_consume;
        self.entry_uncompressed_bytes_read += used_out as i64;

        if self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
        }

        // Free lzma decoder handle because we'll no longer need it.
        if self.end_of_entry {
            self.lzma = None;
        }

        // Return values.
        out.truncate(used_out);
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2078 zipx_ppmd8_init
    fn zipx_ppmd8_init(&mut self, ar: &mut ArchiveRead) -> Status {
        // Remove previous decompression context if it exists.
        if self.ppmd8_valid {
            self.ppmd8.free();
            self.ppmd8_valid = false;
        }

        // Create a new decompression context.
        *self.ppmd8 = Ppmd8::new();
        self.ppmd8_stream_failed = false;

        // Reset number of read bytes to 0.
        self.zipx_ppmd_read_compressed = 0;

        // Read Ppmd8 header (2 bytes).
        let Some(p) = peek(ar, 2) else {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated file data in PPMd8 stream",
            );
            return Status::Fatal;
        };
        ar.read_consume(2);

        // Decode the stream's compression parameters.
        let val = u32::from(archive_le16dec(&p));
        let order = (val & 15) + 1;
        let mem = ((val >> 4) & 0xff) + 1;
        let restore_method = val >> 12;

        if order < 2 || restore_method > 2 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Invalid parameter set in PPMd8 stream (order={}, restore={})",
                    order, restore_method
                ),
            );
            return Status::Failed;
        }

        // Allocate the memory needed to properly decompress the file.
        if !self.ppmd8.alloc(mem << 20) {
            ar.set_error(
                libc_enomem(),
                format!(
                    "Unable to allocate memory for PPMd8 stream: {} bytes",
                    mem << 20
                ),
            );
            return Status::Fatal;
        }

        // Signal the cleanup function to release Ppmd8 context in the cleanup phase.
        self.ppmd8_valid = true;

        // Perform further Ppmd8 initialization.
        let ok = {
            let Zip {
                ppmd8,
                ppmd8_stream_failed,
                zipx_ppmd_read_compressed,
                ..
            } = self;
            let mut inp = PpmdIn {
                ar,
                failed: ppmd8_stream_failed,
                read_compressed: zipx_ppmd_read_compressed,
            };
            ppmd8.range_dec_init(&mut inp)
        };
        if !ok {
            ar.set_error(
                ARCHIVE_ERRNO_PROGRAMMER,
                "PPMd8 stream range decoder initialization error",
            );
            return Status::Fatal;
        }

        self.ppmd8.init(order, restore_method);

        // Allocate the buffer that will hold uncompressed data.
        self.ubuf_realloc(256 * 1024);

        // Ppmd8 initialization is done.
        self.decompress_init = true;

        // We've already read 2 bytes in the output stream. Additionally, Ppmd8
        // initialization code could read some data as well.
        self.entry_compressed_bytes_read += 2 + self.zipx_ppmd_read_compressed;

        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2175 zip_read_data_zipx_ppmd
    fn zip_read_data_zipx_ppmd(&mut self, ar: &mut ArchiveRead, out: &mut Vec<u8>) -> Status {
        // If we're here for the first time, initialize Ppmd8 decompression context.
        if !self.decompress_init {
            let ret = self.zipx_ppmd8_init(ar);
            if ret != Status::Ok {
                return ret;
            }
        }

        // Fetch for more data. We're reading 1 byte here, but libarchive should
        // prefetch more bytes.
        let a = ar.read_ahead(1);
        if a.avail < 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated PPMd8 file body");
            return Status::Fatal;
        }

        // This counter will be updated inside ppmd_read(), which at one point will
        // be called by Ppmd8_DecodeSymbol.
        self.zipx_ppmd_read_compressed = 0;

        out.clear();
        let mut consumed_bytes = 0usize;
        // Decompression loop.
        loop {
            let sym = {
                let Zip {
                    ppmd8,
                    ppmd8_stream_failed,
                    zipx_ppmd_read_compressed,
                    ..
                } = self;
                let mut inp = PpmdIn {
                    ar,
                    failed: ppmd8_stream_failed,
                    read_compressed: zipx_ppmd_read_compressed,
                };
                ppmd8.decode_symbol(&mut inp)
            };
            if sym < 0 {
                self.end_of_entry = true;
                break;
            }

            // This field is set by ppmd_read() when there was no more data to be read.
            if self.ppmd8_stream_failed {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated PPMd8 file body");
                return Status::Fatal;
            }

            out.push(sym as u8);
            consumed_bytes += 1;
            if consumed_bytes >= self.ubuf_size {
                break;
            }
        }

        // Update pointers so we can continue decompression in another call.
        self.entry_bytes_remaining -= self.zipx_ppmd_read_compressed;
        self.entry_compressed_bytes_read += self.zipx_ppmd_read_compressed;
        self.entry_uncompressed_bytes_read += consumed_bytes as i64;

        // If we're at the end of stream, deinitialize Ppmd8 context.
        if self.end_of_entry {
            self.ppmd8.free();
            self.ppmd8_valid = false;
        }

        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2248 zipx_bzip2_init
    fn zipx_bzip2_init(&mut self, ar: &mut ArchiveRead) -> Status {
        // Deallocate already existing BZ2 decompression context if it exists.
        self.bzstream = None;

        // Allocate a new BZ2 decompression context.
        match rs_bzip2::Decompressor::with_params(0, 1) {
            Ok(d) => self.bzstream = Some(d),
            Err(r) => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("bzip2 initialization failed({})", r),
                );
                return Status::Failed;
            }
        }

        // (Re)allocate the buffer that will contain decompressed bytes.
        self.ubuf_realloc(256 * 1024);

        // Initialization done.
        self.decompress_init = true;
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2290 zip_read_data_zipx_bzip2
    fn zip_read_data_zipx_bzip2(&mut self, ar: &mut ArchiveRead, out: &mut Vec<u8>) -> Status {
        // Initialize decompression context if we're here for the first time.
        if !self.decompress_init {
            let r = self.zipx_bzip2_init(ar);
            if r != Status::Ok {
                return r;
            }
        }

        // Fetch more compressed bytes.
        let a = ar.read_ahead(1);
        if a.avail < 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated bzip2 file body");
            return Status::Fatal;
        }
        let bytes_avail = a.avail;
        let input = a.data.unwrap_or(&[]);

        let in_bytes = self.entry_bytes_remaining.min(bytes_avail as i64);
        if in_bytes < 1 {
            // libbz2 doesn't complain when caller feeds avail_in == 0. It will
            // actually return success in this case, which is undesirable.
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated bzip2 file body");
            return Status::Fatal;
        }
        let in_bytes = (in_bytes as u32) as usize;

        out.clear();
        out.resize(self.ubuf_size.min(u32::MAX as usize), 0);
        let Some(bz) = self.bzstream.as_mut() else {
            return Status::Fatal;
        };
        // Perform the decompression.
        let res = bz.decompress(&input[..in_bytes], &mut out[..]);
        match res.status {
            rs_bzip2::BZ_STREAM_END => {
                // If we're at the end of the stream, deinitialize the decompression
                // context now.
                self.bzstream = None;
                self.end_of_entry = true;
            }
            rs_bzip2::BZ_OK => {
                // The decompressor has successfully decoded this chunk of data, but
                // more data is still in queue.
            }
            _ => {
                ar.set_error(ARCHIVE_ERRNO_MISC, "bzip2 decompression failed");
                return Status::Fatal;
            }
        }

        // Update the pointers so decompressor can continue decoding.
        let to_consume = res.consumed as i64;
        ar.read_consume(to_consume);

        self.entry_bytes_remaining -= to_consume;
        self.entry_compressed_bytes_read += to_consume;
        self.entry_uncompressed_bytes_read += res.produced as i64;

        out.truncate(res.produced);
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2389 zipx_zstd_init
    fn zipx_zstd_init(&mut self, ar: &mut ArchiveRead) -> Status {
        // Deallocate already existing Zstd decompression context if it exists.
        self.zstdstream = None;

        // Allocate a new Zstd decompression context.
        let mut d = Box::new(rs_zstd::dec::ctx::DCtx::new());
        let _ = d.reset_dstream();
        self.zstdstream = Some(d);

        // (Re)allocate the buffer that will contain decompressed bytes.
        let _ = ar;
        self.ubuf_realloc(rs_zstd::dec::stream::dstream_out_size());

        // Initialization done.
        self.decompress_init = true;
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2433 zip_read_data_zipx_zstd
    fn zip_read_data_zipx_zstd(&mut self, ar: &mut ArchiveRead, out: &mut Vec<u8>) -> Status {
        use rs_zstd::common::buffer::{InBuffer, OutBuffer};

        // Initialize decompression context if we're here for the first time.
        if !self.decompress_init {
            let r = self.zipx_zstd_init(ar);
            if r != Status::Ok {
                return r;
            }
        }

        // Fetch more compressed bytes
        let a = ar.read_ahead(1);
        if a.avail < 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated zstd file body");
            return Status::Fatal;
        }
        let bytes_avail = a.avail;
        let input = a.data.unwrap_or(&[]);

        let in_bytes = self.entry_bytes_remaining.min(bytes_avail as i64);
        if in_bytes < 1 {
            // zstd doesn't complain when caller feeds avail_in == 0. It will
            // actually return success in this case, which is undesirable.
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated zstd file body");
            return Status::Fatal;
        }
        let in_bytes = in_bytes as usize;

        out.clear();
        out.resize(self.ubuf_size, 0);
        let Some(zs) = self.zstdstream.as_mut() else {
            return Status::Fatal;
        };
        let mut inb = InBuffer::new(&input[..in_bytes]);
        let mut outb = OutBuffer::new(&mut out[..]);

        // Perform the decompression.
        let ret = match zs.decompress_stream(&mut outb, &mut inb) {
            Ok(r) => r,
            Err(e) => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("Error during zstd decompression: {}", e.name()),
                );
                return Status::Fatal;
            }
        };

        // Check end of the stream.
        if ret == 0 && inb.pos == in_bytes && outb.pos < self.ubuf_size {
            self.end_of_entry = true;
            self.zstdstream = None;
        }

        // Update the pointers so decompressor can continue decoding.
        let to_consume = inb.pos as i64;
        let total_out = outb.pos;
        ar.read_consume(to_consume);

        self.entry_bytes_remaining -= to_consume;
        self.entry_compressed_bytes_read += to_consume;
        self.entry_uncompressed_bytes_read += total_out as i64;

        out.truncate(total_out);
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2517 zip_deflate_init
    fn zip_deflate_init(&mut self, ar: &mut ArchiveRead) -> Status {
        // If we haven't yet read any data, initialize the decompressor.
        if !self.decompress_init {
            let ok = match self.inflater.as_mut() {
                Some(inf) => inf.reset() == rs_zlib::Z_OK,
                None => match rs_zlib::Inflater::new(-15) {
                    // Don't check for zlib header
                    Ok(inf) => {
                        self.inflater = Some(inf);
                        true
                    }
                    Err(_) => false,
                },
            };
            if !ok {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Can't initialize ZIP decompression.");
                return Status::Fatal;
            }
            // We've initialized decompression for this stream.
            self.decompress_init = true;
        }
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:266 zip_read_data_deflate
    fn zip_read_data_deflate(&mut self, ar: &mut ArchiveRead, out: &mut Vec<u8>) -> Status {
        // If the buffer hasn't been allocated, allocate it now.
        if self.ubuf_size == 0 {
            self.ubuf_size = 256 * 1024;
        }

        let r = self.zip_deflate_init(ar);
        if r != Status::Ok {
            return r;
        }
        let ei = self.ei();
        let length_at_end = self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END != 0;

        // Note: '1' here is a performance optimization.
        let a = ar.read_ahead(1);
        let mut bytes_avail = a.avail;
        let sp: &[u8] = a.data.unwrap_or(&[]);
        if !length_at_end && bytes_avail as i64 > self.entry_bytes_remaining {
            bytes_avail = self.entry_bytes_remaining as isize;
        }
        if bytes_avail < 0 {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file body");
            return Status::Fatal;
        }

        let decrypting = self.tctx_valid || self.cctx.is_some();
        if decrypting {
            if self.decrypted_bytes_remaining < bytes_avail as usize {
                let mut buff_remaining = self.decrypted_buffer_size
                    - (self.decrypted_ptr + self.decrypted_bytes_remaining);

                if buff_remaining > bytes_avail as usize {
                    buff_remaining = bytes_avail as usize;
                }

                if !length_at_end && self.entry_bytes_remaining > 0 {
                    if (self.decrypted_bytes_remaining + buff_remaining) as i64
                        > self.entry_bytes_remaining
                    {
                        if self.entry_bytes_remaining < self.decrypted_bytes_remaining as i64 {
                            buff_remaining = 0;
                        } else {
                            buff_remaining = self.entry_bytes_remaining as usize
                                - self.decrypted_bytes_remaining;
                        }
                    }
                }
                if buff_remaining > 0 {
                    let start = self.decrypted_ptr + self.decrypted_bytes_remaining;
                    if self.tctx_valid {
                        self.tctx.decrypt_update(
                            &sp[..buff_remaining],
                            &mut self.decrypted_buffer[start..start + buff_remaining],
                        );
                    } else if let Some(c) = self.cctx.as_mut() {
                        c.update(
                            &sp[..buff_remaining],
                            &mut self.decrypted_buffer[start..start + buff_remaining],
                        );
                    }
                    self.decrypted_bytes_remaining += buff_remaining;
                }
            }
            bytes_avail = self.decrypted_bytes_remaining as isize;
        }

        out.clear();
        out.resize(self.ubuf_size, 0);
        let Some(inf) = self.inflater.as_mut() else {
            return Status::Fatal;
        };
        let input: &[u8] = if decrypting {
            &self.decrypted_buffer[self.decrypted_ptr..self.decrypted_ptr + bytes_avail as usize]
        } else {
            &sp[..bytes_avail as usize]
        };
        let (r, used_in, used_out) = inf.inflate(input, &mut out[..], rs_zlib::Z_NO_FLUSH);
        match r {
            rs_zlib::Z_OK => {}
            rs_zlib::Z_STREAM_END => self.end_of_entry = true,
            rs_zlib::Z_MEM_ERROR => {
                ar.set_error(libc_enomem(), "Out of memory for ZIP decompression");
                return Status::Fatal;
            }
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("ZIP decompression failed ({})", r),
                );
                return Status::Fatal;
            }
        }

        // Consume as much as the compressor actually used.
        let to_consume = used_in as i64;
        // HMAC covers the still-encrypted bytes (`sp`); do it before the borrow of
        // the look-ahead ends.
        if let Some(h) = self.hctx.as_mut() {
            h.update(&sp[..to_consume as usize]);
        }
        ar.read_consume(to_consume);
        self.entry_bytes_remaining -= to_consume;
        self.entry_compressed_bytes_read += to_consume;
        self.entry_uncompressed_bytes_read += used_out as i64;

        if decrypting {
            self.decrypted_bytes_remaining -= to_consume as usize;
            if self.decrypted_bytes_remaining == 0 {
                self.decrypted_ptr = 0;
            } else {
                self.decrypted_ptr += to_consume as usize;
            }
        }
        out.truncate(used_out);
        if self.end_of_entry && self.hctx.is_some() {
            let r = self.check_authentication_code(ar, None);
            if r != Status::Ok {
                return r;
            }
        }

        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2700 read_decryption_header
    fn read_decryption_header(&mut self, ar: &mut ArchiveRead) -> Status {
        macro_rules! truncated {
            () => {{
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file data");
                return Status::Fatal;
            }};
        }
        macro_rules! corrupted {
            () => {{
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Corrupted ZIP file data");
                return Status::Fatal;
            }};
        }

        // Read an initialization vector data field.
        let Some(p) = peek(ar, 2) else { truncated!() };
        self.iv_size = u32::from(archive_le16dec(&p));
        ar.read_consume(2);
        if peek(ar, self.iv_size as usize).is_none() {
            truncated!();
        }
        ar.read_consume(i64::from(self.iv_size));

        // Read a size of remaining decryption header field.
        let Some(p) = peek(ar, 14) else { truncated!() };
        let remaining_size = archive_le32dec(&p);
        if !(16..=(1 << 18)).contains(&remaining_size) {
            corrupted!();
        }

        // Check if format version is supported.
        if archive_le16dec(&p[4..]) != 3 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Unsupported encryption format version: {}",
                    archive_le16dec(&p[4..])
                ),
            );
            return Status::Failed;
        }

        // Read an encryption algorithm field.
        self.alg_id = u32::from(archive_le16dec(&p[6..]));
        match self.alg_id {
            0x6601 | 0x6602 | 0x6603 | 0x6609 | 0x660E | 0x660F | 0x6610 | 0x6702 | 0x6720
            | 0x6721 | 0x6801 => {
                // Supported encryption algorithm.
            }
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unknown encryption algorithm: {}", self.alg_id),
                );
                return Status::Failed;
            }
        }

        // Read a bit length field.
        self.bit_len = u32::from(archive_le16dec(&p[8..]));

        // Read a flags field.
        self.flags = u32::from(archive_le16dec(&p[10..]));
        // (C: `switch (zip->flags & 0xf000) { case 0x0001: case 0x0002: case 0x0003: }`
        // can only match 0, so every flags value falls into the error branch.)
        match self.flags & 0xf000 {
            0x0001 | 0x0002 | 0x0003 => {}
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unknown encryption flag: {}", self.flags),
                );
                return Status::Failed;
            }
        }
        if (self.flags & 0xf000) == 0 || (self.flags & 0xf000) == 0x4000 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unknown encryption flag: {}", self.flags),
            );
            return Status::Failed;
        }

        // Read an encrypted random data field.
        self.erd_size = u32::from(archive_le16dec(&p[12..]));
        ar.read_consume(14);
        if (self.erd_size & 0xf) != 0
            || self.erd_size.wrapping_add(16) > remaining_size
            || self.erd_size.wrapping_add(16) < self.erd_size
        {
            corrupted!();
        }

        if peek(ar, self.erd_size as usize).is_none() {
            truncated!();
        }
        ar.read_consume(i64::from(self.erd_size));

        // Read a reserved data field.
        let Some(p) = peek(ar, 4) else { truncated!() };
        // Reserved data size should be zero.
        if archive_le32dec(&p) != 0 {
            corrupted!();
        }
        ar.read_consume(4);

        // Read a password validation data field.
        let Some(p) = peek(ar, 2) else { truncated!() };
        self.v_size = u32::from(archive_le16dec(&p));
        ar.read_consume(2);
        if (self.v_size & 0x0f) != 0
            || self.erd_size.wrapping_add(self.v_size).wrapping_add(16) > remaining_size
            || self.erd_size.wrapping_add(self.v_size).wrapping_add(16)
                < self.erd_size.wrapping_add(self.v_size)
        {
            corrupted!();
        }
        if peek(ar, self.v_size as usize).is_none() {
            truncated!();
        }
        ar.read_consume(i64::from(self.v_size));

        let Some(p) = peek(ar, 4) else { truncated!() };
        self.v_crc32 = archive_le32dec(&p);
        ar.read_consume(4);

        // This is not fully implemented yet.
        ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Encrypted file is unsupported");
        Status::Failed
    }

    // C: archive_read_support_format_zip.c:2894 zip_alloc_decryption_buffer
    fn zip_alloc_decryption_buffer(&mut self) -> Status {
        let bs = 256 * 1024;
        if self.decrypted_buffer.is_empty() {
            self.decrypted_buffer_size = bs;
            self.decrypted_buffer = vec![0u8; bs];
        }
        self.decrypted_ptr = 0;
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:2913 init_traditional_PKWARE_decryption
    fn init_traditional_pkware_decryption(&mut self, ar: &mut ArchiveRead) -> Status {
        const ENC_HEADER_SIZE: usize = 12;

        if self.tctx_valid {
            return Status::Ok;
        }

        // Read the 12 bytes encryption header stored at the start of the data area.
        let ei = self.ei();
        if 0 == (self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END)
            && self.entry_bytes_remaining < ENC_HEADER_SIZE as i64
        {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Truncated Zip encrypted body: only {} bytes available",
                    self.entry_bytes_remaining
                ),
            );
            return Status::Fatal;
        }

        let Some(p) = peek(ar, ENC_HEADER_SIZE) else {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file data");
            return Status::Fatal;
        };

        let mut retry = 0;
        loop {
            let Some(passphrase) = ar.next_passphrase() else {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    if retry > 0 {
                        "Incorrect passphrase"
                    } else {
                        "Passphrase required for this entry"
                    },
                );
                return Status::Failed;
            };

            // Initialize ctx for Traditional PKWARE Decryption.
            let mut crcchk = 0u8;
            let r = self.tctx.init(passphrase.as_bytes(), &p, &mut crcchk);
            if r == 0 && crcchk == self.zip_entries[ei].decdat {
                break; // The passphrase is OK.
            }
            if retry > 10000 {
                // Avoid infinity loop.
                ar.set_error(ARCHIVE_ERRNO_MISC, "Too many incorrect passphrases");
                return Status::Failed;
            }
            retry += 1;
        }

        ar.read_consume(ENC_HEADER_SIZE as i64);
        self.tctx_valid = true;
        if 0 == (self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END) {
            self.entry_bytes_remaining -= ENC_HEADER_SIZE as i64;
        }
        self.entry_compressed_bytes_read += ENC_HEADER_SIZE as i64;
        self.decrypted_bytes_remaining = 0;

        self.zip_alloc_decryption_buffer()
    }

    // C: archive_read_support_format_zip.c:2985 init_WinZip_AES_decryption
    fn init_winzip_aes_decryption(&mut self, ar: &mut ArchiveRead) -> Status {
        macro_rules! truncated {
            () => {{
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file data");
                return Status::Fatal;
            }};
        }
        macro_rules! corrupted {
            () => {{
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Corrupted ZIP file data");
                return Status::Fatal;
            }};
        }

        if self.cctx.is_some() || self.hctx.is_some() {
            return Status::Ok;
        }
        let ei = self.ei();

        let (salt_len, key_len): (usize, usize) = match self.zip_entries[ei].aes_strength {
            1 => (8, 16),
            2 => (12, 24),
            3 => (16, 32),
            _ => corrupted!(),
        };
        let Some(p) = peek(ar, salt_len + 2) else {
            truncated!()
        };

        let mut derived_key = [0u8; 66];
        let mut retry = 0;
        loop {
            let Some(passphrase) = ar.next_passphrase() else {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    if retry > 0 {
                        "Incorrect passphrase"
                    } else {
                        "Passphrase required for this entry"
                    },
                );
                return Status::Failed;
            };
            derived_key.fill(0);
            let ok = rs_digest::pbkdf2::pbkdf2_sha1(
                passphrase.as_bytes(),
                &p[..salt_len],
                1000,
                &mut derived_key[..key_len * 2 + 2],
            );
            if !ok {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Failed to process passphrase");
                return Status::Failed;
            }

            // Check password verification value.
            let pv = &p[salt_len..];
            if derived_key[key_len * 2] == pv[0] && derived_key[key_len * 2 + 1] == pv[1] {
                break; // The passphrase is OK.
            }
            if retry > 10000 {
                // Avoid infinity loop.
                ar.set_error(ARCHIVE_ERRNO_MISC, "Too many incorrect passphrases");
                return Status::Failed;
            }
            retry += 1;
        }

        match AesCtrLe::new(&derived_key[..key_len]) {
            Ok(c) => self.cctx = Some(c),
            Err(_) => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Decryption is unsupported due to lack of crypto library",
                );
                return Status::Failed;
            }
        }
        self.hctx = Some(HmacSha1::new(&derived_key[key_len..key_len * 2]));
        ar.read_consume((salt_len + 2) as i64);
        self.entry_bytes_remaining -= (salt_len + 2 + AUTH_CODE_SIZE) as i64;
        if 0 == (self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END)
            && self.entry_bytes_remaining < 0
        {
            corrupted!();
        }
        self.entry_compressed_bytes_read += (salt_len + 2 + AUTH_CODE_SIZE) as i64;
        self.decrypted_bytes_remaining = 0;

        self.zip_entries[ei].compression = self.zip_entries[ei].aes_compression;
        self.zip_alloc_decryption_buffer()
    }

    // C: archive_read_support_format_zip.c:3078 archive_read_format_zip_read_data
    fn zip_read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        block.offset = self.entry_uncompressed_bytes_read;
        block.data.clear();

        // If we hit end-of-entry last time, return ARCHIVE_EOF.
        if self.end_of_entry {
            return Status::Eof;
        }
        if self.entry.is_none() || self.zip_entries.is_empty() {
            return Status::Eof;
        }
        let ei = self.ei();

        // Return EOF immediately if this is a non-regular file.
        if AE_IFREG != (u32::from(self.zip_entries[ei].mode) & AE_IFMT) {
            return Status::Eof;
        }

        ar.read_consume(self.unconsumed as i64);
        self.unconsumed = 0;

        if self.init_decryption {
            self.has_encrypted_entries = 1;
            let r = if self.zip_entries[ei].zip_flags & ZIP_STRONG_ENCRYPTED != 0 {
                self.read_decryption_header(ar)
            } else if self.zip_entries[ei].compression == WINZIP_AES_ENCRYPTION {
                self.init_winzip_aes_decryption(ar)
            } else {
                self.init_traditional_pkware_decryption(ar)
            };
            if r != Status::Ok {
                return r;
            }
            self.init_decryption = false;
        }

        let mut data = std::mem::take(&mut block.data);
        let compression = self.zip_entries[ei].compression;
        let r = match compression {
            0 => self.zip_read_data_none(ar, &mut data),
            12 => self.zip_read_data_zipx_bzip2(ar, &mut data),
            14 => self.zip_read_data_zipx_lzma_alone(ar, &mut data),
            95 => self.zip_read_data_zipx_xz(ar, &mut data),
            93 => self.zip_read_data_zipx_zstd(ar, &mut data),
            98 => self.zip_read_data_zipx_ppmd(ar, &mut data),
            8 => self.zip_read_data_deflate(ar, &mut data),
            _ => {
                // Unsupported compression: a warning, we can't decompress this entry
                // but will be able to skip() it and try the next entry.
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Unsupported ZIP compression method ({}: {})",
                        i32::from(compression),
                        compression_name(i32::from(compression))
                    ),
                );
                block.data = data;
                block.data.clear();
                return Status::Failed;
            }
        };
        if r != Status::Ok {
            data.clear();
            block.data = data;
            return r;
        }
        if !data.is_empty() {
            self.computed_crc32 = self.crc32func(self.computed_crc32, &data);
        }
        block.data = data;
        // If we hit the end, swallow any end-of-data marker and verify the final
        // check values.
        if self.end_of_entry {
            self.consume_end_of_file_marker(ar);

            // Check computed CRC against header
            let ze = &self.zip_entries[ei];
            if (self.hctx.is_none() || ze.aes_vendor != AES_VENDOR_AE_2)
                && ze.crc32 != self.computed_crc32
                && !self.ignore_crc32
            {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "ZIP bad CRC: 0x{:x} should be 0x{:x}",
                        self.computed_crc32, ze.crc32
                    ),
                );
                return Status::Failed;
            }
            // Check file size against header.
            if ze.compressed_size != self.entry_compressed_bytes_read {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "ZIP compressed data is wrong size (read {}, expected {})",
                        self.entry_compressed_bytes_read, ze.compressed_size
                    ),
                );
                return Status::Failed;
            }
            // Size field only stores the lower 32 bits of the actual size.
            if (ze.uncompressed_size & i64::from(u32::MAX))
                != (self.entry_uncompressed_bytes_read & i64::from(u32::MAX))
            {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "ZIP uncompressed data is wrong size (read {}, expected {})\n",
                        self.entry_uncompressed_bytes_read, ze.uncompressed_size
                    ),
                );
                return Status::Failed;
            }
        }

        Status::Ok
    }

    // C: archive_read_support_format_zip.c:3352 archive_read_format_zip_streamable_bid
    fn streamable_bid(&mut self, ar: &mut ArchiveRead, _best_bid: i32) -> i32 {
        let Some(p) = peek(ar, 4) else {
            return -1;
        };

        // Bid of 29 here comes from:
        //  + 16 bits for "PK",
        //  + next 16-bit field has 6 options so contributes about 16 - log_2(6) ~= 16 - 2.6 ~= 13 bits
        // So we've effectively verified ~29 total bits of check data.
        if p[0] == b'P' && p[1] == b'K' {
            if (p[2] == 1 && p[3] == 2)
                || (p[2] == 3 && p[3] == 4)
                || (p[2] == 5 && p[3] == 6)
                || (p[2] == 6 && p[3] == 6)
                || (p[2] == 7 && p[3] == 8)
                || (p[2] == b'0' && p[3] == b'0')
            {
                return 29;
            }
        }
        0
    }

    // C: archive_read_support_format_zip.c:3388 archive_read_format_zip_streamable_read_header
    fn streamable_read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        ar.archive.archive_format = ARCHIVE_FORMAT_ZIP;
        if ar.archive.archive_format_name.is_none() {
            ar.archive.archive_format_name = Some(Cow::Borrowed("ZIP"));
        }

        // It should be sufficient to call archive_read_next_header() for a reader
        // to determine if an entry is encrypted or not.
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        // Make sure we have a zip_entry structure to use.
        if self.zip_entries.is_empty() {
            self.zip_entries.push(ZipEntry::default());
        }
        self.entry = Some(0);
        self.zip_entries[0] = ZipEntry::default();

        self.drop_crypto();
        ar.reset_passphrase();

        // Search ahead for the next local file header.
        ar.read_consume(self.unconsumed as i64);
        self.unconsumed = 0;
        loop {
            let skipped: i64;
            let mut found_local = false;
            let mut eof = false;
            {
                let a = ar.read_ahead(4);
                let Some(d) = a.data else {
                    return Status::Fatal;
                };
                let end = d.len();
                let mut i = 0usize;
                while i + 4 <= end {
                    if d[i] == b'P' && d[i + 1] == b'K' {
                        if d[i + 2] == 3 && d[i + 3] == 4 {
                            // Regular file entry.
                            found_local = true;
                            break;
                        }

                        // TODO (C): We cannot restore permissions based only on the
                        // local file headers.
                        if d[i + 2] == 1 && d[i + 3] == 2 {
                            eof = true;
                            break;
                        }

                        // End of central directory?  Must be an empty archive.
                        if (d[i + 2] == 5 && d[i + 3] == 6) || (d[i + 2] == 6 && d[i + 3] == 6) {
                            eof = true;
                            break;
                        }
                    }
                    i += 1;
                }
                skipped = i as i64;
            }
            if found_local {
                ar.read_consume(skipped);
                return self.zip_read_local_file_header(ar, entry);
            }
            if eof {
                return Status::Eof;
            }
            ar.read_consume(skipped);
        }
    }

    // C: archive_read_support_format_zip.c:3482 archive_read_format_zip_read_data_skip_streamable
    fn read_data_skip_streamable(&mut self, ar: &mut ArchiveRead) -> Status {
        let mut bytes_skipped = ar.read_consume(self.unconsumed as i64);
        self.unconsumed = 0;
        if bytes_skipped < 0 {
            return Status::Fatal;
        }

        // If we've already read to end of data, we're done.
        if self.end_of_entry {
            return Status::Ok;
        }
        let ei = self.ei();

        // So we know we're streaming...
        if 0 == (self.zip_entries[ei].zip_flags & ZIP_LENGTH_AT_END)
            || self.zip_entries[ei].compressed_size > 0
        {
            // We know the compressed length, so we can just skip.
            bytes_skipped = ar.read_consume(self.entry_bytes_remaining);
            if bytes_skipped < 0 {
                return Status::Fatal;
            }
            return Status::Ok;
        }

        if self.init_decryption {
            self.has_encrypted_entries = 1;
            let r = if self.zip_entries[ei].zip_flags & ZIP_STRONG_ENCRYPTED != 0 {
                self.read_decryption_header(ar)
            } else if self.zip_entries[ei].compression == WINZIP_AES_ENCRYPTION {
                self.init_winzip_aes_decryption(ar)
            } else {
                self.init_traditional_pkware_decryption(ar)
            };
            if r != Status::Ok {
                return r;
            }
            self.init_decryption = false;
        }

        // We're streaming and we don't know the length.
        // If the body is compressed and we know the format, we can find an exact
        // end-of-entry by decompressing it.
        if self.zip_entries[ei].compression == 8 {
            // Deflate compression.
            let mut scratch = Vec::new();
            while !self.end_of_entry {
                let r = self.zip_read_data_deflate(ar, &mut scratch);
                if r != Status::Ok {
                    return r;
                }
            }
            return Status::Ok;
        }
        // Uncompressed or unknown.
        // Scan for a PK\007\010 signature.
        loop {
            let avail;
            let mut found: Option<usize> = None;
            let pi;
            {
                let a = ar.read_ahead(16);
                avail = a.avail;
                let buff = a.data.unwrap_or(&[]);
                if avail < 16 {
                    ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file data");
                    return Status::Fatal;
                }
                let mut p: isize = 0;
                while p <= avail - 16 {
                    let u = p as usize;
                    if buff[u + 3] == b'P' {
                        p += 3;
                    } else if buff[u + 3] == b'K' {
                        p += 2;
                    } else if buff[u + 3] == 7 {
                        p += 1;
                    } else if buff[u + 3] == 8
                        && buff[u + 2] == 7
                        && buff[u + 1] == b'K'
                        && buff[u] == b'P'
                    {
                        found = Some(u);
                        break;
                    } else {
                        p += 4;
                    }
                }
                pi = p;
            }
            if let Some(u) = found {
                if self.zip_entries[ei].flags & LA_USED_ZIP64 != 0 {
                    ar.read_consume(u as i64 + 24);
                } else {
                    ar.read_consume(u as i64 + 16);
                }
                return Status::Ok;
            }
            ar.read_consume(pi as i64);
        }
    }

    // ----- seekable reader -----

    // C: archive_read_support_format_zip.c:3642 read_eocd
    fn read_eocd(&mut self, p: &[u8], current_offset: i64) -> i32 {
        let disk_num = archive_le16dec(&p[4..]);
        let cd_size = archive_le32dec(&p[12..]);
        let cd_offset = archive_le32dec(&p[16..]);

        // Sanity-check the EOCD we've found.

        // This must be the first volume.
        if disk_num != 0 {
            return 0;
        }
        // Central directory must be on this volume.
        if disk_num != archive_le16dec(&p[6..]) {
            return 0;
        }
        // All central directory entries must be on this volume.
        if archive_le16dec(&p[10..]) != archive_le16dec(&p[8..]) {
            return 0;
        }
        // Central directory can't extend beyond start of EOCD record.
        if i64::from(cd_offset) + i64::from(cd_size) > current_offset {
            return 0;
        }

        // Save the central directory location for later use.
        self.central_directory_offset = i64::from(cd_offset);
        self.central_directory_offset_adjusted = current_offset - i64::from(cd_size);

        // This is just a tiny bit higher than the maximum returned by the streaming
        // Zip bidder.  This ensures that the more accurate seeking Zip parser wins
        // whenever seek is available.
        32
    }

    // C: archive_read_support_format_zip.c:3682 read_zip64_eocd
    // Examine Zip64 EOCD locator:  If it's valid, store the information from it.
    fn read_zip64_eocd(&mut self, ar: &mut ArchiveRead, p: &[u8]) -> i32 {
        // Sanity-check the locator record.

        // Central dir must be on first volume.
        if archive_le32dec(&p[4..]) != 0 {
            return 0;
        }
        // Must be only a single volume.
        if archive_le32dec(&p[16..]) != 1 {
            return 0;
        }

        // Find the Zip64 EOCD record.
        let eocd64_offset = archive_le64dec(&p[8..]) as i64;
        if ar.read_seek(eocd64_offset, SEEK_SET) < 0 {
            return 0;
        }
        let Some(p) = peek(ar, 56) else {
            return 0;
        };
        // Make sure we can read all of it.
        let eocd64_size = (archive_le64dec(&p[4..])).wrapping_add(12) as i64;
        if !(56..=16384).contains(&eocd64_size) {
            return 0;
        }
        let Some(p) = peek(ar, eocd64_size as usize) else {
            return 0;
        };

        // Sanity-check the EOCD64
        if archive_le32dec(&p[16..]) != 0 {
            // Must be disk #0
            return 0;
        }
        if archive_le32dec(&p[20..]) != 0 {
            // CD must be on disk #0
            return 0;
        }
        // CD can't be split.
        if archive_le64dec(&p[24..]) != archive_le64dec(&p[32..]) {
            return 0;
        }

        // Save the central directory offset for later use.
        self.central_directory_offset = archive_le64dec(&p[48..]) as i64;
        // TODO (C): Needs scanning backwards to find the eocd64 instead of assuming
        self.central_directory_offset_adjusted = self.central_directory_offset;

        32
    }

    // C: archive_read_support_format_zip.c:3727 archive_read_format_zip_seekable_bid
    fn seekable_bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        // If someone has already bid more than 32, then avoid trashing the look-ahead
        // buffers with a seek.
        if best_bid > 32 {
            return -1;
        }

        let file_size = ar.read_seek(0, SEEK_END);
        if file_size <= 0 {
            return 0;
        }

        // Search last 16k of file for end-of-central-directory record (which starts
        // with PK\005\006)
        let tail = (1024i64 * 16).min(file_size) as i32;
        let current_offset = ar.read_seek(-i64::from(tail), SEEK_END);
        if current_offset < 0 {
            return 0;
        }
        let Some(p) = peek(ar, tail as usize) else {
            return 0;
        };
        // Boyer-Moore search backwards from the end, since we want to match the last
        // EOCD in the file (there can be more than one if there is an uncompressed
        // Zip archive as a member within this Zip archive).
        let mut i: i32 = tail - 22;
        while i > 0 {
            let iu = i as usize;
            match p[iu] {
                b'P' => {
                    if &p[iu..iu + 4] == b"PK\x05\x06" {
                        let mut ret = self.read_eocd(&p[iu..], current_offset + i64::from(i));
                        // Zip64 EOCD locator precedes regular EOCD if present.
                        if i >= 20 && &p[iu - 20..iu - 16] == b"PK\x06\x07" {
                            let loc: Vec<u8> = p[iu - 20..iu].to_vec();
                            let ret_zip64 = self.read_zip64_eocd(ar, &loc);
                            if ret_zip64 > ret {
                                ret = ret_zip64;
                            }
                        }
                        return ret;
                    }
                    i -= 4;
                }
                b'K' => i -= 1,
                5 => i -= 2,
                6 => i -= 3,
                _ => i -= 4,
            }
        }
        0
    }

    // C: archive_read_support_format_zip.c:3832 rsrc_basename
    fn rsrc_basename(name: &[u8]) -> usize {
        // Index of the character after the last '/' (0 when none).
        let mut r = 0usize;
        let mut s = 0usize;
        loop {
            match name[s..].iter().position(|&b| b == b'/') {
                Some(k) => {
                    s += k;
                    s += 1;
                    r = s;
                }
                None => break,
            }
        }
        r
    }

    // C: archive_read_support_format_zip.c:3847 expose_parent_dirs
    fn expose_parent_dirs(&mut self, name: &[u8]) {
        let mut s = cstr(name).to_vec();
        loop {
            let Some(pos) = s.iter().rposition(|&b| b == b'/') else {
                break;
            };
            s.truncate(pos);
            // Transfer the parent directory from zip->tree_rsrc RB tree to zip->tree RB
            // tree to expose.
            let Some(id) = self.tree_rsrc.find_node(&s[..]) else {
                break;
            };
            let node = self.tree_rsrc.remove_node(id);
            self.zip_entries[node.idx].rsrcname = None;
            let off = self.zip_entries[node.idx].local_header_offset;
            let _ = self.tree.insert_node(OffNode { off, idx: node.idx });
        }
    }

    // C: archive_read_support_format_zip.c:3874 slurp_central_directory
    fn slurp_central_directory(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        // Find the start of the central directory.  The end-of-CD record has our
        // starting point, but there are lots of Zip archives which have had other data
        // prepended to the file, which makes the recorded offsets all too small.  So
        // we search forward from the specified offset until we find the real start of
        // the central directory.  Then we know the correction we need to apply to
        // account for leading padding.
        if ar.read_seek(self.central_directory_offset_adjusted, SEEK_SET) < 0 {
            return Status::Fatal;
        }

        let mut found = false;
        while !found {
            let i: isize;
            {
                let a = ar.read_ahead(20);
                let Some(p) = a.data else {
                    return Status::Fatal;
                };
                let bytes_avail = a.avail;
                let mut i0: isize = 0;
                while !found && i0 < bytes_avail - 4 {
                    let u = i0 as usize;
                    match p[u + 3] {
                        b'P' => i0 += 3,
                        b'K' => i0 += 2,
                        1 => i0 += 1,
                        2 => {
                            if &p[u..u + 4] == b"PK\x01\x02" {
                                found = true;
                            } else {
                                i0 += 4;
                            }
                        }
                        5 => i0 += 1,
                        6 => {
                            if &p[u..u + 4] == b"PK\x05\x06" {
                                found = true;
                            } else if &p[u..u + 4] == b"PK\x06\x06" {
                                found = true;
                            } else {
                                i0 += 1;
                            }
                        }
                        _ => i0 += 4,
                    }
                }
                i = i0;
            }
            ar.read_consume(i as i64);
        }
        let correction = ar.filter_bytes(0) - self.central_directory_offset;

        self.tree = new_tree();
        self.tree_rsrc = new_rsrc_tree();

        self.central_directory_entries_total = 0;
        loop {
            let Some(p) = peek(ar, 4) else {
                return Status::Fatal;
            };
            if &p[..4] == b"PK\x06\x06" || &p[..4] == b"PK\x05\x06" {
                break;
            } else if &p[..4] != b"PK\x01\x02" {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Invalid central directory signature");
                return Status::Fatal;
            }
            let Some(p) = peek(ar, 46) else {
                return Status::Fatal;
            };

            let mut zip_entry = ZipEntry::default();
            zip_entry.flags |= LA_FROM_CENTRAL_DIRECTORY;
            self.central_directory_entries_total += 1;

            // version = p[4];
            zip_entry.system = p[5];
            // version_required = archive_le16dec(p + 6);
            zip_entry.zip_flags = archive_le16dec(&p[8..]);
            if zip_entry.zip_flags & (ZIP_ENCRYPTED | ZIP_STRONG_ENCRYPTED) != 0 {
                self.has_encrypted_entries = 1;
            }
            zip_entry.compression = archive_le16dec(&p[10..]) as u8;
            zip_entry.mtime = dos_to_unix(archive_le32dec(&p[12..]));
            zip_entry.crc32 = archive_le32dec(&p[16..]);
            if zip_entry.zip_flags & ZIP_LENGTH_AT_END != 0 {
                zip_entry.decdat = p[13];
            } else {
                zip_entry.decdat = p[19];
            }
            zip_entry.compressed_size = i64::from(archive_le32dec(&p[20..]));
            zip_entry.uncompressed_size = i64::from(archive_le32dec(&p[24..]));
            let filename_length = archive_le16dec(&p[28..]) as usize;
            let extra_length = archive_le16dec(&p[30..]) as usize;
            let comment_length = archive_le16dec(&p[32..]) as usize;
            // disk_start = archive_le16dec(p + 34); Better be zero.
            // internal_attributes = archive_le16dec(p + 36); text bit
            let external_attributes = archive_le32dec(&p[38..]);
            zip_entry.local_header_offset = i64::from(archive_le32dec(&p[42..])) + correction;

            // If we can't guess the mode, leave it zero here; when we read the local file
            // header we might get more information.
            if zip_entry.system == 3 {
                zip_entry.mode = (external_attributes >> 16) as u16;
            } else if zip_entry.system == 0 {
                // Interpret MSDOS directory bit
                if 0x10 == (external_attributes & 0x10) {
                    zip_entry.mode = (AE_IFDIR | 0o775) as u16;
                } else {
                    zip_entry.mode = (AE_IFREG | 0o664) as u16;
                }
                if 0x01 == (external_attributes & 0x01) {
                    // Read-only bit; strip write permissions
                    zip_entry.mode &= 0o555;
                }
            } else {
                zip_entry.mode = 0;
            }

            // We're done with the regular data; get the filename and extra data.
            ar.read_consume(46);
            let Some(p) = peek(ar, filename_length + extra_length) else {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
                return Status::Fatal;
            };
            let r = self.process_extra(
                ar,
                entry,
                &p[filename_length..filename_length + extra_length],
                &mut zip_entry,
            );
            if Status::Ok != r {
                return Status::Fatal;
            }

            let idx = self.zip_entries.len();
            let name = &p[..filename_length];
            let off = zip_entry.local_header_offset;

            // Mac resource fork files are stored under the "__MACOSX/" directory, so we
            // should check if it is.
            if !self.process_mac_extensions {
                // Treat every entry as a regular entry.
                self.zip_entries.push(zip_entry);
                let _ = self.tree.insert_node(OffNode { off, idx });
            } else {
                let mut r = Self::rsrc_basename(name);
                if filename_length >= 9 && &name[..9] == b"__MACOSX/" {
                    // If this file is not a resource fork nor a directory. We should treat
                    // it as a non resource fork file to expose it.
                    if name[filename_length - 1] != b'/'
                        && (r < 3 || p[r] != b'.' || p.get(r + 1).copied().unwrap_or(0) != b'_')
                    {
                        self.zip_entries.push(zip_entry);
                        let _ = self.tree.insert_node(OffNode { off, idx });
                        // Expose its parent directories.
                        self.expose_parent_dirs(name);
                    } else {
                        // This file is a resource fork file or a directory.
                        let mut rn = Vec::new();
                        strncat(&mut rn, name);
                        zip_entry.rsrcname = Some(rn.clone());
                        self.zip_entries.push(zip_entry);
                        let _ = self.tree_rsrc.insert_node(RsrcNode { name: rn, idx });
                    }
                } else {
                    // Generate resource fork name to find its resource file at
                    // zip->tree_rsrc.

                    // If this is an entry ending with slash, make the resource for name
                    // slash-less as the actual resource fork doesn't end with '/'.
                    let mut tmp_length = filename_length;
                    if tmp_length > 0 && name[tmp_length - 1] == b'/' {
                        tmp_length -= 1;
                        r = Self::rsrc_basename(&name[..tmp_length]);
                    }

                    let mut rn = b"__MACOSX/".to_vec();
                    strncat(&mut rn, &name[..r]);
                    rn.extend_from_slice(b"._");
                    strncat(&mut rn, &name[r..tmp_length]);
                    zip_entry.rsrcname = Some(rn);
                    // Register an entry to RB tree to sort it by file offset.
                    self.zip_entries.push(zip_entry);
                    let _ = self.tree.insert_node(OffNode { off, idx });
                }
            }

            // Skip the comment too ...
            ar.read_consume((filename_length + extra_length + comment_length) as i64);
        }

        Status::Ok
    }

    // C: archive_read_support_format_zip.c:4101 zip_get_local_file_header_size
    fn zip_get_local_file_header_size(ar: &mut ArchiveRead, extra: usize) -> i64 {
        let Some(p) = peek(ar, extra + ZIP_LOCHDR_LEN) else {
            ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
            return i64::from(ARCHIVE_WARN);
        };
        let p = &p[extra..];

        if &p[..4] != b"PK\x03\x04" {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Damaged Zip archive");
            return i64::from(ARCHIVE_WARN);
        }
        let filename_length = i64::from(archive_le16dec(&p[26..]));
        let extra_length = i64::from(archive_le16dec(&p[28..]));

        ZIP_LOCHDR_LEN as i64 + filename_length + extra_length
    }

    // C: archive_read_support_format_zip.c:4124 zip_read_mac_metadata
    fn zip_read_mac_metadata(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        rsrc: usize,
    ) -> Status {
        let offset = ar.filter_bytes(0);
        let (rsrc_compression, rsrc_usize, rsrc_csize, rsrc_lho) = {
            let r = &self.zip_entries[rsrc];
            (
                r.compression,
                r.uncompressed_size,
                r.compressed_size,
                r.local_header_offset,
            )
        };

        match rsrc_compression {
            0 => {
                // No compression.
                if rsrc_usize != rsrc_csize {
                    ar.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Malformed OS X metadata entry: inconsistent size",
                    );
                    return Status::Fatal;
                }
            }
            8 => {
                // Deflate compression.
            }
            _ => {
                // Unsupported compression. Return a warning.
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Unsupported ZIP compression method ({})",
                        compression_name(i32::from(rsrc_compression))
                    ),
                );
                // We can't decompress this entry, but we will be able to skip() it and
                // try the next entry.
                return Status::Warn;
            }
        }

        if rsrc_usize > i64::from(ZIP_MAX_METADATA) * 1_048_576 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Mac metadata is too large: {} > {} MiB",
                    rsrc_usize, ZIP_MAX_METADATA
                ),
            );
            return Status::Warn;
        }
        if rsrc_csize > i64::from(ZIP_MAX_METADATA) * 1_048_576 {
            ar.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Mac metadata is too large: {} > {} MiB",
                    rsrc_csize, ZIP_MAX_METADATA
                ),
            );
            return Status::Warn;
        }

        let mut metadata = vec![0u8; rsrc_usize as usize];

        if offset < rsrc_lho {
            ar.read_consume(rsrc_lho - offset);
        } else if offset != rsrc_lho {
            ar.read_seek(rsrc_lho, SEEK_SET);
        }

        let hsize = Self::zip_get_local_file_header_size(ar, 0);
        ar.read_consume(hsize);

        let ret = self.mac_metadata_loop(
            ar,
            entry,
            rsrc_compression,
            rsrc_csize,
            rsrc_usize,
            &mut metadata,
        );

        ar.read_seek(offset, SEEK_SET);
        self.decompress_init = false;
        ret
    }

    // C: archive_read_support_format_zip.c:4124 zip_read_mac_metadata (Rust helper / trait glue)
    /// The body between the allocation and `exit_mac_metadata:` of `zip_read_mac_metadata`.
    fn mac_metadata_loop(
        &mut self,
        ar: &mut ArchiveRead,
        entry: &mut Entry,
        compression: u8,
        compressed_size: i64,
        uncompressed_size: i64,
        metadata: &mut [u8],
    ) -> Status {
        let mut remaining_bytes = compressed_size as usize;
        let mut metadata_bytes = uncompressed_size as usize;
        let mut mp = 0usize;
        let mut eof = false;
        while !eof && remaining_bytes != 0 {
            let a = ar.read_ahead(1);
            let Some(p) = a.data else {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated ZIP file header");
                return Status::Warn;
            };
            let mut bytes_avail = a.avail as usize;
            if bytes_avail > remaining_bytes {
                bytes_avail = remaining_bytes;
            }
            let bytes_used: usize;
            match compression {
                0 => {
                    // No compression.
                    if bytes_avail > metadata_bytes {
                        bytes_avail = metadata_bytes;
                    }
                    metadata[mp..mp + bytes_avail].copy_from_slice(&p[..bytes_avail]);
                    bytes_used = bytes_avail;
                    metadata_bytes -= bytes_used;
                    mp += bytes_used;
                    if metadata_bytes == 0 {
                        eof = true;
                    }
                }
                8 => {
                    // Deflate compression.
                    let input = p[..bytes_avail].to_vec();
                    let ret = self.zip_deflate_init(ar);
                    if ret != Status::Ok {
                        return ret;
                    }
                    let Some(inf) = self.inflater.as_mut() else {
                        return Status::Fatal;
                    };
                    let (r, used_in, used_out) = inf.inflate(
                        &input,
                        &mut metadata[mp..mp + metadata_bytes],
                        rs_zlib::Z_NO_FLUSH,
                    );
                    match r {
                        rs_zlib::Z_OK => {}
                        rs_zlib::Z_STREAM_END => eof = true,
                        rs_zlib::Z_MEM_ERROR => {
                            ar.set_error(libc_enomem(), "Out of memory for ZIP decompression");
                            return Status::Fatal;
                        }
                        _ => {
                            ar.set_error(
                                ARCHIVE_ERRNO_MISC,
                                format!("ZIP decompression failed ({})", r),
                            );
                            return Status::Fatal;
                        }
                    }
                    bytes_used = used_in;
                    metadata_bytes -= used_out;
                    mp += used_out;
                }
                _ => {
                    bytes_used = 0;
                }
            }
            ar.read_consume(bytes_used as i64);
            remaining_bytes -= bytes_used;
        }
        entry.copy_mac_metadata(Some(
            &metadata[..(uncompressed_size as usize) - metadata_bytes],
        ));
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:4275 archive_read_format_zip_seekable_read_header
    fn seekable_read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        let mut ret = Status::Ok;

        // It should be sufficient to call archive_read_next_header() for a reader to
        // determine if an entry is encrypted or not.
        if self.has_encrypted_entries == ARCHIVE_READ_FORMAT_ENCRYPTION_DONT_KNOW {
            self.has_encrypted_entries = 0;
        }

        ar.archive.archive_format = ARCHIVE_FORMAT_ZIP;
        if ar.archive.archive_format_name.is_none() {
            ar.archive.archive_format_name = Some(Cow::Borrowed("ZIP"));
        }

        if self.zip_entries.is_empty() {
            let r = self.slurp_central_directory(ar, entry);
            if r != Status::Ok {
                return r;
            }
            // Get first entry whose local header offset is lower than other entries in
            // the archive file.
            self.cur_node = self.tree.min();
        } else if let Some(n) = self.cur_node {
            // Get next entry in local header offset order.
            self.cur_node = self.tree.iterate(Some(n), ARCHIVE_RB_DIR_RIGHT);
        }
        self.entry = self.cur_node.map(|n| self.tree.get(n).idx);

        let Some(ei) = self.entry else {
            return Status::Eof;
        };

        let rsrc: Option<usize> = match &self.zip_entries[ei].rsrcname {
            Some(name) => self
                .tree_rsrc
                .find_node(&name[..])
                .map(|n| self.tree_rsrc.get(n).idx),
            None => None,
        };

        self.drop_crypto();
        ar.reset_passphrase();

        // File entries are sorted by the header offset, we should mostly use
        // __archive_read_consume to advance a read point to avoid redundant data
        // reading.
        let offset = ar.filter_bytes(0);
        let lho = self.zip_entries[ei].local_header_offset;
        if offset < lho {
            ar.read_consume(lho - offset);
        } else if offset != lho {
            ar.read_seek(lho, SEEK_SET);
        }
        self.unconsumed = 0;
        let r = self.zip_read_local_file_header(ar, entry);
        if r != Status::Ok {
            return r;
        }
        if let Some(rs) = rsrc {
            let ret2 = self.zip_read_mac_metadata(ar, entry, rs);
            if ret2 < ret {
                ret = ret2;
            }
        }
        ret
    }
}

// C: archive_read_support_format_zip.c:912 zip_read_local_file_header (Rust helper / trait glue)
/// A wide string as the C `wcs*` functions see it (up to the first NUL).
fn wide_cstr(w: &[u32]) -> &[u32] {
    match w.iter().position(|&c| c == 0) {
        Some(i) => &w[..i],
        None => w,
    }
}

// C: archive_read_support_format_zip.c:912 zip_read_local_file_header (Rust helper / trait glue)
/// `ENOMEM` (Linux).
fn libc_enomem() -> i32 {
    12
}

impl FormatReader for Zip {
    // C: archive_read_support_format_zip.c:3352 archive_read_format_zip_streamable_bid (Rust helper / trait glue)
    fn bid(&mut self, ar: &mut ArchiveRead, best_bid: i32) -> i32 {
        let mut best = best_bid;
        let mut result = -1;
        let mut won_seekable = false;
        if self.streamable {
            result = self.streamable_bid(ar, best);
            if result > best {
                best = result;
            }
        }
        if self.seekable {
            let r = self.seekable_bid(ar, best);
            if !self.streamable || r > result {
                result = r;
                won_seekable = true;
            }
        }
        self.use_seekable = won_seekable;
        result
    }

    // C: archive_read_support_format_zip.c:3278 archive_read_format_zip_options (Rust helper / trait glue)
    fn options(&mut self, ar: &mut ArchiveRead, key: &str, val: Option<&str>) -> Option<Status> {
        // C: archive_read_support_format_zip.c:3278 archive_read_format_zip_options
        let mut ret = Status::Failed;

        if key == "compat-2x" {
            // Handle filenames as libarchive 2.x
            self.init_default_conversion = val.is_some();
            return Some(Status::Ok);
        } else if key == "hdrcharset" {
            match val {
                None | Some("") => {
                    ar.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "zip: hdrcharset option needs a character-set name",
                    );
                }
                Some(v) => match StringConv::from_charset(v, false) {
                    Ok(sc) => {
                        let sc = Rc::new(sc);
                        if v == "UTF-8" {
                            self.sconv_utf8 = Some(sc.clone());
                        }
                        self.sconv = Some(sc);
                        ret = Status::Ok;
                    }
                    Err(e) => {
                        ar.set_error(e.errno, e.message);
                        ret = Status::Fatal;
                    }
                },
            }
            return Some(ret);
        } else if key == "ignorecrc32" {
            // Mostly useful for testing.
            match val {
                None | Some("") => self.ignore_crc32 = false,
                Some(_) => self.ignore_crc32 = true,
            }
            return Some(Status::Ok);
        } else if key == "mac-ext" {
            self.process_mac_extensions = matches!(val, Some(v) if !v.is_empty());
            return Some(Status::Ok);
        }

        // Note: The "warn" return is just to inform the options supervisor that we
        // didn't handle it.  It will generate a suitable error if no one used this
        // option.
        Some(Status::Warn)
    }

    // C: archive_read_support_format_zip.c:3388 archive_read_format_zip_streamable_read_header (Rust helper / trait glue)
    fn read_header(&mut self, ar: &mut ArchiveRead, entry: &mut Entry) -> Status {
        if self.use_seekable {
            self.seekable_read_header(ar, entry)
        } else {
            self.streamable_read_header(ar, entry)
        }
    }

    // C: archive_read_support_format_zip.c:3078 archive_read_format_zip_read_data (Rust helper / trait glue)
    fn read_data(&mut self, ar: &mut ArchiveRead, block: &mut DataBlock) -> Status {
        self.zip_read_data(ar, block)
    }

    // C: archive_read_support_format_zip.c:3482 archive_read_format_zip_read_data_skip_streamable (Rust helper / trait glue)
    fn read_data_skip(&mut self, ar: &mut ArchiveRead) -> Status {
        if self.use_seekable {
            // We're going to seek for the next header anyway, so we don't need to
            // bother doing anything here.
            self.unconsumed = 0;
            Status::Ok
        } else {
            self.read_data_skip_streamable(ar)
        }
    }

    // C: archive_read_support_format_zip.c:3207 archive_read_format_zip_cleanup (Rust helper / trait glue)
    fn cleanup(&mut self, _ar: &mut ArchiveRead) -> Status {
        self.inflater = None;
        self.lzma = None;
        self.bzstream = None;
        self.zstdstream = None;
        self.ppmd8.free();
        self.zip_entries.clear();
        self.decrypted_buffer = Vec::new();
        self.cctx = None;
        self.hctx = None;
        Status::Ok
    }

    // C: archive_read_support_format_zip.c:3344 archive_read_support_format_zip_capabilities_streamable (Rust helper / trait glue)
    fn format_capabilities(&mut self, _ar: &mut ArchiveRead) -> i32 {
        ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_DATA | ARCHIVE_READ_FORMAT_CAPS_ENCRYPT_METADATA
    }

    // C: archive_read_support_format_zip.c:3266 archive_read_format_zip_has_encrypted_entries (Rust helper / trait glue)
    fn has_encrypted_entries(&mut self, _ar: &mut ArchiveRead) -> i32 {
        self.has_encrypted_entries
    }
}

/// C: `archive_read_support_format_zip`
pub fn support(ar: &mut ArchiveRead) -> Status {
    // C: streamable then seekable; both registered under the module name "zip".
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_zip"
    );
    let _ = ar.register_format("zip", Box::new(Zip::new(true, true)));
    Status::Ok
}

/// C: `archive_read_support_format_zip_streamable`
pub fn support_streamable(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_zip"
    );
    // Streamable reader doesn't support mac extensions.
    let _ = ar.register_format("zip", Box::new(Zip::new(true, false)));
    Status::Ok
}

/// C: `archive_read_support_format_zip_seekable`
pub fn support_seekable(ar: &mut ArchiveRead) -> Status {
    check_magic!(
        ar,
        ARCHIVE_READ_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_read_support_format_zip_seekable"
    );
    let _ = ar.register_format("zip", Box::new(Zip::new(false, true)));
    Status::Ok
}
