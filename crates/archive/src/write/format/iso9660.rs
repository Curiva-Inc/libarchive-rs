//! ISO9660 writer (with Joliet, Rock Ridge, zisofs, El Torito).
//!
//! C: libarchive/archive_write_set_format_iso9660.c
//!
//! Layout of the port (the C file is one 8172-line unit):
//!
//! * `iso9660.rs` (this file): data model, options, the `FormatWriter` entry points, the write
//!   buffer, volume descriptors, path tables, directory/file descriptor output, `isofile_*`;
//! * `iso9660_util.rs`: character maps, numeric/date encoders;
//! * `iso9660_rr.rs`: Directory Records, SUSP/RRIP entries and extra (CE) records;
//! * `iso9660_tree.rs`: the entry tree, identifier generation, path tables, locations, El Torito;
//! * `iso9660_zisofs.rs`: zisofs compression and boot-file decompression.
//!
//! The C intrusive pointer graph (`struct isoent`, `struct isofile`, `struct content`, ...) is held in
//! arenas indexed by `usize`; a list head/tail pointer pair becomes `first`/`last` indices.
//!
//! DEVIATION: `time(NULL)` (the image creation time, stored by `close`) cannot be injected by a test
//! the way the C `creation` option does under `DEBUG`; tests compare against the C writer by running
//! both within the same wall-clock second.
#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::needless_late_init,
    clippy::if_same_then_else,
    clippy::manual_range_contains,
    clippy::needless_option_as_deref,
    clippy::collapsible_match
)]
// The clippy lints above fire on code kept shaped like the C it ports (`// C: file:line`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use crate::archive_set_error;
use crate::entry::{Entry, AE_IFDIR, AE_IFLNK, AE_IFREG};
use crate::error::*;
use crate::string::sconv::StringConv;
use crate::string::ArchiveString;
use crate::util::*;
use crate::write::{ArchiveWrite, FormatInfo, FormatWriter};

#[path = "iso9660_rr.rs"]
mod rr;
#[path = "iso9660_tree.rs"]
mod tree;
#[path = "iso9660_util.rs"]
mod util;
#[path = "iso9660_zisofs.rs"]
mod zisofs;

use util::*;

const LOGICAL_BLOCK_BITS: i32 = 11;
const LOGICAL_BLOCK_SIZE: usize = 2048;
const PATH_TABLE_BLOCK_SIZE: usize = 4096;

const SYSTEM_AREA_BLOCK: i32 = 16;
const PRIMARY_VOLUME_DESCRIPTOR_BLOCK: i32 = 1;
const SUPPLEMENTARY_VOLUME_DESCRIPTOR_BLOCK: i32 = 1;
const BOOT_RECORD_DESCRIPTOR_BLOCK: i32 = 1;
const VOLUME_DESCRIPTOR_SET_TERMINATOR_BLOCK: i32 = 1;
const NON_ISO_FILE_SYSTEM_INFORMATION_BLOCK: i32 = 1;
const RRIP_ER_BLOCK: i32 = 1;
const PADDING_BLOCK: i32 = 150;

const FD_1_2M_SIZE: i64 = 1024 * 1200;
const FD_1_44M_SIZE: i64 = 1024 * 1440;
const FD_2_88M_SIZE: i64 = 1024 * 2880;
const MULTI_EXTENT_SIZE: i64 = 1i64 << 32; // 4Gi bytes.
const MAX_DEPTH: i32 = 8;
const RR_CE_SIZE: i32 = 28; // SUSP "CE" extension size

const FILE_FLAG_DIRECTORY: u8 = 0x02;
const FILE_FLAG_MULTI_EXTENT: u8 = 0x80;

const RRIP_IDENTIFIER: &[u8] = b"RRIP_1991A";
const RRIP_DESCRIPTOR: &[u8] =
    b"THE ROCK RIDGE INTERCHANGE PROTOCOL PROVIDES SUPPORT FOR POSIX FILE SYSTEM SEMANTICS";
const RRIP_SOURCE: &[u8] = b"PLEASE CONTACT DISC PUBLISHER FOR SPECIFICATION SOURCE.  \
SEE PUBLISHER IDENTIFIER IN PRIMARY VOLUME DESCRIPTOR FOR CONTACT INFORMATION.";
const RRIP_ER_SIZE: i32 =
    (8 + RRIP_IDENTIFIER.len() + RRIP_DESCRIPTOR.len() + RRIP_SOURCE.len()) as i32;

pub(crate) const ZISOFS_MAGIC: [u8; 8] = [0x37, 0xE4, 0x53, 0x96, 0xC9, 0xDB, 0xD6, 0x07];
const ZF_HEADER_SIZE: i32 = 16; // zisofs header size.
const ZF_LOG2_BS: i32 = 15; // log2 block size; 32K bytes.
const ZF_BLOCK_SIZE: u64 = 1u64 << ZF_LOG2_BS;

const WBUFF_SIZE: usize = LOGICAL_BLOCK_SIZE * 32;

const ABSTRACT_FILE_SIZE: usize = 37;
const APPLICATION_IDENTIFIER_SIZE: usize = 128;
const BIBLIO_FILE_SIZE: usize = 37;
const COPYRIGHT_FILE_SIZE: usize = 37;
const PUBLISHER_IDENTIFIER_SIZE: usize = 128;
const VOLUME_IDENTIFIER_SIZE: usize = 32;

const OPT_BOOT_TYPE_AUTO: u8 = 0;
const OPT_BOOT_TYPE_NO_EMU: u8 = 1;
const OPT_BOOT_TYPE_FD: u8 = 2;
const OPT_BOOT_TYPE_HARD_DISK: u8 = 3;

const OPT_JOLIET_DISABLE: u8 = 0;
const OPT_JOLIET_ENABLE: u8 = 1;
const OPT_JOLIET_LONGNAME: u8 = 2;

const OPT_RR_DISABLED: u8 = 0;
const OPT_RR_STRICT: u8 = 1;
const OPT_RR_USEFUL: u8 = 2;

const OPT_ZISOFS_DISABLED: u8 = 0;
const OPT_ZISOFS_DIRECT: u8 = 1;

const BOOT_PLATFORM_X86: u8 = 0;
const BOOT_MEDIA_NO_EMULATION: u8 = 0;
const BOOT_MEDIA_1_2M_DISKETTE: u8 = 1;
const BOOT_MEDIA_1_44M_DISKETTE: u8 = 2;
const BOOT_MEDIA_2_88M_DISKETTE: u8 = 3;
const BOOT_MEDIA_HARD_DISK: u8 = 4;
const BOOT_LOAD_SIZE: u16 = 4;

const NONE: usize = usize::MAX;

// ---------------------------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------------------------

/// C: `struct iso_option`.
struct IsoOption {
    abstract_file: bool,
    application_id: bool,
    allow_vernum: bool,
    biblio_file: bool,
    boot: bool,
    boot_catalog: bool,
    boot_info_table: bool,
    boot_load_seg: bool,
    boot_load_size: bool,
    boot_type: u8,
    compression_level: bool,
    copyright_file: bool,
    iso_level: u8,
    joliet: u8,
    limit_depth: bool,
    limit_dirs: bool,
    pad: bool,
    publisher: bool,
    rr: u8,
    volume_id: bool,
    zisofs: u8,
}

/// C: `struct isofile::content`. One extent equals one content.
#[derive(Default, Clone, Copy)]
struct Content {
    offset_of_temp: i64,
    size: i64,
    blocks: i32,
    location: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Boot {
    No,
    Catalog,
    Image,
}

#[derive(Default, Clone, Copy)]
struct ZfInfo {
    header_size: u8,
    log2_bs: u8,
    uncompressed_size: u32,
}

/// C: `struct isofile`.
struct IsoFile {
    entry: Entry,
    parentdir: Vec<u8>,
    basename: Vec<u8>,
    basename_utf16: Vec<u8>,
    symlink: Vec<u8>,
    /// The number of elements of its parent directory.
    dircnt: i32,
    /// `content` is `contents[0]`; `next` is the following element.
    contents: Vec<Content>,
    cur_content: usize,
    write_content: bool,
    boot: Boot,
    zisofs: ZfInfo,
    hardlink_target: Option<usize>,
}

/// C: `struct extr_rec`. `buf` is shifted by one byte (`buf[i + 1]` is the C `buf[i]`) so that the
/// C "`bp` points one before the data" convention maps onto plain indices.
struct ExtrRec {
    location: i32,
    offset: i32,
    buf: Vec<u8>,
}

#[derive(Default)]
struct ExtrList {
    recs: Vec<ExtrRec>,
    current: Option<usize>,
}

#[derive(Default, Clone, Copy)]
struct IsoList {
    first: Option<usize>,
    last: Option<usize>,
    cnt: i32,
}

#[derive(Default, Clone, Copy)]
struct DrLen {
    vd: i32,
    self_: i32,
    parent: i32,
    normal: i32,
}

/// C: `struct isoent`.
struct IsoEnt {
    file: usize,
    parent: usize,
    children: IsoList,
    /// `rbtree`: children by basename (only ever used for lookups).
    child_map: BTreeMap<Vec<u8>, usize>,
    subdirs: IsoList,
    children_sorted: Vec<usize>,
    chnext: Option<usize>,
    drnext: Option<usize>,
    dir_number: i32,
    dr_len: DrLen,
    dir_location: u32,
    dir_block: i32,
    identifier: Option<Vec<u8>>,
    ext_off: i32,
    ext_len: i32,
    id_len: i32,
    mb_len: i32,
    rr_parent: Option<usize>,
    rr_child: Option<usize>,
    virtual_: bool,
    dir: bool,
}

struct Hardlink {
    nlink: i32,
    /// The first element is the hardlink target.
    files: Vec<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VddType {
    Primary,
    Joliet,
    Enhanced,
}

#[derive(Default)]
struct PathTable {
    list: Vec<usize>,
    sorted: Vec<usize>,
}

/// C: `struct vdd`.
struct Vdd {
    rootent: usize,
    vdd_type: VddType,
    pathtbl: Vec<PathTable>,
    max_depth: i32,
    path_table_block: i32,
    path_table_size: i32,
    location_type_l_path_table: i32,
    location_type_m_path_table: i32,
    total_dir_block: i32,
}

impl Vdd {
    fn new(vdd_type: VddType) -> Vdd {
        Vdd {
            rootent: NONE,
            vdd_type,
            pathtbl: Vec::new(),
            max_depth: 0,
            path_table_block: 0,
            path_table_size: 0,
            location_type_l_path_table: 0,
            location_type_m_path_table: 0,
            total_dir_block: 0,
        }
    }
}

const PRIMARY: usize = 0;
const JOLIET: usize = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Vdc {
    Std,
    Lowercase,
    Ucs2,
    Ucs2Direct,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VdType {
    BootRecord = 0,
    Primary = 1,
    Supplementary = 2,
    Terminator = 255,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharType {
    A,
    D,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WbType {
    ToStream,
    ToTemp,
}

/// C: `iso9660.zisofs`.
struct ZisofsState {
    detect_magic: bool,
    making: bool,
    allzero: bool,
    magic_buffer: [u8; 64],
    magic_cnt: i32,
    /// Little-endian `uint32_t` array.
    block_pointers: Vec<u8>,
    block_pointers_cnt: i32,
    block_pointers_idx: i32,
    total_size: i64,
    block_offset: i64,
    stream: Option<rs_zlib::Deflater>,
    /// `stream.next_out` / `avail_out`, as an index into/length of `wbuff`.
    next_out: usize,
    avail_out: usize,
    remaining: i64,
    compression_level: i32,
}

/// C: `iso9660.el_torito`.
struct ElTorito {
    catalog_filename: Vec<u8>,
    catalog: Option<usize>,
    boot_filename: Vec<u8>,
    boot: Option<usize>,
    platform_id: u8,
    id: Vec<u8>,
    media_type: u8,
    system_type: u8,
    boot_load_seg: u16,
    boot_load_size: u16,
}

/// C: `struct iso9660`.
pub struct Iso9660 {
    birth_time: i64,
    temp_fd: Option<File>,

    cur_file: Option<usize>,
    cur_dirent: usize,
    cur_dirstr: Vec<u8>,
    bytes_remaining: u64,
    need_multi_extent: bool,

    utf16be: ArchiveString,
    mbs: ArchiveString,
    sconv_to_utf16be: Option<StringConv>,
    sconv_from_utf16be: Option<StringConv>,

    files: Vec<IsoFile>,
    ents: Vec<IsoEnt>,
    extr: Vec<ExtrList>,
    /// `data_file_list` (in `finish_entry` order).
    data_file_list: Vec<usize>,
    /// `hardlink_rbtree`.
    hardlinks: BTreeMap<Vec<u8>, Hardlink>,

    vdds: [Vdd; 2],

    volume_space_size: i32,
    volume_sequence_number: i32,
    total_file_block: i32,
    volume_identifier: Vec<u8>,
    publisher_identifier: Vec<u8>,
    data_preparer_identifier: Vec<u8>,
    application_identifier: Vec<u8>,
    copyright_file_identifier: Vec<u8>,
    abstract_file_identifier: Vec<u8>,
    bibliographic_file_identifier: Vec<u8>,

    location_rrip_er: i32,

    zisofs: ZisofsState,

    directories_too_deep: Option<usize>,
    dircnt_max: i32,

    wbuff: Vec<u8>,
    wbuff_remaining: usize,
    wbuff_type: WbType,
    wbuff_offset: i64,
    wbuff_written: i64,
    wbuff_tail: i64,

    el_torito: ElTorito,
    opt: IsoOption,
}

/// C: `archive_write_set_format_iso9660`.
// C: libarchive/archive_write_set_format_iso9660.c:1050
pub fn set_format(ar: &mut ArchiveWrite) -> Status {
    check_magic!(
        ar,
        ARCHIVE_WRITE_MAGIC,
        ARCHIVE_STATE_NEW,
        "archive_write_set_format_iso9660"
    );

    let mut iso9660 = Iso9660 {
        birth_time: 0,
        temp_fd: None,
        cur_file: None,
        cur_dirent: NONE,
        cur_dirstr: Vec::new(),
        bytes_remaining: 0,
        need_multi_extent: false,
        utf16be: ArchiveString::default(),
        mbs: ArchiveString::default(),
        sconv_to_utf16be: None,
        sconv_from_utf16be: None,
        files: Vec::new(),
        ents: Vec::new(),
        extr: Vec::new(),
        data_file_list: Vec::new(),
        hardlinks: BTreeMap::new(),
        vdds: [Vdd::new(VddType::Primary), Vdd::new(VddType::Joliet)],
        volume_space_size: 0,
        volume_sequence_number: 0,
        total_file_block: 0,
        volume_identifier: b"CDROM".to_vec(),
        publisher_identifier: Vec::new(),
        data_preparer_identifier: Vec::new(),
        application_identifier: archive_version_string().as_bytes().to_vec(),
        copyright_file_identifier: Vec::new(),
        abstract_file_identifier: Vec::new(),
        bibliographic_file_identifier: Vec::new(),
        location_rrip_er: 0,
        zisofs: ZisofsState {
            detect_magic: false,
            making: false,
            allzero: false,
            magic_buffer: [0; 64],
            magic_cnt: 0,
            block_pointers: Vec::new(),
            block_pointers_cnt: 0,
            block_pointers_idx: 0,
            total_size: 0,
            block_offset: 0,
            stream: None,
            next_out: 0,
            avail_out: 0,
            remaining: 0,
            compression_level: 9,
        },
        directories_too_deep: None,
        dircnt_max: 1,
        wbuff: vec![0u8; WBUFF_SIZE],
        wbuff_remaining: WBUFF_SIZE,
        wbuff_type: WbType::ToTemp,
        wbuff_offset: 0,
        wbuff_written: 0,
        wbuff_tail: 0,
        el_torito: ElTorito {
            catalog_filename: b"boot.catalog".to_vec(),
            catalog: None,
            boot_filename: Vec::new(),
            boot: None,
            platform_id: BOOT_PLATFORM_X86,
            id: Vec::new(),
            media_type: 0,
            system_type: 0,
            boot_load_seg: 0,
            boot_load_size: BOOT_LOAD_SIZE,
        },
        opt: IsoOption {
            abstract_file: false,
            application_id: false,
            allow_vernum: true,
            biblio_file: false,
            boot: false,
            boot_catalog: false,
            boot_info_table: false,
            boot_load_seg: false,
            boot_load_size: false,
            boot_type: OPT_BOOT_TYPE_AUTO,
            compression_level: false,
            copyright_file: false,
            iso_level: 1,
            joliet: OPT_JOLIET_ENABLE,
            limit_depth: true,
            limit_dirs: true,
            pad: true,
            publisher: false,
            rr: OPT_RR_USEFUL,
            volume_id: false,
            zisofs: OPT_ZISOFS_DISABLED,
        },
    };

    // Create the root directory.
    let root = match iso9660.isoent_create_virtual_dir(ar, b"") {
        Some(r) => r,
        None => {
            ar.set_error(ENOMEM, "Can't allocate memory");
            return Status::Fatal;
        }
    };
    iso9660.ents[root].parent = root;
    iso9660.vdds[PRIMARY].rootent = root;
    iso9660.cur_dirent = root;

    ar.install_format(
        FormatInfo {
            name: "iso9660",
            format: ARCHIVE_FORMAT_ISO9660,
            format_name: "ISO9660",
        },
        Box::new(iso9660),
    );
    Status::Ok
}

// C: libarchive/archive_write_set_format_iso9660.c:1194
fn get_str_opt(
    ar: &mut ArchiveWrite,
    s: &mut Vec<u8>,
    maxsize: usize,
    key: &str,
    value: Option<&str>,
) -> Status {
    let value = match value {
        Some(v) => v,
        None => {
            // DEVIATION: the C passes NULL to strlen(); report an empty value instead.
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Invalid value(empty) for option ``{}''",
                key
            );
            return Status::Fatal;
        }
    };
    let value = cstr(value.as_bytes());
    if value.len() > maxsize {
        archive_set_error!(
            ar,
            ARCHIVE_ERRNO_MISC,
            "Value is longer than {} characters for option ``{}''",
            maxsize,
            key
        );
        return Status::Fatal;
    }
    *s = value.to_vec();
    Status::Ok
}

/// The bytes of a C string (up to the first NUL).
fn cstr(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(n) => &b[..n],
        None => b,
    }
}

// C: libarchive/archive_write_set_format_iso9660.c:1209
fn get_num_opt(
    ar: &mut ArchiveWrite,
    num: &mut i32,
    high: i32,
    low: i32,
    key: &str,
    value: Option<&str>,
) -> Status {
    let value = match value {
        Some(v) => cstr(v.as_bytes()),
        None => {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Invalid value(empty) for option ``{}''",
                key
            );
            return Status::Fatal;
        }
    };
    let mut p = 0;
    let mut data: i32 = 0;
    let mut neg = false;
    if !value.is_empty() && value[0] == b'-' {
        neg = true;
        p += 1;
    }
    while p < value.len() {
        let c = value[p];
        if c.is_ascii_digit() {
            data = data * 10 + (c - b'0') as i32;
        } else {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Invalid value for option ``{}''",
                key
            );
            return Status::Fatal;
        }
        if data > high {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Invalid value(over {}) for option ``{}''",
                high,
                key
            );
            return Status::Fatal;
        }
        if data < low {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Invalid value(under {}) for option ``{}''",
                low,
                key
            );
            return Status::Fatal;
        }
        p += 1;
    }
    if neg {
        data *= -1;
    }
    *num = data;
    Status::Ok
}

impl FormatWriter for Iso9660 {
    // C: libarchive/archive_write_set_format_iso9660.c:1255
    fn options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Option<Status> {
        Some(self.iso9660_options(ar, key, value))
    }

    fn write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        self.iso9660_write_header(ar, entry)
    }

    fn write_data(&mut self, ar: &mut ArchiveWrite, data: &[u8]) -> isize {
        self.iso9660_write_data(ar, data)
    }

    fn finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        self.iso9660_finish_entry(ar)
    }

    fn close(&mut self, ar: &mut ArchiveWrite) -> Status {
        self.iso9660_close(ar)
    }

    fn free(&mut self, ar: &mut ArchiveWrite) -> Status {
        self.iso9660_free(ar)
    }
}

impl Iso9660 {
    fn iso9660_options(&mut self, ar: &mut ArchiveWrite, key: &str, value: Option<&str>) -> Status {
        let kb = key.as_bytes();
        let first = kb.first().copied().unwrap_or(0);
        let r;
        macro_rules! invalid_value {
            () => {{
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "Invalid value for option ``{}''",
                    key
                );
                return Status::Failed;
            }};
        }
        match first {
            b'a' => {
                if key == "abstract-file" {
                    r = get_str_opt(
                        ar,
                        &mut self.abstract_file_identifier,
                        ABSTRACT_FILE_SIZE,
                        key,
                        value,
                    );
                    self.opt.abstract_file = r == Status::Ok;
                    return r;
                }
                if key == "application-id" {
                    r = get_str_opt(
                        ar,
                        &mut self.application_identifier,
                        APPLICATION_IDENTIFIER_SIZE,
                        key,
                        value,
                    );
                    self.opt.application_id = r == Status::Ok;
                    return r;
                }
                if key == "allow-vernum" {
                    self.opt.allow_vernum = value.is_some();
                    return Status::Ok;
                }
            }
            b'b' => {
                if key == "biblio-file" {
                    r = get_str_opt(
                        ar,
                        &mut self.bibliographic_file_identifier,
                        BIBLIO_FILE_SIZE,
                        key,
                        value,
                    );
                    self.opt.biblio_file = r == Status::Ok;
                    return r;
                }
                if key == "boot" {
                    match value {
                        None => self.opt.boot = false,
                        Some(v) => {
                            self.opt.boot = true;
                            self.el_torito.boot_filename = cstr(v.as_bytes()).to_vec();
                        }
                    }
                    return Status::Ok;
                }
                if key == "boot-catalog" {
                    r = get_str_opt(ar, &mut self.el_torito.catalog_filename, 1024, key, value);
                    self.opt.boot_catalog = r == Status::Ok;
                    return r;
                }
                if key == "boot-info-table" {
                    self.opt.boot_info_table = value.is_some();
                    return Status::Ok;
                }
                if key == "boot-load-seg" {
                    self.opt.boot_load_seg = false;
                    let value = match value {
                        None => invalid_value!(),
                        Some(v) => cstr(v.as_bytes()),
                    };
                    let mut seg: u32 = 0;
                    let mut p = 0;
                    if value.len() >= 2
                        && value[0] == b'0'
                        && (value[1] == b'x' || value[1] == b'X')
                    {
                        p += 2;
                    }
                    while p < value.len() {
                        let c = value[p];
                        if seg != 0 {
                            seg <<= 4;
                        }
                        if (b'A'..=b'F').contains(&c) {
                            seg += (c - b'A') as u32 + 0x0a;
                        } else if (b'a'..=b'f').contains(&c) {
                            seg += (c - b'a') as u32 + 0x0a;
                        } else if c.is_ascii_digit() {
                            seg += (c - b'0') as u32;
                        } else {
                            invalid_value!();
                        }
                        if seg > 0xffff {
                            archive_set_error!(
                                ar,
                                ARCHIVE_ERRNO_MISC,
                                "Invalid value(over 0xffff) for option ``{}''",
                                key
                            );
                            return Status::Fatal;
                        }
                        p += 1;
                    }
                    self.el_torito.boot_load_seg = seg as u16;
                    self.opt.boot_load_seg = true;
                    return Status::Ok;
                }
                if key == "boot-load-size" {
                    let mut num = 0;
                    r = get_num_opt(ar, &mut num, 0xffff, 1, key, value);
                    self.opt.boot_load_size = r == Status::Ok;
                    if r != Status::Ok {
                        return Status::Fatal;
                    }
                    self.el_torito.boot_load_size = num as u16;
                    return Status::Ok;
                }
                if key == "boot-type" {
                    match value {
                        None => invalid_value!(),
                        Some("no-emulation") => self.opt.boot_type = OPT_BOOT_TYPE_NO_EMU,
                        Some("fd") => self.opt.boot_type = OPT_BOOT_TYPE_FD,
                        Some("hard-disk") => self.opt.boot_type = OPT_BOOT_TYPE_HARD_DISK,
                        Some(_) => invalid_value!(),
                    }
                    return Status::Ok;
                }
            }
            b'c' => {
                if key == "compression-level" {
                    match value {
                        Some(v)
                            if v.as_bytes().first().is_some_and(|c| c.is_ascii_digit())
                                && v.len() == 1 =>
                        {
                            self.zisofs.compression_level = (v.as_bytes()[0] - b'0') as i32;
                            self.opt.compression_level = true;
                            return Status::Ok;
                        }
                        _ => invalid_value!(),
                    }
                }
                if key == "copyright-file" {
                    r = get_str_opt(
                        ar,
                        &mut self.copyright_file_identifier,
                        COPYRIGHT_FILE_SIZE,
                        key,
                        value,
                    );
                    self.opt.copyright_file = r == Status::Ok;
                    return r;
                }
            }
            b'i' => {
                if key == "iso-level" {
                    if let Some(v) = value {
                        let b = v.as_bytes();
                        if b.len() == 1 && (b'1'..=b'4').contains(&b[0]) {
                            self.opt.iso_level = b[0] - b'0';
                            return Status::Ok;
                        }
                    }
                    invalid_value!();
                }
            }
            b'j' => {
                if key == "joliet" {
                    match value {
                        None => self.opt.joliet = OPT_JOLIET_DISABLE,
                        Some("1") => self.opt.joliet = OPT_JOLIET_ENABLE,
                        Some("long") => self.opt.joliet = OPT_JOLIET_LONGNAME,
                        Some(_) => invalid_value!(),
                    }
                    return Status::Ok;
                }
            }
            b'l' => {
                if key == "limit-depth" {
                    self.opt.limit_depth = value.is_some();
                    return Status::Ok;
                }
                if key == "limit-dirs" {
                    self.opt.limit_dirs = value.is_some();
                    return Status::Ok;
                }
            }
            b'p' => {
                if key == "pad" {
                    self.opt.pad = value.is_some();
                    return Status::Ok;
                }
                if key == "publisher" {
                    r = get_str_opt(
                        ar,
                        &mut self.publisher_identifier,
                        PUBLISHER_IDENTIFIER_SIZE,
                        key,
                        value,
                    );
                    self.opt.publisher = r == Status::Ok;
                    return r;
                }
            }
            b'r' => {
                if key == "rockridge" || key == "Rockridge" {
                    match value {
                        None => self.opt.rr = OPT_RR_DISABLED,
                        Some("1") => self.opt.rr = OPT_RR_USEFUL,
                        Some("strict") => self.opt.rr = OPT_RR_STRICT,
                        Some("useful") => self.opt.rr = OPT_RR_USEFUL,
                        Some(_) => invalid_value!(),
                    }
                    return Status::Ok;
                }
            }
            b'v' => {
                if key == "volume-id" {
                    r = get_str_opt(
                        ar,
                        &mut self.volume_identifier,
                        VOLUME_IDENTIFIER_SIZE,
                        key,
                        value,
                    );
                    self.opt.volume_id = r == Status::Ok;
                    return r;
                }
            }
            b'z' => {
                if key == "zisofs" {
                    match value {
                        None => self.opt.zisofs = OPT_ZISOFS_DISABLED,
                        Some(_) => self.opt.zisofs = OPT_ZISOFS_DIRECT,
                    }
                    return Status::Ok;
                }
            }
            _ => {}
        }

        // Note: The "warn" return is just to inform the options supervisor that we didn't handle
        // it. It will generate a suitable error if no one used this option.
        Status::Warn
    }

    // C: libarchive/archive_write_set_format_iso9660.c:1526
    fn iso9660_write_header(&mut self, ar: &mut ArchiveWrite, entry: &mut Entry) -> Status {
        let mut ret = Status::Ok;

        self.cur_file = None;
        self.bytes_remaining = 0;
        self.need_multi_extent = false;
        if entry.filetype() == AE_IFLNK && self.opt.rr == OPT_RR_DISABLED {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Ignore symlink file.");
            self.cur_file = None;
            return Status::Warn;
        }
        if entry.filetype() == AE_IFREG && entry.size() >= MULTI_EXTENT_SIZE {
            if self.opt.iso_level < 3 {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "Ignore over {} bytes file. This file too large.",
                    MULTI_EXTENT_SIZE
                );
                self.cur_file = None;
                return Status::Warn;
            }
            self.need_multi_extent = true;
        }

        let file = self.isofile_new(Some(entry));
        let r = self.isofile_gen_utility_names(ar, file);
        if r < Status::Warn {
            return r;
        } else if r < ret {
            ret = r;
        }

        // Ignore a path which looks like the top of directory name since we have already made the
        // root directory of an ISO image.
        if self.files[file].parentdir.is_empty() && self.files[file].basename.is_empty() {
            return r;
        }

        let mut isoent = Some(self.isoent_new(file));
        if self.files[file].dircnt > self.dircnt_max {
            self.dircnt_max = self.files[file].dircnt;
        }

        // Add the current file into tree
        let r = self.isoent_tree(ar, &mut isoent);
        if r != Status::Ok {
            return r;
        }
        let isoent = match isoent {
            Some(i) => i,
            None => return Status::Ok,
        };

        // If there is the same file in tree and the current file is older than the file in tree.
        // So we don't need the current file data anymore.
        if self.ents[isoent].file != file {
            return Status::Ok;
        }

        // Non regular files contents are unneeded to be saved to temporary files.
        if self.files[file].entry.filetype() != AE_IFREG {
            return ret;
        }

        // Set the current file to cur_file to read its contents.
        self.cur_file = Some(file);

        if self.files[file].entry.nlink() > 1 {
            let r = self.isofile_register_hardlink(file);
            if r != Status::Ok {
                return Status::Fatal;
            }
        }

        // Prepare to save the contents of the file.
        if self.temp_fd.is_none() {
            match archive_mktemp(None) {
                Ok(f) => self.temp_fd = Some(f),
                Err(e) => {
                    ar.set_error(
                        e.raw_os_error().unwrap_or(0),
                        "Couldn't create temporary file",
                    );
                    return Status::Fatal;
                }
            }
        }

        // Save an offset of current file in temporary file.
        let off = self.wb_offset();
        self.files[file].contents[0].offset_of_temp = off;
        self.files[file].cur_content = 0;
        let r = self.zisofs_init(ar, file);
        if r < ret {
            ret = r;
        }
        self.bytes_remaining = self.files[file].entry.size() as u64;

        ret
    }

    // C: libarchive/archive_write_set_format_iso9660.c:1793
    fn iso9660_write_data(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let cf = match self.cur_file {
            Some(f) => f,
            None => return 0,
        };
        if self.files[cf].entry.filetype() != AE_IFREG {
            return 0;
        }
        let mut s = buff.len();
        if s as u64 > self.bytes_remaining {
            s = self.bytes_remaining as usize;
        }
        if s == 0 {
            return 0;
        }

        let r = self.write_iso9660_data(ar, &buff[..s]);
        if r > 0 {
            self.bytes_remaining -= r as u64;
        }
        r
    }

    // C: libarchive/archive_write_set_format_iso9660.c:1714
    fn write_iso9660_data(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> isize {
        let s = buff.len();
        if self.temp_fd.is_none() {
            ar.set_error(ARCHIVE_ERRNO_MISC, "Couldn't create temporary file");
            return Status::Fatal as isize;
        }

        let mut buff = buff;
        let mut ws = s;
        let cf = self.cur_file.unwrap_or(0);
        if self.need_multi_extent {
            let cc = self.files[cf].cur_content;
            if self.files[cf].contents[cc].size + ws as i64
                >= MULTI_EXTENT_SIZE - LOGICAL_BLOCK_SIZE as i64
            {
                let ts = (MULTI_EXTENT_SIZE
                    - LOGICAL_BLOCK_SIZE as i64
                    - self.files[cf].contents[cc].size) as usize;

                if self.zisofs.detect_magic {
                    self.zisofs_detect_magic(&buff[..ts]);
                }

                if self.zisofs.making {
                    if self.zisofs_write_to_temp(ar, &buff[..ts]) != Status::Ok {
                        return Status::Fatal as isize;
                    }
                } else {
                    if self.wb_write_to_temp(ar, &buff[..ts]) != Status::Ok {
                        return Status::Fatal as isize;
                    }
                    self.files[cf].contents[cc].size += ts as i64;
                }

                // Write padding.
                if self.wb_write_padding_to_temp(ar, self.files[cf].contents[cc].size) != Status::Ok
                {
                    return Status::Fatal as isize;
                }

                // Compute the logical block number.
                self.files[cf].contents[cc].blocks =
                    ((self.files[cf].contents[cc].size + LOGICAL_BLOCK_SIZE as i64 - 1)
                        >> LOGICAL_BLOCK_BITS) as i32;

                // Make next extent.
                ws -= ts;
                buff = &buff[ts..];
                // Make a content for next extent.
                let con = Content {
                    offset_of_temp: self.wb_offset(),
                    ..Content::default()
                };
                self.files[cf].contents.push(con);
                self.files[cf].cur_content = self.files[cf].contents.len() - 1;
                self.zisofs.block_offset = 0;
            }
        }

        if self.zisofs.detect_magic {
            self.zisofs_detect_magic(&buff[..ws]);
        }

        if self.zisofs.making {
            if self.zisofs_write_to_temp(ar, &buff[..ws]) != Status::Ok {
                return Status::Fatal as isize;
            }
        } else {
            if self.wb_write_to_temp(ar, &buff[..ws]) != Status::Ok {
                return Status::Fatal as isize;
            }
            let cc = self.files[cf].cur_content;
            self.files[cf].contents[cc].size += ws as i64;
        }

        s as isize
    }

    // C: libarchive/archive_write_set_format_iso9660.c:1814
    fn iso9660_finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        let cf = match self.cur_file {
            Some(f) => f,
            None => return Status::Ok,
        };
        if self.files[cf].entry.filetype() != AE_IFREG {
            return Status::Ok;
        }
        if self.files[cf].contents[0].size == 0 {
            return Status::Ok;
        }

        // If there are unwritten data, write null data instead.
        const NULL_LENGTH: u64 = 1024;
        let nulls = [0u8; NULL_LENGTH as usize];
        while self.bytes_remaining > 0 {
            let s = if self.bytes_remaining > NULL_LENGTH {
                NULL_LENGTH
            } else {
                self.bytes_remaining
            } as usize;
            if self.write_iso9660_data(ar, &nulls[..s]) < 0 {
                return Status::Fatal;
            }
            self.bytes_remaining -= s as u64;
        }

        if self.zisofs.making && self.zisofs_finish_entry(ar) != Status::Ok {
            return Status::Fatal;
        }

        // Write padding.
        let cc = self.files[cf].cur_content;
        if self.wb_write_padding_to_temp(ar, self.files[cf].contents[cc].size) != Status::Ok {
            return Status::Fatal;
        }

        // Compute the logical block number.
        self.files[cf].contents[cc].blocks =
            ((self.files[cf].contents[cc].size + LOGICAL_BLOCK_SIZE as i64 - 1)
                >> LOGICAL_BLOCK_BITS) as i32;

        // Add the current file to data file list.
        self.data_file_list.push(cf);

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:1856
    fn iso9660_close(&mut self, ar: &mut ArchiveWrite) -> Status {
        // Write remaining data out to the temporary file.
        if self.wbuff_remaining > 0 {
            let ret = self.wb_write_out(ar);
            if ret < Status::Ok {
                return ret;
            }
        }

        // Preparations...
        self.birth_time = now_secs();

        // Prepare a bootable ISO image.
        if self.opt.boot {
            // Find out the boot file entry.
            let root = self.vdds[PRIMARY].rootent;
            let ret = self.isoent_find_out_boot_file(ar, root);
            if ret < Status::Ok {
                return ret;
            }
            // Reconvert the boot file from zisofs'ed form to plain form.
            let ret = self.zisofs_rewind_boot_file(ar);
            if ret < Status::Ok {
                return ret;
            }
            // Write remaining data out to the temporary file.
            if self.wbuff_remaining > 0 {
                let ret = self.wb_write_out(ar);
                if ret < Status::Ok {
                    return ret;
                }
            }
            // Create the boot catalog.
            let ret = self.isoent_create_boot_catalog(ar, root);
            if ret < Status::Ok {
                return ret;
            }
        }

        // Prepare joliet extensions.
        if self.opt.joliet != 0 {
            // Make a new tree for joliet.
            let root = self.vdds[PRIMARY].rootent;
            let ret = self.isoent_clone_tree(ar, root);
            if ret < Status::Ok {
                return ret;
            }
            // Make sure we have UTF-16BE converters. if there is no file entry, converters are
            // still uninitialized.
            if self.sconv_to_utf16be.is_none() {
                let r = self.init_utf16be_converters(ar);
                if r != Status::Ok {
                    return r;
                }
            }
        }

        // Make Path Tables.
        let ret = self.isoent_make_path_table(ar);
        if ret < Status::Ok {
            return ret;
        }

        // Calculate a total volume size and setup all locations of contents of an iso9660 image.
        let mut blocks = SYSTEM_AREA_BLOCK
            + PRIMARY_VOLUME_DESCRIPTOR_BLOCK
            + VOLUME_DESCRIPTOR_SET_TERMINATOR_BLOCK
            + NON_ISO_FILE_SYSTEM_INFORMATION_BLOCK;
        if self.opt.boot {
            blocks += BOOT_RECORD_DESCRIPTOR_BLOCK;
        }
        if self.opt.joliet != 0 {
            blocks += SUPPLEMENTARY_VOLUME_DESCRIPTOR_BLOCK;
        }
        if self.opt.iso_level == 4 {
            blocks += SUPPLEMENTARY_VOLUME_DESCRIPTOR_BLOCK;
        }

        // Setup the locations of Path Table.
        self.vdds[PRIMARY].location_type_l_path_table = blocks;
        blocks += self.vdds[PRIMARY].path_table_block;
        self.vdds[PRIMARY].location_type_m_path_table = blocks;
        blocks += self.vdds[PRIMARY].path_table_block;
        if self.opt.joliet != 0 {
            self.vdds[JOLIET].location_type_l_path_table = blocks;
            blocks += self.vdds[JOLIET].path_table_block;
            self.vdds[JOLIET].location_type_m_path_table = blocks;
            blocks += self.vdds[JOLIET].path_table_block;
        }

        // Setup the locations of directories.
        self.isoent_setup_directory_location(blocks, PRIMARY);
        blocks += self.vdds[PRIMARY].total_dir_block;
        if self.opt.joliet != 0 {
            self.isoent_setup_directory_location(blocks, JOLIET);
            blocks += self.vdds[JOLIET].total_dir_block;
        }

        if self.opt.rr != 0 {
            self.location_rrip_er = blocks;
            blocks += RRIP_ER_BLOCK;
        }

        // Setup the locations of all file contents.
        self.isoent_setup_file_location(blocks);
        blocks += self.total_file_block;
        if self.opt.boot && self.opt.boot_info_table {
            let ret = self.setup_boot_information(ar);
            if ret < Status::Ok {
                return ret;
            }
        }

        // Now we have a total volume size.
        self.volume_space_size = blocks;
        if self.opt.pad {
            self.volume_space_size += PADDING_BLOCK;
        }
        self.volume_sequence_number = 1;

        // Write an ISO 9660 image.

        // Switch to start using wbuff as file buffer.
        self.wbuff_remaining = WBUFF_SIZE;
        self.wbuff_type = WbType::ToStream;
        self.wbuff_offset = 0;
        self.wbuff_written = 0;
        self.wbuff_tail = 0;

        // Write The System Area
        if self.write_null(ar, SYSTEM_AREA_BLOCK as usize * LOGICAL_BLOCK_SIZE) != Status::Ok {
            return Status::Fatal;
        }

        // Write Primary Volume Descriptor
        if self.write_vd(ar, PRIMARY) != Status::Ok {
            return Status::Fatal;
        }

        if self.opt.boot {
            // Write Boot Record Volume Descriptor
            if self.write_vd_boot_record(ar) != Status::Ok {
                return Status::Fatal;
            }
        }

        if self.opt.iso_level == 4 {
            // Write Enhanced Volume Descriptor
            self.vdds[PRIMARY].vdd_type = VddType::Enhanced;
            let ret = self.write_vd(ar, PRIMARY);
            self.vdds[PRIMARY].vdd_type = VddType::Primary;
            if ret != Status::Ok {
                return Status::Fatal;
            }
        }

        if self.opt.joliet != 0 && self.write_vd(ar, JOLIET) != Status::Ok {
            return Status::Fatal;
        }

        // Write Volume Descriptor Set Terminator
        if self.write_vd_terminator(ar) != Status::Ok {
            return Status::Fatal;
        }

        // Write Non-ISO File System Information
        if self.write_information_block(ar) != Status::Ok {
            return Status::Fatal;
        }

        // Write Type L Path Table
        if self.write_path_table(ar, false, PRIMARY) != Status::Ok {
            return Status::Fatal;
        }

        // Write Type M Path Table
        if self.write_path_table(ar, true, PRIMARY) != Status::Ok {
            return Status::Fatal;
        }

        if self.opt.joliet != 0 {
            // Write Type L Path Table
            if self.write_path_table(ar, false, JOLIET) != Status::Ok {
                return Status::Fatal;
            }

            // Write Type M Path Table
            if self.write_path_table(ar, true, JOLIET) != Status::Ok {
                return Status::Fatal;
            }
        }

        // Write Directory Descriptors
        if self.write_directory_descriptors(ar, PRIMARY) != Status::Ok {
            return Status::Fatal;
        }

        if self.opt.joliet != 0 && self.write_directory_descriptors(ar, JOLIET) != Status::Ok {
            return Status::Fatal;
        }

        if self.opt.rr != 0 {
            // Write Rockridge ER(Extensions Reference)
            if self.write_rr_er(ar) != Status::Ok {
                return Status::Fatal;
            }
        }

        // Write File Descriptors
        if self.write_file_descriptors(ar) != Status::Ok {
            return Status::Fatal;
        }

        // Write Padding
        if self.opt.pad
            && self.write_null(ar, PADDING_BLOCK as usize * LOGICAL_BLOCK_SIZE) != Status::Ok
        {
            return Status::Fatal;
        }

        if let Some(d) = self.directories_too_deep {
            let f = self.ents[d].file;
            let path =
                String::from_utf8_lossy(self.files[f].entry.pathname().unwrap_or(b"")).into_owned();
            archive_set_error!(ar, ARCHIVE_ERRNO_MISC, "{}: Directories too deep.", path);
            return Status::Warn;
        }

        // Write remaining data out.
        self.wb_write_out(ar)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2118
    fn iso9660_free(&mut self, ar: &mut ArchiveWrite) -> Status {
        // Close the temporary file.
        self.temp_fd = None;

        // Free some stuff for zisofs operations.
        self.zisofs_free(ar)
    }

    /// Makes sure we have UTF-16BE converters (C: the inline blocks in `isofile_gen_utility_names`
    /// and `iso9660_close`).
    fn init_utf16be_converters(&mut self, ar: &mut ArchiveWrite) -> Status {
        match StringConv::to_charset("UTF-16BE", true) {
            Ok(sc) => self.sconv_to_utf16be = Some(sc),
            Err(e) => {
                ar.set_error(e.errno, e.message);
                return Status::Fatal;
            }
        }
        match StringConv::from_charset("UTF-16BE", true) {
            Ok(sc) => self.sconv_from_utf16be = Some(sc),
            Err(e) => {
                ar.set_error(e.errno, e.message);
                return Status::Fatal;
            }
        }
        Status::Ok
    }

    // ---------------------------------------------------------------------------------------
    // Character-set helpers
    // ---------------------------------------------------------------------------------------

    // C: libarchive/archive_write_set_format_iso9660.c:2237
    fn set_str_utf16be(
        &mut self,
        p: &mut [u8],
        s: Option<&[u8]>,
        l: usize,
        uf: u16,
        vdc: Vdc,
    ) -> Status {
        let s = s.unwrap_or(b"\0\0");
        let mut l = l;
        let onepad = if l & 0x01 != 0 {
            l &= !1;
            true
        } else {
            false
        };
        let mut size;
        if vdc == Vdc::Ucs2 {
            let sl = cstr(s).len();
            self.utf16be
                .strncpy_l(s, sl, self.sconv_to_utf16be.as_ref());
            let src = self.utf16be.as_bytes();
            size = src.len();
            if size > l {
                size = l;
            }
            p[..size].copy_from_slice(&src[..size]);
        } else {
            size = 0;
            while size + 1 < s.len() && (s[size] != 0 || s[size + 1] != 0) {
                size += 2;
            }
            if size > l {
                size = l;
            }
            p[..size].copy_from_slice(&s[..size]);
        }
        let mut i = 0;
        while i < size {
            if !joliet_allowed_char(p[i], p[i + 1]) {
                crate::endian::archive_be16enc(&mut p[i..], 0x005F); // '_'
            }
            i += 2;
        }
        l -= size;
        let mut q = size;
        while l > 0 {
            crate::endian::archive_be16enc(&mut p[q..], uf);
            q += 2;
            l -= 2;
        }
        if onepad {
            p[q] = 0;
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2336
    fn set_str_a_characters_bp(
        &mut self,
        bp: &mut [u8],
        from: usize,
        to: usize,
        s: Option<&[u8]>,
        vdc: Vdc,
    ) -> Status {
        match vdc {
            Vdc::Std => {
                set_str(&mut bp[from..], s, to - from + 1, 0x20, &A_CHARACTERS_MAP);
                Status::Ok
            }
            Vdc::Lowercase => {
                set_str(&mut bp[from..], s, to - from + 1, 0x20, &A1_CHARACTERS_MAP);
                Status::Ok
            }
            Vdc::Ucs2 | Vdc::Ucs2Direct => {
                self.set_str_utf16be(&mut bp[from..], s, to - from + 1, 0x0020, vdc)
            }
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2364
    fn set_str_d_characters_bp(
        &mut self,
        bp: &mut [u8],
        from: usize,
        to: usize,
        s: Option<&[u8]>,
        vdc: Vdc,
    ) -> Status {
        match vdc {
            Vdc::Std => {
                set_str(&mut bp[from..], s, to - from + 1, 0x20, &D_CHARACTERS_MAP);
                Status::Ok
            }
            Vdc::Lowercase => {
                set_str(&mut bp[from..], s, to - from + 1, 0x20, &D1_CHARACTERS_MAP);
                Status::Ok
            }
            Vdc::Ucs2 | Vdc::Ucs2Direct => {
                self.set_str_utf16be(&mut bp[from..], s, to - from + 1, 0x0020, vdc)
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Write buffer
    // ---------------------------------------------------------------------------------------

    /// C: `wb_buffptr` (as an index into `wbuff`).
    #[inline]
    fn wb_buffptr(&self) -> usize {
        WBUFF_SIZE - self.wbuff_remaining
    }

    /// C: `wb_offset(a)`.
    #[inline]
    fn wb_offset(&self) -> i64 {
        self.wbuff_offset + WBUFF_SIZE as i64 - self.wbuff_remaining as i64
    }

    // C: libarchive/archive_write_set_format_iso9660.c:1644
    fn write_to_temp(temp_fd: &mut Option<File>, ar: &mut ArchiveWrite, buff: &[u8]) -> Status {
        if buff.is_empty() {
            // C: `while (s)` never runs, so a closed descriptor is not noticed.
            return Status::Ok;
        }
        let f = match temp_fd.as_mut() {
            Some(f) => f,
            None => {
                ar.set_error(9 /* EBADF */, "Can't write to temporary file");
                return Status::Fatal;
            }
        };
        if let Err(e) = f.write_all(buff) {
            ar.set_error(
                e.raw_os_error().unwrap_or(0),
                "Can't write to temporary file",
            );
            return Status::Fatal;
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:1665
    fn wb_write_to_temp(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> Status {
        let s = buff.len();
        let mut xp = 0usize;
        let mut xs = s;

        // If a written data size is big enough to use system-call and there is no waiting data,
        // this calls write_to_temp() in order to reduce a extra memory copy.
        if self.wbuff_remaining == WBUFF_SIZE && s > 1024 * 16 {
            xs = s % LOGICAL_BLOCK_SIZE;
            self.wbuff_offset += (s - xs) as i64;
            if Self::write_to_temp(&mut self.temp_fd, ar, &buff[..s - xs]) != Status::Ok {
                return Status::Fatal;
            }
            if xs == 0 {
                return Status::Ok;
            }
            xp += s - xs;
        }

        while xs > 0 {
            let mut size = xs;
            if size > self.wbuff_remaining {
                size = self.wbuff_remaining;
            }
            let bp = self.wb_buffptr();
            self.wbuff[bp..bp + size].copy_from_slice(&buff[xp..xp + size]);
            if self.wb_consume(ar, size) != Status::Ok {
                return Status::Fatal;
            }
            xs -= size;
            xp += size;
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:1700
    fn wb_write_padding_to_temp(&mut self, ar: &mut ArchiveWrite, csize: i64) -> Status {
        let ns = (csize % LOGICAL_BLOCK_SIZE as i64) as usize;
        if ns != 0 {
            self.write_null(ar, LOGICAL_BLOCK_SIZE - ns)
        } else {
            Status::Ok
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:3625
    fn wb_write_out(&mut self, ar: &mut ArchiveWrite) -> Status {
        let wsize = WBUFF_SIZE - self.wbuff_remaining;
        let nw = wsize % LOGICAL_BLOCK_SIZE;
        let r = if self.wbuff_type == WbType::ToStream {
            ar.write_output(&self.wbuff[..wsize - nw])
        } else {
            Self::write_to_temp(&mut self.temp_fd, ar, &self.wbuff[..wsize - nw])
        };
        // Increase the offset.
        self.wbuff_offset += (wsize - nw) as i64;
        if self.wbuff_offset > self.wbuff_written {
            self.wbuff_written = self.wbuff_offset;
        }
        self.wbuff_remaining = WBUFF_SIZE;
        if nw != 0 {
            self.wbuff_remaining -= nw;
            self.wbuff.copy_within(wsize - nw..wsize, 0);
        }
        r
    }

    // C: libarchive/archive_write_set_format_iso9660.c:3650
    fn wb_consume(&mut self, ar: &mut ArchiveWrite, size: usize) -> Status {
        if size > self.wbuff_remaining || self.wbuff_remaining == 0 {
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Internal Programming error: iso9660:wb_consume() size={}, wbuff_remaining={}",
                size,
                self.wbuff_remaining
            );
            return Status::Fatal;
        }
        self.wbuff_remaining -= size;
        if self.wbuff_remaining < LOGICAL_BLOCK_SIZE {
            return self.wb_write_out(ar);
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:3671
    fn wb_set_offset(&mut self, ar: &mut ArchiveWrite, off: i64) -> Status {
        if self.wbuff_type != WbType::ToTemp {
            ar.set_error(
                ARCHIVE_ERRNO_MISC,
                "Internal Programming error: iso9660:wb_set_offset()",
            );
            return Status::Fatal;
        }

        let mut used = (WBUFF_SIZE - self.wbuff_remaining) as i64;
        if self.wbuff_offset + used > self.wbuff_tail {
            self.wbuff_tail = self.wbuff_offset + used;
        }
        if self.wbuff_offset < self.wbuff_written {
            if used > 0
                && Self::write_to_temp(&mut self.temp_fd, ar, &self.wbuff[..used as usize])
                    != Status::Ok
            {
                return Status::Fatal;
            }
            self.wbuff_offset = self.wbuff_written;
            self.temp_seek(self.wbuff_offset);
            self.wbuff_remaining = WBUFF_SIZE;
            used = 0;
        }
        if off < self.wbuff_offset {
            // Write out waiting data.
            if used > 0 && self.wb_write_out(ar) != Status::Ok {
                return Status::Fatal;
            }
            self.temp_seek(off);
            self.wbuff_offset = off;
            self.wbuff_remaining = WBUFF_SIZE;
        } else if off <= self.wbuff_tail {
            self.wbuff_remaining = (WBUFF_SIZE as i64 - (off - self.wbuff_offset)) as usize;
        } else {
            let mut ext_bytes = off - self.wbuff_tail;
            self.wbuff_remaining =
                (WBUFF_SIZE as i64 - (self.wbuff_tail - self.wbuff_offset)) as usize;
            while ext_bytes >= self.wbuff_remaining as i64 {
                if self.write_null(ar, self.wbuff_remaining) != Status::Ok {
                    return Status::Fatal;
                }
                ext_bytes -= self.wbuff_remaining as i64;
            }
            if ext_bytes > 0 && self.write_null(ar, ext_bytes as usize) != Status::Ok {
                return Status::Fatal;
            }
        }
        Status::Ok
    }

    /// `lseek(temp_fd, off, SEEK_SET)` (the result is ignored by the C).
    fn temp_seek(&mut self, off: i64) {
        if let Some(f) = self.temp_fd.as_mut() {
            let _ = f.seek(SeekFrom::Start(off as u64));
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:3729
    fn write_null(&mut self, ar: &mut ArchiveWrite, size: usize) -> Status {
        let mut size = size;
        let mut remaining = self.wbuff_remaining;
        let mut p = self.wb_buffptr();
        if size <= remaining {
            self.wbuff[p..p + size].fill(0);
            return self.wb_consume(ar, size);
        }
        self.wbuff[p..p + remaining].fill(0);
        let r = self.wb_consume(ar, remaining);
        if r != Status::Ok {
            return r;
        }
        size -= remaining;
        let old = p;
        p = self.wb_buffptr();
        if old > p {
            self.wbuff[p..p + (old - p)].fill(0);
        }
        remaining = self.wbuff_remaining;
        while size > 0 {
            let mut wsize = size;
            if wsize > remaining {
                wsize = remaining;
            }
            let r = self.wb_consume(ar, wsize);
            if r != Status::Ok {
                return r;
            }
            size -= wsize;
        }
        Status::Ok
    }

    // ---------------------------------------------------------------------------------------
    // Volume descriptors
    // ---------------------------------------------------------------------------------------

    // C: libarchive/archive_write_set_format_iso9660.c:3767
    fn write_vd_terminator(&mut self, ar: &mut ArchiveWrite) -> Status {
        let mut vd = vec![0u8; LOGICAL_BLOCK_SIZE + 1];
        set_vd_bp(&mut vd, VdType::Terminator, 1);
        self.wb_put_block(&vd);
        self.wb_consume(ar, LOGICAL_BLOCK_SIZE)
    }

    /// Copies a 1-based (`vd[1]` is the first byte) 2048-byte block to the write buffer.
    fn wb_put_block(&mut self, vd: &[u8]) {
        let bp = self.wb_buffptr();
        self.wbuff[bp..bp + LOGICAL_BLOCK_SIZE].copy_from_slice(&vd[1..=LOGICAL_BLOCK_SIZE]);
    }

    // C: libarchive/archive_write_set_format_iso9660.c:3779
    #[allow(clippy::too_many_arguments)]
    fn set_file_identifier(
        &mut self,
        bp: &mut [u8],
        from: usize,
        to: usize,
        vdc: Vdc,
        v: usize,
        id: &[u8],
        label: &str,
        leading_under: bool,
        char_type: CharType,
        ar: &mut ArchiveWrite,
    ) -> Status {
        let mut vdc = vdc;
        let r;
        if !id.is_empty() && leading_under && id[0] != b'_' {
            r = if char_type == CharType::A {
                self.set_str_a_characters_bp(bp, from, to, Some(id), vdc)
            } else {
                self.set_str_d_characters_bp(bp, from, to, Some(id), vdc)
            };
        } else if !id.is_empty() {
            let mut ids = id;
            if leading_under {
                ids = &ids[1..];
            }
            let root = self.vdds[v].rootent;
            let isoent = match self.isoent_find_entry(root, ids) {
                Some(e) => e,
                None => {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_MISC,
                        "Not Found {} `{}'.",
                        label,
                        String::from_utf8_lossy(cstr(ids))
                    );
                    return Status::Fatal;
                }
            };
            let e = &self.ents[isoent];
            let mut len = (e.ext_off + e.ext_len) as usize;
            let mut identifier = [0u8; 256];
            if self.vdds[v].vdd_type == VddType::Joliet {
                if len > identifier.len() - 2 {
                    len = identifier.len() - 2;
                }
            } else if len > identifier.len() - 1 {
                len = identifier.len() - 1;
            }
            let src = e.identifier.as_deref().unwrap_or(&[]);
            let n = len.min(src.len());
            identifier[..n].copy_from_slice(&src[..n]);
            // (identifier[len..] is already zero)
            if self.vdds[v].vdd_type == VddType::Joliet {
                vdc = Vdc::Ucs2Direct;
            }
            r = if char_type == CharType::A {
                self.set_str_a_characters_bp(bp, from, to, Some(&identifier), vdc)
            } else {
                self.set_str_d_characters_bp(bp, from, to, Some(&identifier), vdc)
            };
        } else {
            r = if char_type == CharType::A {
                self.set_str_a_characters_bp(bp, from, to, None, vdc)
            } else {
                self.set_str_d_characters_bp(bp, from, to, None, vdc)
            };
        }
        r
    }

    // C: libarchive/archive_write_set_format_iso9660.c:3838
    fn write_vd(&mut self, ar: &mut ArchiveWrite, v: usize) -> Status {
        let volume_set_size: u16 = 1;
        let vdt;
        let vd_ver: u8;
        let fst_ver: u8;
        let vdc;
        let vdd_type = self.vdds[v].vdd_type;
        match vdd_type {
            VddType::Joliet => {
                vdt = VdType::Supplementary;
                vd_ver = 1;
                fst_ver = 1;
                vdc = Vdc::Ucs2;
            }
            VddType::Enhanced => {
                vdt = VdType::Supplementary;
                vd_ver = 2;
                fst_ver = 2;
                vdc = Vdc::Lowercase;
            }
            VddType::Primary => {
                vdt = VdType::Primary;
                vd_ver = 1;
                fst_ver = 1;
                vdc = Vdc::Std;
            }
        }

        // bp[k] == vd[k]; vd[0] is unused.
        let mut vd = vec![0u8; LOGICAL_BLOCK_SIZE + 1];
        let bp = &mut vd[..];
        // Volume Descriptor Type
        set_vd_bp(bp, vdt, vd_ver);
        // Unused Field
        set_unused_field_bp(bp, 8, 8);
        // System Identifier
        let identifier = get_system_identifier(256);
        let r = self.set_str_a_characters_bp(bp, 9, 40, Some(&identifier), vdc);
        if r != Status::Ok {
            return r;
        }
        // Volume Identifier
        let volid = self.volume_identifier.clone();
        let r = self.set_str_d_characters_bp(bp, 41, 72, Some(&volid), vdc);
        if r != Status::Ok {
            return r;
        }
        // Unused Field
        set_unused_field_bp(bp, 73, 80);
        // Volume Space Size
        set_num_733(&mut bp[81..], self.volume_space_size as u32);
        if vdd_type == VddType::Joliet {
            // Escape Sequences
            bp[89] = 0x25; // UCS-2 Level 3
            bp[90] = 0x2F;
            bp[91] = 0x45;
            bp[92..=120].fill(0);
        } else {
            // Unused Field
            set_unused_field_bp(bp, 89, 120);
        }
        // Volume Set Size
        set_num_723(&mut bp[121..], volume_set_size);
        // Volume Sequence Number
        set_num_723(&mut bp[125..], self.volume_sequence_number as u16);
        // Logical Block Size
        set_num_723(&mut bp[129..], LOGICAL_BLOCK_SIZE as u16);
        // Path Table Size
        set_num_733(&mut bp[133..], self.vdds[v].path_table_size as u32);
        // Location of Occurrence of Type L Path Table
        set_num_731(
            &mut bp[141..],
            self.vdds[v].location_type_l_path_table as u32,
        );
        // Location of Optional Occurrence of Type L Path Table
        set_num_731(&mut bp[145..], 0);
        // Location of Occurrence of Type M Path Table
        set_num_732(
            &mut bp[149..],
            self.vdds[v].location_type_m_path_table as u32,
        );
        // Location of Optional Occurrence of Type M Path Table
        set_num_732(&mut bp[153..], 0);
        // Directory Record for Root Directory(BP 157 to 190)
        {
            let mut scratch = [0u8; 300];
            let root = self.vdds[v].rootent;
            let n = self.set_directory_record(
                Some(&mut scratch[..]),
                190 - 157 + 1,
                root,
                DirRecType::Vd,
                vdd_type,
            );
            if n > 0 {
                bp[157..157 + n as usize].copy_from_slice(&scratch[1..1 + n as usize]);
            }
        }
        // Volume Set Identifier
        let r = self.set_str_d_characters_bp(bp, 191, 318, Some(b""), vdc);
        if r != Status::Ok {
            return r;
        }
        // Publisher Identifier
        let id = self.publisher_identifier.clone();
        let r = self.set_file_identifier(
            bp,
            319,
            446,
            vdc,
            v,
            &id,
            "Publisher File",
            true,
            CharType::A,
            ar,
        );
        if r != Status::Ok {
            return r;
        }
        // Data Preparer Identifier
        let id = self.data_preparer_identifier.clone();
        let r = self.set_file_identifier(
            bp,
            447,
            574,
            vdc,
            v,
            &id,
            "Data Preparer File",
            true,
            CharType::A,
            ar,
        );
        if r != Status::Ok {
            return r;
        }
        // Application Identifier
        let id = self.application_identifier.clone();
        let r = self.set_file_identifier(
            bp,
            575,
            702,
            vdc,
            v,
            &id,
            "Application File",
            true,
            CharType::A,
            ar,
        );
        if r != Status::Ok {
            return r;
        }
        // Copyright File Identifier
        let id = self.copyright_file_identifier.clone();
        let r = self.set_file_identifier(
            bp,
            703,
            739,
            vdc,
            v,
            &id,
            "Copyright File",
            false,
            CharType::D,
            ar,
        );
        if r != Status::Ok {
            return r;
        }
        // Abstract File Identifier
        let id = self.abstract_file_identifier.clone();
        let r = self.set_file_identifier(
            bp,
            740,
            776,
            vdc,
            v,
            &id,
            "Abstract File",
            false,
            CharType::D,
            ar,
        );
        if r != Status::Ok {
            return r;
        }
        // Bibliographic File Identifier
        let id = self.bibliographic_file_identifier.clone();
        let r = self.set_file_identifier(
            bp,
            777,
            813,
            vdc,
            v,
            &id,
            "Bibliongraphic File",
            false,
            CharType::D,
            ar,
        );
        if r != Status::Ok {
            return r;
        }
        // Volume Creation Date and Time
        set_date_time(&mut bp[814..], self.birth_time);
        // Volume Modification Date and Time
        set_date_time(&mut bp[831..], self.birth_time);
        // Volume Expiration Date and Time(obsolete)
        set_date_time_null(&mut bp[848..]);
        // Volume Effective Date and Time
        set_date_time(&mut bp[865..], self.birth_time);
        // File Structure Version
        bp[882] = fst_ver;
        // Reserved
        bp[883] = 0;
        // Application Use
        bp[884..=1395].fill(0x20);
        // Reserved
        set_unused_field_bp(bp, 1396, LOGICAL_BLOCK_SIZE);

        self.wb_put_block(&vd);
        self.wb_consume(ar, LOGICAL_BLOCK_SIZE)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:3985
    fn write_vd_boot_record(&mut self, ar: &mut ArchiveWrite) -> Status {
        let mut vd = vec![0u8; LOGICAL_BLOCK_SIZE + 1];
        let bp = &mut vd[..];
        // Volume Descriptor Type
        set_vd_bp(bp, VdType::BootRecord, 1);
        // Boot System Identifier
        bp[8..8 + 23].copy_from_slice(b"EL TORITO SPECIFICATION");
        set_unused_field_bp(bp, 8 + 23, 39);
        // Unused
        set_unused_field_bp(bp, 40, 71);
        // Absolute pointer to first sector of Boot Catalog
        let cat = self.el_torito.catalog.unwrap_or(0);
        let loc = self.files[self.ents[cat].file].contents[0].location;
        set_num_731(&mut bp[72..], loc);
        // Unused
        set_unused_field_bp(bp, 76, LOGICAL_BLOCK_SIZE);

        self.wb_put_block(&vd);
        self.wb_consume(ar, LOGICAL_BLOCK_SIZE)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4056
    fn write_information_block(&mut self, ar: &mut ArchiveWrite) -> Status {
        let info_size = LOGICAL_BLOCK_SIZE * NON_ISO_FILE_SYSTEM_INFORMATION_BLOCK as usize;
        if info_size > self.wbuff_remaining {
            let r = self.wb_write_out(ar);
            if r != Status::Ok {
                return r;
            }
        }
        let mut info: Vec<u8> = Vec::new();
        let mut opt = false;
        info.extend_from_slice(b"INFO ");
        info.extend_from_slice(&ctime_string(self.birth_time));
        info.extend_from_slice(archive_version_string().as_bytes());

        enum Key<'a> {
            Flg(bool),
            Str(&'a [u8]),
            Int(i32),
            Hex(u32),
        }
        fn set_option_info(info: &mut Vec<u8>, opt: &mut bool, key: &str, k: Key<'_>) {
            let prefix = if !*opt { b' ' } else { b',' };
            info.push(prefix);
            match k {
                Key::Flg(d) => {
                    if !d {
                        info.push(b'!');
                    }
                    info.extend_from_slice(key.as_bytes());
                }
                Key::Str(s) => {
                    info.extend_from_slice(key.as_bytes());
                    info.push(b'=');
                    info.extend_from_slice(cstr(s));
                }
                Key::Int(d) => {
                    info.extend_from_slice(format!("{}={}", key, d).as_bytes());
                }
                Key::Hex(d) => {
                    info.extend_from_slice(format!("{}={:x}", key, d).as_bytes());
                }
            }
            *opt = true;
        }

        if self.opt.abstract_file {
            set_option_info(
                &mut info,
                &mut opt,
                "abstract-file",
                Key::Str(&self.abstract_file_identifier),
            );
        }
        if self.opt.application_id {
            set_option_info(
                &mut info,
                &mut opt,
                "application-id",
                Key::Str(&self.application_identifier),
            );
        }
        if !self.opt.allow_vernum {
            set_option_info(
                &mut info,
                &mut opt,
                "allow-vernum",
                Key::Flg(self.opt.allow_vernum),
            );
        }
        if self.opt.biblio_file {
            set_option_info(
                &mut info,
                &mut opt,
                "biblio-file",
                Key::Str(&self.bibliographic_file_identifier),
            );
        }
        if self.opt.boot {
            set_option_info(
                &mut info,
                &mut opt,
                "boot",
                Key::Str(&self.el_torito.boot_filename),
            );
        }
        if self.opt.boot_catalog {
            set_option_info(
                &mut info,
                &mut opt,
                "boot-catalog",
                Key::Str(&self.el_torito.catalog_filename),
            );
        }
        if self.opt.boot_info_table {
            set_option_info(
                &mut info,
                &mut opt,
                "boot-info-table",
                Key::Flg(self.opt.boot_info_table),
            );
        }
        if self.opt.boot_load_seg {
            set_option_info(
                &mut info,
                &mut opt,
                "boot-load-seg",
                Key::Hex(self.el_torito.boot_load_seg as u32),
            );
        }
        if self.opt.boot_load_size {
            set_option_info(
                &mut info,
                &mut opt,
                "boot-load-size",
                Key::Int(self.el_torito.boot_load_size as i32),
            );
        }
        if self.opt.boot_type != OPT_BOOT_TYPE_AUTO {
            let mut v: &[u8] = b"no-emulation";
            if self.opt.boot_type == OPT_BOOT_TYPE_FD {
                v = b"fd";
            }
            if self.opt.boot_type == OPT_BOOT_TYPE_HARD_DISK {
                v = b"hard-disk";
            }
            set_option_info(&mut info, &mut opt, "boot-type", Key::Str(v));
        }
        if self.opt.compression_level {
            set_option_info(
                &mut info,
                &mut opt,
                "compression-level",
                Key::Int(self.zisofs.compression_level),
            );
        }
        if self.opt.copyright_file {
            set_option_info(
                &mut info,
                &mut opt,
                "copyright-file",
                Key::Str(&self.copyright_file_identifier),
            );
        }
        if self.opt.iso_level != 1 {
            set_option_info(
                &mut info,
                &mut opt,
                "iso-level",
                Key::Int(self.opt.iso_level as i32),
            );
        }
        if self.opt.joliet != OPT_JOLIET_ENABLE {
            if self.opt.joliet == OPT_JOLIET_LONGNAME {
                set_option_info(&mut info, &mut opt, "joliet", Key::Str(b"long"));
            } else {
                set_option_info(
                    &mut info,
                    &mut opt,
                    "joliet",
                    Key::Flg(self.opt.joliet != 0),
                );
            }
        }
        if !self.opt.limit_depth {
            set_option_info(
                &mut info,
                &mut opt,
                "limit-depth",
                Key::Flg(self.opt.limit_depth),
            );
        }
        if !self.opt.limit_dirs {
            set_option_info(
                &mut info,
                &mut opt,
                "limit-dirs",
                Key::Flg(self.opt.limit_dirs),
            );
        }
        if !self.opt.pad {
            set_option_info(&mut info, &mut opt, "pad", Key::Flg(self.opt.pad));
        }
        if self.opt.publisher {
            set_option_info(
                &mut info,
                &mut opt,
                "publisher",
                Key::Str(&self.publisher_identifier),
            );
        }
        if self.opt.rr != OPT_RR_USEFUL {
            if self.opt.rr == OPT_RR_DISABLED {
                set_option_info(&mut info, &mut opt, "rockridge", Key::Flg(false));
            } else if self.opt.rr == OPT_RR_STRICT {
                set_option_info(&mut info, &mut opt, "rockridge", Key::Str(b"strict"));
            }
        }
        if self.opt.volume_id {
            set_option_info(
                &mut info,
                &mut opt,
                "volume-id",
                Key::Str(&self.volume_identifier),
            );
        }
        if self.opt.zisofs != OPT_ZISOFS_DISABLED {
            set_option_info(
                &mut info,
                &mut opt,
                "zisofs",
                Key::Flg(self.opt.zisofs != 0),
            );
        }

        info.resize(info_size.max(info.len()), 0);
        let bp = self.wb_buffptr();
        self.wbuff[bp..bp + info_size].copy_from_slice(&info[..info_size]);
        self.wb_consume(ar, info_size)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4181
    fn write_rr_er(&mut self, ar: &mut ArchiveWrite) -> Status {
        let bp = self.wb_buffptr();
        let p = &mut self.wbuff[bp..bp + LOGICAL_BLOCK_SIZE];
        p.fill(0);
        p[0] = b'E';
        p[1] = b'R';
        p[3] = 0x01;
        p[2] = RRIP_ER_SIZE as u8;
        p[4] = RRIP_IDENTIFIER.len() as u8;
        p[5] = RRIP_DESCRIPTOR.len() as u8;
        p[6] = RRIP_SOURCE.len() as u8;
        p[7] = 0x01;
        let (a, b, c) = (p[4] as usize, p[5] as usize, p[6] as usize);
        p[8..8 + a].copy_from_slice(RRIP_IDENTIFIER);
        p[8 + a..8 + a + b].copy_from_slice(RRIP_DESCRIPTOR);
        p[8 + a + b..8 + a + b + c].copy_from_slice(RRIP_SOURCE);

        self.wb_consume(ar, LOGICAL_BLOCK_SIZE)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4204
    fn calculate_path_table_size(&mut self, v: usize) {
        let vdd = &self.vdds[v];
        let mut size: i32 = 0;
        for depth in 0..vdd.max_depth as usize {
            let pt = &vdd.pathtbl[depth];
            if pt.list.is_empty() {
                break;
            }
            for &e in &pt.sorted {
                let ent = &self.ents[e];
                let mut len = if ent.identifier.is_none() {
                    1
                } else {
                    ent.id_len
                };
                if len & 0x01 != 0 {
                    len += 1; // Padding Field
                }
                size += 8 + len;
            }
        }
        let vdd = &mut self.vdds[v];
        vdd.path_table_size = size;
        vdd.path_table_block = ((size + PATH_TABLE_BLOCK_SIZE as i32 - 1)
            / PATH_TABLE_BLOCK_SIZE as i32)
            * (PATH_TABLE_BLOCK_SIZE / LOGICAL_BLOCK_SIZE) as i32;
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4239
    fn write_path_table_depth(
        &mut self,
        ar: &mut ArchiveWrite,
        type_m: bool,
        depth: usize,
        v: usize,
    ) -> i32 {
        if self.vdds[v].pathtbl[depth].list.is_empty() {
            return 0;
        }

        let mut wsize: i32 = 0;
        let mut wb = self.wb_buffptr();
        let mut wbremaining = self.wbuff_remaining;
        // `q` is C's `bp + 1`: where the next byte goes.
        let mut q = wb;
        let ptbl = self.vdds[v].pathtbl[depth].sorted.clone();
        for &np in &ptbl {
            let (ident, id_len, parent_dir_number, dir_location) = {
                let e = &self.ents[np];
                (
                    e.identifier.clone(),
                    e.id_len,
                    self.ents[e.parent].dir_number,
                    e.dir_location,
                )
            };
            let mut len = if ident.is_none() { 1 } else { id_len as usize };
            if wbremaining - (q - wb) < len + 1 + 8 {
                let r = self.wb_consume(ar, q - wb);
                if r < Status::Ok {
                    return r as i32;
                }
                wb = self.wb_buffptr();
                wbremaining = self.wbuff_remaining;
                q = wb;
            }
            let w = &mut self.wbuff[q..];
            // Length of Directory Identifier
            set_num_711(&mut w[0..], len as u8);
            // Extended Attribute Record Length
            set_num_711(&mut w[1..], 0);
            // Location of Extent
            if type_m {
                set_num_732(&mut w[2..], dir_location);
            } else {
                set_num_731(&mut w[2..], dir_location);
            }
            // Parent Directory Number
            if type_m {
                set_num_722(&mut w[6..], parent_dir_number as u16);
            } else {
                set_num_721(&mut w[6..], parent_dir_number as u16);
            }
            // Directory Identifier
            match &ident {
                None => w[8] = 0,
                Some(id) => w[8..8 + len].copy_from_slice(&id[..len]),
            }
            if len & 0x01 != 0 {
                // Padding Field
                w[8 + len] = 0;
                len += 1;
            }
            wsize += 8 + len as i32;
            q += 8 + len;
        }
        if q > wb {
            let r = self.wb_consume(ar, q - wb);
            if r < Status::Ok {
                return r as i32;
            }
        }
        wsize
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4308
    fn write_path_table(&mut self, ar: &mut ArchiveWrite, type_m: bool, v: usize) -> Status {
        let mut r = Status::Ok;
        let mut path_table_size: usize = 0;
        for depth in 0..self.vdds[v].max_depth as usize {
            let rr = self.write_path_table_depth(ar, type_m, depth, v);
            if rr < 0 {
                return status_from_i32(rr);
            }
            path_table_size = path_table_size.wrapping_add(rr as usize);
        }

        // Write padding data.
        path_table_size %= PATH_TABLE_BLOCK_SIZE;
        if path_table_size > 0 {
            r = self.write_null(ar, PATH_TABLE_BLOCK_SIZE - path_table_size);
        }
        r
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4330
    fn calculate_directory_descriptors(&mut self, v: usize, isoent: usize, depth: i32) -> i32 {
        let vdd_type = self.vdds[v].vdd_type;
        let max_depth = self.vdds[v].max_depth;
        let mut block = 1;
        let mut bs = self.get_dir_rec_size(isoent, DirRecType::Self_, vdd_type);
        bs += self.get_dir_rec_size(isoent, DirRecType::Parent, vdd_type);

        if self.ents[isoent].children.cnt <= 0
            || (vdd_type != VddType::Joliet && self.opt.rr == 0 && depth + 1 >= max_depth)
        {
            return block;
        }

        let enttbl = self.ents[isoent].children_sorted.clone();
        for &np in enttbl.iter().take(self.ents[isoent].children.cnt as usize) {
            let mut file = self.ents[np].file;
            if let Some(t) = self.files[file].hardlink_target {
                file = t;
            }
            self.files[file].cur_content = 0;
            loop {
                let dr_l = self.get_dir_rec_size(np, DirRecType::Normal, vdd_type);
                if bs + dr_l > LOGICAL_BLOCK_SIZE as i32 {
                    block += 1;
                    bs = dr_l;
                } else {
                    bs += dr_l;
                }
                let f = &mut self.files[file];
                f.cur_content += 1;
                if f.cur_content >= f.contents.len() {
                    break;
                }
            }
        }
        block
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4370
    fn write_directory_descriptors_one(
        &mut self,
        ar: &mut ArchiveWrite,
        v: usize,
        isoent: usize,
        depth: i32,
    ) -> Status {
        let vdd_type = self.vdds[v].vdd_type;
        let max_depth = self.vdds[v].max_depth;
        let mut wb = self.wb_buffptr();
        let mut off = 0usize; // p - wb
        macro_rules! put_dr {
            ($ent:expr, $t:expr) => {{
                let mut scratch = [0u8; 300];
                let n = LOGICAL_BLOCK_SIZE - off;
                let dr_l = self.set_directory_record(Some(&mut scratch[..]), n, $ent, $t, vdd_type);
                if dr_l > 0 {
                    self.wbuff[wb + off..wb + off + dr_l as usize]
                        .copy_from_slice(&scratch[1..1 + dr_l as usize]);
                }
                dr_l
            }};
        }
        off += put_dr!(isoent, DirRecType::Self_) as usize;
        off += put_dr!(isoent, DirRecType::Parent) as usize;

        if self.ents[isoent].children.cnt <= 0
            || (vdd_type != VddType::Joliet && self.opt.rr == 0 && depth + 1 >= max_depth)
        {
            self.wbuff[wb + off..wb + LOGICAL_BLOCK_SIZE].fill(0);
            return self.wb_consume(ar, LOGICAL_BLOCK_SIZE);
        }

        let enttbl = self.ents[isoent].children_sorted.clone();
        for &np in enttbl.iter().take(self.ents[isoent].children.cnt as usize) {
            let mut file = self.ents[np].file;
            if let Some(t) = self.files[file].hardlink_target {
                file = t;
            }
            self.files[file].cur_content = 0;
            loop {
                let mut dr_l = put_dr!(np, DirRecType::Normal);
                if dr_l == 0 {
                    self.wbuff[wb + off..wb + LOGICAL_BLOCK_SIZE].fill(0);
                    let r = self.wb_consume(ar, LOGICAL_BLOCK_SIZE);
                    if r < Status::Ok {
                        return r;
                    }
                    wb = self.wb_buffptr();
                    off = 0;
                    dr_l = put_dr!(np, DirRecType::Normal);
                }
                off += dr_l as usize;
                let f = &mut self.files[file];
                f.cur_content += 1;
                if f.cur_content >= f.contents.len() {
                    break;
                }
            }
        }
        self.wbuff[wb + off..wb + LOGICAL_BLOCK_SIZE].fill(0);
        self.wb_consume(ar, LOGICAL_BLOCK_SIZE)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4423
    fn write_directory_descriptors(&mut self, ar: &mut ArchiveWrite, v: usize) -> Status {
        let mut depth = 0i32;
        let mut np = self.vdds[v].rootent;
        let max_depth = self.vdds[v].max_depth;
        loop {
            let r = self.write_directory_descriptors_one(ar, v, np, depth);
            if r < Status::Ok {
                return r;
            }
            if self.vdds[v].vdd_type != VddType::Joliet {
                // This extract record is used by SUSP,RRIP. Not for joliet.
                for ri in 0..self.extr[np].recs.len() {
                    let wb = self.wb_buffptr();
                    let (offset, data) = {
                        let rec = &self.extr[np].recs[ri];
                        (
                            rec.offset as usize,
                            rec.buf[1..1 + rec.offset as usize].to_vec(),
                        )
                    };
                    self.wbuff[wb..wb + offset].copy_from_slice(&data);
                    self.wbuff[wb + offset..wb + LOGICAL_BLOCK_SIZE].fill(0);
                    let r = self.wb_consume(ar, LOGICAL_BLOCK_SIZE);
                    if r < Status::Ok {
                        return r;
                    }
                }
            }

            if self.ents[np].subdirs.first.is_some() && depth + 1 < max_depth {
                // Enter to sub directories.
                np = self.ents[np].subdirs.first.unwrap_or(np);
                depth += 1;
                continue;
            }
            while np != self.ents[np].parent {
                match self.ents[np].drnext {
                    None => {
                        // Return to the parent directory.
                        np = self.ents[np].parent;
                        depth -= 1;
                    }
                    Some(n) => {
                        np = n;
                        break;
                    }
                }
            }
            if np == self.ents[np].parent {
                break;
            }
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4481
    fn write_file_contents(&mut self, ar: &mut ArchiveWrite, offset: i64, size: i64) -> Status {
        self.temp_seek(offset);
        let mut size = size;
        while size > 0 {
            let wb = self.wb_buffptr();
            let mut rsize = self.wbuff_remaining;
            if rsize as i64 > size {
                rsize = size as usize;
            }
            let rs = match self.temp_fd.as_mut() {
                Some(f) => f.read(&mut self.wbuff[wb..wb + rsize]),
                None => Ok(0),
            };
            let rs = match rs {
                Ok(n) if n > 0 => n,
                Ok(n) => {
                    archive_set_error!(ar, 0, "Can't read temporary file({})", n);
                    return Status::Fatal;
                }
                Err(e) => {
                    archive_set_error!(
                        ar,
                        e.raw_os_error().unwrap_or(0),
                        "Can't read temporary file({})",
                        -1
                    );
                    return Status::Fatal;
                }
            };
            size -= rs as i64;
            let r = self.wb_consume(ar, rs);
            if r < Status::Ok {
                return r;
            }
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4512
    fn write_file_descriptors(&mut self, ar: &mut ArchiveWrite) -> Status {
        let mut blocks: i64 = 0;
        let mut offset: i64 = 0;

        // Make the boot catalog contents, and write it.
        if self.el_torito.catalog.is_some() {
            let r = self.make_boot_catalog(ar);
            if r < Status::Ok {
                return r;
            }
        }

        // Write the boot file contents.
        if let Some(boot) = self.el_torito.boot {
            let file = self.ents[boot].file;
            blocks = self.files[file].contents[0].blocks as i64;
            offset = self.files[file].contents[0].offset_of_temp;
            if offset != 0 {
                let r = self.write_file_contents(ar, offset, blocks << LOGICAL_BLOCK_BITS);
                if r < Status::Ok {
                    return r;
                }
                blocks = 0;
                offset = 0;
            }
        }

        // Write out all file contents.
        for di in 0..self.data_file_list.len() {
            let file = self.data_file_list[di];

            if !self.files[file].write_content {
                continue;
            }

            if offset + (blocks << LOGICAL_BLOCK_BITS) < self.files[file].contents[0].offset_of_temp
            {
                if blocks > 0 {
                    let r = self.write_file_contents(ar, offset, blocks << LOGICAL_BLOCK_BITS);
                    if r < Status::Ok {
                        return r;
                    }
                }
                blocks = 0;
                offset = self.files[file].contents[0].offset_of_temp;
            }

            for c in &self.files[file].contents {
                blocks += c.blocks as i64;
            }
            self.files[file].cur_content = self.files[file].contents.len() - 1;
        }

        // Flush out remaining blocks.
        if blocks > 0 {
            let r = self.write_file_contents(ar, offset, blocks << LOGICAL_BLOCK_BITS);
            if r < Status::Ok {
                return r;
            }
        }

        Status::Ok
    }

    // ---------------------------------------------------------------------------------------
    // isofile
    // ---------------------------------------------------------------------------------------

    // C: libarchive/archive_write_set_format_iso9660.c:4627
    fn isofile_new(&mut self, entry: Option<&Entry>) -> usize {
        let e = match entry {
            Some(e) => e.clone(),
            None => Entry::new(),
        };
        self.files.push(IsoFile {
            entry: e,
            parentdir: Vec::new(),
            basename: Vec::new(),
            basename_utf16: Vec::new(),
            symlink: Vec::new(),
            dircnt: 0,
            contents: vec![Content::default()],
            cur_content: 0,
            write_content: false,
            boot: Boot::No,
            zisofs: ZfInfo::default(),
            hardlink_target: None,
        });
        self.files.len() - 1
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4712
    fn isofile_gen_utility_names(&mut self, ar: &mut ArchiveWrite, file: usize) -> Status {
        let mut ret = Status::Ok;

        {
            let f = &mut self.files[file];
            f.parentdir.clear();
            f.basename.clear();
            f.basename_utf16.clear();
            f.symlink.clear();
        }

        let pathname: Vec<u8> = match self.files[file].entry.pathname() {
            Some(p) if !cstr(p).is_empty() => cstr(p).to_vec(),
            _ => {
                // virtual root
                self.files[file].dircnt = 0;
                return ret;
            }
        };

        // Make a UTF-16BE basename if Joliet extension enabled.
        if self.opt.joliet != 0 {
            if self.sconv_to_utf16be.is_none() {
                let r = self.init_utf16be_converters(ar);
                if r != Status::Ok {
                    return r;
                }
            }

            // Convert a filename to UTF-16BE.
            let (cr, u16bytes) = {
                let (cr, v) = self.files[file]
                    .entry
                    .pathname_l(self.sconv_to_utf16be.as_ref());
                (cr, v.map(|c| c.into_owned()).unwrap_or_default())
            };
            if cr < 0 {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "A filename cannot be converted to UTF-16BE;You should disable making Joliet extension",
                );
                ret = Status::Warn;
            }
            let mut u16len = u16bytes.len();

            // Make sure a path separator is not in the last; Remove trailing '/'.
            while u16len >= 2 {
                if u16bytes[u16len - 2] == 0 && u16bytes[u16len - 1] == b'/' {
                    u16len -= 2;
                } else {
                    break;
                }
            }

            // Find a basename in UTF-16BE.
            let mut ulast = 0usize;
            let mut cnt = u16len >> 1;
            let mut ulen_last = cnt;
            let mut u = 0usize;
            while cnt > 0 {
                if u16bytes[u] == 0 && u16bytes[u + 1] == b'/' {
                    ulast = u + 2;
                    ulen_last = cnt - 1;
                }
                u += 2;
                cnt -= 1;
            }
            ulen_last <<= 1;

            // Set UTF-16BE basename.
            self.files[file].basename_utf16 = u16bytes[ulast..ulast + ulen_last].to_vec();
        }

        let mut buf = pathname;
        let at = |b: &Vec<u8>, i: usize| -> u8 { b.get(i).copied().unwrap_or(0) };
        let mut len = buf.len();
        let mut p = 0usize;

        // Remove leading '/', '../' and './' elements
        while p < buf.len() {
            if buf[p] == b'/' {
                p += 1;
                len -= 1;
            } else if buf[p] != b'.' {
                break;
            } else if at(&buf, p + 1) == b'.' && at(&buf, p + 2) == b'/' {
                p += 3;
                len -= 3;
            } else if at(&buf, p + 1) == b'/' || (at(&buf, p + 1) == b'.' && at(&buf, p + 2) == 0) {
                p += 2;
                len -= 2;
            } else if at(&buf, p + 1) == 0 {
                p += 1;
                len -= 1;
            } else {
                break;
            }
        }
        if p != 0 {
            buf.drain(..p.min(buf.len()));
        }
        p = 0;
        // Remove "/","/." and "/.." elements from tail.
        while len > 0 {
            let ll = len;

            if len > 0 && buf[len - 1] == b'/' {
                buf.truncate(len - 1);
                len -= 1;
            }
            if len > 1 && buf[len - 2] == b'/' && buf[len - 1] == b'.' {
                buf.truncate(len - 2);
                len -= 2;
            }
            if len > 2 && buf[len - 3] == b'/' && buf[len - 2] == b'.' && buf[len - 1] == b'.' {
                buf.truncate(len - 3);
                len -= 3;
            }
            if ll == len {
                break;
            }
        }
        while p < buf.len() {
            if buf[p] == b'/' {
                if at(&buf, p + 1) == b'/' {
                    // Convert '//' --> '/'
                    buf.remove(p);
                } else if at(&buf, p + 1) == b'.' && at(&buf, p + 2) == b'/' {
                    // Convert '/./' --> '/'
                    buf.drain(p..p + 2);
                } else if at(&buf, p + 1) == b'.'
                    && at(&buf, p + 2) == b'.'
                    && at(&buf, p + 3) == b'/'
                {
                    // Convert 'dir/dir1/../dir2/' --> 'dir/dir2/'
                    let mut rp = p as isize - 1;
                    while rp >= 0 {
                        if buf[rp as usize] == b'/' {
                            break;
                        }
                        rp -= 1;
                    }
                    if rp > 0 {
                        let tail = buf[p + 3..].to_vec();
                        buf.truncate(rp as usize);
                        buf.extend_from_slice(&tail);
                        p = rp as usize;
                    } else {
                        let tail = if p + 4 <= buf.len() {
                            buf[p + 4..].to_vec()
                        } else {
                            Vec::new()
                        };
                        buf = tail;
                        p = 0;
                    }
                } else {
                    p += 1;
                }
            } else {
                p += 1;
            }
        }
        let len = buf.len();

        if self.files[file].entry.filetype() == AE_IFLNK {
            // Convert symlink name too.
            let sl = self.files[file]
                .entry
                .symlink()
                .map(|s| s.to_vec())
                .unwrap_or_default();
            self.files[file].symlink = cstr(&sl).to_vec();
        }
        // - Count up directory elements.
        // - Find out the position which points the last position of path separator('/').
        let mut slash: Option<usize> = None;
        let mut dircnt = 0;
        for (i, &c) in buf.iter().enumerate() {
            if c == b'/' {
                slash = Some(i);
                dircnt += 1;
            }
        }
        self.files[file].dircnt = dircnt;
        let slash = match slash {
            None => {
                // The pathname doesn't have a parent directory.
                let f = &mut self.files[file];
                f.basename = buf[..len].to_vec();
                f.parentdir.clear();
                return ret;
            }
            Some(s) => s,
        };

        // Make a basename from dirname and slash
        let f = &mut self.files[file];
        f.parentdir = buf[..slash].to_vec();
        f.basename = buf[slash + 1..].to_vec();
        if f.entry.filetype() == AE_IFDIR {
            f.dircnt += 1;
        }
        ret
    }

    // C: libarchive/archive_write_set_format_iso9660.c:4999
    fn isofile_register_hardlink(&mut self, file: usize) -> Status {
        self.files[file].entry.set_nlink(1);
        let target = self.files[file].entry.hardlink().map(|h| cstr(h).to_vec());
        match target {
            None => {
                // This `file` is a hardlink target.
                // A hardlink target must be the first position.
                let key = self.files[file]
                    .entry
                    .pathname()
                    .map(|p| cstr(p).to_vec())
                    .unwrap_or_default();
                self.hardlinks.entry(key).or_insert(Hardlink {
                    nlink: 1,
                    files: vec![file],
                });
            }
            Some(pathname) => {
                if let Some(hl) = self.hardlinks.get_mut(&pathname) {
                    // Insert `file` entry into the tail.
                    hl.files.push(file);
                    hl.nlink += 1;
                }
                self.files[file].entry.unset_size();
            }
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5044
    fn isofile_connect_hardlink_files(&mut self) {
        for hl in self.hardlinks.values() {
            // The first entry must be a hardlink target.
            let target = hl.files[0];
            self.files[target].entry.set_nlink(hl.nlink as u32);
            // Set a hardlink target to reference entries.
            for &nf in &hl.files[1..] {
                self.files[nf].hardlink_target = Some(target);
                self.files[nf].entry.set_nlink(hl.nlink as u32);
            }
        }
    }
}

// C: libarchive/archive_write_set_format_iso9660.c:2392
fn set_vd_bp(bp: &mut [u8], vdt: VdType, ver: u8) {
    // Volume Descriptor Type
    bp[1] = vdt as u8;
    // Standard Identifier
    bp[2..7].copy_from_slice(b"CD001");
    // Volume Descriptor Version
    bp[7] = ver;
}

// C: libarchive/archive_write_set_format_iso9660.c:2404
fn set_unused_field_bp(bp: &mut [u8], from: usize, to: usize) {
    bp[from..=to].fill(0);
}

fn status_from_i32(v: i32) -> Status {
    match v {
        0 => Status::Ok,
        -20 => Status::Warn,
        -25 => Status::Failed,
        -10 => Status::Retry,
        _ => Status::Fatal,
    }
}

fn now_secs() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

use rr::DirRecType;
