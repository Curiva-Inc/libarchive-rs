//! Port of `libarchive/archive_acl.c`: POSIX.1e and NFSv4 ACL storage and the text formats
//! (`archive_acl_to_text_l/_w`, `archive_acl_from_text_l/_nl/_w`).
//!
//! C: libarchive/archive_acl.c, libarchive/archive_acl_private.h
#![allow(
    clippy::too_many_arguments,
    clippy::needless_range_loop,
    clippy::collapsible_if,
    clippy::collapsible_match,
    clippy::while_let_loop,
    clippy::blocks_in_conditions,
    clippy::needless_late_init,
    clippy::should_implement_trait,
    clippy::unnecessary_map_or
)]

use crate::string::sconv::StringConv;
use crate::string::ArchiveMString;

// Return codes of the `archive_acl_*` functions.
pub const ARCHIVE_EOF: i32 = 1;
pub const ARCHIVE_OK: i32 = 0;
pub const ARCHIVE_WARN: i32 = -20;
pub const ARCHIVE_FAILED: i32 = -25;
pub const ARCHIVE_FATAL: i32 = -30;

// Permission bits.
pub const ARCHIVE_ENTRY_ACL_EXECUTE: i32 = 0x0000_0001;
pub const ARCHIVE_ENTRY_ACL_WRITE: i32 = 0x0000_0002;
pub const ARCHIVE_ENTRY_ACL_READ: i32 = 0x0000_0004;
pub const ARCHIVE_ENTRY_ACL_READ_DATA: i32 = 0x0000_0008;
pub const ARCHIVE_ENTRY_ACL_LIST_DIRECTORY: i32 = 0x0000_0008;
pub const ARCHIVE_ENTRY_ACL_WRITE_DATA: i32 = 0x0000_0010;
pub const ARCHIVE_ENTRY_ACL_ADD_FILE: i32 = 0x0000_0010;
pub const ARCHIVE_ENTRY_ACL_APPEND_DATA: i32 = 0x0000_0020;
pub const ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY: i32 = 0x0000_0020;
pub const ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS: i32 = 0x0000_0040;
pub const ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS: i32 = 0x0000_0080;
pub const ARCHIVE_ENTRY_ACL_DELETE_CHILD: i32 = 0x0000_0100;
pub const ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES: i32 = 0x0000_0200;
pub const ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES: i32 = 0x0000_0400;
pub const ARCHIVE_ENTRY_ACL_DELETE: i32 = 0x0000_0800;
pub const ARCHIVE_ENTRY_ACL_READ_ACL: i32 = 0x0000_1000;
pub const ARCHIVE_ENTRY_ACL_WRITE_ACL: i32 = 0x0000_2000;
pub const ARCHIVE_ENTRY_ACL_WRITE_OWNER: i32 = 0x0000_4000;
pub const ARCHIVE_ENTRY_ACL_SYNCHRONIZE: i32 = 0x0000_8000;

pub const ARCHIVE_ENTRY_ACL_PERMS_POSIX1E: i32 =
    ARCHIVE_ENTRY_ACL_EXECUTE | ARCHIVE_ENTRY_ACL_WRITE | ARCHIVE_ENTRY_ACL_READ;

pub const ARCHIVE_ENTRY_ACL_PERMS_NFS4: i32 = ARCHIVE_ENTRY_ACL_EXECUTE
    | ARCHIVE_ENTRY_ACL_READ_DATA
    | ARCHIVE_ENTRY_ACL_LIST_DIRECTORY
    | ARCHIVE_ENTRY_ACL_WRITE_DATA
    | ARCHIVE_ENTRY_ACL_ADD_FILE
    | ARCHIVE_ENTRY_ACL_APPEND_DATA
    | ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY
    | ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS
    | ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS
    | ARCHIVE_ENTRY_ACL_DELETE_CHILD
    | ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES
    | ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES
    | ARCHIVE_ENTRY_ACL_DELETE
    | ARCHIVE_ENTRY_ACL_READ_ACL
    | ARCHIVE_ENTRY_ACL_WRITE_ACL
    | ARCHIVE_ENTRY_ACL_WRITE_OWNER
    | ARCHIVE_ENTRY_ACL_SYNCHRONIZE;

// Inheritance values (NFS4 ACLs only); included in permset.
pub const ARCHIVE_ENTRY_ACL_ENTRY_INHERITED: i32 = 0x0100_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT: i32 = 0x0200_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT: i32 = 0x0400_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT: i32 = 0x0800_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY: i32 = 0x1000_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS: i32 = 0x2000_0000;
pub const ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS: i32 = 0x4000_0000;

pub const ARCHIVE_ENTRY_ACL_INHERITANCE_NFS4: i32 = ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT
    | ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT
    | ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT
    | ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY
    | ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS
    | ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS
    | ARCHIVE_ENTRY_ACL_ENTRY_INHERITED;

// Entry types (combinable).
pub const ARCHIVE_ENTRY_ACL_TYPE_ACCESS: i32 = 0x0000_0100;
pub const ARCHIVE_ENTRY_ACL_TYPE_DEFAULT: i32 = 0x0000_0200;
pub const ARCHIVE_ENTRY_ACL_TYPE_ALLOW: i32 = 0x0000_0400;
pub const ARCHIVE_ENTRY_ACL_TYPE_DENY: i32 = 0x0000_0800;
pub const ARCHIVE_ENTRY_ACL_TYPE_AUDIT: i32 = 0x0000_1000;
pub const ARCHIVE_ENTRY_ACL_TYPE_ALARM: i32 = 0x0000_2000;
pub const ARCHIVE_ENTRY_ACL_TYPE_POSIX1E: i32 =
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT;
pub const ARCHIVE_ENTRY_ACL_TYPE_NFS4: i32 = ARCHIVE_ENTRY_ACL_TYPE_ALLOW
    | ARCHIVE_ENTRY_ACL_TYPE_DENY
    | ARCHIVE_ENTRY_ACL_TYPE_AUDIT
    | ARCHIVE_ENTRY_ACL_TYPE_ALARM;

// Tag values mimic POSIX.1e.
pub const ARCHIVE_ENTRY_ACL_USER: i32 = 10001;
pub const ARCHIVE_ENTRY_ACL_USER_OBJ: i32 = 10002;
pub const ARCHIVE_ENTRY_ACL_GROUP: i32 = 10003;
pub const ARCHIVE_ENTRY_ACL_GROUP_OBJ: i32 = 10004;
pub const ARCHIVE_ENTRY_ACL_MASK: i32 = 10005;
pub const ARCHIVE_ENTRY_ACL_OTHER: i32 = 10006;
pub const ARCHIVE_ENTRY_ACL_EVERYONE: i32 = 10107;

// Text style flags.
pub const ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID: i32 = 0x0000_0001;
pub const ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT: i32 = 0x0000_0002;
pub const ARCHIVE_ENTRY_ACL_STYLE_SOLARIS: i32 = 0x0000_0004;
pub const ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA: i32 = 0x0000_0008;
pub const ARCHIVE_ENTRY_ACL_STYLE_COMPACT: i32 = 0x0000_0010;

/// Deprecated constants.
pub const OLD_ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID: i32 = 1024;
pub const OLD_ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT: i32 = 2048;

/// One ACL entry (`struct archive_acl_entry`).
#[derive(Clone, Debug)]
pub struct AclEntry {
    /// E.g., access or default.
    pub type_: i32,
    /// E.g., user/group/other/mask.
    pub tag: i32,
    /// r/w/x bits.
    pub permset: i32,
    /// uid/gid for user/group.
    pub id: i32,
    /// uname/gname.
    pub name: ArchiveMString,
}

/// The item returned by [`ArchiveAcl::next`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AclItem<'a> {
    pub type_: i32,
    pub permset: i32,
    pub tag: i32,
    pub id: i32,
    pub name: Option<&'a [u8]>,
}

/// An ACL (`struct archive_acl`).
#[derive(Debug, Default)]
pub struct ArchiveAcl {
    /// The standard permission bits (and, in an entry, the file type bits).
    pub mode: u32,
    entries: Vec<AclEntry>,
    /// Iterator position (`acl_p`); `entries.len()` is the NULL pointer.
    cursor: usize,
    /// See `archive_acl_next`: 0 (none), -1 (reading from list) or an entry tag.
    state: i32,
    types: i32,
    /// Deprecated `archive_entry_acl_text*` caches.
    pub(crate) acl_text_w: Option<Vec<u32>>,
    pub(crate) acl_text: Option<Vec<u8>>,
}

impl Clone for ArchiveAcl {
    /// `archive_acl_copy` into a fresh ACL.
    fn clone(&self) -> Self {
        let mut a = ArchiveAcl::default();
        a.copy_from(self);
        a
    }
}

/// Character abstraction so that narrow (`char`) and wide (`wchar_t`) text share one formatter
/// and parser.
trait AclChar: Copy + PartialEq {
    fn from_ascii(c: u8) -> Self;
    fn code(self) -> u32;
}
impl AclChar for u8 {
    fn from_ascii(c: u8) -> Self {
        c
    }
    fn code(self) -> u32 {
        self as u32
    }
}
impl AclChar for u32 {
    fn from_ascii(c: u8) -> Self {
        c as u32
    }
    fn code(self) -> u32 {
        self
    }
}

const NFSV4_ACL_PERM_MAP: [(i32, u8); 14] = [
    (
        ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_LIST_DIRECTORY,
        b'r',
    ),
    (
        ARCHIVE_ENTRY_ACL_WRITE_DATA | ARCHIVE_ENTRY_ACL_ADD_FILE,
        b'w',
    ),
    (ARCHIVE_ENTRY_ACL_EXECUTE, b'x'),
    (
        ARCHIVE_ENTRY_ACL_APPEND_DATA | ARCHIVE_ENTRY_ACL_ADD_SUBDIRECTORY,
        b'p',
    ),
    (ARCHIVE_ENTRY_ACL_DELETE, b'd'),
    (ARCHIVE_ENTRY_ACL_DELETE_CHILD, b'D'),
    (ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES, b'a'),
    (ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES, b'A'),
    (ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS, b'R'),
    (ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS, b'W'),
    (ARCHIVE_ENTRY_ACL_READ_ACL, b'c'),
    (ARCHIVE_ENTRY_ACL_WRITE_ACL, b'C'),
    (ARCHIVE_ENTRY_ACL_WRITE_OWNER, b'o'),
    (ARCHIVE_ENTRY_ACL_SYNCHRONIZE, b's'),
];

const NFSV4_ACL_FLAG_MAP: [(i32, u8); 7] = [
    (ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT, b'f'),
    (ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT, b'd'),
    (ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY, b'i'),
    (ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT, b'n'),
    (ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS, b'S'),
    (ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS, b'F'),
    (ARCHIVE_ENTRY_ACL_ENTRY_INHERITED, b'I'),
];

impl ArchiveAcl {
    pub fn new() -> Self {
        Self::default()
    }

    /// `archive_acl_clear`.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.acl_text_w = None;
        self.acl_text = None;
        self.cursor = 0;
        self.types = 0;
        self.state = 0; // Not counting.
    }

    /// `archive_acl_copy(self, src)`.
    pub fn copy_from(&mut self, src: &ArchiveAcl) {
        self.clear();
        self.mode = src.mode;
        for ap in &src.entries {
            if let Some(i) = self.new_entry(ap.type_, ap.permset, ap.tag, ap.id) {
                self.entries[i].name.copy_from(&ap.name);
            }
        }
    }

    /// Entries in list order (without the three mode-derived ones).
    pub fn entries(&self) -> &[AclEntry] {
        &self.entries
    }

    /// `archive_acl_add_entry`.
    pub fn add_entry(
        &mut self,
        type_: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: Option<&[u8]>,
    ) -> i32 {
        if self.special(type_, permset, tag) == 0 {
            return ARCHIVE_OK;
        }
        let i = match self.new_entry(type_, permset, tag, id) {
            Some(i) => i,
            None => return ARCHIVE_FAILED,
        };
        match name {
            Some(n) if !n.is_empty() && n[0] != 0 => {
                self.entries[i].name.copy_mbs(Some(n));
            }
            _ => self.entries[i].name.clean(),
        }
        ARCHIVE_OK
    }

    /// `archive_acl_add_entry_w_len`.
    pub fn add_entry_w_len(
        &mut self,
        type_: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: Option<&[u32]>,
        len: usize,
    ) -> i32 {
        if self.special(type_, permset, tag) == 0 {
            return ARCHIVE_OK;
        }
        let i = match self.new_entry(type_, permset, tag, id) {
            Some(i) => i,
            None => return ARCHIVE_FAILED,
        };
        match name {
            Some(n) if !n.is_empty() && n[0] != 0 && len > 0 => {
                self.entries[i].name.copy_wcs_len(Some(n), len);
            }
            _ => self.entries[i].name.clean(),
        }
        ARCHIVE_OK
    }

    /// `archive_acl_add_entry_len_l`.
    pub fn add_entry_len_l(
        &mut self,
        type_: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: Option<&[u8]>,
        len: usize,
        sc: Option<&StringConv>,
    ) -> i32 {
        if self.special(type_, permset, tag) == 0 {
            return ARCHIVE_OK;
        }
        let i = match self.new_entry(type_, permset, tag, id) {
            Some(i) => i,
            None => return ARCHIVE_FAILED,
        };
        let r = match name {
            Some(n) if !n.is_empty() && n[0] != 0 && len > 0 => {
                self.entries[i].name.copy_mbs_len_l(Some(n), len, sc)
            }
            _ => {
                self.entries[i].name.clean();
                0
            }
        };
        if r == 0 {
            ARCHIVE_OK
        } else {
            ARCHIVE_WARN
        }
    }

    /// If this ACL entry is part of the standard POSIX permissions set, store the permissions in
    /// the mode and return zero.
    fn special(&mut self, type_: i32, permset: i32, tag: i32) -> i32 {
        if type_ == ARCHIVE_ENTRY_ACL_TYPE_ACCESS && (permset & !0o7) == 0 {
            match tag {
                ARCHIVE_ENTRY_ACL_USER_OBJ => {
                    self.mode &= !0o700;
                    self.mode |= ((permset & 7) as u32) << 6;
                    return 0;
                }
                ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
                    self.mode &= !0o070;
                    self.mode |= ((permset & 7) as u32) << 3;
                    return 0;
                }
                ARCHIVE_ENTRY_ACL_OTHER => {
                    self.mode &= !0o007;
                    self.mode |= (permset & 7) as u32;
                    return 0;
                }
                _ => {}
            }
        }
        1
    }

    /// Allocate and populate a new ACL entry with everything but the name; returns its index.
    fn new_entry(&mut self, type_: i32, permset: i32, tag: i32, id: i32) -> Option<usize> {
        // Reject an invalid type.
        match type_ {
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS
            | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
            | ARCHIVE_ENTRY_ACL_TYPE_ALLOW
            | ARCHIVE_ENTRY_ACL_TYPE_DENY
            | ARCHIVE_ENTRY_ACL_TYPE_AUDIT
            | ARCHIVE_ENTRY_ACL_TYPE_ALARM => {}
            _ => return None,
        }
        // Type argument must be a valid NFS4 or POSIX.1e type.  The type must agree with
        // anything already set and the permset must be compatible.
        if type_ & ARCHIVE_ENTRY_ACL_TYPE_NFS4 != 0 {
            if self.types & !ARCHIVE_ENTRY_ACL_TYPE_NFS4 != 0 {
                return None;
            }
            if permset & !(ARCHIVE_ENTRY_ACL_PERMS_NFS4 | ARCHIVE_ENTRY_ACL_INHERITANCE_NFS4) != 0 {
                return None;
            }
        } else if type_ & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E != 0 {
            if self.types & !ARCHIVE_ENTRY_ACL_TYPE_POSIX1E != 0 {
                return None;
            }
            if permset & !ARCHIVE_ENTRY_ACL_PERMS_POSIX1E != 0 {
                return None;
            }
        } else {
            return None;
        }
        // Verify the tag is valid and compatible with NFS4 or POSIX.1e.
        match tag {
            ARCHIVE_ENTRY_ACL_USER
            | ARCHIVE_ENTRY_ACL_USER_OBJ
            | ARCHIVE_ENTRY_ACL_GROUP
            | ARCHIVE_ENTRY_ACL_GROUP_OBJ => {}
            ARCHIVE_ENTRY_ACL_MASK | ARCHIVE_ENTRY_ACL_OTHER => {
                // Tags valid only in POSIX.1e.
                if type_ & !ARCHIVE_ENTRY_ACL_TYPE_POSIX1E != 0 {
                    return None;
                }
            }
            ARCHIVE_ENTRY_ACL_EVERYONE => {
                // Tags valid only in NFS4.
                if type_ & !ARCHIVE_ENTRY_ACL_TYPE_NFS4 != 0 {
                    return None;
                }
            }
            _ => return None,
        }
        self.acl_text_w = None;
        self.acl_text = None;
        // If there's a matching entry already in the list, overwrite it.  NFSv4 entries may be
        // repeated and are not overwritten.
        if type_ & ARCHIVE_ENTRY_ACL_TYPE_NFS4 == 0 {
            for (i, ap) in self.entries.iter_mut().enumerate() {
                if ap.type_ == type_ && ap.tag == tag && ap.id == id {
                    if id != -1 || (tag != ARCHIVE_ENTRY_ACL_USER && tag != ARCHIVE_ENTRY_ACL_GROUP)
                    {
                        ap.permset = permset;
                        return Some(i);
                    }
                }
            }
        }
        // Add a new entry to the end of the list.
        self.entries.push(AclEntry {
            type_,
            tag,
            permset,
            id,
            name: ArchiveMString::new(),
        });
        self.types |= type_;
        Some(self.entries.len() - 1)
    }

    /// `archive_acl_count`: number of entries matching `want_type`.
    pub fn count(&self, want_type: i32) -> i32 {
        let mut count = self
            .entries
            .iter()
            .filter(|ap| ap.type_ & want_type != 0)
            .count() as i32;
        if count > 0 && (want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            count += 3;
        }
        count
    }

    /// `archive_acl_types`: bitmask of stored ACL types.
    pub fn types(&self) -> i32 {
        self.types
    }

    /// `archive_acl_reset`.
    pub fn reset(&mut self, want_type: i32) -> i32 {
        let count = self.count(want_type);
        // If the only entries are the three standard ones, then don't return any ACL data.
        let cutoff = if want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS != 0 {
            3
        } else {
            0
        };
        if count > cutoff {
            self.state = ARCHIVE_ENTRY_ACL_USER_OBJ;
        } else {
            self.state = 0;
        }
        self.cursor = 0;
        count
    }

    /// `archive_acl_next`: returns `(status, item)`; on `ARCHIVE_EOF`/`ARCHIVE_WARN` the item is
    /// the C "empty" output.
    pub fn next(&mut self, want_type: i32) -> (i32, AclItem<'_>) {
        let mut item = AclItem {
            id: -1,
            ..AclItem::default()
        };
        // The acl_state is either zero (no entries available), -1 (reading from list), or an
        // entry type (retrieve that type from the mode).
        if self.state == 0 {
            return (ARCHIVE_WARN, item);
        }
        // The first three access entries are special.
        if want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS != 0 {
            match self.state {
                ARCHIVE_ENTRY_ACL_USER_OBJ => {
                    item.permset = ((self.mode >> 6) & 7) as i32;
                    item.type_ = ARCHIVE_ENTRY_ACL_TYPE_ACCESS;
                    item.tag = ARCHIVE_ENTRY_ACL_USER_OBJ;
                    self.state = ARCHIVE_ENTRY_ACL_GROUP_OBJ;
                    return (ARCHIVE_OK, item);
                }
                ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
                    item.permset = ((self.mode >> 3) & 7) as i32;
                    item.type_ = ARCHIVE_ENTRY_ACL_TYPE_ACCESS;
                    item.tag = ARCHIVE_ENTRY_ACL_GROUP_OBJ;
                    self.state = ARCHIVE_ENTRY_ACL_OTHER;
                    return (ARCHIVE_OK, item);
                }
                ARCHIVE_ENTRY_ACL_OTHER => {
                    item.permset = (self.mode & 7) as i32;
                    item.type_ = ARCHIVE_ENTRY_ACL_TYPE_ACCESS;
                    item.tag = ARCHIVE_ENTRY_ACL_OTHER;
                    self.state = -1;
                    self.cursor = 0;
                    return (ARCHIVE_OK, item);
                }
                _ => {}
            }
        }
        while self.cursor < self.entries.len() && self.entries[self.cursor].type_ & want_type == 0 {
            self.cursor += 1;
        }
        if self.cursor >= self.entries.len() {
            self.state = 0;
            item = AclItem {
                id: -1,
                ..AclItem::default()
            };
            return (ARCHIVE_EOF, item); // End of ACL entries.
        }
        let ap = &self.entries[self.cursor];
        self.cursor += 1;
        item.type_ = ap.type_;
        item.permset = ap.permset;
        item.tag = ap.tag;
        item.id = ap.id;
        item.name = match ap.name.get_mbs() {
            (0, n) => n,
            _ => None,
        };
        (ARCHIVE_OK, item)
    }

    /// Determine what type of ACL do we want (C: `archive_acl_text_want_type`).
    fn text_want_type(&self, flags: i32) -> i32 {
        // Check if ACL is NFSv4.
        if self.types & ARCHIVE_ENTRY_ACL_TYPE_NFS4 != 0 {
            // NFSv4 should never mix with POSIX.1e.
            if self.types & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E != 0 {
                return 0;
            } else {
                return ARCHIVE_ENTRY_ACL_TYPE_NFS4;
            }
        }
        // Now deal with POSIX.1e ACLs.
        let mut want_type = 0;
        if flags & ARCHIVE_ENTRY_ACL_TYPE_ACCESS != 0 {
            want_type |= ARCHIVE_ENTRY_ACL_TYPE_ACCESS;
        }
        if flags & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT != 0 {
            want_type |= ARCHIVE_ENTRY_ACL_TYPE_DEFAULT;
        }
        // By default we want both access and default ACLs.
        if want_type == 0 {
            return ARCHIVE_ENTRY_ACL_TYPE_POSIX1E;
        }
        want_type
    }

    /// Core of `archive_acl_text_len`'s zero-return conditions and of the generator.
    ///
    /// `name_of` yields, for each listed entry, `Ok(name)` or `Err(())` when the name could not
    /// be converted (narrow: the whole conversion fails; wide: the entry is skipped).
    fn to_text_generic<C: AclChar>(
        &self,
        flags_in: i32,
        wide: bool,
        mut name_of: impl FnMut(&AclEntry) -> Result<Option<Vec<C>>, ()>,
    ) -> Option<Vec<C>> {
        let mut flags = flags_in;
        let want_type = self.text_want_type(flags);
        // Both NFSv4 and POSIX.1 types found.
        if want_type == 0 {
            return None;
        }
        if want_type == ARCHIVE_ENTRY_ACL_TYPE_POSIX1E {
            flags |= ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT;
        }
        // Pre-pass of `archive_acl_text_len`: conversion failures and the "nothing to print"
        // case return 0 (NULL).
        let listed = |ap: &AclEntry| -> bool {
            if ap.type_ & want_type == 0 {
                return false;
            }
            // Filemode-mapping ACL entries are stored exclusively in the mode so they should not
            // be in the list.
            !(ap.type_ == ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                && (ap.tag == ARCHIVE_ENTRY_ACL_USER_OBJ
                    || ap.tag == ARCHIVE_ENTRY_ACL_GROUP_OBJ
                    || ap.tag == ARCHIVE_ENTRY_ACL_OTHER))
        };
        let mut count = 0;
        for ap in self.entries.iter().filter(|ap| listed(ap)) {
            count += 1;
            if !wide && (ap.tag == ARCHIVE_ENTRY_ACL_USER || ap.tag == ARCHIVE_ENTRY_ACL_GROUP) {
                if name_of(ap).is_err() {
                    return None;
                }
            }
        }
        if want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS == 0 && count == 0 {
            return None;
        }
        let separator = if flags & ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA != 0 {
            C::from_ascii(b',')
        } else {
            C::from_ascii(b'\n')
        };
        let mut out: Vec<C> = Vec::new();
        let mut count = 0;
        if want_type & ARCHIVE_ENTRY_ACL_TYPE_ACCESS != 0 {
            append_entry(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_USER_OBJ,
                flags,
                None,
                (self.mode & 0o700) as i32,
                -1,
            );
            out.push(separator);
            append_entry(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_GROUP_OBJ,
                flags,
                None,
                (self.mode & 0o070) as i32,
                -1,
            );
            out.push(separator);
            append_entry(
                &mut out,
                None,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_OTHER,
                flags,
                None,
                (self.mode & 0o007) as i32,
                -1,
            );
            count += 3;
        }
        for ap in self.entries.iter().filter(|ap| listed(ap)) {
            let prefix = if ap.type_ == ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
                && flags & ARCHIVE_ENTRY_ACL_STYLE_MARK_DEFAULT != 0
            {
                Some(&b"default:"[..])
            } else {
                None
            };
            let name = match name_of(ap) {
                Ok(n) => n,
                Err(()) => {
                    if wide {
                        // Wide text silently skips an entry whose name cannot be converted.
                        continue;
                    }
                    return None;
                }
            };
            if count > 0 {
                out.push(separator);
            }
            let id = if wide {
                if flags & ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID != 0 {
                    ap.id
                } else {
                    -1
                }
            } else if name.is_none() || flags & ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID != 0 {
                ap.id
            } else {
                -1
            };
            append_entry(
                &mut out,
                prefix,
                ap.type_,
                ap.tag,
                flags,
                name.as_deref(),
                ap.permset,
                id,
            );
            count += 1;
        }
        Some(out)
    }

    /// `archive_acl_to_text_l`: text version of the ACL; `None` when there is nothing to print
    /// (or the ACL mixes NFSv4 and POSIX.1e, or a name cannot be converted).
    pub fn to_text_l(&self, flags: i32, sc: Option<&StringConv>) -> Option<Vec<u8>> {
        self.to_text_generic::<u8>(flags, false, |ap| match ap.name.get_mbs_l(sc) {
            // The C text builder treats the name as a C string (`strlen`).
            (0, Some(n)) => Ok(Some(n.iter().copied().take_while(|&c| c != 0).collect())),
            (0, None) => Ok(None),
            _ => Err(()),
        })
    }

    /// `archive_acl_to_text_w`.
    pub fn to_text_w(&self, flags: i32) -> Option<Vec<u32>> {
        self.to_text_generic::<u32>(flags, true, |ap| match ap.name.get_wcs() {
            // `wcslen` semantics, like the narrow version.
            (0, Some(w)) => Ok(Some(w.iter().copied().take_while(|&c| c != 0).collect())),
            (0, None) => Ok(None),
            _ => Err(()),
        })
    }

    /// `archive_acl_from_text_l` (the text ends at its first NUL).
    pub fn from_text_l(&mut self, text: &[u8], want_type: i32, sc: Option<&StringConv>) -> i32 {
        let n = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        self.from_text_nl(&text[..n], n, want_type, sc)
    }

    /// `archive_acl_from_text_nl`.
    pub fn from_text_nl(
        &mut self,
        text: &[u8],
        length: usize,
        want_type: i32,
        sc: Option<&StringConv>,
    ) -> i32 {
        let length = length.min(text.len());
        from_text_generic::<u8>(
            self,
            &text[..length],
            false,
            want_type,
            |acl, type_, permset, tag, id, name| {
                acl.add_entry_len_l(
                    type_,
                    permset,
                    tag,
                    id,
                    name,
                    name.map_or(0, |n| n.len()),
                    sc,
                )
            },
        )
    }

    /// `archive_acl_from_text_w` (the text ends at its first NUL).
    pub fn from_text_w(&mut self, text: &[u32], want_type: i32) -> i32 {
        let n = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        from_text_generic::<u32>(
            self,
            &text[..n],
            true,
            want_type,
            |acl, type_, permset, tag, id, name| {
                acl.add_entry_w_len(type_, permset, tag, id, name, name.map_or(0, |n| n.len()))
            },
        )
    }
}

fn push_str<C: AclChar>(out: &mut Vec<C>, s: &[u8]) {
    out.extend(s.iter().map(|&b| C::from_ascii(b)));
}

fn append_id<C: AclChar>(out: &mut Vec<C>, mut id: i32) {
    if id < 0 {
        id = 0;
    }
    if id > 9 {
        append_id(out, id / 10);
    }
    out.push(C::from_ascii(b"0123456789"[(id % 10) as usize]));
}

/// C: `append_entry` / `append_entry_w`.
fn append_entry<C: AclChar>(
    out: &mut Vec<C>,
    prefix: Option<&[u8]>,
    type_: i32,
    tag: i32,
    flags: i32,
    name_in: Option<&[C]>,
    perm: i32,
    id_in: i32,
) {
    let mut name = name_in;
    let mut id = id_in;
    if let Some(p) = prefix {
        push_str(out, p);
    }
    match tag {
        ARCHIVE_ENTRY_ACL_USER_OBJ => {
            name = None;
            id = -1;
            if type_ & ARCHIVE_ENTRY_ACL_TYPE_NFS4 != 0 {
                push_str(out, b"owner@");
            } else {
                push_str(out, b"user");
            }
        }
        ARCHIVE_ENTRY_ACL_USER => push_str(out, b"user"),
        ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
            name = None;
            id = -1;
            if type_ & ARCHIVE_ENTRY_ACL_TYPE_NFS4 != 0 {
                push_str(out, b"group@");
            } else {
                push_str(out, b"group");
            }
        }
        ARCHIVE_ENTRY_ACL_GROUP => push_str(out, b"group"),
        ARCHIVE_ENTRY_ACL_MASK => {
            push_str(out, b"mask");
            name = None;
            id = -1;
        }
        ARCHIVE_ENTRY_ACL_OTHER => {
            push_str(out, b"other");
            name = None;
            id = -1;
        }
        ARCHIVE_ENTRY_ACL_EVERYONE => {
            push_str(out, b"everyone@");
            name = None;
            id = -1;
        }
        _ => {}
    }
    out.push(C::from_ascii(b':'));
    if type_ & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E != 0
        || tag == ARCHIVE_ENTRY_ACL_USER
        || tag == ARCHIVE_ENTRY_ACL_GROUP
    {
        if let Some(n) = name {
            out.extend_from_slice(n);
        } else if tag == ARCHIVE_ENTRY_ACL_USER || tag == ARCHIVE_ENTRY_ACL_GROUP {
            append_id(out, id);
            if type_ & ARCHIVE_ENTRY_ACL_TYPE_NFS4 == 0 {
                id = -1;
            }
        }
        // Solaris style has no second colon after other and mask.
        if flags & ARCHIVE_ENTRY_ACL_STYLE_SOLARIS == 0
            || (tag != ARCHIVE_ENTRY_ACL_OTHER && tag != ARCHIVE_ENTRY_ACL_MASK)
        {
            out.push(C::from_ascii(b':'));
        }
    }
    if type_ & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E != 0 {
        // POSIX.1e ACL perms.
        out.push(C::from_ascii(if perm & 0o444 != 0 { b'r' } else { b'-' }));
        out.push(C::from_ascii(if perm & 0o222 != 0 { b'w' } else { b'-' }));
        out.push(C::from_ascii(if perm & 0o111 != 0 { b'x' } else { b'-' }));
    } else {
        // NFSv4 ACL perms.
        for &(p, c) in NFSV4_ACL_PERM_MAP.iter() {
            if perm & p != 0 {
                out.push(C::from_ascii(c));
            } else if flags & ARCHIVE_ENTRY_ACL_STYLE_COMPACT == 0 {
                out.push(C::from_ascii(b'-'));
            }
        }
        out.push(C::from_ascii(b':'));
        for &(p, c) in NFSV4_ACL_FLAG_MAP.iter() {
            if perm & p != 0 {
                out.push(C::from_ascii(c));
            } else if flags & ARCHIVE_ENTRY_ACL_STYLE_COMPACT == 0 {
                out.push(C::from_ascii(b'-'));
            }
        }
        out.push(C::from_ascii(b':'));
        match type_ {
            ARCHIVE_ENTRY_ACL_TYPE_ALLOW => push_str(out, b"allow"),
            ARCHIVE_ENTRY_ACL_TYPE_DENY => push_str(out, b"deny"),
            ARCHIVE_ENTRY_ACL_TYPE_AUDIT => push_str(out, b"audit"),
            ARCHIVE_ENTRY_ACL_TYPE_ALARM => push_str(out, b"alarm"),
            _ => {}
        }
    }
    if id != -1 {
        out.push(C::from_ascii(b':'));
        append_id(out, id);
    }
}

type Field = Option<(usize, usize)>;

/// Parse a string to a positive decimal integer (`isint`).
fn isint<C: AclChar>(t: &[C], f: Field, result: &mut i32) -> bool {
    let (start, end) = match f {
        Some(f) => f,
        None => return false,
    };
    if start >= end {
        return false;
    }
    let mut n: i32 = 0;
    for c in &t[start..end] {
        let c = c.code();
        if !(b'0' as u32..=b'9' as u32).contains(&c) {
            return false;
        }
        let d = (c - b'0' as u32) as i32;
        if n > i32::MAX / 10 || (n == i32::MAX / 10 && d > i32::MAX % 10) {
            n = i32::MAX;
        } else {
            n *= 10;
            n += d;
        }
    }
    *result = n;
    true
}

/// Parse a string as a mode field (`ismode`).
fn ismode<C: AclChar>(t: &[C], f: Field, permset: &mut i32) -> bool {
    let (start, end) = match f {
        Some(f) => f,
        None => return false,
    };
    if start >= end {
        return false;
    }
    *permset = 0;
    for c in &t[start..end] {
        match c.code() {
            0x72 | 0x52 => *permset |= ARCHIVE_ENTRY_ACL_READ,
            0x77 | 0x57 => *permset |= ARCHIVE_ENTRY_ACL_WRITE,
            0x78 | 0x58 => *permset |= ARCHIVE_ENTRY_ACL_EXECUTE,
            0x2d => {}
            _ => return false,
        }
    }
    true
}

/// Parse a string as a NFS4 ACL permission field (`is_nfs4_perms`).
fn is_nfs4_perms<C: AclChar>(t: &[C], f: Field, permset: &mut i32) -> bool {
    let (start, end) = f.unwrap_or((0, 0));
    for c in &t[start..end.max(start)] {
        if c.code() > 0x7f {
            return false;
        }
        match c.code() as u8 {
            b'r' => *permset |= ARCHIVE_ENTRY_ACL_READ_DATA,
            b'w' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_DATA,
            b'x' => *permset |= ARCHIVE_ENTRY_ACL_EXECUTE,
            b'p' => *permset |= ARCHIVE_ENTRY_ACL_APPEND_DATA,
            b'D' => *permset |= ARCHIVE_ENTRY_ACL_DELETE_CHILD,
            b'd' => *permset |= ARCHIVE_ENTRY_ACL_DELETE,
            b'a' => *permset |= ARCHIVE_ENTRY_ACL_READ_ATTRIBUTES,
            b'A' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_ATTRIBUTES,
            b'R' => *permset |= ARCHIVE_ENTRY_ACL_READ_NAMED_ATTRS,
            b'W' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_NAMED_ATTRS,
            b'c' => *permset |= ARCHIVE_ENTRY_ACL_READ_ACL,
            b'C' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_ACL,
            b'o' => *permset |= ARCHIVE_ENTRY_ACL_WRITE_OWNER,
            b's' => *permset |= ARCHIVE_ENTRY_ACL_SYNCHRONIZE,
            b'-' => {}
            _ => return false,
        }
    }
    true
}

/// Parse a string as a NFS4 ACL flags field (`is_nfs4_flags`).
fn is_nfs4_flags<C: AclChar>(t: &[C], f: Field, permset: &mut i32) -> bool {
    let (start, end) = f.unwrap_or((0, 0));
    for c in &t[start..end.max(start)] {
        if c.code() > 0x7f {
            return false;
        }
        match c.code() as u8 {
            b'f' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_FILE_INHERIT,
            b'd' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_DIRECTORY_INHERIT,
            b'i' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_INHERIT_ONLY,
            b'n' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_NO_PROPAGATE_INHERIT,
            b'S' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_SUCCESSFUL_ACCESS,
            b'F' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_FAILED_ACCESS,
            b'I' => *permset |= ARCHIVE_ENTRY_ACL_ENTRY_INHERITED,
            b'-' => {}
            _ => return false,
        }
    }
    true
}

/// Compare the field text with an ASCII literal (the `memcmp`/`wmemcmp` calls).
fn field_eq<C: AclChar>(t: &[C], start: usize, lit: &[u8]) -> bool {
    if start + lit.len() > t.len() {
        return false;
    }
    t[start..start + lit.len()]
        .iter()
        .zip(lit)
        .all(|(c, &l)| c.code() == l as u32)
}

/// C: `next_field` (narrow, bounded) / `next_field_w` (wide, NUL terminated).
/// Returns (start, end, sep); `p` is advanced.
fn next_field<C: AclChar>(t: &[C], p: &mut usize, wide: bool) -> (usize, usize, u32) {
    let at = |i: usize| -> u32 { t.get(i).map_or(0, |c| c.code()) };
    let is_ws = |c: u32| c == 0x20 || c == 0x09 || c == 0x0a;
    let len = t.len();
    if !wide {
        // Skip leading whitespace to find start of field.
        while *p < len && is_ws(at(*p)) {
            *p += 1;
        }
        let start = *p;
        // Locate end of field.
        while *p < len
            && !is_ws(at(*p))
            && at(*p) != b',' as u32
            && at(*p) != b':' as u32
            && at(*p) != b'#' as u32
        {
            *p += 1;
        }
        let end = *p;
        // Scan for the separator.
        while *p < len
            && at(*p) != b',' as u32
            && at(*p) != b':' as u32
            && at(*p) != b'\n' as u32
            && at(*p) != b'#' as u32
        {
            *p += 1;
        }
        let mut sep = at(*p);
        // Handle in-field comments.
        if sep == b'#' as u32 {
            while *p < len && at(*p) != b',' as u32 && at(*p) != b'\n' as u32 {
                *p += 1;
            }
            sep = at(*p);
        }
        // Skip separator.
        if *p < len {
            *p += 1;
        }
        (start, end, sep)
    } else {
        // Skip leading whitespace to find start of field.
        while is_ws(at(*p)) {
            *p += 1;
        }
        let start = *p;
        // Scan for the separator.
        while at(*p) != 0
            && at(*p) != b',' as u32
            && at(*p) != b':' as u32
            && at(*p) != b'\n' as u32
            && at(*p) != b'#' as u32
        {
            *p += 1;
        }
        let mut sep = at(*p);
        // Locate end of field, trim trailing whitespace if necessary.
        let end;
        if *p == start {
            end = *p;
        } else {
            let mut e = *p - 1;
            while is_ws(at(e)) {
                e -= 1;
            }
            end = e + 1;
        }
        // Handle in-field comments.
        if sep == b'#' as u32 {
            while at(*p) != 0 && at(*p) != b',' as u32 && at(*p) != b'\n' as u32 {
                *p += 1;
            }
            sep = at(*p);
        }
        // Adjust scanner location.
        if at(*p) != 0 {
            *p += 1;
        }
        (start, end, sep)
    }
}

/// C: `archive_acl_from_text_nl` / `archive_acl_from_text_w`, which differ only in the character
/// type, the field scanner and the name sink.
fn from_text_generic<C: AclChar>(
    acl: &mut ArchiveAcl,
    t: &[C],
    wide: bool,
    want_type_in: i32,
    mut add: impl FnMut(&mut ArchiveAcl, i32, i32, i32, i32, Option<&[C]>) -> i32,
) -> i32 {
    let mut want_type = want_type_in;
    let numfields;
    match want_type {
        ARCHIVE_ENTRY_ACL_TYPE_POSIX1E => {
            want_type = ARCHIVE_ENTRY_ACL_TYPE_ACCESS;
            numfields = 5;
        }
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_TYPE_DEFAULT => numfields = 5,
        ARCHIVE_ENTRY_ACL_TYPE_NFS4 => numfields = 6,
        _ => return ARCHIVE_FATAL,
    }
    let at = |i: usize| -> u32 { t.get(i).map_or(0, |c| c.code()) };
    let mut ret = ARCHIVE_OK;
    let mut types = 0;
    let mut p = 0usize;
    while p < t.len() && at(p) != 0 {
        // Parse the fields out of the next entry, advance 'text' to start of next entry.
        let mut field: [Field; 6] = [None; 6];
        let mut fields = 0usize;
        loop {
            let (start, end, sep) = next_field(t, &mut p, wide);
            if fields < numfields {
                field[fields] = Some((start, end));
            }
            fields += 1;
            if sep != b':' as u32 {
                break;
            }
        }
        // Set remaining fields to blank (already None).
        let f0 = match field[0] {
            Some(f) => f,
            None => return ARCHIVE_FATAL, // This should never happen.
        };
        if at(f0.0) == b'#' as u32 {
            // Comment, skip entry.
            continue;
        }
        let mut n = 0usize;
        let mut sol = 0usize;
        let mut id = -1;
        let mut permset = 0;
        let mut name: Field = None;
        let type_;
        let mut tag;
        if want_type != ARCHIVE_ENTRY_ACL_TYPE_NFS4 {
            // POSIX.1e ACLs.
            //
            // Default keyword "default:user::rwx" if found, we have one more field.  We also
            // support old Solaris extension: "defaultuser::rwx" is the default ACL corresponding
            // to "user::rwx", etc. valid only for first field.
            let s = f0.0;
            let len = f0.1 - f0.0;
            if at(s) == b'd' as u32 && (len == 1 || (len >= 7 && field_eq(t, s + 1, b"efault"))) {
                type_ = ARCHIVE_ENTRY_ACL_TYPE_DEFAULT;
                if len > 7 {
                    field[0] = Some((f0.0 + 7, f0.1));
                } else {
                    n = 1;
                }
            } else {
                type_ = want_type;
            }
            // Check for a numeric ID in field n+1 or n+3.
            isint(t, field[n + 1], &mut id);
            // Field n+3 is optional.
            if id == -1 && fields > n + 3 {
                isint(t, field[n + 3], &mut id);
            }
            tag = 0;
            let (fs, fe) = field[n].unwrap_or((0, 0));
            let len = fe.wrapping_sub(fs);
            if field[n].is_none() || fe < fs {
                // NULL field (wide parser would dereference NULL here): treat as invalid.
                ret = ARCHIVE_WARN;
                continue;
            }
            if !wide && len == 0 {
                ret = ARCHIVE_WARN;
                continue;
            }
            let st = fs + 1;
            match at(fs) as u8 as char {
                'u' if at(fs) < 0x80 => {
                    if len == 1 || (len == 4 && field_eq(t, st, b"ser")) {
                        tag = ARCHIVE_ENTRY_ACL_USER_OBJ;
                    }
                }
                'g' if at(fs) < 0x80 => {
                    if len == 1 || (len == 5 && field_eq(t, st, b"roup")) {
                        tag = ARCHIVE_ENTRY_ACL_GROUP_OBJ;
                    }
                }
                'o' if at(fs) < 0x80 => {
                    if len == 1 || (len == 5 && field_eq(t, st, b"ther")) {
                        tag = ARCHIVE_ENTRY_ACL_OTHER;
                    }
                }
                'm' if at(fs) < 0x80 => {
                    if len == 1 || (len == 4 && field_eq(t, st, b"ask")) {
                        tag = ARCHIVE_ENTRY_ACL_MASK;
                    }
                }
                _ => {}
            }
            let lt = |f: Field| f.map_or(false, |(a, b)| a < b);
            match tag {
                ARCHIVE_ENTRY_ACL_OTHER | ARCHIVE_ENTRY_ACL_MASK => {
                    if fields == n + 2 && lt(field[n + 1]) && ismode(t, field[n + 1], &mut permset)
                    {
                        // This is Solaris-style "other:rwx".
                        sol = 1;
                    } else if fields == n + 3 && lt(field[n + 1]) {
                        // Invalid mask or other field.
                        ret = ARCHIVE_WARN;
                        continue;
                    }
                }
                ARCHIVE_ENTRY_ACL_USER_OBJ | ARCHIVE_ENTRY_ACL_GROUP_OBJ => {
                    if id != -1 || lt(field[n + 1]) {
                        name = field[n + 1];
                        if tag == ARCHIVE_ENTRY_ACL_USER_OBJ {
                            tag = ARCHIVE_ENTRY_ACL_USER;
                        } else {
                            tag = ARCHIVE_ENTRY_ACL_GROUP;
                        }
                    }
                }
                _ => {
                    // Invalid tag, skip entry.
                    ret = ARCHIVE_WARN;
                    continue;
                }
            }
            // Without "default:" we expect mode in field 2.  Exception: Solaris other and mask
            // fields.
            if permset == 0 && !ismode(t, field[n + 2 - sol], &mut permset) {
                // Invalid mode, skip entry.
                ret = ARCHIVE_WARN;
                continue;
            }
        } else {
            // NFS4 ACLs.
            let s = f0.0;
            let len = f0.1 - f0.0;
            tag = 0;
            match len {
                4 => {
                    if field_eq(t, s, b"user") {
                        tag = ARCHIVE_ENTRY_ACL_USER;
                    }
                }
                5 => {
                    if field_eq(t, s, b"group") {
                        tag = ARCHIVE_ENTRY_ACL_GROUP;
                    }
                }
                6 => {
                    if field_eq(t, s, b"owner@") {
                        tag = ARCHIVE_ENTRY_ACL_USER_OBJ;
                    } else if field_eq(t, s, b"group@") {
                        tag = ARCHIVE_ENTRY_ACL_GROUP_OBJ;
                    }
                }
                9 => {
                    if field_eq(t, s, b"everyone@") {
                        tag = ARCHIVE_ENTRY_ACL_EVERYONE;
                    }
                }
                _ => {}
            }
            if tag == 0 {
                // Invalid tag, skip entry.
                ret = ARCHIVE_WARN;
                continue;
            } else if tag == ARCHIVE_ENTRY_ACL_USER || tag == ARCHIVE_ENTRY_ACL_GROUP {
                n = 1;
                name = field[1];
                isint(t, name, &mut id);
            } else {
                n = 0;
            }
            if !is_nfs4_perms(t, field[1 + n], &mut permset) {
                // Invalid NFSv4 perms, skip entry.
                ret = ARCHIVE_WARN;
                continue;
            }
            if !is_nfs4_flags(t, field[2 + n], &mut permset) {
                // Invalid NFSv4 flags, skip entry.
                ret = ARCHIVE_WARN;
                continue;
            }
            let (s, len) = match field[3 + n] {
                Some((a, b)) => (a, b - a),
                None => (0, 0),
            };
            let mut ty = 0;
            if len == 4 {
                if field_eq(t, s, b"deny") {
                    ty = ARCHIVE_ENTRY_ACL_TYPE_DENY;
                }
            } else if len == 5 {
                if field_eq(t, s, b"allow") {
                    ty = ARCHIVE_ENTRY_ACL_TYPE_ALLOW;
                } else if field_eq(t, s, b"audit") {
                    ty = ARCHIVE_ENTRY_ACL_TYPE_AUDIT;
                } else if field_eq(t, s, b"alarm") {
                    ty = ARCHIVE_ENTRY_ACL_TYPE_ALARM;
                }
            }
            if ty == 0 {
                // Invalid entry type, skip entry.
                ret = ARCHIVE_WARN;
                continue;
            }
            type_ = ty;
            isint(t, field[4 + n], &mut id);
        }
        // Add entry to the internal list.
        let name_slice = name.map(|(a, b)| &t[a..b]);
        let r = add(acl, type_, permset, tag, id, name_slice);
        if r < ARCHIVE_WARN {
            return r;
        }
        if r != ARCHIVE_OK {
            ret = ARCHIVE_WARN;
        }
        types |= type_;
    }
    // Reset ACL.
    acl.reset(types);
    ret
}
