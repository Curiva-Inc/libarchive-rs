//! POSIX.1e ACLs of files on Linux (`archive_disk_acl_linux.c`).
//!
//! C: libarchive/archive_disk_acl_linux.c.  The C file reaches the kernel through libacl
//! (`acl_get_file`, `acl_set_file`, ...).  This port needs no libacl: it speaks the kernel's
//! `system.posix_acl_access` / `system.posix_acl_default` extended attribute format directly
//! (the very format libacl converts to and from), with the libacl behaviours that matter
//! reproduced: entries are put in the kernel's canonical order before they are set, a missing
//! attribute reads back as the ACL equivalent to the file mode (access) or an empty ACL (default
//! on a directory).
//!
//! DEVIATION: RichACL / NFSv4 ACLs (`ARCHIVE_ACL_LIBRICHACL`, needs a patched kernel and
//! librichacl) are not supported; NFSv4 entries are ignored on write and never produced on read.
//! libarchive built without ARCHIVE_ACL_LIBACL (the oracle build in this repository) does no ACL
//! work at all, so ACLs are not differentially testable against it.
#![allow(clippy::unnecessary_cast)] // DEVIATION: casts keep the code portable across libc targets.

use crate::disk::read_disk::ArchiveReadDisk;
use crate::disk::sys;
use crate::disk::write_disk::ArchiveWriteDisk;
use crate::entry::acl::*;
use crate::entry::{Entry, AE_IFLNK};
use crate::error::*;

const ACL_EA_ACCESS: &[u8] = b"system.posix_acl_access";
const ACL_EA_DEFAULT: &[u8] = b"system.posix_acl_default";
const ACL_EA_VERSION: u32 = 2;
const ACL_UNDEFINED_ID: u32 = 0xffff_ffff;

// acl_tag_t values of <sys/acl.h>.
const ACL_USER_OBJ: u16 = 0x01;
const ACL_USER: u16 = 0x02;
const ACL_GROUP_OBJ: u16 = 0x04;
const ACL_GROUP: u16 = 0x08;
const ACL_MASK: u16 = 0x10;
const ACL_OTHER: u16 = 0x20;

// acl_perm_t values.
const ACL_READ: u16 = 0x04;
const ACL_WRITE: u16 = 0x02;
const ACL_EXECUTE: u16 = 0x01;

/// `acl_posix_perm_map`: (`ARCHIVE_ENTRY_ACL_*`, `ACL_*`).
const ACL_POSIX_PERM_MAP: [(i32, u16); 3] = [
    (ARCHIVE_ENTRY_ACL_EXECUTE, ACL_EXECUTE),
    (ARCHIVE_ENTRY_ACL_WRITE, ACL_WRITE),
    (ARCHIVE_ENTRY_ACL_READ, ACL_READ),
];

/// One entry of a kernel ACL (`posix_acl_xattr_entry`).
#[derive(Clone, Copy)]
struct EaEntry {
    tag: u16,
    perm: u16,
    id: u32,
}

/// libacl's ordering of the entries of an ACL before it is handed to the kernel: by tag in the
/// order owner, named users, owning group, named groups, mask, other; named entries by id.
fn tag_rank(tag: u16) -> u8 {
    match tag {
        ACL_USER_OBJ => 0,
        ACL_USER => 1,
        ACL_GROUP_OBJ => 2,
        ACL_GROUP => 3,
        ACL_MASK => 4,
        _ => 5,
    }
}

fn to_xattr(entries: &mut [EaEntry]) -> Vec<u8> {
    entries.sort_by(|a, b| tag_rank(a.tag).cmp(&tag_rank(b.tag)).then(a.id.cmp(&b.id)));
    let mut v = Vec::with_capacity(4 + 8 * entries.len());
    v.extend_from_slice(&ACL_EA_VERSION.to_le_bytes());
    for e in entries.iter() {
        v.extend_from_slice(&e.tag.to_le_bytes());
        v.extend_from_slice(&e.perm.to_le_bytes());
        v.extend_from_slice(&e.id.to_le_bytes());
    }
    v
}

/// `acl_from_xattr`: `None` when the attribute is malformed.
fn from_xattr(v: &[u8]) -> Option<Vec<EaEntry>> {
    if v.len() < 4 || !(v.len() - 4).is_multiple_of(8) {
        return None;
    }
    if u32::from_le_bytes([v[0], v[1], v[2], v[3]]) != ACL_EA_VERSION {
        return None;
    }
    let mut out = Vec::new();
    for c in v[4..].as_chunks::<8>().0.iter() {
        let tag = u16::from_le_bytes([c[0], c[1]]);
        let perm = u16::from_le_bytes([c[2], c[3]]);
        let id = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
        match tag {
            ACL_USER_OBJ | ACL_USER | ACL_GROUP_OBJ | ACL_GROUP | ACL_MASK | ACL_OTHER => {}
            _ => return None,
        }
        out.push(EaEntry { tag, perm, id });
    }
    Some(out)
}

/// `acl_from_mode`.
fn from_mode(mode: u32) -> Vec<EaEntry> {
    vec![
        EaEntry {
            tag: ACL_USER_OBJ,
            perm: ((mode >> 6) & 7) as u16,
            id: ACL_UNDEFINED_ID,
        },
        EaEntry {
            tag: ACL_GROUP_OBJ,
            perm: ((mode >> 3) & 7) as u16,
            id: ACL_UNDEFINED_ID,
        },
        EaEntry {
            tag: ACL_OTHER,
            perm: (mode & 7) as u16,
            id: ACL_UNDEFINED_ID,
        },
    ]
}

fn is_dir(mode: u32) -> bool {
    mode & libc::S_IFMT as u32 == libc::S_IFDIR as u32
}

/// `acl_get_file` / `acl_get_fd`: `None` (with errno set) on failure.
fn get_acl(path: Option<&[u8]>, fd: i32, access: bool) -> Option<Vec<EaEntry>> {
    let name = if access {
        ACL_EA_ACCESS
    } else {
        ACL_EA_DEFAULT
    };
    let mut size = sys::getxattr_call(path, fd, name, true, None);
    let mut value: Vec<u8> = Vec::new();
    while size > 0 {
        value = vec![0u8; size as usize];
        let r = sys::getxattr_call(path, fd, name, true, Some(&mut value));
        if r < 0 && sys::errno() == libc::ERANGE {
            size = sys::getxattr_call(path, fd, name, true, None);
            continue;
        }
        size = r;
        value.truncate(r.max(0) as usize);
        break;
    }
    if size > 0 {
        return from_xattr(&value).or_else(|| {
            sys::set_errno(libc::EINVAL);
            None
        });
    }
    let e = sys::errno();
    if size == 0 || e == libc::ENODATA || e == libc::EOPNOTSUPP {
        let st = if fd >= 0 {
            sys::fstat(fd)
        } else {
            sys::stat(path.unwrap_or_default())
        };
        let st = match st {
            Ok(st) => st,
            Err(en) => {
                sys::set_errno(en);
                return None;
            }
        };
        let mode = sys::st_mode(&st);
        if access {
            return Some(from_mode(mode));
        }
        if is_dir(mode) {
            return Some(Vec::new());
        }
        sys::set_errno(libc::EACCES);
        return None;
    }
    None
}

/// `translate_acl`.
// C: libarchive/archive_disk_acl_linux.c:104
fn translate_acl(
    a: &mut ArchiveReadDisk,
    entry: &mut Entry,
    acl: &[EaEntry],
    default_entry_acl_type: i32,
) -> Status {
    for e in acl {
        let mut ae_id: i32 = -1;
        let mut ae_name: Option<Vec<u8>> = None;
        let mut ae_perm: i32 = 0;
        let ae_tag = match e.tag {
            ACL_USER => {
                ae_id = e.id as i32;
                ae_name = a.uname(ae_id as i64);
                ARCHIVE_ENTRY_ACL_USER
            }
            ACL_GROUP => {
                ae_id = e.id as i32;
                ae_name = a.gname(ae_id as i64);
                ARCHIVE_ENTRY_ACL_GROUP
            }
            ACL_MASK => ARCHIVE_ENTRY_ACL_MASK,
            ACL_USER_OBJ => ARCHIVE_ENTRY_ACL_USER_OBJ,
            ACL_GROUP_OBJ => ARCHIVE_ENTRY_ACL_GROUP_OBJ,
            ACL_OTHER => ARCHIVE_ENTRY_ACL_OTHER,
            _ => continue,
        };
        for (a_perm, p_perm) in ACL_POSIX_PERM_MAP {
            if e.perm & p_perm != 0 {
                ae_perm |= a_perm;
            }
        }
        entry.acl_add_entry(
            default_entry_acl_type,
            ae_perm,
            ae_tag,
            ae_id,
            ae_name.as_deref(),
        );
    }
    Status::Ok
}

/// `archive_read_disk_entry_setup_acls`.
// C: libarchive/archive_disk_acl_linux.c:512
pub fn setup_acls(a: &mut ArchiveReadDisk, entry: &mut Entry, fd: &mut i32) -> Status {
    let mut accpath: Option<Vec<u8>> = None;
    let mut r = Status::Ok;
    if *fd < 0 || is_dir(entry.mode()) {
        accpath = a.entry_setup_path(entry, Some(fd));
        if accpath.is_none() {
            return Status::Warn;
        }
    }
    entry.acl_clear();

    let acl = if *fd >= 0 {
        get_acl(None, *fd, true)
    } else if !a.follow_symlinks && entry.filetype() == AE_IFLNK {
        None
    } else {
        get_acl(accpath.as_deref(), -1, true)
    };
    if let Some(acl) = acl {
        r = translate_acl(a, entry, &acl, ARCHIVE_ENTRY_ACL_TYPE_ACCESS);
        if r != Status::Ok {
            let en = sys::errno();
            a.archive.set_error(en, "Couldn't translate access ACLs");
            return r;
        }
    }
    if is_dir(entry.mode()) {
        if let Some(acl) = get_acl(accpath.as_deref(), -1, false) {
            r = translate_acl(a, entry, &acl, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT);
            if r != Status::Ok {
                let en = sys::errno();
                a.archive.set_error(en, "Couldn't translate default ACLs");
                return r;
            }
        }
    }
    r
}

/// `set_acl`.
// C: libarchive/archive_disk_acl_linux.c:347
fn set_acl(
    a: &mut ArchiveWriteDisk,
    fd: i32,
    name: &[u8],
    acl: &mut ArchiveAcl,
    mode: u32,
    ae_requested_type: i32,
    tname: &str,
) -> Status {
    let entries = acl.reset(ae_requested_type);
    if entries == 0 {
        return Status::Ok;
    }
    let ea_name = match ae_requested_type {
        ARCHIVE_ENTRY_ACL_TYPE_ACCESS => ACL_EA_ACCESS,
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT => ACL_EA_DEFAULT,
        _ => {
            sys::set_errno(libc::ENOENT);
            a.archive.set_error(libc::ENOENT, "Unsupported ACL type");
            return Status::Failed;
        }
    };
    if mode & libc::S_IFMT as u32 == libc::S_IFLNK as u32 {
        return Status::Ok;
    }
    if ae_requested_type == ARCHIVE_ENTRY_ACL_TYPE_DEFAULT && !is_dir(mode) {
        sys::set_errno(libc::EINVAL);
        a.archive
            .set_error(libc::EINVAL, "Cannot set default ACL on non-directory");
        return Status::Warn;
    }
    // Collect the entries first: the lookups below need `a`.
    let mut items: Vec<(i32, i32, i32, Option<Vec<u8>>)> = Vec::new();
    loop {
        let (r, item) = acl.next(ae_requested_type);
        if r != crate::error::ARCHIVE_OK {
            break;
        }
        items.push((
            item.permset,
            item.tag,
            item.id,
            item.name.map(|n| n.to_vec()),
        ));
    }
    let mut ea: Vec<EaEntry> = Vec::with_capacity(items.len());
    for (permset, tag, id, name_) in items {
        let (etag, eid) = match tag {
            ARCHIVE_ENTRY_ACL_USER => (ACL_USER, a.uid(name_.as_deref(), id as i64) as u32),
            ARCHIVE_ENTRY_ACL_GROUP => (ACL_GROUP, a.gid(name_.as_deref(), id as i64) as u32),
            ARCHIVE_ENTRY_ACL_USER_OBJ => (ACL_USER_OBJ, ACL_UNDEFINED_ID),
            ARCHIVE_ENTRY_ACL_GROUP_OBJ => (ACL_GROUP_OBJ, ACL_UNDEFINED_ID),
            ARCHIVE_ENTRY_ACL_MASK => (ACL_MASK, ACL_UNDEFINED_ID),
            ARCHIVE_ENTRY_ACL_OTHER => (ACL_OTHER, ACL_UNDEFINED_ID),
            _ => {
                a.archive
                    .set_error(ARCHIVE_ERRNO_MISC, "Unsupported ACL tag");
                return Status::Failed;
            }
        };
        let mut perm = 0u16;
        for (a_perm, p_perm) in ACL_POSIX_PERM_MAP {
            if permset & a_perm != 0 {
                perm |= p_perm;
            }
        }
        ea.push(EaEntry {
            tag: etag,
            perm,
            id: eid,
        });
    }
    let value = to_xattr(&mut ea);
    if fd >= 0 && ae_requested_type == ARCHIVE_ENTRY_ACL_TYPE_ACCESS {
        if sys::fsetxattr(fd, ea_name, &value, 0) == 0 {
            Status::Ok
        } else {
            let e = sys::errno();
            if e == libc::EOPNOTSUPP {
                Status::Ok
            } else {
                crate::archive_set_error!(a.archive, e, "Failed to set acl on fd: {}", tname);
                Status::Warn
            }
        }
    } else if sys::setxattr(name, ea_name, &value, 0) != 0 {
        let e = sys::errno();
        if e == libc::EOPNOTSUPP {
            Status::Ok
        } else {
            crate::archive_set_error!(a.archive, e, "Failed to set acl: {}", tname);
            Status::Warn
        }
    } else {
        Status::Ok
    }
}

/// `archive_write_disk_set_acls`.
// C: libarchive/archive_disk_acl_linux.c:578
pub fn set_acls(
    a: &mut ArchiveWriteDisk,
    fd: i32,
    name: &[u8],
    abstract_acl: &ArchiveAcl,
    mode: u32,
) -> Status {
    let mut acl = abstract_acl.clone();
    let mut ret = Status::Ok;
    if acl.types() & ARCHIVE_ENTRY_ACL_TYPE_POSIX1E != 0 {
        if acl.types() & ARCHIVE_ENTRY_ACL_TYPE_ACCESS != 0 {
            ret = set_acl(
                a,
                fd,
                name,
                &mut acl,
                mode,
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                "access",
            );
            if ret != Status::Ok {
                return ret;
            }
        }
        if acl.types() & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT != 0 {
            ret = set_acl(
                a,
                fd,
                name,
                &mut acl,
                mode,
                ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
                "default",
            );
        }
    }
    ret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xattr_round_trip_is_canonical() {
        let mut v = vec![
            EaEntry {
                tag: ACL_OTHER,
                perm: 4,
                id: ACL_UNDEFINED_ID,
            },
            EaEntry {
                tag: ACL_GROUP,
                perm: 7,
                id: 50,
            },
            EaEntry {
                tag: ACL_GROUP,
                perm: 7,
                id: 20,
            },
            EaEntry {
                tag: ACL_GROUP_OBJ,
                perm: 4,
                id: ACL_UNDEFINED_ID,
            },
            EaEntry {
                tag: ACL_USER,
                perm: 7,
                id: 300,
            },
            EaEntry {
                tag: ACL_USER,
                perm: 7,
                id: 200,
            },
            EaEntry {
                tag: ACL_USER_OBJ,
                perm: 6,
                id: ACL_UNDEFINED_ID,
            },
            EaEntry {
                tag: ACL_MASK,
                perm: 7,
                id: ACL_UNDEFINED_ID,
            },
        ];
        let x = to_xattr(&mut v);
        // Same bytes libacl hands the kernel for this ACL.
        assert_eq!(
            hex(&x),
            "0200000001000600ffffffff02000700c8000000020007002c01000004000400ffffffff0800070014000000080007003200000010000700ffffffff20000400ffffffff"
        );
        let back = from_xattr(&x).unwrap();
        assert_eq!(back.len(), 8);
        assert_eq!(back[0].tag, ACL_USER_OBJ);
        assert_eq!(back[7].tag, ACL_OTHER);
    }

    #[test]
    fn malformed_xattr_is_rejected() {
        assert!(from_xattr(&[2, 0, 0]).is_none());
        assert!(from_xattr(&[3, 0, 0, 0]).is_none());
        assert!(from_xattr(&[2, 0, 0, 0, 1, 0, 6, 0]).is_none());
        assert!(from_xattr(&[2, 0, 0, 0, 99, 0, 6, 0, 0, 0, 0, 0]).is_none());
        assert_eq!(from_xattr(&[2, 0, 0, 0]).unwrap().len(), 0);
    }

    #[test]
    fn mode_equivalent_acl() {
        let m = from_mode(0o640);
        assert_eq!(m.iter().map(|e| e.perm).collect::<Vec<_>>(), vec![6, 4, 0]);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
