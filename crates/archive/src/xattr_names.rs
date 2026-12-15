//! Linux extended-attribute name policy.
//!
//! C: libarchive/archive_platform_xattr.h (the support switch) and the name
//! filters in archive_read_disk_entry_from_file.c (`setup_xattrs`) and
//! archive_write_disk_posix.c (`set_xattrs`) for `ARCHIVE_XATTR_LINUX`.
//! The names are plain byte strings (xattr names are not required to be
//! UTF-8).

/// pax extended-header prefix written for xattrs by libarchive.
pub const PAX_XATTR_PREFIX_LIBARCHIVE: &[u8] = b"LIBARCHIVE.xattr.";
/// pax extended-header prefix used by star/GNU tar.
pub const PAX_XATTR_PREFIX_SCHILY: &[u8] = b"SCHILY.xattr.";

/// `ARCHIVE_XATTR_SUPPORT` is set for the Linux build.
pub const ARCHIVE_XATTR_SUPPORT: bool = true;

/// What `archive_write_disk` does with an xattr named `name` on Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XattrWriteAction {
    /// Quietly skipped (POSIX.1e ACLs and SGI ACL attributes are restored
    /// through the ACL machinery).
    Skip,
    /// The obsolete `xfsroot.` namespace: not set, and reported as failed.
    Fail,
    /// Set the attribute.
    Set,
}

/// The "quietly skip" test shared by reading and writing: POSIX.1e ACL
/// extended attributes and SGI ACL attributes.
// C: libarchive/archive_read_disk_entry_from_file.c:622
fn is_acl_xattr(name: &[u8]) -> bool {
    if let Some(rest) = name.strip_prefix(b"system.") {
        if rest == b"posix_acl_access" || rest == b"posix_acl_default" {
            return true;
        }
    }
    if let Some(rest) = name.strip_prefix(b"trusted.SGI_") {
        if rest == b"ACL_DEFAULT" || rest == b"ACL_FILE" {
            return true;
        }
    }
    false
}

/// `true` when `archive_read_disk` must not record the attribute: POSIX.1e
/// ACLs, SGI ACLs, and the unsupported `xfsroot.` namespace.
// C: libarchive/archive_read_disk_entry_from_file.c:620 (setup_xattrs)
pub fn linux_skip_on_read(name: &[u8]) -> bool {
    is_acl_xattr(name) || name.starts_with(b"xfsroot.")
}

/// Disposition of an entry xattr when extracting to disk.
// C: libarchive/archive_write_disk_posix.c:4513 (set_xattrs)
pub fn linux_write_action(name: &[u8]) -> XattrWriteAction {
    if is_acl_xattr(name) {
        return XattrWriteAction::Skip;
    }
    if name.starts_with(b"xfsroot.") {
        return XattrWriteAction::Fail;
    }
    XattrWriteAction::Set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters() {
        assert!(linux_skip_on_read(b"system.posix_acl_access"));
        assert!(linux_skip_on_read(b"trusted.SGI_ACL_FILE"));
        assert!(linux_skip_on_read(b"xfsroot.x"));
        assert!(!linux_skip_on_read(b"system.posix_acl_other"));
        assert!(!linux_skip_on_read(b"user.foo"));
        assert_eq!(linux_write_action(b"xfsroot.x"), XattrWriteAction::Fail);
        assert_eq!(
            linux_write_action(b"system.posix_acl_default"),
            XattrWriteAction::Skip
        );
        assert_eq!(linux_write_action(b"user.a"), XattrWriteAction::Set);
    }
}
