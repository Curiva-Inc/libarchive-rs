//! `archive_write_disk_set_standard_lookup`: uname/gname to uid/gid lookups with a small cache.
//!
//! C: libarchive/archive_write_disk_set_standard_lookup.c

use std::ffi::CString;

/// A user or group lookup installed into an `archive_write_disk`
/// (`archive_write_disk_set_user_lookup` / `_set_group_lookup`): `name` is the user or group
/// name of the entry (`None` = NULL), `id` the id stored in the entry.  The C cleanup callback is
/// this object's `Drop`.
pub trait WriteDiskLookup {
    fn lookup(&mut self, name: Option<&[u8]>, id: i64) -> i64;
}

const CACHE_SIZE: usize = 127;

#[derive(Clone, Default)]
struct Bucket {
    name: Option<Vec<u8>>,
    hash: i32,
    id: u32,
}

/// The cache + `getpwnam`/`getgrnam` lookup installed by the standard-lookup call.
pub struct StandardLookup {
    cache: Vec<Bucket>,
    group: bool,
}

impl StandardLookup {
    pub fn new_user() -> StandardLookup {
        StandardLookup {
            cache: vec![Bucket::default(); CACHE_SIZE],
            group: false,
        }
    }
    pub fn new_group() -> StandardLookup {
        StandardLookup {
            cache: vec![Bucket::default(); CACHE_SIZE],
            group: true,
        }
    }
}

// C: archive_write_disk_set_standard_lookup.c:233 (hash): PJW hash, `char` is unsigned on the
// reference (aarch64) build.
fn hash(p: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &c in p {
        if c == 0 {
            break;
        }
        h = (h << 4).wrapping_add(c as u32);
        let g = h & 0xF000_0000;
        if g != 0 {
            h ^= g >> 24;
            h &= 0x0FFF_FFFF;
        }
    }
    h
}

fn getpwnam_uid(name: &[u8]) -> Option<u32> {
    let c = CString::new(name).ok()?;
    let mut buf: Vec<u8> = vec![0; 128];
    loop {
        // SAFETY: passwd is plain old data; all-zero is a valid initial value.
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: c is NUL-terminated; buf is a valid buffer of the length passed; pw/result are
        // valid out-pointers.
        let r = unsafe {
            libc::getpwnam_r(
                c.as_ptr(),
                &mut pw,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if r == libc::ERANGE {
            let n = buf.len() * 2;
            buf.resize(n, 0);
            continue;
        }
        if r != 0 || result.is_null() {
            return None;
        }
        return Some(pw.pw_uid);
    }
}

fn getgrnam_gid(name: &[u8]) -> Option<u32> {
    let c = CString::new(name).ok()?;
    let mut buf: Vec<u8> = vec![0; 128];
    loop {
        // SAFETY: group is plain old data; all-zero is a valid initial value.
        let mut gr: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: as in getpwnam_uid.
        let r = unsafe {
            libc::getgrnam_r(
                c.as_ptr(),
                &mut gr,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if r == libc::ERANGE {
            let n = buf.len() * 2;
            buf.resize(n, 0);
            continue;
        }
        if r != 0 || result.is_null() {
            return None;
        }
        return Some(gr.gr_gid);
    }
}

impl WriteDiskLookup for StandardLookup {
    // C: archive_write_disk_set_standard_lookup.c:100 (lookup_gid) / :170 (lookup_uid)
    fn lookup(&mut self, name: Option<&[u8]>, mut id: i64) -> i64 {
        // If no name, just use the id provided.
        let name = match name {
            Some(n) if !n.is_empty() && n[0] != 0 => {
                let e = n.iter().position(|&c| c == 0).unwrap_or(n.len());
                &n[..e]
            }
            _ => return id,
        };
        // Try to find the name in the cache.
        let h = hash(name);
        // `h % cache_size`: h < 2^28 so the C `int` arithmetic is non-negative.
        let slot = (h as usize) % CACHE_SIZE;
        let hh = h as i32;
        let b = &mut self.cache[slot];
        if let Some(n) = &b.name {
            if b.hash == hh && n.as_slice() == name {
                return b.id as i64;
            }
        }
        // Free the cache slot for a new entry.
        b.name = Some(name.to_vec());
        b.hash = hh;
        let r = if self.group {
            getgrnam_gid(name)
        } else {
            getpwnam_uid(name)
        };
        if let Some(v) = r {
            id = v as i64;
        }
        b.id = id as u32;
        id
    }
}
