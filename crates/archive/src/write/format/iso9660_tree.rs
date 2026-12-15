//! The entry tree: construction, identifier generation, path tables, locations and El Torito.
//!
//! C: libarchive/archive_write_set_format_iso9660.c:5107-7380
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

use super::util::*;
use super::*;
use crate::rb::{RbTree, RbTreeOps};

fn at(s: &[u8], i: usize) -> u8 {
    s.get(i).copied().unwrap_or(0)
}

fn memcmp(a: &[u8], b: &[u8], l: usize) -> i32 {
    for i in 0..l {
        let (x, y) = (at(a, i), at(b, i));
        if x != y {
            return x as i32 - y as i32;
        }
    }
    0
}

fn strncmp(a: &[u8], b: &[u8], l: usize) -> i32 {
    for i in 0..l {
        let (x, y) = (at(a, i), at(b, i));
        if x != y {
            return x as i32 - y as i32;
        }
        if x == 0 {
            return 0;
        }
    }
    0
}

fn strlen_from(b: &[u8], from: usize) -> usize {
    let mut n = 0;
    while at(b, from + n) != 0 {
        n += 1;
    }
    n
}

/// A snapshot of an `isoent`'s identifier, which is all the identifier resolver's comparisons read.
#[derive(Clone)]
struct IdrItem {
    pool: usize,
    ident: Vec<u8>,
    ext_off: i32,
    ext_len: i32,
}

// C: libarchive/archive_write_set_format_iso9660.c:6350
fn cmp_iso9660_identifier(p1: &IdrItem, p2: &IdrItem) -> i32 {
    let s1 = &p1.ident[..];
    let s2 = &p2.ident[..];

    // Compare File Name
    let mut l = p1.ext_off;
    if l > p2.ext_off {
        l = p2.ext_off;
    }
    let mut cmp = memcmp(s1, s2, l as usize);
    if cmp != 0 {
        return cmp;
    }
    if p1.ext_off < p2.ext_off {
        let mut i = l as usize;
        let mut n = p2.ext_off - p1.ext_off;
        while n > 0 {
            n -= 1;
            let c = at(s2, i);
            i += 1;
            if c != 0x20 {
                return 0x20 - c as i32;
            }
        }
    } else if p1.ext_off > p2.ext_off {
        let mut i = l as usize;
        let mut n = p1.ext_off - p2.ext_off;
        while n > 0 {
            n -= 1;
            let c = at(s1, i);
            i += 1;
            if c != 0x20 {
                return c as i32 - 0x20;
            }
        }
    }
    // Compare File Name Extension
    if p1.ext_len == 0 && p2.ext_len == 0 {
        return 0;
    }
    if p1.ext_len == 1 && p2.ext_len == 1 {
        return 0;
    }
    if p1.ext_len <= 1 {
        return -1;
    }
    if p2.ext_len <= 1 {
        return 1;
    }
    l = p1.ext_len;
    if l > p2.ext_len {
        l = p2.ext_len;
    }
    let e1 = p1.ext_off as usize;
    let e2 = p2.ext_off as usize;
    if l > 1 {
        for i in 0..l as usize {
            let (x, y) = (at(s1, e1 + i), at(s2, e2 + i));
            if x != y {
                cmp = x as i32 - y as i32;
                return cmp;
            }
        }
    }
    if p1.ext_len < p2.ext_len {
        let mut i = e2 + l as usize;
        let mut n = p2.ext_len - p1.ext_len;
        while n > 0 {
            n -= 1;
            let c = at(s2, i);
            i += 1;
            if c != 0x20 {
                return 0x20 - c as i32;
            }
        }
    } else if p1.ext_len > p2.ext_len {
        let mut i = e1 + l as usize;
        let mut n = p1.ext_len - p2.ext_len;
        while n > 0 {
            n -= 1;
            let c = at(s1, i);
            i += 1;
            if c != 0x20 {
                return c as i32 - 0x20;
            }
        }
    }
    // Compare File Version Number: No operation. The File Version Number is always one.
    cmp
}

fn cmp_node_iso9660(e1: &IdrItem, e2: &IdrItem) -> i32 {
    cmp_iso9660_identifier(e2, e1)
}

fn cmp_key_iso9660(node: &IdrItem, key: &IdrItem) -> i32 {
    cmp_iso9660_identifier(key, node)
}

// C: libarchive/archive_write_set_format_iso9660.c:6441
fn cmp_joliet_identifier(p1: &IdrItem, p2: &IdrItem) -> i32 {
    let s1 = &p1.ident[..];
    let s2 = &p2.ident[..];

    // Compare File Name
    let mut l = p1.ext_off;
    if l > p2.ext_off {
        l = p2.ext_off;
    }
    let mut cmp = memcmp(s1, s2, l as usize);
    if cmp != 0 {
        return cmp;
    }
    if p1.ext_off < p2.ext_off {
        let mut i = l as usize;
        let mut n = p2.ext_off - p1.ext_off;
        while n > 0 {
            n -= 1;
            let c = at(s2, i);
            i += 1;
            if c != 0 {
                return -(c as i32);
            }
        }
    } else if p1.ext_off > p2.ext_off {
        let mut i = l as usize;
        let mut n = p1.ext_off - p2.ext_off;
        while n > 0 {
            n -= 1;
            let c = at(s1, i);
            i += 1;
            if c != 0 {
                return c as i32;
            }
        }
    }
    // Compare File Name Extension
    if p1.ext_len == 0 && p2.ext_len == 0 {
        return 0;
    }
    if p1.ext_len == 2 && p2.ext_len == 2 {
        return 0;
    }
    if p1.ext_len <= 2 {
        return -1;
    }
    if p2.ext_len <= 2 {
        return 1;
    }
    l = p1.ext_len;
    if l > p2.ext_len {
        l = p2.ext_len;
    }
    let e1 = p1.ext_off as usize;
    let e2 = p2.ext_off as usize;
    if l > 1 {
        for i in 0..l as usize {
            let (x, y) = (at(s1, e1 + i), at(s2, e2 + i));
            if x != y {
                cmp = x as i32 - y as i32;
                return cmp;
            }
        }
    }
    if p1.ext_len < p2.ext_len {
        let mut i = e2 + l as usize;
        let mut n = p2.ext_len - p1.ext_len;
        while n > 0 {
            n -= 1;
            let c = at(s2, i);
            i += 1;
            if c != 0 {
                return -(c as i32);
            }
        }
    } else if p1.ext_len > p2.ext_len {
        let mut i = e1 + l as usize;
        let mut n = p1.ext_len - p2.ext_len;
        while n > 0 {
            n -= 1;
            let c = at(s1, i);
            i += 1;
            if c != 0 {
                return c as i32;
            }
        }
    }
    // Compare File Version Number: No operation. The File Version Number is always one.
    cmp
}

fn cmp_node_joliet(e1: &IdrItem, e2: &IdrItem) -> i32 {
    cmp_joliet_identifier(e2, e1)
}

fn cmp_key_joliet(node: &IdrItem, key: &IdrItem) -> i32 {
    cmp_joliet_identifier(key, node)
}

/// C: `struct idrent`.
struct IdrEnt {
    isoent: usize,
    noff: i32,
    rename_num: i32,
    /// Index of the pool entry that this entry collides with.
    avail: Option<usize>,
}

/// C: `struct idr`.
struct Idr {
    pool: Vec<IdrEnt>,
    tree: RbTree<IdrItem, IdrItem>,
    wait_list: Vec<usize>,
    num_size: i32,
    null_size: i32,
    char_map: [u8; 0x80],
}

// C: libarchive/archive_write_set_format_iso9660.c:5796
fn idr_relaxed_filenames(map: &mut [u8; 0x80]) {
    for i in 0x21..=0x2F {
        map[i] = 1;
    }
    for i in 0x3A..=0x41 {
        map[i] = 1;
    }
    for i in 0x5B..=0x5E {
        map[i] = 1;
    }
    map[0x60] = 1;
    for i in 0x7B..=0x7E {
        map[i] = 1;
    }
}

// C: libarchive/archive_write_set_format_iso9660.c:5936
fn idr_set_num(p: &mut [u8], num: i32) {
    const XDIG: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let n = XDIG.len() as i32;
    let mut num = num % (n * n * n);
    p[0] = XDIG[(num / (n * n)) as usize];
    num %= n * n;
    p[1] = XDIG[(num / n) as usize];
    num %= n;
    p[2] = XDIG[num as usize];
}

// C: libarchive/archive_write_set_format_iso9660.c:5954
fn idr_set_num_beutf16(p: &mut [u8], num: i32) {
    const XDIG: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let n = XDIG.len() as i32;
    let mut num = num % (n * n * n);
    crate::endian::archive_be16enc(&mut p[0..], XDIG[(num / (n * n)) as usize] as u16);
    num %= n * n;
    crate::endian::archive_be16enc(&mut p[2..], XDIG[(num / n) as usize] as u16);
    num %= n;
    crate::endian::archive_be16enc(&mut p[4..], XDIG[num as usize] as u16);
}

// C: libarchive/archive_write_set_format_iso9660.c:6811
fn compare_path_table(ents: &[IsoEnt], a: usize, b: usize) -> i32 {
    let (p1, p2) = (&ents[a], &ents[b]);
    // Compare parent directory number
    let cmp = ents[p1.parent].dir_number - ents[p2.parent].dir_number;
    if cmp != 0 {
        return cmp;
    }
    // Compare identifier
    let s1: &[u8] = p1.identifier.as_deref().unwrap_or(&[]);
    let s2: &[u8] = p2.identifier.as_deref().unwrap_or(&[]);
    let mut l = p1.ext_off;
    if l > p2.ext_off {
        l = p2.ext_off;
    }
    let cmp = strncmp(s1, s2, l as usize);
    if cmp != 0 {
        return cmp;
    }
    if p1.ext_off < p2.ext_off {
        let mut i = l as usize;
        let mut n = p2.ext_off - p1.ext_off;
        while n > 0 {
            n -= 1;
            let c = at(s2, i);
            i += 1;
            if c != 0x20 {
                return 0x20 - c as i32;
            }
        }
    } else if p1.ext_off > p2.ext_off {
        let mut i = l as usize;
        let mut n = p1.ext_off - p2.ext_off;
        while n > 0 {
            n -= 1;
            let c = at(s1, i);
            i += 1;
            if c != 0x20 {
                return c as i32 - 0x20;
            }
        }
    }
    0
}

// C: libarchive/archive_write_set_format_iso9660.c:6855
fn compare_path_table_joliet(ents: &[IsoEnt], a: usize, b: usize) -> i32 {
    let (p1, p2) = (&ents[a], &ents[b]);
    // Compare parent directory number
    let cmp = ents[p1.parent].dir_number - ents[p2.parent].dir_number;
    if cmp != 0 {
        return cmp;
    }
    // Compare identifier
    let s1: &[u8] = p1.identifier.as_deref().unwrap_or(&[]);
    let s2: &[u8] = p2.identifier.as_deref().unwrap_or(&[]);
    let mut l = p1.ext_off;
    if l > p2.ext_off {
        l = p2.ext_off;
    }
    let cmp = memcmp(s1, s2, l as usize);
    if cmp != 0 {
        return cmp;
    }
    if p1.ext_off < p2.ext_off {
        let mut i = l as usize;
        let mut n = p2.ext_off - p1.ext_off;
        while n > 0 {
            n -= 1;
            let c = at(s2, i);
            i += 1;
            if c != 0 {
                return -(c as i32);
            }
        }
    } else if p1.ext_off > p2.ext_off {
        let mut i = l as usize;
        let mut n = p1.ext_off - p2.ext_off;
        while n > 0 {
            n -= 1;
            let c = at(s1, i);
            i += 1;
            if c != 0 {
                return c as i32;
            }
        }
    }
    0
}

// C: libarchive/archive_write_set_format_iso9660.c:5526
/// Returns the length of the first path component of `fnb` (at most 255 bytes), 0 for an empty one,
/// or -1 when the component does not fit into the name buffer.
fn get_path_component(fnb: &[u8]) -> i32 {
    const N: usize = 256; // NAME_MAX + 1
    let end = fnb.iter().position(|&c| c == 0).unwrap_or(fnb.len());
    let fnb = &fnb[..end];
    let l = match fnb.iter().position(|&c| c == b'/') {
        None => {
            if fnb.is_empty() {
                return 0;
            }
            fnb.len()
        }
        Some(p) => p,
    };
    if l > N - 1 {
        return -1;
    }
    l as i32
}

impl IsoList {
    fn push_tail(&mut self, ents: &mut [IsoEnt], child: usize, dr: bool) {
        match self.last {
            Some(l) => {
                if dr {
                    ents[l].drnext = Some(child);
                } else {
                    ents[l].chnext = Some(child);
                }
            }
            None => self.first = Some(child),
        }
        self.last = Some(child);
        self.cnt += 1;
    }
}

fn new_ent(file: usize, dir: bool) -> IsoEnt {
    IsoEnt {
        file,
        parent: NONE,
        children: IsoList::default(),
        child_map: BTreeMap::new(),
        subdirs: IsoList::default(),
        children_sorted: Vec::new(),
        chnext: None,
        drnext: None,
        dir_number: 0,
        dr_len: DrLen::default(),
        dir_location: 0,
        dir_block: 0,
        identifier: None,
        ext_off: 0,
        ext_len: 0,
        id_len: 0,
        mb_len: 0,
        rr_parent: None,
        rr_child: None,
        virtual_: false,
        dir,
    }
}

impl Iso9660 {
    // C: libarchive/archive_write_set_format_iso9660.c:5107
    pub(super) fn isoent_new(&mut self, file: usize) -> usize {
        let dir = self.files[file].entry.filetype() == AE_IFDIR;
        self.ents.push(new_ent(file, dir));
        self.extr.push(ExtrList::default());
        self.ents.len() - 1
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5133
    fn isoent_clone(&mut self, src: usize) -> usize {
        let file = self.ents[src].file;
        self.isoent_new(file)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5188
    pub(super) fn isoent_create_virtual_dir(
        &mut self,
        ar: &mut ArchiveWrite,
        pathname: &[u8],
    ) -> Option<usize> {
        let file = self.isofile_new(None);
        {
            let e = &mut self.files[file].entry;
            e.set_pathname(pathname.to_vec());
            e.unset_mtime();
            e.unset_atime();
            e.unset_ctime();
            e.set_uid(getuid());
            e.set_gid(getgid());
            e.set_mode(0o555 | AE_IFDIR);
            e.set_nlink(2);
        }
        if self.isofile_gen_utility_names(ar, file) < Status::Warn {
            return None;
        }
        let isoent = self.isoent_new(file);
        self.ents[isoent].dir = true;
        self.ents[isoent].virtual_ = true;
        Some(isoent)
    }

    fn basename_key(&self, ent: usize) -> Vec<u8> {
        self.files[self.ents[ent].file].basename.clone()
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5238
    pub(super) fn isoent_add_child_head(&mut self, parent: usize, child: usize) -> bool {
        let key = self.basename_key(child);
        if self.ents[parent].child_map.contains_key(&key) {
            return false;
        }
        self.ents[parent].child_map.insert(key, child);
        let first = self.ents[parent].children.first;
        self.ents[child].chnext = first;
        if first.is_none() {
            self.ents[parent].children.last = Some(child);
        }
        self.ents[parent].children.first = Some(child);
        self.ents[parent].children.cnt += 1;
        self.ents[child].parent = parent;

        // Add a child to a sub-directory chain
        if self.ents[child].dir {
            let first = self.ents[parent].subdirs.first;
            self.ents[child].drnext = first;
            if first.is_none() {
                self.ents[parent].subdirs.last = Some(child);
            }
            self.ents[parent].subdirs.first = Some(child);
            self.ents[parent].subdirs.cnt += 1;
            self.ents[child].parent = parent;
        } else {
            self.ents[child].drnext = None;
        }
        true
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5263
    pub(super) fn isoent_add_child_tail(&mut self, parent: usize, child: usize) -> bool {
        let key = self.basename_key(child);
        if self.ents[parent].child_map.contains_key(&key) {
            return false;
        }
        self.ents[parent].child_map.insert(key, child);
        self.ents[child].chnext = None;
        let mut list = self.ents[parent].children;
        list.push_tail(&mut self.ents, child, false);
        self.ents[parent].children = list;
        self.ents[child].parent = parent;

        // Add a child to a sub-directory chain
        self.ents[child].drnext = None;
        if self.ents[child].dir {
            let mut list = self.ents[parent].subdirs;
            list.push_tail(&mut self.ents, child, true);
            self.ents[parent].subdirs = list;
            self.ents[child].parent = parent;
        }
        true
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5287
    fn isoent_remove_child(&mut self, parent: usize, child: usize) {
        // Remove a child entry from children chain.
        let mut ent = match self.ents[parent].children.first {
            Some(e) => e,
            None => return,
        };
        while self.ents[ent].chnext != Some(child) {
            ent = match self.ents[ent].chnext {
                Some(n) => n,
                None => return,
            };
        }
        let next = self.ents[child].chnext;
        self.ents[ent].chnext = next;
        if next.is_none() {
            self.ents[parent].children.last = Some(ent);
        }
        self.ents[parent].children.cnt -= 1;

        if self.ents[child].dir {
            // Remove a child entry from sub-directory chain.
            if let Some(mut ent) = self.ents[parent].subdirs.first {
                while self.ents[ent].drnext != Some(child) {
                    ent = match self.ents[ent].drnext {
                        Some(n) => n,
                        None => break,
                    };
                }
                if self.ents[ent].drnext == Some(child) {
                    let next = self.ents[child].drnext;
                    self.ents[ent].drnext = next;
                    if next.is_none() {
                        self.ents[parent].subdirs.last = Some(ent);
                    }
                    self.ents[parent].subdirs.cnt -= 1;
                }
            }
        }

        let key = self.basename_key(child);
        self.ents[parent].child_map.remove(&key);
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5314
    pub(super) fn isoent_clone_tree(&mut self, _ar: &mut ArchiveWrite, root: usize) -> Status {
        let mut np = root;
        let mut xroot = NONE;
        loop {
            let newent = self.isoent_clone(np);
            if xroot == NONE {
                xroot = newent;
                self.vdds[JOLIET].rootent = newent;
                self.ents[newent].parent = xroot;
            } else {
                self.isoent_add_child_tail(xroot, newent);
            }
            if self.ents[np].dir {
                if let Some(c) = self.ents[np].children.first {
                    // Enter to sub directories.
                    np = c;
                    xroot = newent;
                    continue;
                }
            }
            while np != self.ents[np].parent {
                match self.ents[np].chnext {
                    None => {
                        // Return to the parent directory.
                        np = self.ents[np].parent;
                        xroot = self.ents[xroot].parent;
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

    // C: libarchive/archive_write_set_format_iso9660.c:5358
    pub(super) fn isoent_setup_directory_location(&mut self, location: i32, v: usize) {
        let mut location = location;
        self.vdds[v].total_dir_block = 0;
        let mut depth = 0;
        let mut np = self.vdds[v].rootent;
        loop {
            let block = self.calculate_directory_descriptors(v, np, depth);
            self.ents[np].dir_block = block;
            self.vdds[v].total_dir_block += block;
            self.ents[np].dir_location = location as u32;
            location += block;
            let block = self.extra_setup_location(np, location);
            self.vdds[v].total_dir_block += block;
            location += block;

            if let Some(s) = self.ents[np].subdirs.first {
                if depth + 1 < self.vdds[v].max_depth {
                    // Enter to sub directories.
                    np = s;
                    depth += 1;
                    continue;
                }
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
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5399
    fn isoent_file_location(&mut self, isoent: usize, symlocation: &mut i32) {
        if self.ents[isoent].children.cnt == 0 {
            return;
        }
        let children = self.ents[isoent].children_sorted.clone();
        for n in 0..self.ents[isoent].children.cnt as usize {
            let np = match children.get(n) {
                Some(&c) => c,
                None => break,
            };
            if self.ents[np].dir {
                continue;
            }
            if Some(np) == self.el_torito.boot {
                continue;
            }
            let file = self.ents[np].file;
            let f = &mut self.files[file];
            if f.boot != Boot::No || f.hardlink_target.is_some() {
                continue;
            }
            if f.entry.filetype() == AE_IFLNK || f.contents[0].size == 0 {
                // Do not point a valid location. Make sure entry is not hardlink file.
                f.contents[0].location = *symlocation as u32;
                *symlocation -= 1;
                continue;
            }

            f.write_content = true;
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5439
    pub(super) fn isoent_setup_file_location(&mut self, location: i32) {
        let mut location = location;
        self.total_file_block = 0;
        if let Some(isoent) = self.el_torito.catalog {
            let file = self.ents[isoent].file;
            self.files[file].contents[0].location = location as u32;
            let block = ((self.files[file].entry.size() + LOGICAL_BLOCK_SIZE as i64 - 1)
                >> LOGICAL_BLOCK_BITS) as i32;
            location += block;
            self.total_file_block += block;
        }
        if let Some(isoent) = self.el_torito.boot {
            let file = self.ents[isoent].file;
            self.files[file].contents[0].location = location as u32;
            let mut size = fd_boot_image_size(self.el_torito.media_type);
            if size == 0 {
                size = self.files[file].entry.size() as usize;
            }
            let block = ((size as i32) + LOGICAL_BLOCK_SIZE as i32 - 1) >> LOGICAL_BLOCK_BITS;
            location += block;
            self.total_file_block += block;
            self.files[file].contents[0].blocks = block;
        }

        let mut depth = 0;
        let mut symlocation = -16;
        let joliet;
        let mut np;
        if self.opt.rr == 0 && self.opt.joliet != 0 {
            joliet = true;
            np = self.vdds[JOLIET].rootent;
        } else {
            joliet = false;
            np = self.vdds[PRIMARY].rootent;
        }
        loop {
            self.isoent_file_location(np, &mut symlocation);

            if let Some(s) = self.ents[np].subdirs.first {
                if joliet
                    || (self.opt.rr == OPT_RR_DISABLED && depth + 2 < self.vdds[PRIMARY].max_depth)
                    || (self.opt.rr != 0 && depth + 1 < self.vdds[PRIMARY].max_depth)
                {
                    // Enter to sub directories.
                    np = s;
                    depth += 1;
                    continue;
                }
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

        let mut total_block = 0;
        for di in 0..self.data_file_list.len() {
            let file = self.data_file_list[di];
            if !self.files[file].write_content {
                continue;
            }
            let f = &mut self.files[file];
            for c in f.contents.iter_mut() {
                c.location = location as u32;
                location += c.blocks;
                total_block += c.blocks;
            }
            f.cur_content = f.contents.len();
        }
        self.total_file_block += total_block;
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5738
    fn isoent_find_child(&self, isoent: usize, child_name: &[u8]) -> Option<usize> {
        self.ents[isoent].child_map.get(child_name).copied()
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5549
    pub(super) fn isoent_tree(
        &mut self,
        ar: &mut ArchiveWrite,
        isoentpp: &mut Option<usize>,
    ) -> Status {
        let isoent = match *isoentpp {
            Some(i) => i,
            None => return Status::Ok,
        };
        let mut dent = self.vdds[PRIMARY].rootent;
        let parentdir: Vec<u8> = self.files[self.ents[isoent].file].parentdir.clone();
        let mut fpos = 0usize; // `fn`

        // If the path of the parent directory of `isoent' entry is the same as the path of
        // `cur_dirent', add isoent to `cur_dirent'.
        if self.cur_dirstr == parentdir {
            let cd = self.cur_dirent;
            if !self.isoent_add_child_tail(cd, isoent) {
                let key = self.basename_key(isoent);
                let np = self.isoent_find_child(cd, &key).unwrap_or(isoent);
                return self.isoent_same_entry(ar, isoentpp, isoent, np);
            }
            return Status::Ok;
        }

        let mut l: i32;
        let mut np: Option<usize>;
        loop {
            l = get_path_component(&parentdir[fpos..]);
            if l == 0 {
                np = None;
                break;
            }
            if l < 0 {
                ar.set_error(ARCHIVE_ERRNO_MISC, "A name buffer is too small");
                return Status::Fatal;
            }

            np = self.isoent_find_child(dent, &parentdir[fpos..fpos + l as usize]);
            if np.is_none() || at(&parentdir, fpos) == 0 {
                break;
            }
            let n = np.unwrap_or(dent);

            // Find next subdirectory.
            if !self.ents[n].dir {
                // NOT Directory!
                let a = String::from_utf8_lossy(
                    self.files[self.ents[n].file]
                        .entry
                        .pathname()
                        .unwrap_or(b""),
                )
                .into_owned();
                let b = String::from_utf8_lossy(
                    self.files[self.ents[isoent].file]
                        .entry
                        .pathname()
                        .unwrap_or(b""),
                )
                .into_owned();
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "`{}' is not directory, we cannot insert `{}' ",
                    a,
                    b
                );
                *isoentpp = None;
                return Status::Failed;
            }
            fpos += l as usize;
            if at(&parentdir, fpos) == b'/' {
                fpos += 1;
            }
            dent = n;
        }
        if np.is_none() {
            // Create virtual parent directories.
            while at(&parentdir, fpos) != 0 {
                let end = (fpos + l.max(0) as usize).min(parentdir.len());
                let mut as_ = parentdir[..end].to_vec();
                if as_.last() == Some(&b'/') {
                    as_.pop();
                }
                let vp = match self.isoent_create_virtual_dir(ar, &as_) {
                    Some(v) => v,
                    None => {
                        ar.set_error(ENOMEM, "Can't allocate memory");
                        *isoentpp = None;
                        return Status::Fatal;
                    }
                };

                let vf = self.ents[vp].file;
                if self.files[vf].dircnt > self.dircnt_max {
                    self.dircnt_max = self.files[vf].dircnt;
                }
                self.isoent_add_child_tail(dent, vp);

                fpos += l.max(0) as usize;
                if at(&parentdir, fpos) == b'/' {
                    fpos += 1;
                }
                l = get_path_component(&parentdir[fpos.min(parentdir.len())..]);
                if l < 0 {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "A name buffer is too small");
                    *isoentpp = None;
                    return Status::Fatal;
                }
                dent = vp;
            }

            // Found out the parent directory where isoent can be inserted.
            self.cur_dirent = dent;
            self.cur_dirstr.clear();
            let df = self.ents[dent].file;
            let (pd, bn) = (
                self.files[df].parentdir.clone(),
                self.files[df].basename.clone(),
            );
            if pd.len() + bn.len() != 0 {
                if !pd.is_empty() {
                    self.cur_dirstr.extend_from_slice(&pd);
                    self.cur_dirstr.push(b'/');
                }
                self.cur_dirstr.extend_from_slice(&bn);
            }

            if !self.isoent_add_child_tail(dent, isoent) {
                let key = self.basename_key(isoent);
                let n = self.isoent_find_child(dent, &key).unwrap_or(isoent);
                return self.isoent_same_entry(ar, isoentpp, isoent, n);
            }
            return Status::Ok;
        }
        let n = np.unwrap_or(isoent);
        self.isoent_same_entry(ar, isoentpp, isoent, n)
    }

    /// C: the `same_entry:` label of `isoent_tree`.
    fn isoent_same_entry(
        &mut self,
        ar: &mut ArchiveWrite,
        isoentpp: &mut Option<usize>,
        isoent: usize,
        np: usize,
    ) -> Status {
        // We have already has the entry the filename of which is the same.
        let f1 = self.ents[np].file;
        let f2 = self.ents[isoent].file;

        // If the file type of entries is different, we cannot handle it.
        if self.files[f1].entry.filetype() != self.files[f2].entry.filetype() {
            let p = String::from_utf8_lossy(self.files[f1].entry.pathname().unwrap_or(b""))
                .into_owned();
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Found duplicate entries `{}' and its file type is different",
                p
            );
            *isoentpp = None;
            return Status::Failed;
        }

        // Swap file entries.
        self.ents[np].file = f2;
        self.ents[isoent].file = f1;
        self.ents[np].virtual_ = false;

        *isoentpp = Some(np);
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5752
    pub(super) fn isoent_find_entry(&self, rootent: usize, fn_: &[u8]) -> Option<usize> {
        let mut isoent = rootent;
        let mut np = None;
        let mut fpos = 0usize;
        loop {
            let l = get_path_component(&fn_[fpos.min(fn_.len())..]);
            if l <= 0 {
                break;
            }
            let name = &fn_[fpos..fpos + l as usize];
            fpos += l as usize;
            if at(fn_, fpos) == b'/' {
                fpos += 1;
            }

            np = self.isoent_find_child(isoent, name);
            let n = match np {
                None => break,
                Some(n) => n,
            };
            if at(fn_, fpos) == 0 {
                break; // We found out the entry
            }

            // Try sub directory.
            isoent = n;
            np = None;
            if !self.ents[isoent].dir {
                break; // Not directory
            }
        }
        np
    }

    // ---------------------------------------------------------------------------------------
    // Identifier resolver
    // ---------------------------------------------------------------------------------------

    // C: libarchive/archive_write_set_format_iso9660.c:5812
    fn idr_init(&self, v: usize) -> Idr {
        let mut char_map = [0u8; 0x80];
        if self.vdds[v].vdd_type != VddType::Joliet {
            if self.opt.iso_level <= 3 {
                char_map = D_CHARACTERS_MAP;
            } else {
                char_map = D1_CHARACTERS_MAP;
                idr_relaxed_filenames(&mut char_map);
            }
        }
        Idr {
            pool: Vec::new(),
            tree: RbTree::new(RbTreeOps {
                compare_nodes: cmp_node_iso9660,
                compare_key: cmp_key_iso9660,
            }),
            wait_list: Vec::new(),
            num_size: 0,
            null_size: 0,
            char_map,
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5859
    fn idr_start(idr: &mut Idr, num_size: i32, null_size: i32, ops: RbTreeOps<IdrItem, IdrItem>) {
        idr.tree = RbTree::new(ops);
        idr.wait_list.clear();
        idr.pool.clear();
        idr.num_size = num_size;
        idr.null_size = null_size;
    }

    fn idr_item(&self, pool: usize, isoent: usize) -> IdrItem {
        let e = &self.ents[isoent];
        let n = (e.ext_off.max(0) + e.ext_len.max(0)) as usize;
        let mut ident = e.identifier.clone().unwrap_or_default();
        if ident.len() < n {
            ident.resize(n, 0);
        }
        ident.truncate(n);
        IdrItem {
            pool,
            ident,
            ext_off: e.ext_off,
            ext_len: e.ext_len,
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5879
    fn idr_register(&self, idr: &mut Idr, isoent: usize, noff: i32) {
        let pi = idr.pool.len();
        idr.pool.push(IdrEnt {
            isoent,
            noff,
            rename_num: 0,
            avail: None,
        });
        let item = self.idr_item(pi, isoent);
        if let Err(item) = idr.tree.insert_node(item) {
            if let Some(n) = idr.tree.find_node(&item) {
                // this `idrent' needs to rename.
                let target = idr.tree.get(n).pool;
                idr.pool[pi].avail = Some(target);
                idr.wait_list.push(pi);
            }
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5903
    fn idr_extend_identifier(&mut self, isoent: usize, noff: i32, numsize: i32, nullsize: i32) {
        let e = &mut self.ents[isoent];
        let wnp_ext_off = e.ext_off;
        if noff + numsize != wnp_ext_off {
            let id = e.identifier.get_or_insert_with(Vec::new);
            // Extend the filename; foo.c --> foo___.c
            let src = wnp_ext_off.max(0) as usize;
            let dst = (noff + numsize).max(0) as usize;
            let n = (e.ext_len + nullsize) as usize;
            if id.len() < dst + n.max(src + n) {
                id.resize(dst + n.max(src + n) + 8, 0);
            }
            id.copy_within(src..src + n, dst);
            e.ext_off = noff + numsize;
            e.id_len = e.ext_off + e.ext_len;
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:5920
    fn idr_resolve(&mut self, idr: &mut Idr, fsetnum: fn(&mut [u8], i32)) {
        let waits = idr.wait_list.clone();
        for w in waits {
            let isoent = idr.pool[w].isoent;
            let noff = idr.pool[w].noff;
            self.idr_extend_identifier(isoent, noff, idr.num_size, idr.null_size);
            let avail = idr.pool[w].avail.unwrap_or(w);
            loop {
                let num = idr.pool[avail].rename_num;
                idr.pool[avail].rename_num += 1;
                {
                    let id = self.ents[isoent].identifier.get_or_insert_with(Vec::new);
                    let off = noff.max(0) as usize;
                    if id.len() < off + 6 {
                        id.resize(off + 6, 0);
                    }
                    fsetnum(&mut id[off..], num);
                }
                let item = self.idr_item(w, isoent);
                if idr.tree.insert_node(item).is_ok() {
                    break;
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Identifier generation
    // ---------------------------------------------------------------------------------------

    // C: libarchive/archive_write_set_format_iso9660.c:5979
    fn isoent_gen_iso9660_identifier(
        &mut self,
        _ar: &mut ArchiveWrite,
        isoent: usize,
        idr: &mut Idr,
    ) -> Status {
        if self.ents[isoent].children.cnt == 0 {
            return Status::Ok;
        }

        let allow_ldots;
        let allow_multidot;
        let allow_period;
        let allow_vernum;
        let fnmax: i32;
        let ffmax: i32;
        let dnmax: i32;
        if self.opt.iso_level <= 3 {
            allow_ldots = false;
            allow_multidot = false;
            allow_period = true;
            allow_vernum = self.opt.allow_vernum;
            if self.opt.iso_level == 1 {
                fnmax = 8;
                ffmax = 12; // fnmax + '.' + 3
                dnmax = 8;
            } else {
                fnmax = 30;
                ffmax = 31;
                dnmax = 31;
            }
        } else {
            allow_ldots = true;
            allow_multidot = true;
            allow_period = false;
            allow_vernum = false;
            if self.opt.rr != 0 {
                // MDR : The maximum size of Directory Record(254).
                // DRL : A Directory Record Length(33).
                // CE  : A size of SUSP CE System Use Entry(28).
                // MDR - DRL - CE = 254 - 33 - 28 = 193.
                fnmax = 193;
                ffmax = 193;
                dnmax = 193;
            } else {
                // XA  : CD-ROM XA System Use Extension Information(14).
                // MDR - DRL - XA = 254 - 33 -14 = 207.
                fnmax = 207;
                ffmax = 207;
                dnmax = 207;
            }
        }

        Self::idr_start(
            idr,
            3,
            1,
            RbTreeOps {
                compare_nodes: cmp_node_iso9660,
                compare_key: cmp_key_iso9660,
            },
        );

        let mut cur = self.ents[isoent].children.first;
        while let Some(np) = cur {
            cur = self.ents[np].chnext;
            let bn = self.files[self.ents[np].file].basename.clone();
            let l = bn.len() as i32;
            let mut buf = vec![0u8; bn.len() + 31 + 2 + 1 + 8];
            buf[..bn.len()].copy_from_slice(&bn);

            let mut dot: Option<usize> = None;
            let mut xdot: Option<usize> = None;
            let mut pi = 0usize;
            if !allow_ldots {
                // If there is a '.' character at the first byte, it has to be replaced by '_'.
                if buf[0] == b'.' {
                    buf[0] = b'_';
                    pi = 1;
                }
            }
            while buf[pi] != 0 {
                let c = buf[pi];
                if c & 0x80 != 0 {
                    buf[pi] = b'_';
                    pi += 1;
                    continue;
                }
                if idr.char_map[c as usize] != 0 {
                    // if iso-level is '4', a character '.' is allowed by char_map.
                    if c == b'.' {
                        xdot = dot;
                        dot = Some(pi);
                    }
                    pi += 1;
                    continue;
                }
                if c.is_ascii_lowercase() {
                    buf[pi] = c - (b'a' - b'A');
                    pi += 1;
                    continue;
                }
                if c == b'.' {
                    xdot = dot;
                    dot = Some(pi);
                    if allow_multidot {
                        pi += 1;
                        continue;
                    }
                }
                buf[pi] = b'_';
                pi += 1;
            }
            let is_dir = self.ents[np].dir;
            let mut ext_off: i32;
            match dot {
                None => {
                    let nammax = if is_dir { dnmax } else { fnmax };
                    if l > nammax {
                        buf[nammax as usize] = 0;
                        ext_off = nammax;
                    } else {
                        ext_off = l;
                    }
                }
                Some(d) => {
                    buf[d] = b'.';
                    ext_off = d as i32;

                    if self.opt.iso_level == 1 {
                        if d <= 8 {
                            if strlen_from(&buf, d) > 4 {
                                // A length of a file extension must be less than 4
                                buf[d + 4] = 0;
                            }
                        } else {
                            buf[8] = buf[d];
                            buf[9] = buf[d + 1];
                            buf[10] = buf[d + 2];
                            buf[11] = buf[d + 3];
                            buf[12] = 0;
                            ext_off = 8;
                        }
                    } else if is_dir {
                        if l > dnmax {
                            buf[dnmax as usize] = 0;
                            if ext_off > dnmax {
                                ext_off = dnmax;
                            }
                        }
                    } else if l > ffmax {
                        let mut extlen = strlen_from(&buf, d) as i32;
                        let xdoff = match xdot {
                            Some(x) => x as i32,
                            None => 0,
                        };

                        if extlen > 1 && xdoff < fnmax - 1 {
                            if extlen > ffmax {
                                extlen = ffmax;
                            }
                            let mut off = ffmax - extlen;
                            if off == 0 {
                                // A dot('.') character doesn't place to the first byte of identifier.
                                off += 1;
                                extlen -= 1;
                            }
                            buf.copy_within(d..d + extlen as usize, off as usize);
                            buf[ffmax as usize] = 0;
                            ext_off = off;
                        } else {
                            buf[fnmax as usize] = 0;
                            ext_off = fnmax;
                        }
                    }
                }
            }
            // Save an offset of a file name extension to sort files.
            let ext_len = strlen_from(&buf, ext_off as usize) as i32;
            let l2 = ext_off + ext_len;

            // Make an offset of the number which is used to be set hexadecimal number to avoid
            // duplicate identifier.
            let noff: i32 = if self.opt.iso_level == 1 {
                if ext_off >= 5 {
                    5
                } else {
                    ext_off
                }
            } else if l2 == ffmax {
                ext_off - 3
            } else if l2 == ffmax - 1 {
                ext_off - 2
            } else if l2 == ffmax - 2 {
                ext_off - 1
            } else {
                ext_off
            };
            {
                let e = &mut self.ents[np];
                e.identifier = Some(buf);
                e.ext_off = ext_off;
                e.ext_len = ext_len;
                e.id_len = l2;
            }
            // Register entry to the identifier resolver.
            self.idr_register(idr, np, noff);
        }

        // Resolve duplicate identifier.
        self.idr_resolve(idr, idr_set_num);

        // Add a period and a version number to identifiers.
        let mut cur = self.ents[isoent].children.first;
        while let Some(np) = cur {
            cur = self.ents[np].chnext;
            let e = &mut self.ents[np];
            if !e.dir && e.rr_child.is_none() {
                let id = e.identifier.get_or_insert_with(Vec::new);
                let mut p = (e.ext_off + e.ext_len) as usize;
                if id.len() < p + 4 {
                    id.resize(p + 4, 0);
                }
                if e.ext_len == 0 && allow_period {
                    id[p] = b'.';
                    p += 1;
                    e.ext_len = 1;
                }
                if e.ext_len == 1 && !allow_period {
                    p -= 1;
                    id[p] = 0;
                    e.ext_len = 0;
                }
                e.id_len = e.ext_off + e.ext_len;
                if allow_vernum {
                    id[p] = b';';
                    id[p + 1] = b'1';
                    p += 2;
                    e.id_len += 2;
                }
                id[p] = 0;
            } else {
                e.id_len = e.ext_off + e.ext_len;
            }
            e.mb_len = e.id_len;
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:6229
    fn isoent_gen_joliet_identifier(
        &mut self,
        ar: &mut ArchiveWrite,
        isoent: usize,
        idr: &mut Idr,
    ) -> Status {
        if self.ents[isoent].children.cnt == 0 {
            return Status::Ok;
        }

        let ffmax: usize = if self.opt.joliet == OPT_JOLIET_LONGNAME {
            206
        } else {
            128
        };

        Self::idr_start(
            idr,
            6,
            2,
            RbTreeOps {
                compare_nodes: cmp_node_joliet,
                compare_key: cmp_key_joliet,
            },
        );

        let mut parent_len: usize = 1;
        let mut np = isoent;
        while self.ents[np].parent != np {
            parent_len += self.ents[np].mb_len as usize + 1;
            np = self.ents[np].parent;
        }

        let mut cur = self.ents[isoent].children.first;
        while let Some(np) = cur {
            cur = self.ents[np].chnext;
            let file = self.ents[np].file;
            let u16name = self.files[file].basename_utf16.clone();
            let mut l = u16name.len();
            if l > ffmax {
                l = ffmax;
            }

            let mut p = vec![0u8; (l + 1) * 2 + 16];
            p[..l].copy_from_slice(&u16name[..l]);
            // p[l] = p[l + 1] = 0 (already zero)

            let mut lt = l;
            let mut dot = l;
            let mut pi = 0usize;
            while lt > 0 {
                if !joliet_allowed_char(p[pi], p[pi + 1]) {
                    crate::endian::archive_be16enc(&mut p[pi..], 0x005F); // '_'
                } else if p[pi] == 0 && p[pi + 1] == 0x2E {
                    // '.'
                    dot = pi;
                }
                pi += 2;
                lt = lt.saturating_sub(2);
            }
            let ext_off = dot as i32;
            let ext_len = l as i32 - ext_off;
            let id_len = l as i32;
            let basename_len = self.files[file].basename.len();

            // Get a length of MBS of a full-pathname.
            let mb_len: i32;
            if u16name.len() > ffmax {
                self.mbs
                    .strncpy_l(&p[..l], l, self.sconv_from_utf16be.as_ref());
                mb_len = self.mbs.len() as i32;
            } else {
                mb_len = basename_len as i32;
            }

            {
                let e = &mut self.ents[np];
                e.identifier = Some(p);
                e.ext_off = ext_off;
                e.ext_len = ext_len;
                e.id_len = id_len;
                e.mb_len = mb_len;
            }

            // If a length of full-pathname is longer than 240 bytes, it violates Joliet
            // extensions regulation.
            if parent_len > 240 || mb_len > 240 || parent_len + mb_len as usize > 240 {
                let pn = String::from_utf8_lossy(self.files[file].entry.pathname().unwrap_or(b""))
                    .into_owned();
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "The regulation of Joliet extensions; A length of a full-pathname of `{}' is longer than 240 bytes, (p={}, b={})",
                    pn,
                    parent_len as i32,
                    mb_len
                );
                return Status::Fatal;
            }

            // Make an offset of the number which is used to be set hexadecimal number to avoid
            // duplicate identifier.
            let lu = l;
            let noff = if lu == ffmax {
                ext_off - 6
            } else if lu == ffmax - 2 {
                ext_off - 4
            } else if lu == ffmax - 4 {
                ext_off - 2
            } else {
                ext_off
            };
            // Register entry to the identifier resolver.
            self.idr_register(idr, np, noff);
        }

        // Resolve duplicate identifier with Joliet Volume.
        self.idr_resolve(idr, idr_set_num_beutf16);

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:6528
    fn isoent_make_sorted_files(&mut self, isoent: usize, idr: &Idr) -> Status {
        let children: Vec<usize> = idr
            .tree
            .iter()
            .map(|(_, it)| idr.pool[it.pool].isoent)
            .collect();
        self.ents[isoent].children_sorted = children;
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:6554
    fn isoent_traverse_tree(&mut self, ar: &mut ArchiveWrite, v: usize) -> Status {
        let mut idr = self.idr_init(v);
        let mut np = self.vdds[v].rootent;
        let mut depth = 0;
        let joliet = self.vdds[v].vdd_type == VddType::Joliet;
        loop {
            let file = self.ents[np].file;
            if self.ents[np].virtual_ && !self.files[file].entry.mtime_is_set() {
                // Set properly times to virtual directory
                let bt = self.birth_time;
                let e = &mut self.files[file].entry;
                e.set_mtime(bt, 0);
                e.set_atime(bt, 0);
                e.set_ctime(bt, 0);
            }
            if self.ents[np].children.first.is_some() {
                if !joliet && self.opt.rr == 0 && depth + 1 >= self.vdds[v].max_depth {
                    if self.ents[np].children.cnt > 0 {
                        self.directories_too_deep = Some(np);
                    }
                } else {
                    // Generate Identifier
                    let r = if joliet {
                        self.isoent_gen_joliet_identifier(ar, np, &mut idr)
                    } else {
                        self.isoent_gen_iso9660_identifier(ar, np, &mut idr)
                    };
                    if r < Status::Ok {
                        return r;
                    }
                    let r = self.isoent_make_sorted_files(np, &idr);
                    if r < Status::Ok {
                        return r;
                    }

                    if let Some(s) = self.ents[np].subdirs.first {
                        if depth + 1 < self.vdds[v].max_depth {
                            // Enter to sub directories.
                            np = s;
                            depth += 1;
                            continue;
                        }
                    }
                }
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

    // C: libarchive/archive_write_set_format_iso9660.c:6627
    fn isoent_collect_dirs(&mut self, v: usize, rootent: Option<usize>, depth: i32) {
        let rootent = rootent.unwrap_or(self.vdds[v].rootent);
        let mut depth = depth;
        let mut np = rootent;
        loop {
            // Register current directory to pathtable.
            if let Some(pt) = self.vdds[v].pathtbl.get_mut(depth as usize) {
                pt.list.push(np);
            }

            if let Some(s) = self.ents[np].subdirs.first {
                if depth + 1 < self.vdds[v].max_depth {
                    // Enter to sub directories.
                    np = s;
                    depth += 1;
                    continue;
                }
            }
            while np != rootent {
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
            if np == rootent {
                break;
            }
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:6664
    fn isoent_rr_move_dir(
        &mut self,
        ar: &mut ArchiveWrite,
        rr_moved: &mut Option<usize>,
        curent: usize,
    ) -> Result<usize, Status> {
        let rrmoved = match *rr_moved {
            Some(r) => r,
            None => {
                let rootent = self.vdds[PRIMARY].rootent;
                // There isn't rr_move entry. Create rr_move entry and insert it into the root
                // entry.
                let rrmoved = match self.isoent_create_virtual_dir(ar, b"rr_moved") {
                    Some(r) => r,
                    None => {
                        ar.set_error(ENOMEM, "Can't allocate memory");
                        return Err(Status::Fatal);
                    }
                };
                // Add "rr_moved" entry to the root entry.
                self.isoent_add_child_head(rootent, rrmoved);
                let rf = self.ents[rootent].file;
                let n = self.files[rf].entry.nlink();
                self.files[rf].entry.set_nlink(n + 1);
                // Register "rr_moved" entry to second level pathtable.
                if let Some(pt) = self.vdds[PRIMARY].pathtbl.get_mut(1) {
                    pt.list.push(rrmoved);
                }
                // Save rr_moved.
                *rr_moved = Some(rrmoved);
                rrmoved
            }
        };
        // Make a clone of curent which is going to be relocated to rr_moved.
        let mvent = self.isoent_clone(curent);
        // linking..  and use for creating "CL", "PL" and "RE"
        self.ents[mvent].rr_parent = Some(self.ents[curent].parent);
        self.ents[curent].rr_child = Some(mvent);
        // Move subdirectories from the curent to mvent
        if let Some(first) = self.ents[curent].children.first {
            self.ents[mvent].children.first = Some(first);
            self.ents[mvent].children.last = self.ents[curent].children.last;
        }
        let mut c = self.ents[mvent].children.first;
        while let Some(n) = c {
            self.ents[n].parent = mvent;
            c = self.ents[n].chnext;
        }
        self.ents[mvent].children.cnt = self.ents[curent].children.cnt;
        // The moved entries keep the (shared) name lookup table of the old parent.
        self.ents[mvent].child_map = std::mem::take(&mut self.ents[curent].child_map);
        self.ents[curent].children = IsoList::default();

        if let Some(first) = self.ents[curent].subdirs.first {
            self.ents[mvent].subdirs.first = Some(first);
            self.ents[mvent].subdirs.last = self.ents[curent].subdirs.last;
        }
        self.ents[mvent].subdirs.cnt = self.ents[curent].subdirs.cnt;
        self.ents[curent].subdirs = IsoList::default();

        // The mvent becomes a child of the rr_moved entry.
        if !self.isoent_add_child_tail(rrmoved, mvent) {
            // DEVIATION: the C leaves `mvent->parent` NULL here (a later NULL dereference).
            self.ents[mvent].parent = rrmoved;
        }
        let rf = self.ents[rrmoved].file;
        let n = self.files[rf].entry.nlink();
        self.files[rf].entry.set_nlink(n + 1);
        // This entry which relocated to the rr_moved directory has to set the flag as a file.
        // See also RRIP 4.1.5.1 Description of the "CL" System Use Entry.
        self.ents[curent].dir = false;

        Ok(mvent)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:6745
    fn isoent_rr_move(&mut self, ar: &mut ArchiveWrite) -> Status {
        let pti = (MAX_DEPTH - 1) as usize;
        // There aren't level 8 directories reaching a deeper level.
        if self.vdds[PRIMARY]
            .pathtbl
            .get(pti)
            .is_none_or(|p| p.list.is_empty())
        {
            return Status::Ok;
        }

        let rootent = self.vdds[PRIMARY].rootent;
        // If "rr_moved" directory is already existing, we have to use it.
        let mut rr_moved = self.isoent_find_child(rootent, b"rr_moved");
        if let Some(r) = rr_moved {
            if Some(r) != self.ents[rootent].children.first {
                // It's necessary that rr_move is the first entry of the root.
                // Remove "rr_moved" entry from children chain.
                self.isoent_remove_child(rootent, r);

                // Add "rr_moved" entry into the head of children chain.
                self.isoent_add_child_head(rootent, r);
            }
        }

        // Check level 8 path_table. If find out sub directory entries, that entries move to
        // rr_move.
        let mut i = 0usize;
        while i < self.vdds[PRIMARY].pathtbl[pti].list.len() {
            let last = self.vdds[PRIMARY].pathtbl[pti].list.len() - 1;
            while i < self.vdds[PRIMARY].pathtbl[pti].list.len() {
                let np = self.vdds[PRIMARY].pathtbl[pti].list[i];
                i += 1;
                if !self.ents[np].dir {
                    continue;
                }
                let mut mvent = self.ents[np].subdirs.first;
                while let Some(m) = mvent {
                    let newent = match self.isoent_rr_move_dir(ar, &mut rr_moved, m) {
                        Ok(n) => n,
                        Err(s) => return s,
                    };
                    self.isoent_collect_dirs(PRIMARY, Some(newent), 2);
                    mvent = self.ents[m].drnext;
                }
            }
            // If new entries are added to level 8 path_talbe, its sub directory entries move to
            // rr_move too.
            i = last + 1;
        }

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:6917
    fn isoent_make_path_table_2(&mut self, v: usize, depth: usize, dir_number: &mut i32) -> Status {
        if self.vdds[v].pathtbl[depth].list.is_empty() {
            self.vdds[v].pathtbl[depth].sorted = Vec::new();
            return Status::Ok;
        }
        let mut enttbl = self.vdds[v].pathtbl[depth].list.clone();
        {
            let ents = &self.ents;
            match self.vdds[v].vdd_type {
                VddType::Primary | VddType::Enhanced => {
                    enttbl.sort_by(|&a, &b| compare_path_table(ents, a, b).cmp(&0));
                }
                VddType::Joliet => {
                    enttbl.sort_by(|&a, &b| compare_path_table_joliet(ents, a, b).cmp(&0));
                }
            }
        }
        for &e in &enttbl {
            self.ents[e].dir_number = *dir_number;
            *dir_number += 1;
        }
        self.vdds[v].pathtbl[depth].sorted = enttbl;

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:6969
    fn isoent_alloc_path_table(&mut self, v: usize, max_depth: i32) {
        self.vdds[v].max_depth = max_depth;
        self.vdds[v].pathtbl = (0..max_depth).map(|_| PathTable::default()).collect();
    }

    // C: libarchive/archive_write_set_format_iso9660.c:6994
    pub(super) fn isoent_make_path_table(&mut self, ar: &mut ArchiveWrite) -> Status {
        // Init Path Table.
        if self.dircnt_max >= MAX_DEPTH && (!self.opt.limit_depth || self.opt.iso_level == 4) {
            self.isoent_alloc_path_table(PRIMARY, self.dircnt_max + 1);
        } else {
            // The number of levels in the hierarchy cannot exceed eight.
            self.isoent_alloc_path_table(PRIMARY, MAX_DEPTH);
        }
        if self.opt.joliet != 0 {
            self.isoent_alloc_path_table(JOLIET, self.dircnt_max + 1);
        }

        // Step 0.
        // - Collect directories for primary and joliet.
        self.isoent_collect_dirs(PRIMARY, None, 0);
        if self.opt.joliet != 0 {
            self.isoent_collect_dirs(JOLIET, None, 0);
        }
        // Rockridge; move deeper depth directories to rr_moved.
        if self.opt.rr != 0 {
            let r = self.isoent_rr_move(ar);
            if r < Status::Ok {
                return r;
            }
        }

        // Update nlink.
        self.isofile_connect_hardlink_files();

        // Step 1.
        // - Renew a value of the depth of that directories.
        // - Resolve hardlinks.
        // - Convert pathnames to ISO9660 name or UCS2(joliet).
        // - Sort files by each directory.
        let r = self.isoent_traverse_tree(ar, PRIMARY);
        if r < Status::Ok {
            return r;
        }
        if self.opt.joliet != 0 {
            let r = self.isoent_traverse_tree(ar, JOLIET);
            if r < Status::Ok {
                return r;
            }
        }

        // Step 2.
        // - Sort directories.
        // - Assign all directory number.
        let mut dir_number = 1;
        for depth in 0..self.vdds[PRIMARY].max_depth as usize {
            let r = self.isoent_make_path_table_2(PRIMARY, depth, &mut dir_number);
            if r < Status::Ok {
                return r;
            }
        }
        if self.opt.joliet != 0 {
            dir_number = 1;
            for depth in 0..self.vdds[JOLIET].max_depth as usize {
                let r = self.isoent_make_path_table_2(JOLIET, depth, &mut dir_number);
                if r < Status::Ok {
                    return r;
                }
            }
        }
        if self.opt.limit_dirs && dir_number > 0xffff {
            // Maximum number of directories is 65535(0xffff) doe to size(16bit) of Parent
            // Directory Number of the Path Table. See also ISO9660 Standard 9.4.
            archive_set_error!(
                ar,
                ARCHIVE_ERRNO_MISC,
                "Too many directories({}) over 65535.",
                dir_number
            );
            return Status::Fatal;
        }

        // Get the size of the Path Table.
        self.calculate_path_table_size(PRIMARY);
        if self.opt.joliet != 0 {
            self.calculate_path_table_size(JOLIET);
        }

        Status::Ok
    }

    // ---------------------------------------------------------------------------------------
    // El Torito
    // ---------------------------------------------------------------------------------------

    // C: libarchive/archive_write_set_format_iso9660.c:7095
    pub(super) fn isoent_find_out_boot_file(
        &mut self,
        ar: &mut ArchiveWrite,
        rootent: usize,
    ) -> Status {
        // Find a isoent of the boot file.
        let name = self.el_torito.boot_filename.clone();
        self.el_torito.boot = self.isoent_find_entry(rootent, &name);
        match self.el_torito.boot {
            None => {
                archive_set_error!(
                    ar,
                    ARCHIVE_ERRNO_MISC,
                    "Can't find the boot image file ``{}''",
                    String::from_utf8_lossy(cstr(&name))
                );
                Status::Fatal
            }
            Some(b) => {
                let f = self.ents[b].file;
                self.files[f].boot = Boot::Image;
                Status::Ok
            }
        }
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7113
    pub(super) fn isoent_create_boot_catalog(
        &mut self,
        ar: &mut ArchiveWrite,
        _rootent: usize,
    ) -> Status {
        // Create the entry which is the "boot.catalog" file.
        let file = self.isofile_new(None);
        let bt = self.birth_time;
        {
            let name = self.el_torito.catalog_filename.clone();
            let e = &mut self.files[file].entry;
            e.set_pathname(name);
            e.set_size(LOGICAL_BLOCK_SIZE as i64);
            e.set_mtime(bt, 0);
            e.set_atime(bt, 0);
            e.set_ctime(bt, 0);
            e.set_uid(getuid());
            e.set_gid(getgid());
            e.set_mode(AE_IFREG | 0o444);
            e.set_nlink(1);
        }

        if self.isofile_gen_utility_names(ar, file) < Status::Warn {
            return Status::Fatal;
        }
        self.files[file].boot = Boot::Catalog;
        self.files[file].contents[0].size = LOGICAL_BLOCK_SIZE as i64;

        let ie = self.isoent_new(file);
        self.ents[ie].virtual_ = true;

        // Add the "boot.catalog" entry into tree
        let mut isoent = Some(ie);
        if self.isoent_tree(ar, &mut isoent) != Status::Ok {
            return Status::Fatal;
        }

        self.el_torito.catalog = isoent;
        // Get a boot media type.
        let boot_size = self
            .el_torito
            .boot
            .map(|b| self.files[self.ents[b].file].entry.size())
            .unwrap_or(0);
        match self.opt.boot_type {
            OPT_BOOT_TYPE_NO_EMU => self.el_torito.media_type = BOOT_MEDIA_NO_EMULATION,
            OPT_BOOT_TYPE_HARD_DISK => self.el_torito.media_type = BOOT_MEDIA_HARD_DISK,
            OPT_BOOT_TYPE_FD => {
                if boot_size <= FD_1_2M_SIZE {
                    self.el_torito.media_type = BOOT_MEDIA_1_2M_DISKETTE;
                } else if boot_size <= FD_1_44M_SIZE {
                    self.el_torito.media_type = BOOT_MEDIA_1_44M_DISKETTE;
                } else if boot_size <= FD_2_88M_SIZE {
                    self.el_torito.media_type = BOOT_MEDIA_2_88M_DISKETTE;
                } else {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_MISC,
                        "Boot image file(``{}'') size is too big for fd type.",
                        String::from_utf8_lossy(cstr(&self.el_torito.boot_filename))
                    );
                    return Status::Fatal;
                }
            }
            _ => {
                // Try detecting a media type of the boot image.
                if boot_size == FD_1_2M_SIZE {
                    self.el_torito.media_type = BOOT_MEDIA_1_2M_DISKETTE;
                } else if boot_size == FD_1_44M_SIZE {
                    self.el_torito.media_type = BOOT_MEDIA_1_44M_DISKETTE;
                } else if boot_size == FD_2_88M_SIZE {
                    self.el_torito.media_type = BOOT_MEDIA_2_88M_DISKETTE;
                } else {
                    // We cannot decide whether the boot image is hard-disk.
                    self.el_torito.media_type = BOOT_MEDIA_NO_EMULATION;
                }
            }
        }

        // Get a system type.
        // TODO: `El Torito' specification says "A copy of byte 5 from the Partition Table found
        //       in the boot image".
        self.el_torito.system_type = 0;

        // Get an ID.
        if self.opt.publisher {
            self.el_torito.id = self.publisher_identifier.clone();
        }

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7253
    /// Make a boot catalog image data.
    pub(super) fn make_boot_catalog(&mut self, ar: &mut ArchiveWrite) -> Status {
        let bp = self.wb_buffptr();
        let load_rba = match self.el_torito.boot {
            Some(b) => self.files[self.ents[b].file].contents[0].location,
            None => 0,
        };
        let el = &self.el_torito;
        let block = &mut self.wbuff[bp..bp + LOGICAL_BLOCK_SIZE];
        block.fill(0);
        // Validation Entry
        // Header ID
        block[0] = 1;
        // Platform ID
        block[1] = el.platform_id;
        // Reserved
        block[2] = 0;
        block[3] = 0;
        // ID
        if !el.id.is_empty() {
            let id = cstr(&el.id);
            let n = id.len().min(23);
            block[4..4 + n].copy_from_slice(&id[..n]);
        }
        block[27] = 0;
        // Checksum
        block[28] = 0;
        block[29] = 0;
        // Key
        block[30] = 0x55;
        block[31] = 0xAA;

        let mut sum: u16 = 0;
        for i in 0..16 {
            sum = sum.wrapping_add(crate::endian::archive_le16dec(&block[i * 2..]));
        }
        set_num_721(&mut block[28..], (!sum).wrapping_add(1));

        // Initial/Default Entry
        let p = &mut block[32..];
        // Boot Indicator
        p[0] = 0x88;
        // Boot media type
        p[1] = el.media_type;
        // Load Segment
        if el.media_type == BOOT_MEDIA_NO_EMULATION {
            set_num_721(&mut p[2..], el.boot_load_seg);
        } else {
            set_num_721(&mut p[2..], 0);
        }
        // System Type
        p[4] = el.system_type;
        // Unused
        p[5] = 0;
        // Sector Count
        if el.media_type == BOOT_MEDIA_NO_EMULATION {
            set_num_721(&mut p[6..], el.boot_load_size);
        } else {
            set_num_721(&mut p[6..], 1);
        }
        // Load RBA
        set_num_731(&mut p[8..], load_rba);
        // Unused
        p[12..32].fill(0);

        self.wb_consume(ar, LOGICAL_BLOCK_SIZE)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7320
    pub(super) fn setup_boot_information(&mut self, ar: &mut ArchiveWrite) -> Status {
        let np = match self.el_torito.boot {
            Some(n) => n,
            None => return Status::Ok,
        };
        let file = self.ents[np].file;
        let off = self.files[file].contents[0].offset_of_temp;
        self.temp_seek(off + 64);
        let mut size = self.files[file].entry.size() - 64;
        if size <= 0 {
            archive_set_error!(ar, 0, "Boot file({}) is too small", size + 64);
            return Status::Fatal;
        }
        let mut sum: u32 = 0;
        // The C buffer persists across reads; bytes past a short final read are stale.
        let mut buff = [0u8; 4096];
        while size > 0 {
            let rsize = if size > buff.len() as i64 {
                buff.len()
            } else {
                size as usize
            };
            let rs = match self.temp_fd.as_mut() {
                Some(f) => f.read(&mut buff[..rsize]),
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
            let mut i = 0;
            while i < rs {
                sum = sum.wrapping_add(crate::endian::archive_le32dec(&buff[i..]));
                i += 4;
            }
            size -= rs as i64;
        }
        // Set the location of Primary Volume Descriptor.
        set_num_731(&mut buff[0..], SYSTEM_AREA_BLOCK as u32);
        // Set the location of the boot file.
        set_num_731(&mut buff[4..], self.files[file].contents[0].location);
        // Set the size of the boot file.
        let mut size = fd_boot_image_size(self.el_torito.media_type) as i64;
        if size == 0 {
            size = self.files[file].entry.size();
        }
        set_num_731(&mut buff[8..], size as u32);
        // Set the sum of the boot file.
        set_num_731(&mut buff[12..], sum);
        // Clear reserved bytes.
        buff[16..56].fill(0);

        // Overwrite the boot file.
        self.temp_seek(off + 8);
        Self::write_to_temp(&mut self.temp_fd, ar, &buff[..56])
    }
}

// C: libarchive/archive_write_set_format_iso9660.c:7235
/// If a media type is floppy, return its image size. otherwise return 0.
fn fd_boot_image_size(media_type: u8) -> usize {
    match media_type {
        BOOT_MEDIA_1_2M_DISKETTE => FD_1_2M_SIZE as usize,
        BOOT_MEDIA_1_44M_DISKETTE => FD_1_44M_SIZE as usize,
        BOOT_MEDIA_2_88M_DISKETTE => FD_2_88M_SIZE as usize,
        _ => 0,
    }
}
