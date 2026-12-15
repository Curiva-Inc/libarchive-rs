//! Directory Records, SUSP/RRIP System Use entries and extra (CE) records.
//!
//! C: libarchive/archive_write_set_format_iso9660.c:2582-3608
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

/// C: `enum dir_rec_type`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DirRecType {
    /// Stored in Volume Descriptor.
    Vd,
    /// Stored as Current Directory.
    Self_,
    /// Stored as Parent Directory.
    Parent,
    /// Stored as Child.
    Normal,
}

const DR_SAFETY: i32 = RR_CE_SIZE;
const DR_LIMIT: i32 = 254 - DR_SAFETY;

const RR_USE_PX: u8 = 0x01;
const RR_USE_PN: u8 = 0x02;
const RR_USE_SL: u8 = 0x04;
const RR_USE_NM: u8 = 0x08;
const RR_USE_CL: u8 = 0x10;
const RR_USE_PL: u8 = 0x20;
const RR_USE_RE: u8 = 0x40;
const RR_USE_TF: u8 = 0x80;

const TF_CREATION: u8 = 0x01;
const TF_MODIFY: u8 = 0x02;
const TF_ACCESS: u8 = 0x04;
const TF_ATTRIBUTES: u8 = 0x08;

/// Where a C `bp` pointer points: the Directory Record being built (`Dr`, the scratch buffer) or an
/// extra record of directory `ent`. `bp[k]` is `array[idx + k]` (see [`ExtrRec`]).
#[derive(Clone, Copy)]
enum Tgt {
    Dr,
    Extr { ent: usize, rec: usize },
}

#[derive(Clone, Copy)]
struct Bp {
    tgt: Tgt,
    idx: usize,
}

impl Bp {
    fn add(self, n: i32) -> Bp {
        Bp {
            tgt: self.tgt,
            idx: self.idx + n as usize,
        }
    }
}

/// C: `struct ctl_extr_rec`.
struct Ctl {
    use_extr: bool,
    bp: Option<Bp>,
    /// The directory whose extra record list is used (`isoent->parent`).
    pent: usize,
    ce_ptr: Option<Bp>,
    cur_len: i32,
    dr_len: i32,
    limit: i32,
    extr_off: i32,
    extr_loc: i32,
}

struct Rr<'a> {
    iso: &'a Iso9660,
    /// The Directory Record scratch buffer (`dr[1]` is `p[0]`), `None` when only sizing.
    dr: Option<&'a mut [u8]>,
    extr: &'a mut Vec<ExtrList>,
}

impl Rr<'_> {
    fn wr(&mut self, bp: Bp, k: usize, v: u8) {
        match bp.tgt {
            Tgt::Dr => {
                if let Some(dr) = self.dr.as_deref_mut() {
                    dr[bp.idx + k] = v;
                }
            }
            Tgt::Extr { ent, rec } => {
                self.extr[ent].recs[rec].buf[bp.idx + k] = v;
            }
        }
    }

    fn wr_n(&mut self, bp: Bp, k: usize, v: &[u8]) {
        for (i, &b) in v.iter().enumerate() {
            self.wr(bp, k + i, b);
        }
    }

    fn num733(&mut self, bp: Bp, k: usize, v: u32) {
        let mut b = [0u8; 8];
        set_num_733(&mut b, v);
        self.wr_n(bp, k, &b);
    }

    /// C: `set_SUSP_CE` (`bp` here is the C `p - 1`).
    fn set_susp_ce(&mut self, bp: Bp, location: i32, offset: i32, size: i32) {
        self.wr(bp, 1, b'C');
        self.wr(bp, 2, b'E');
        self.wr(bp, 3, RR_CE_SIZE as u8); // length
        self.wr(bp, 4, 1); // version
        self.num733(bp, 5, location as u32);
        self.num733(bp, 13, offset as u32);
        self.num733(bp, 21, size as u32);
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2622
    fn extra_open_record(
        &mut self,
        bp: Option<Bp>,
        dr_len: i32,
        isoent: usize,
    ) -> (Option<Bp>, Ctl) {
        let ctl = Ctl {
            use_extr: false,
            bp,
            pent: self.iso.ents[isoent].parent,
            ce_ptr: None,
            cur_len: dr_len,
            dr_len,
            limit: DR_LIMIT,
            extr_off: 0,
            extr_loc: 0,
        };
        (bp.map(|b| b.add(dr_len)), ctl)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2638
    fn extra_close_record(&mut self, ctl: &mut Ctl, ce_size: i32) {
        let mut padding = 0;

        if ce_size > 0 {
            self.extra_tell_used_size(ctl, ce_size);
        }
        // Padding.
        if ctl.cur_len & 0x01 != 0 {
            ctl.cur_len += 1;
            if let Some(b) = ctl.bp {
                self.wr(b, ctl.cur_len as usize, 0);
            }
            padding = 1;
        }
        if ctl.use_extr {
            if let Some(ce) = ctl.ce_ptr {
                self.set_susp_ce(ce, ctl.extr_loc, ctl.extr_off, ctl.cur_len - padding);
            }
        } else {
            ctl.dr_len = ctl.cur_len;
        }
    }

    fn extra_space(ctl: &Ctl) -> i32 {
        ctl.limit - ctl.cur_len
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2662
    fn extra_next_record(&mut self, ctl: &mut Ctl, length: i32) -> Option<Bp> {
        let cur_len = ctl.cur_len; // save cur_len

        // Close the current extra record or Directory Record.
        self.extra_close_record(ctl, RR_CE_SIZE);

        // Get a next extra record.
        ctl.use_extr = true;
        if let Some(b) = ctl.bp {
            // Storing data into an extra record.
            // Save the pointer where a CE extension will be stored to (as C's `p - 1`).
            ctl.ce_ptr = Some(b.add(cur_len));
            let mut limit = 0;
            let mut off = 0;
            let mut loc = 0;
            let (rec, idx) =
                self.extra_get_record(ctl.pent, &mut limit, Some(&mut off), Some(&mut loc));
            ctl.limit = limit;
            ctl.extr_off = off;
            ctl.extr_loc = loc;
            // the base of bp offset is 1.
            ctl.bp = Some(Bp {
                tgt: Tgt::Extr { ent: ctl.pent, rec },
                idx,
            });
        } else {
            // Calculating the size of an extra record.
            let mut limit = 0;
            let _ = self.extra_get_record(ctl.pent, &mut limit, None, None);
            ctl.limit = limit;
        }
        ctl.cur_len = 0;
        // Check if an extra record is almost full. If so, get a next one.
        if Self::extra_space(ctl) < length {
            let _ = self.extra_next_record(ctl, length);
        }

        ctl.bp
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2705
    /// Returns the record index and the index of C's `&rec->buf[rec->offset] - 1` in the shifted
    /// buffer.
    fn extra_get_record(
        &mut self,
        pent: usize,
        space: &mut i32,
        off: Option<&mut i32>,
        loc: Option<&mut i32>,
    ) -> (usize, usize) {
        let list = &mut self.extra_list(pent);
        let rec_i;
        if off.is_some() {
            // Storing data into an extra record.
            let mut r = list.current.unwrap_or(0);
            if !list.recs.is_empty() && DR_SAFETY > LOGICAL_BLOCK_SIZE as i32 - list.recs[r].offset
            {
                r += 1;
            }
            rec_i = r;
        } else {
            // Calculating the size of an extra record.
            let need_new = match list.recs.last() {
                None => true,
                Some(rec) => DR_SAFETY > LOGICAL_BLOCK_SIZE as i32 - rec.offset,
            };
            if need_new {
                list.recs.push(ExtrRec {
                    location: 0,
                    offset: 0,
                    buf: vec![0u8; LOGICAL_BLOCK_SIZE + 1],
                });
            }
            rec_i = list.recs.len() - 1;
        }
        let rec = &list.recs[rec_i];
        *space = LOGICAL_BLOCK_SIZE as i32 - rec.offset - DR_SAFETY;
        if *space & 0x01 != 0 {
            *space -= 1; // Keep padding space.
        }
        if let Some(o) = off {
            *o = rec.offset;
        }
        if let Some(l) = loc {
            *l = rec.location;
        }
        let idx = rec.offset as usize;
        list.current = Some(rec_i);

        (rec_i, idx)
    }

    fn extra_list(&mut self, pent: usize) -> &mut ExtrList {
        &mut self.extr[pent]
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2754
    fn extra_tell_used_size(&mut self, ctl: &mut Ctl, size: i32) {
        if ctl.use_extr {
            let list = &mut self.extr[ctl.pent];
            if let Some(c) = list.current {
                list.recs[c].offset += size;
            }
        }
        ctl.cur_len += size;
    }

    // C: libarchive/archive_write_set_format_iso9660.c:2790
    fn set_directory_record_rr(
        &mut self,
        bp: Option<Bp>,
        dr_len: i32,
        isoent: usize,
        t: DirRecType,
    ) -> i32 {
        let iso = self.iso;
        let mut bp = bp;
        let (nb, mut ctl) = self.extra_open_record(bp, dr_len, isoent);
        bp = nb;
        let isoent_orig = isoent;
        let _ = isoent_orig;
        let mut isoent = isoent;

        let rr_parent;
        let pxent;
        if t == DirRecType::Parent {
            rr_parent = iso.ents[isoent].rr_parent;
            pxent = iso.ents[isoent].parent;
            isoent = match rr_parent {
                Some(r) => r,
                None => iso.ents[isoent].parent,
            };
        } else {
            rr_parent = None;
            pxent = isoent;
        }
        let file_i = iso.ents[isoent].file;
        let file = &iso.files[file_i];

        let mut rr_flag: u8;
        if t != DirRecType::Normal {
            rr_flag = RR_USE_PX | RR_USE_TF;
            if rr_parent.is_some() {
                rr_flag |= RR_USE_PL;
            }
        } else {
            rr_flag = RR_USE_PX | RR_USE_NM | RR_USE_TF;
            if file.entry.filetype() == AE_IFLNK {
                rr_flag |= RR_USE_SL;
            }
            if iso.ents[isoent].rr_parent.is_some() {
                rr_flag |= RR_USE_RE;
            }
            if iso.ents[isoent].rr_child.is_some() {
                rr_flag |= RR_USE_CL;
            }
            let ft = file.entry.filetype();
            if ft == crate::entry::AE_IFCHR || ft == crate::entry::AE_IFBLK {
                rr_flag |= RR_USE_PN;
            }
        }

        // Write "SP" System Use Entry.
        if t == DirRecType::Self_ && isoent == iso.ents[isoent].parent {
            let length = 7;
            if let Some(b) = bp {
                self.wr(b, 1, b'S');
                self.wr(b, 2, b'P');
                self.wr(b, 3, length as u8);
                self.wr(b, 4, 1); // version
                self.wr(b, 5, 0xBE); // Check Byte
                self.wr(b, 6, 0xEF); // Check Byte
                self.wr(b, 7, 0);
                bp = Some(b.add(length));
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "RR" System Use Entry.
        let mut length = 5;
        if Self::extra_space(&ctl) < length {
            bp = self.extra_next_record(&mut ctl, length);
        }
        if let Some(b) = bp {
            self.wr(b, 1, b'R');
            self.wr(b, 2, b'R');
            self.wr(b, 3, length as u8);
            self.wr(b, 4, 1); // version
            self.wr(b, 5, rr_flag);
            bp = Some(b.add(length));
        }
        self.extra_tell_used_size(&mut ctl, length);

        // Write "NM" System Use Entry.
        if rr_flag & RR_USE_NM != 0 {
            let mut nmlen = file.basename.len();
            let mut nm = 0usize;

            if Self::extra_space(&ctl) < 6 {
                bp = self.extra_next_record(&mut ctl, 6);
            }
            if let Some(b) = bp {
                self.wr(b, 1, b'N');
                self.wr(b, 2, b'M');
                self.wr(b, 4, 1); // version
            }
            let mut nmmax = Self::extra_space(&ctl) as i64 as usize;
            if nmmax > 0xff {
                nmmax = 0xff;
            }
            while nmlen + 5 > nmmax {
                length = nmmax as i32;
                if let Some(b) = bp {
                    self.wr(b, 3, length as u8);
                    self.wr(b, 5, 0x01); // Alternate Name continues in next "NM" field
                    let n = (length - 5) as usize;
                    self.wr_n(b, 6, &file.basename[nm..nm + n]);
                    bp = Some(b.add(length));
                }
                nmlen -= (length - 5) as usize;
                nm += (length - 5) as usize;
                self.extra_tell_used_size(&mut ctl, length);
                if Self::extra_space(&ctl) < 6 {
                    bp = self.extra_next_record(&mut ctl, 6);
                    nmmax = Self::extra_space(&ctl) as i64 as usize;
                    if nmmax > 0xff {
                        nmmax = 0xff;
                    }
                }
                if let Some(b) = bp {
                    self.wr(b, 1, b'N');
                    self.wr(b, 2, b'M');
                    self.wr(b, 4, 1); // version
                }
            }
            length = 5 + nmlen as i32;
            if let Some(b) = bp {
                self.wr(b, 3, length as u8);
                self.wr(b, 5, 0);
                self.wr_n(b, 6, &file.basename[nm..nm + nmlen]);
                bp = Some(b.add(length));
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "PX" System Use Entry.
        if rr_flag & RR_USE_PX != 0 {
            length = 44;
            if Self::extra_space(&ctl) < length {
                bp = self.extra_next_record(&mut ctl, length);
            }
            if let Some(b) = bp {
                let mut mode: u32 = file.entry.mode();
                let uid: i64 = file.entry.uid();
                let gid: i64 = file.entry.gid();
                if iso.opt.rr == OPT_RR_USEFUL {
                    // This action is similar to mkisofs -r option but our rockridge=useful option
                    // does not set a zero to uid and gid.
                    // set all read bit ON
                    mode |= 0o444;
                    if mode & 0o111 != 0 {
                        // set all exec bit ON
                        mode |= 0o111;
                    }
                    // clear all write bits.
                    mode &= !0o222;
                    // clear setuid,setgid,sticky bits.
                    mode &= !0o7000;
                }

                self.wr(b, 1, b'P');
                self.wr(b, 2, b'X');
                self.wr(b, 3, length as u8);
                self.wr(b, 4, 1); // version
                                  // file mode
                self.num733(b, 5, mode);
                // file links (stat.st_nlink)
                self.num733(b, 13, file.entry.nlink());
                self.num733(b, 21, uid as u32);
                self.num733(b, 29, gid as u32);
                // File Serial Number
                let serial = if iso.ents[pxent].dir {
                    iso.ents[pxent].dir_location
                } else if let Some(t) = file.hardlink_target {
                    cur_location(&iso.files[t])
                } else {
                    cur_location(file)
                };
                self.num733(b, 37, serial);
                bp = Some(b.add(length));
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "SL" System Use Entry.
        if rr_flag & RR_USE_SL != 0 {
            let sl_all = &file.symlink;
            let mut sl = 0usize;
            let at = |i: usize| -> u8 { sl_all.get(i).copied().unwrap_or(0) };
            let mut sl_last: u8 = 0;

            if Self::extra_space(&ctl) < 7 {
                bp = self.extra_next_record(&mut ctl, 7);
            }
            if let Some(b) = bp {
                self.wr(b, 1, b'S');
                self.wr(b, 2, b'L');
                self.wr(b, 4, 1); // version
            }
            loop {
                let mut slmax = Self::extra_space(&ctl);
                if slmax > 0xff {
                    slmax = 0xff;
                }
                // nc: index (relative to bp) of the next component byte; None when only sizing.
                let mut nc: Option<usize> = bp.map(|_| 6);
                let mut cf: Option<usize> = None;
                // `cl` is the index of the current length byte, `Some(None)` is C's `cldmy`.
                let mut cl: Option<Option<usize>> = None;
                let mut cldmy: u8 = 0;
                let mut sllen: i32 = 0;
                while at(sl) != 0 && sllen + 11 < slmax {
                    if sl_last == 0 && at(sl) == b'/' {
                        // ROOT component. Root component has to appear at the first component only.
                        if let (Some(b), Some(n)) = (bp, nc) {
                            cf = Some(n);
                            self.wr(b, n, 0x08); // ROOT
                            self.wr(b, n + 1, 0);
                            nc = Some(n + 2);
                        }
                        sllen += 2;
                        sl += 1;
                        sl_last = b'/';
                        cl = None;
                        continue;
                    }
                    if ((sl_last == 0 || sl_last == b'/')
                        && at(sl) == b'.'
                        && at(sl + 1) == b'.'
                        && (at(sl + 2) == b'/' || at(sl + 2) == 0))
                        || (at(sl) == b'/'
                            && at(sl + 1) == b'.'
                            && at(sl + 2) == b'.'
                            && (at(sl + 3) == b'/' || at(sl + 3) == 0))
                    {
                        // PARENT component ("..")
                        if let (Some(b), Some(n)) = (bp, nc) {
                            cf = Some(n);
                            self.wr(b, n, 0x04); // PARENT
                            self.wr(b, n + 1, 0);
                            nc = Some(n + 2);
                        }
                        sllen += 2;
                        if at(sl) == b'/' {
                            sl += 3; // skip "/.."
                        } else {
                            sl += 2; // skip ".."
                        }
                        sl_last = b'.';
                        cl = None;
                        continue;
                    }
                    if ((sl_last == 0 || sl_last == b'/')
                        && at(sl) == b'.'
                        && (at(sl + 1) == b'/' || at(sl + 1) == 0))
                        || (at(sl) == b'/'
                            && at(sl + 1) == b'.'
                            && (at(sl + 2) == b'/' || at(sl + 2) == 0))
                    {
                        // CURRENT component (".")
                        if let (Some(b), Some(n)) = (bp, nc) {
                            cf = Some(n);
                            self.wr(b, n, 0x02); // CURRENT
                            self.wr(b, n + 1, 0);
                            nc = Some(n + 2);
                        }
                        sllen += 2;
                        if at(sl) == b'/' {
                            sl += 2; // skip "/."
                        } else {
                            sl += 1; // skip "."
                        }
                        sl_last = b'.';
                        cl = None;
                        continue;
                    }
                    if at(sl) == b'/' || cl.is_none() {
                        if let (Some(b), Some(n)) = (bp, nc) {
                            cf = Some(n);
                            self.wr(b, n, 0);
                            self.wr(b, n + 1, 0);
                            cl = Some(Some(n + 1));
                            nc = Some(n + 2);
                        } else {
                            cldmy = 0;
                            cl = Some(None);
                        }
                        sllen += 2;
                        if at(sl) == b'/' {
                            sl_last = at(sl);
                            sl += 1;
                            continue;
                        }
                    }
                    sl_last = at(sl);
                    sl += 1;
                    if let (Some(b), Some(n)) = (bp, nc) {
                        self.wr(b, n, sl_last);
                        nc = Some(n + 1);
                        // (*cl)++
                        if let Some(Some(ci)) = cl {
                            let cur = self.rd(b, ci);
                            self.wr(b, ci, cur.wrapping_add(1));
                        }
                    } else {
                        cldmy = cldmy.wrapping_add(1);
                    }
                    sllen += 1;
                }
                let _ = cldmy;
                if at(sl) != 0 {
                    length = 5 + sllen;
                    if let Some(b) = bp {
                        // Mark flg as CONTINUE component.
                        if let Some(c) = cf {
                            let cur = self.rd(b, c);
                            self.wr(b, c, cur | 0x01);
                        }
                        self.wr(b, 3, length as u8);
                        self.wr(b, 5, 0x01); // This Symbolic Link continues in next "SL" field
                        bp = Some(b.add(length));
                    }
                    self.extra_tell_used_size(&mut ctl, length);
                    if Self::extra_space(&ctl) < 11 {
                        bp = self.extra_next_record(&mut ctl, 11);
                    }
                    if let Some(b) = bp {
                        // Next 'SL'
                        self.wr(b, 1, b'S');
                        self.wr(b, 2, b'L');
                        self.wr(b, 4, 1); // version
                    }
                } else {
                    length = 5 + sllen;
                    if let Some(b) = bp {
                        self.wr(b, 3, length as u8);
                        self.wr(b, 5, 0);
                        bp = Some(b.add(length));
                    }
                    self.extra_tell_used_size(&mut ctl, length);
                    break;
                }
            }
        }

        // Write "TF" System Use Entry.
        if rr_flag & RR_USE_TF != 0 {
            let mut tf_flags: u8 = 0;

            length = 5;
            if file.entry.birthtime_is_set() && file.entry.birthtime() <= file.entry.mtime() {
                length += 7;
                tf_flags |= TF_CREATION;
            }
            if file.entry.mtime_is_set() {
                length += 7;
                tf_flags |= TF_MODIFY;
            }
            if file.entry.atime_is_set() {
                length += 7;
                tf_flags |= TF_ACCESS;
            }
            if file.entry.ctime_is_set() {
                length += 7;
                tf_flags |= TF_ATTRIBUTES;
            }
            if Self::extra_space(&ctl) < length {
                bp = self.extra_next_record(&mut ctl, length);
            }
            if let Some(b0) = bp {
                self.wr(b0, 1, b'T');
                self.wr(b0, 2, b'F');
                self.wr(b0, 3, length as u8);
                self.wr(b0, 4, 1); // version
                self.wr(b0, 5, tf_flags);
                let mut b = b0.add(5);
                let put = |this: &mut Self, t: i64, b: &mut Bp| {
                    let mut tmp = [0u8; 7];
                    set_time_915(&mut tmp, t);
                    this.wr_n(*b, 1, &tmp);
                    *b = b.add(7);
                };
                // Creation time
                if tf_flags & TF_CREATION != 0 {
                    put(self, file.entry.birthtime(), &mut b);
                }
                // Modification time
                if tf_flags & TF_MODIFY != 0 {
                    put(self, file.entry.mtime(), &mut b);
                }
                // Last Access time
                if tf_flags & TF_ACCESS != 0 {
                    put(self, file.entry.atime(), &mut b);
                }
                // Last Attribute Change time
                if tf_flags & TF_ATTRIBUTES != 0 {
                    put(self, file.entry.ctime(), &mut b);
                }
                bp = Some(b);
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "RE" System Use Entry.
        if rr_flag & RR_USE_RE != 0 {
            length = 4;
            if Self::extra_space(&ctl) < length {
                bp = self.extra_next_record(&mut ctl, length);
            }
            if let Some(b) = bp {
                self.wr(b, 1, b'R');
                self.wr(b, 2, b'E');
                self.wr(b, 3, length as u8);
                self.wr(b, 4, 1); // version
                bp = Some(b.add(length));
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "PL" System Use Entry.
        if rr_flag & RR_USE_PL != 0 {
            length = 12;
            if Self::extra_space(&ctl) < length {
                bp = self.extra_next_record(&mut ctl, length);
            }
            if let Some(b) = bp {
                self.wr(b, 1, b'P');
                self.wr(b, 2, b'L');
                self.wr(b, 3, length as u8);
                self.wr(b, 4, 1); // version
                let loc = rr_parent.map_or(0, |p| iso.ents[p].dir_location);
                self.num733(b, 5, loc);
                bp = Some(b.add(length));
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "CL" System Use Entry.
        if rr_flag & RR_USE_CL != 0 {
            length = 12;
            if Self::extra_space(&ctl) < length {
                bp = self.extra_next_record(&mut ctl, length);
            }
            if let Some(b) = bp {
                self.wr(b, 1, b'C');
                self.wr(b, 2, b'L');
                self.wr(b, 3, length as u8);
                self.wr(b, 4, 1); // version
                let loc = iso.ents[isoent]
                    .rr_child
                    .map_or(0, |c| iso.ents[c].dir_location);
                self.num733(b, 5, loc);
                bp = Some(b.add(length));
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "PN" System Use Entry.
        if rr_flag & RR_USE_PN != 0 {
            length = 20;
            if Self::extra_space(&ctl) < length {
                bp = self.extra_next_record(&mut ctl, length);
            }
            if let Some(b) = bp {
                self.wr(b, 1, b'P');
                self.wr(b, 2, b'N');
                self.wr(b, 3, length as u8);
                self.wr(b, 4, 1); // version
                let dev: u64 = file.entry.rdev();
                self.num733(b, 5, (dev >> 32) as u32);
                self.num733(b, 13, (dev & 0xFFFF_FFFF) as u32);
                bp = Some(b.add(length));
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "ZF" System Use Entry.
        if file.zisofs.header_size != 0 {
            length = 16;
            if Self::extra_space(&ctl) < length {
                bp = self.extra_next_record(&mut ctl, length);
            }
            if let Some(b) = bp {
                self.wr(b, 1, b'Z');
                self.wr(b, 2, b'F');
                self.wr(b, 3, length as u8);
                self.wr(b, 4, 1); // version
                self.wr(b, 5, b'p');
                self.wr(b, 6, b'z');
                self.wr(b, 7, file.zisofs.header_size);
                self.wr(b, 8, file.zisofs.log2_bs);
                self.num733(b, 9, file.zisofs.uncompressed_size);
                bp = Some(b.add(length));
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        // Write "CE" System Use Entry.
        if t == DirRecType::Self_ && isoent == iso.ents[isoent].parent {
            length = RR_CE_SIZE;
            if let Some(b) = bp {
                // set_SUSP_CE(bp + 1, ...): the C's `p - 1` is `bp`.
                self.set_susp_ce(b, iso.location_rrip_er, 0, RRIP_ER_SIZE);
            }
            self.extra_tell_used_size(&mut ctl, length);
        }

        self.extra_close_record(&mut ctl, 0);

        ctl.dr_len
    }

    /// Reads back a byte written by [`Rr::wr`].
    fn rd(&self, bp: Bp, k: usize) -> u8 {
        match bp.tgt {
            Tgt::Dr => self.dr.as_deref().map_or(0, |d| d[bp.idx + k]),
            Tgt::Extr { ent, rec } => self.extr[ent].recs[rec].buf[bp.idx + k],
        }
    }
}

/// `file->cur_content->location` (clamped: C would dereference NULL past the last extent).
fn cur_location(file: &IsoFile) -> u32 {
    let i = file.cur_content.min(file.contents.len() - 1);
    file.contents[i].location
}

impl Iso9660 {
    /// C: `extra_setup_location`.
    // C: libarchive/archive_write_set_format_iso9660.c:2769
    pub(super) fn extra_setup_location(&mut self, isoent: usize, location: i32) -> i32 {
        let mut location = location;
        let list = &mut self.extr[isoent];
        let mut cnt = 0;
        list.current = if list.recs.is_empty() { None } else { Some(0) };
        for rec in &mut list.recs {
            cnt += 1;
            rec.location = location;
            location += 1;
            rec.offset = 0;
        }
        cnt
    }

    /// Write data of a Directory Record or calculate writing bytes itself. If `p` is `None`,
    /// calculates the size of writing data, which a Directory Record needs to write, then it saved
    /// and return the calculated size. `n` is a remaining size of buffer. When `p` is `Some`,
    /// check whether that `n` is not less than the saved size. If that `n` is small, return zero.
    ///
    /// `p[1]` is the first byte of the record (`p[0]` is C's `p - 1`).
    // C: libarchive/archive_write_set_format_iso9660.c:3441
    pub(super) fn set_directory_record(
        &mut self,
        p: Option<&mut [u8]>,
        n: usize,
        isoent: usize,
        t: DirRecType,
        vdd_type: VddType,
    ) -> i32 {
        if p.is_some() {
            // Check whether a write buffer size is less than the saved size which is needed to
            // write this Directory Record.
            let d = &self.ents[isoent].dr_len;
            let dr_len = match t {
                DirRecType::Vd => d.vd,
                DirRecType::Self_ => d.self_,
                DirRecType::Parent => d.parent,
                DirRecType::Normal => d.normal,
            };
            if dr_len as usize > n {
                return 0; // Needs more buffer size.
            }
        }

        let fi_len: usize = if t == DirRecType::Normal && self.ents[isoent].identifier.is_some() {
            self.ents[isoent].id_len as usize
        } else {
            1
        };

        let mut p = p;
        let have_p = p.is_some();
        if let Some(buf) = p.as_deref_mut() {
            let xisoent = if t == DirRecType::Parent {
                self.ents[isoent].parent
            } else {
                isoent
            };
            let mut file_i = self.ents[isoent].file;
            if let Some(h) = self.files[file_i].hardlink_target {
                file_i = h;
            }
            let file = &self.files[file_i];
            let xe = &self.ents[xisoent];
            // Make a file flag.
            let cc = file.cur_content.min(file.contents.len() - 1);
            let flag: u8 = if xe.dir {
                FILE_FLAG_DIRECTORY
            } else if file.cur_content + 1 < file.contents.len() {
                FILE_FLAG_MULTI_EXTENT
            } else {
                0
            };

            let bp = &mut buf[..]; // bp[k]
                                   // Extended Attribute Record Length
            set_num_711(&mut bp[2..], 0);
            // Location of Extent
            if xe.dir {
                set_num_733(&mut bp[3..], xe.dir_location);
            } else {
                set_num_733(&mut bp[3..], file.contents[cc].location);
            }
            // Data Length
            if xe.dir {
                set_num_733(
                    &mut bp[11..],
                    (xe.dir_block as u32).wrapping_mul(LOGICAL_BLOCK_SIZE as u32),
                );
            } else {
                set_num_733(&mut bp[11..], file.contents[cc].size as u32);
            }
            // Recording Date and Time
            // NOTE: If a file type is symbolic link, you are seeing this field value is different
            // from a value mkisofs makes. libarchive uses lstat to get this one, but it seems
            // mkisofs uses stat to get.
            set_time_915(&mut bp[19..], self.files[xe.file].entry.mtime());
            // File Flags
            bp[26] = flag;
            // File Unit Size
            set_num_711(&mut bp[27..], 0);
            // Interleave Gap Size
            set_num_711(&mut bp[28..], 0);
            // Volume Sequence Number
            set_num_723(&mut bp[29..], self.volume_sequence_number as u16);
            // Length of File Identifier
            set_num_711(&mut bp[33..], fi_len as u8);
            // File Identifier
            match t {
                DirRecType::Vd | DirRecType::Self_ => set_num_711(&mut bp[34..], 0),
                DirRecType::Parent => set_num_711(&mut bp[34..], 1),
                DirRecType::Normal => match &self.ents[isoent].identifier {
                    Some(id) => bp[34..34 + fi_len].copy_from_slice(&id[..fi_len]),
                    None => set_num_711(&mut bp[34..], 0),
                },
            }
        }
        let mut dr_len = 33 + fi_len;
        // Padding Field
        if dr_len & 0x01 != 0 {
            dr_len += 1;
            if let Some(buf) = p.as_deref_mut() {
                buf[dr_len] = 0;
            }
        }

        // Volume Descriptor does not record extension.
        if t == DirRecType::Vd {
            match p.as_deref_mut() {
                // Length of Directory Record
                Some(buf) => set_num_711(&mut buf[1..], dr_len as u8),
                None => self.ents[isoent].dr_len.vd = dr_len as i32,
            }
            return dr_len as i32;
        }

        // Rockridge
        let mut dr_len = dr_len as i32;
        if self.opt.rr != 0 && vdd_type != VddType::Joliet {
            let mut extr = std::mem::take(&mut self.extr);
            {
                let mut rr = Rr {
                    iso: &*self,
                    dr: p.as_deref_mut(),
                    extr: &mut extr,
                };
                let bp = if have_p {
                    Some(Bp {
                        tgt: Tgt::Dr,
                        idx: 0,
                    })
                } else {
                    None
                };
                dr_len = rr.set_directory_record_rr(bp, dr_len, isoent, t);
            }
            self.extr = extr;
        }

        match p.as_deref_mut() {
            // Length of Directory Record
            Some(buf) => set_num_711(&mut buf[1..], dr_len as u8),
            None => {
                // Save the size which is needed to write this Directory Record.
                let d = &mut self.ents[isoent].dr_len;
                match t {
                    DirRecType::Vd => {}
                    DirRecType::Self_ => d.self_ = dr_len,
                    DirRecType::Parent => d.parent = dr_len,
                    DirRecType::Normal => d.normal = dr_len,
                }
            }
        }

        dr_len
    }

    /// Calculate the size of a directory record.
    // C: libarchive/archive_write_set_format_iso9660.c:3601
    pub(super) fn get_dir_rec_size(
        &mut self,
        isoent: usize,
        t: DirRecType,
        vdd_type: VddType,
    ) -> i32 {
        self.set_directory_record(None, usize::MAX, isoent, t, vdd_type)
    }
}
