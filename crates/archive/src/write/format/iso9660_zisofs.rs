//! zisofs compression for file data and decompression of a zisofs'ed El Torito boot file.
//!
//! C: libarchive/archive_write_set_format_iso9660.c:7381-8132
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

use super::*;
use crate::endian::{archive_le32dec, archive_le32enc};
use rs_zlib::{
    Deflater, Inflater, Z_DEFAULT_STRATEGY, Z_DEFLATED, Z_FINISH, Z_NO_FLUSH, Z_OK, Z_STREAM_END,
};

/// C: `struct zisofs_extract`.
#[derive(Default)]
struct ZisofsExtract {
    pz_log2_bs: i32,
    pz_uncompressed_size: u64,
    uncompressed_buffer_size: usize,
    initialized: bool,
    header_passed: bool,
    pz_offset: u32,
    block_pointers: Vec<u8>,
    block_pointers_size: usize,
    block_pointers_avail: usize,
    block_off: usize,
    block_avail: u32,
    stream: Option<Inflater>,
}

impl Iso9660 {
    // C: libarchive/archive_write_set_format_iso9660.c:7381
    fn zisofs_init_zstream(&mut self, ar: &mut ArchiveWrite) -> Status {
        let r = match self.zisofs.stream.as_mut() {
            Some(s) => s.reset(),
            None => {
                match Deflater::new(
                    self.zisofs.compression_level,
                    Z_DEFLATED,
                    15,
                    8,
                    Z_DEFAULT_STRATEGY,
                ) {
                    Ok(d) => {
                        self.zisofs.stream = Some(d);
                        Z_OK
                    }
                    Err(e) => e,
                }
            }
        };
        match r {
            Z_OK => {}
            rs_zlib::Z_MEM_ERROR => {
                ar.set_error(ENOMEM, "Internal error initializing compression library");
                return Status::Fatal;
            }
            rs_zlib::Z_VERSION_ERROR => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Internal error initializing compression library: invalid library version",
                );
                return Status::Fatal;
            }
            _ => {
                ar.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Internal error initializing compression library: invalid setup parameter",
                );
                return Status::Fatal;
            }
        }
        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7423
    pub(super) fn zisofs_init(&mut self, ar: &mut ArchiveWrite, file: usize) -> Status {
        self.zisofs.detect_magic = false;
        self.zisofs.making = false;

        if self.opt.rr == 0 || self.opt.zisofs == 0 {
            return Status::Ok;
        }

        let size = self.files[file].entry.size();
        if (24..MULTI_EXTENT_SIZE).contains(&size) {
            // Acceptable file size for zisofs.
            self.zisofs.detect_magic = true;
            self.zisofs.magic_cnt = 0;
        }
        if !self.zisofs.detect_magic {
            return Status::Ok;
        }

        // The number of Logical Blocks which uncompressed data will use in iso-image file is the
        // same as the number of Logical Blocks which zisofs(compressed) data will use in
        // ISO-image file. It won't reduce iso-image file size.
        if size <= LOGICAL_BLOCK_SIZE as i64 {
            return Status::Ok;
        }

        // Initialize compression library
        if self.zisofs_init_zstream(ar) != Status::Ok {
            return Status::Fatal;
        }

        // Mark file->zisofs to create RRIP 'ZF' Use Entry.
        let f = &mut self.files[file];
        f.zisofs.header_size = (ZF_HEADER_SIZE >> 2) as u8;
        f.zisofs.log2_bs = ZF_LOG2_BS as u8;
        f.zisofs.uncompressed_size = size as u32;

        // Calculate a size of Block Pointers of zisofs.
        let ceil =
            ((f.zisofs.uncompressed_size as u64 + ZF_BLOCK_SIZE - 1) >> f.zisofs.log2_bs) as usize;
        self.zisofs.block_pointers_cnt = ceil as i32 + 1;
        self.zisofs.block_pointers_idx = 0;

        // Ensure a buffer size used for Block Pointers
        let bpsize = self.zisofs.block_pointers_cnt as usize * 4;
        if self.zisofs.block_pointers.len() < bpsize {
            self.zisofs.block_pointers = vec![0u8; bpsize];
        }

        // Skip zisofs header and Block Pointers, which we will write after all compressed data of
        // a file written to the temporary file.
        let tsize = ZF_HEADER_SIZE as u64 + bpsize as u64;
        if self.write_null(ar, tsize as usize) != Status::Ok {
            return Status::Fatal;
        }

        // Initialize some variables to make zisofs.
        archive_le32enc(&mut self.zisofs.block_pointers[0..], tsize as u32);
        self.zisofs.remaining = self.files[file].zisofs.uncompressed_size as i64;
        self.zisofs.making = true;
        self.zisofs.allzero = true;
        self.zisofs.block_offset = tsize as i64;
        self.zisofs.total_size = tsize as i64;
        let cf = self.cur_file.unwrap_or(file);
        let cc = self.files[cf].cur_content;
        self.files[cf].contents[cc].size = tsize as i64;

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7512
    pub(super) fn zisofs_detect_magic(&mut self, buff: &[u8]) {
        let cf = match self.cur_file {
            Some(f) => f,
            None => return,
        };
        let s = buff.len();
        let entry_size = self.files[cf].entry.size();
        let magic_max: i32 = if (self.zisofs.magic_buffer.len() as i64) > entry_size {
            entry_size as i32
        } else {
            self.zisofs.magic_buffer.len() as i32
        };

        let magic_buff: Vec<u8>;
        if self.zisofs.magic_cnt == 0 && s >= magic_max as usize {
            // It's unnecessary we copy buffer.
            magic_buff = buff[..magic_max.max(0) as usize].to_vec();
        } else {
            if self.zisofs.magic_cnt < magic_max {
                let mut l = self.zisofs.magic_buffer.len() - self.zisofs.magic_cnt as usize;
                if l > s {
                    l = s;
                }
                let c = self.zisofs.magic_cnt as usize;
                self.zisofs.magic_buffer[c..c + l].copy_from_slice(&buff[..l]);
                self.zisofs.magic_cnt += l as i32;
                if self.zisofs.magic_cnt < magic_max {
                    return;
                }
            }
            magic_buff = self.zisofs.magic_buffer.to_vec();
        }
        self.zisofs.detect_magic = false;
        let p = &magic_buff[..];
        let at = |i: usize| -> u8 { p.get(i).copied().unwrap_or(0) };

        // Check the magic code of zisofs.
        if p.len() < 8 || p[..8] != ZISOFS_MAGIC {
            // This is not zisofs file which made by mkzftree.
            return;
        }

        // Read a zisofs header.
        let uncompressed_size = archive_le32dec(&p[8..]);
        let header_size = at(12);
        let log2_bs = at(13);
        if uncompressed_size < 24 || header_size != 4 || log2_bs > 30 || log2_bs < 7 {
            return; // Invalid or not supported header.
        }

        // Calculate a size of Block Pointers of zisofs.
        let mut ceil = (uncompressed_size as u64 + (1u64 << log2_bs) - 1) >> log2_bs;
        let mut doff = (ceil + 1) * 4 + 16;
        if entry_size < doff as i64 {
            return; // Invalid data.
        }

        // Check every Block Pointer has valid value.
        let mut pi = 16usize;
        let endp = magic_max.max(0) as usize;
        while ceil != 0 && pi + 8 <= endp {
            let bst = archive_le32dec(&p[pi..]);
            if bst as u64 != doff {
                return; // Invalid data.
            }
            pi += 4;
            let bed = archive_le32dec(&p[pi..]);
            if bed < bst || bed as i64 > entry_size {
                return; // Invalid data.
            }
            doff += (bed - bst) as u64;
            ceil -= 1;
        }

        let f = &mut self.files[cf];
        f.zisofs.uncompressed_size = uncompressed_size;
        f.zisofs.header_size = header_size;
        f.zisofs.log2_bs = log2_bs;

        // Disable making a zisofs image.
        self.zisofs.making = false;
    }

    /// Compress data and write it to a temporary file.
    // C: libarchive/archive_write_set_format_iso9660.c:7604
    pub(super) fn zisofs_write_to_temp(&mut self, ar: &mut ArchiveWrite, buff: &[u8]) -> Status {
        let cf = match self.cur_file {
            Some(f) => f,
            None => return Status::Fatal,
        };
        let mut s = buff.len();
        let mut b = 0usize;

        // `zstrm->next_out` / `avail_out`: the C only refreshes them after consuming output, so
        // they can be stale (pointing into the write buffer) after `wb_set_offset`.
        self.zisofs.next_out = self.wb_buffptr();
        self.zisofs.avail_out = self.wbuff_remaining;
        loop {
            let total_in = match self.zisofs.stream.as_ref() {
                Some(z) => z.total_in(),
                None => {
                    ar.set_error(ARCHIVE_ERRNO_MISC, "Programming error");
                    return Status::Fatal;
                }
            };
            let mut avail = (ZF_BLOCK_SIZE - total_in) as usize;
            let flush_in: i32;
            if s < avail {
                avail = s;
                flush_in = Z_NO_FLUSH;
            } else {
                flush_in = Z_FINISH;
            }
            let mut flush = flush_in;
            self.zisofs.remaining -= avail as i64;
            if self.zisofs.remaining <= 0 {
                flush = Z_FINISH;
            }

            let mut avail_in = avail;
            let mut in_pos = b;

            // Check if current data block are all zero.
            if self.zisofs.allzero && buff[b..b + avail].iter().any(|&c| c != 0) {
                self.zisofs.allzero = false;
            }
            b += avail;
            s -= avail;

            // If current data block are all zero, we do not use compressed data.
            if flush == Z_FINISH && self.zisofs.allzero && avail as u64 + total_in == ZF_BLOCK_SIZE
            {
                let cc = self.files[cf].cur_content;
                if self.zisofs.block_offset != self.files[cf].contents[cc].size {
                    let target =
                        self.files[cf].contents[cc].offset_of_temp + self.zisofs.block_offset;
                    let r = self.wb_set_offset(ar, target);
                    if r != Status::Ok {
                        return r;
                    }
                    let diff = self.files[cf].contents[cc].size - self.zisofs.block_offset;
                    self.files[cf].contents[cc].size -= diff;
                    self.zisofs.total_size -= diff;
                }
                avail_in = 0;
            }

            // Compress file data.
            while avail_in > 0 {
                let no = self.zisofs.next_out;
                let ao = self.zisofs.avail_out;
                let end = (no + ao).min(self.wbuff.len());
                let z = match self.zisofs.stream.as_mut() {
                    Some(z) => z,
                    None => return Status::Fatal,
                };
                let (r, consumed, produced) = z.deflate(
                    &buff[in_pos..in_pos + avail_in],
                    &mut self.wbuff[no..end],
                    flush,
                );
                avail_in -= consumed;
                in_pos += consumed;
                self.zisofs.next_out += produced;
                self.zisofs.avail_out = self.zisofs.avail_out.saturating_sub(produced);
                match r {
                    Z_OK | Z_STREAM_END => {
                        let csize = produced;
                        if self.wb_consume(ar, csize) != Status::Ok {
                            return Status::Fatal;
                        }
                        self.zisofs.total_size += csize as i64;
                        let cc = self.files[cf].cur_content;
                        self.files[cf].contents[cc].size += csize as i64;
                        self.zisofs.next_out = self.wb_buffptr();
                        self.zisofs.avail_out = self.wbuff_remaining;
                    }
                    _ => {
                        archive_set_error!(
                            ar,
                            ARCHIVE_ERRNO_MISC,
                            "Compression failed: deflate() call returned status {}",
                            r
                        );
                        return Status::Fatal;
                    }
                }
            }

            if flush == Z_FINISH {
                // Save the information of one zisofs block.
                self.zisofs.block_pointers_idx += 1;
                let o = self.zisofs.block_pointers_idx as usize * 4;
                if o + 4 <= self.zisofs.block_pointers.len() {
                    archive_le32enc(
                        &mut self.zisofs.block_pointers[o..],
                        self.zisofs.total_size as u32,
                    );
                }
                if self.zisofs_init_zstream(ar) != Status::Ok {
                    return Status::Fatal;
                }
                self.zisofs.allzero = true;
                let cc = self.files[cf].cur_content;
                self.zisofs.block_offset = self.files[cf].contents[cc].size;
            }
            if s == 0 {
                break;
            }
        }

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7717
    pub(super) fn zisofs_finish_entry(&mut self, ar: &mut ArchiveWrite) -> Status {
        let cf = match self.cur_file {
            Some(f) => f,
            None => return Status::Fatal,
        };

        // Direct temp file stream to zisofs temp file stream.
        self.files[cf].entry.set_size(self.zisofs.total_size);

        // Save a file pointer which points the end of current zisofs data.
        let tail = self.wb_offset();

        // Make a header.
        //
        // +-----------------+----------------+-----------------+
        // | Header 16 bytes | Block Pointers | Compressed data |
        // +-----------------+----------------+-----------------+
        let mut buff = [0u8; 16];
        buff[..8].copy_from_slice(&ZISOFS_MAGIC);
        set_num_731(&mut buff[8..], self.files[cf].zisofs.uncompressed_size);
        buff[12] = self.files[cf].zisofs.header_size;
        buff[13] = self.files[cf].zisofs.log2_bs;
        buff[14] = 0;
        buff[15] = 0; // Reserved

        // Move to the right position to write the header.
        let off = self.files[cf].contents[0].offset_of_temp;
        let _ = self.wb_set_offset(ar, off);

        // Write the header.
        if self.wb_write_to_temp(ar, &buff) != Status::Ok {
            return Status::Fatal;
        }

        // Write zisofs Block Pointers.
        let s = self.zisofs.block_pointers_cnt as usize * 4;
        let bp = self.zisofs.block_pointers[..s.min(self.zisofs.block_pointers.len())].to_vec();
        if self.wb_write_to_temp(ar, &bp) != Status::Ok {
            return Status::Fatal;
        }

        // Set a file pointer back to the end of the temporary file.
        let _ = self.wb_set_offset(ar, tail);

        Status::Ok
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7789
    pub(super) fn zisofs_free(&mut self, ar: &mut ArchiveWrite) -> Status {
        let mut ret = Status::Ok;

        self.zisofs.block_pointers = Vec::new();
        if let Some(z) = self.zisofs.stream.take() {
            if z.end() != Z_OK {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Failed to clean up compressor");
                ret = Status::Fatal;
            }
        }
        ret
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7826
    fn zisofs_extract_init(
        &mut self,
        ar: &mut ArchiveWrite,
        zisofs: &mut ZisofsExtract,
        p: &[u8],
    ) -> Result<usize, Status> {
        let mut avail = p.len();
        let mut pi = 0usize;

        // Allocate block pointers buffer.
        let ceil = ((zisofs.pz_uncompressed_size + (1u64 << zisofs.pz_log2_bs) - 1)
            >> zisofs.pz_log2_bs) as usize;
        let mut xsize = (ceil + 1) * 4;
        if zisofs.block_pointers.is_empty() {
            let alloc = ((xsize >> 10) + 1) << 10;
            zisofs.block_pointers = vec![0u8; alloc];
        }
        zisofs.block_pointers_size = xsize;

        // Allocate uncompressed data buffer.
        zisofs.uncompressed_buffer_size = 1usize << zisofs.pz_log2_bs;

        // Read the file header, and check the magic code of zisofs.
        if !zisofs.header_passed {
            let mut err = false;
            if avail < 16 {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Illegal zisofs file body");
                return Err(Status::Fatal);
            }

            if p[..8] != ZISOFS_MAGIC {
                err = true;
            } else if archive_le32dec(&p[8..]) as u64 != zisofs.pz_uncompressed_size {
                err = true;
            } else if p[12] != 4 || p[13] as i32 != zisofs.pz_log2_bs {
                err = true;
            }
            if err {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Illegal zisofs file body");
                return Err(Status::Fatal);
            }
            avail -= 16;
            pi += 16;
            zisofs.header_passed = true;
        }

        // Read block pointers.
        if zisofs.header_passed && zisofs.block_pointers_avail < zisofs.block_pointers_size {
            xsize = zisofs.block_pointers_size - zisofs.block_pointers_avail;
            if avail < xsize {
                xsize = avail;
            }
            let a = zisofs.block_pointers_avail;
            zisofs.block_pointers[a..a + xsize].copy_from_slice(&p[pi..pi + xsize]);
            zisofs.block_pointers_avail += xsize;
            avail -= xsize;
            if zisofs.block_pointers_avail == zisofs.block_pointers_size {
                // We've got all block pointers and initialize related variables.
                zisofs.block_off = 0;
                zisofs.block_avail = 0;
                // Complete a initialization
                zisofs.initialized = true;
            }
        }
        Ok(avail)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:7907
    fn zisofs_extract(
        &mut self,
        ar: &mut ArchiveWrite,
        zisofs: &mut ZisofsExtract,
        p: &[u8],
    ) -> Result<usize, Status> {
        let bytes = p.len();
        let mut avail;
        let mut pi = 0usize;

        if !zisofs.initialized {
            let rs = self.zisofs_extract_init(ar, zisofs, p)?;
            if !zisofs.initialized {
                // We need more data.
                zisofs.pz_offset = zisofs.pz_offset.wrapping_add(bytes as u32);
                return Ok(bytes);
            }
            avail = rs;
            pi += bytes - avail;
        } else {
            avail = bytes;
        }

        // Get block offsets from block pointers.
        if zisofs.block_avail == 0 {
            if zisofs.block_off + 4 >= zisofs.block_pointers_size {
                // There isn't a pair of offsets.
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Illegal zisofs block pointers");
                return Err(Status::Fatal);
            }
            let bst = archive_le32dec(&zisofs.block_pointers[zisofs.block_off..]);
            if bst as u64 != zisofs.pz_offset as u64 + (bytes - avail) as u64 {
                ar.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Illegal zisofs block pointers(cannot seek)",
                );
                return Err(Status::Fatal);
            }
            let bed = archive_le32dec(&zisofs.block_pointers[zisofs.block_off + 4..]);
            if bed < bst {
                ar.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "Illegal zisofs block pointers");
                return Err(Status::Fatal);
            }
            zisofs.block_avail = bed - bst;
            zisofs.block_off += 4;

            // Initialize compression library for new block.
            let r = match zisofs.stream.as_mut() {
                Some(s) => s.reset(),
                None => match Inflater::new(15) {
                    Ok(i) => {
                        zisofs.stream = Some(i);
                        Z_OK
                    }
                    Err(e) => e,
                },
            };
            if r != Z_OK {
                ar.set_error(ARCHIVE_ERRNO_MISC, "Can't initialize zisofs decompression.");
                return Err(Status::Fatal);
            }
        }

        // Make uncompressed data.
        if zisofs.block_avail == 0 {
            // It's basically 32K bytes NUL data.
            let mut size = zisofs.uncompressed_buffer_size;
            while size > 0 {
                let wb = self.wb_buffptr();
                let wsize = if size > self.wbuff_remaining {
                    self.wbuff_remaining
                } else {
                    size
                };
                self.wbuff[wb..wb + wsize].fill(0);
                let r = self.wb_consume(ar, wsize);
                if r < Status::Ok {
                    return Err(r);
                }
                size -= wsize;
            }
        } else {
            let n = if avail > zisofs.block_avail as usize {
                zisofs.block_avail as usize
            } else {
                avail
            };
            let wb = self.wb_buffptr();
            let remaining = self.wbuff_remaining;
            let z = match zisofs.stream.as_mut() {
                Some(z) => z,
                None => return Err(Status::Fatal),
            };
            let (r, consumed, produced) =
                z.inflate(&p[pi..pi + n], &mut self.wbuff[wb..wb + remaining], 0);
            match r {
                Z_OK | Z_STREAM_END => {}
                _ => {
                    archive_set_error!(
                        ar,
                        ARCHIVE_ERRNO_MISC,
                        "zisofs decompression failed ({})",
                        r
                    );
                    return Err(Status::Fatal);
                }
            }
            avail -= consumed;
            zisofs.block_avail -= consumed as u32;
            let rr = self.wb_consume(ar, produced);
            if rr < Status::Ok {
                return Err(rr);
            }
        }
        zisofs.pz_offset = zisofs.pz_offset.wrapping_add(bytes as u32);
        Ok(bytes - avail)
    }

    // C: libarchive/archive_write_set_format_iso9660.c:8027
    pub(super) fn zisofs_rewind_boot_file(&mut self, ar: &mut ArchiveWrite) -> Status {
        let boot = match self.el_torito.boot {
            Some(b) => b,
            None => return Status::Ok,
        };
        let fi = self.ents[boot].file;
        // There is nothing to do if this boot file does not have zisofs header.
        if self.files[fi].zisofs.header_size == 0 {
            return Status::Ok;
        }

        // Uncompress the zisofs'ed file contents.
        let mut zext = ZisofsExtract {
            pz_uncompressed_size: self.files[fi].zisofs.uncompressed_size as u64,
            pz_log2_bs: self.files[fi].zisofs.log2_bs as i32,
            ..ZisofsExtract::default()
        };

        let new_offset = self.wb_offset();
        let mut read_offset = self.files[fi].contents[0].offset_of_temp;
        let mut remaining = self.files[fi].contents[0].size as usize;
        let rbuff_size = if remaining > 1024 * 32 {
            1024 * 32
        } else {
            remaining
        };

        let mut rbuff = vec![0u8; rbuff_size];
        let mut ret = Status::Ok;
        while remaining > 0 {
            // Get the current file pointer.
            let write_offset = match self.temp_fd.as_mut() {
                Some(f) => f.stream_position().unwrap_or(0),
                None => 0,
            };

            // Change the file pointer to read.
            self.temp_seek(read_offset);

            let mut rsize = rbuff_size;
            if rsize > remaining {
                rsize = remaining;
            }
            let rs = match self.temp_fd.as_mut() {
                Some(f) => f.read(&mut rbuff[..rsize]),
                None => Ok(0),
            };
            let rs = match rs {
                Ok(n) if n > 0 => n,
                Ok(n) => {
                    archive_set_error!(ar, 0, "Can't read temporary file({})", n);
                    ret = Status::Fatal;
                    break;
                }
                Err(e) => {
                    archive_set_error!(
                        ar,
                        e.raw_os_error().unwrap_or(0),
                        "Can't read temporary file({})",
                        -1
                    );
                    ret = Status::Fatal;
                    break;
                }
            };
            remaining -= rs;
            read_offset += rs as i64;

            // Put the file pointer back to write.
            self.temp_seek(write_offset as i64);

            if let Err(r) = self.zisofs_extract(ar, &mut zext, &rbuff[..rs]) {
                ret = r;
                break;
            }
        }

        if ret == Status::Ok {
            // Change the boot file content from zisofs'ed data to plain data.
            let usize_ = self.files[fi].zisofs.uncompressed_size as i64;
            let f = &mut self.files[fi];
            f.contents[0].offset_of_temp = new_offset;
            f.contents[0].size = usize_;
            f.entry.set_size(usize_);
            // Set to be no zisofs.
            f.zisofs.header_size = 0;
            f.zisofs.log2_bs = 0;
            f.zisofs.uncompressed_size = 0;
            let r = self.wb_write_padding_to_temp(ar, usize_);
            if r < Status::Ok {
                ret = Status::Fatal;
            }
        }

        ret
    }
}
