// Port of zlib 1.3.1 inffast.c (Copyright (C) 1995-2017 Mark Adler; zlib licence, see LICENSE.zlib).
use crate::inflate::{CodeRef, Inflater, Io, Mode};
use crate::inftrees::{Code, DISTFIX, LENFIX};

impl Inflater {
    // C: inffast.c:inflate_fast. Entry assumptions (as in C): mode == LEN, have >= 6, left >= 258, start >= left,
    // bits < 8. `start` is inflate()'s initial avail_out; the output position at the start of the call is
    // `io.put - (start - io.left)`.
    #[allow(unused_assignments)] // the C also bumps `from` after the last byte of a window run
    pub(crate) fn inflate_fast(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        io: &mut Io,
        start: u32,
    ) {
        // copy state to local variables
        let next_end = io.next + io.have as usize;
        let put_end = io.put + io.left as usize;
        let mut inp = io.next;
        let last = io.next + io.have as usize - 5; // have enough input while inp < last
        let mut out = io.put;
        let beg = io.put - (start - io.left) as usize; // inflate()'s initial next_out
        let end = io.put + io.left as usize - 257; // while out < end, enough space available
        let wsize = self.wsize;
        let whave = self.whave;
        let wnext = self.wnext;
        let mut hold = self.hold;
        let mut bits = self.bits;
        let lcode: &[Code] = match self.lencode {
            CodeRef::Codes(o) => &self.codes[o..],
            CodeRef::LenFix => &LENFIX[..],
            CodeRef::DistFix => &DISTFIX[..],
        };
        let dcode: &[Code] = match self.distcode {
            CodeRef::Codes(o) => &self.codes[o..],
            CodeRef::LenFix => &LENFIX[..],
            CodeRef::DistFix => &DISTFIX[..],
        };
        let lmask: u64 = ((1u32 << self.lenbits) - 1) as u64;
        let dmask: u64 = ((1u32 << self.distbits) - 1) as u64;
        let window = &self.window;
        let sane = self.sane;
        let mut new_mode: Option<Mode> = None;
        let mut new_msg: Option<&'static str> = None;

        // decode literals and length/distances until end-of-block or not enough input data or output space
        loop {
            if bits < 15 {
                hold = hold.wrapping_add((input[inp] as u64) << bits);
                inp += 1;
                bits += 8;
                hold = hold.wrapping_add((input[inp] as u64) << bits);
                inp += 1;
                bits += 8;
            }
            let mut here = lcode[(hold & lmask) as usize];
            let mut stop = false;
            loop {
                // dolen:
                let mut op = here.bits as u32;
                hold >>= op;
                bits = bits.wrapping_sub(op);
                op = here.op as u32;
                if op == 0 {
                    // literal
                    output[out] = here.val as u8;
                    out += 1;
                } else if op & 16 != 0 {
                    // length base
                    let mut len = here.val as u32;
                    op &= 15; // number of extra bits
                    if op != 0 {
                        if bits < op {
                            hold = hold.wrapping_add((input[inp] as u64) << bits);
                            inp += 1;
                            bits += 8;
                        }
                        len += (hold as u32) & ((1u32 << op) - 1);
                        hold >>= op;
                        bits = bits.wrapping_sub(op);
                    }
                    if bits < 15 {
                        hold = hold.wrapping_add((input[inp] as u64) << bits);
                        inp += 1;
                        bits += 8;
                        hold = hold.wrapping_add((input[inp] as u64) << bits);
                        inp += 1;
                        bits += 8;
                    }
                    here = dcode[(hold & dmask) as usize];
                    loop {
                        // dodist:
                        op = here.bits as u32;
                        hold >>= op;
                        bits = bits.wrapping_sub(op);
                        op = here.op as u32;
                        if op & 16 != 0 {
                            // distance base
                            let mut dist = here.val as u32;
                            op &= 15; // number of extra bits
                            if bits < op {
                                hold = hold.wrapping_add((input[inp] as u64) << bits);
                                inp += 1;
                                bits += 8;
                                if bits < op {
                                    hold = hold.wrapping_add((input[inp] as u64) << bits);
                                    inp += 1;
                                    bits += 8;
                                }
                            }
                            dist += (hold as u32) & ((1u32 << op) - 1);
                            hold >>= op;
                            bits = bits.wrapping_sub(op);
                            op = (out - beg) as u32; // max distance in output
                            if dist > op {
                                // see if copy from window
                                op = dist - op; // distance back in window
                                if op > whave && sane != 0 {
                                    new_msg = Some("invalid distance too far back");
                                    new_mode = Some(Mode::Bad);
                                    stop = true;
                                    break;
                                }
                                let mut from = 0usize;
                                let mut from_window = true;
                                if wnext == 0 {
                                    // very common case
                                    from += (wsize - op) as usize;
                                    if op < len {
                                        // some from window
                                        len -= op;
                                        loop {
                                            output[out] = window[from];
                                            out += 1;
                                            from += 1;
                                            op -= 1;
                                            if op == 0 {
                                                break;
                                            }
                                        }
                                        from = out - dist as usize; // rest from output
                                        from_window = false;
                                    }
                                } else if wnext < op {
                                    // wrap around window
                                    from += (wsize + wnext - op) as usize;
                                    op -= wnext;
                                    if op < len {
                                        // some from end of window
                                        len -= op;
                                        loop {
                                            output[out] = window[from];
                                            out += 1;
                                            from += 1;
                                            op -= 1;
                                            if op == 0 {
                                                break;
                                            }
                                        }
                                        from = 0;
                                        if wnext < len {
                                            // some from start of window
                                            op = wnext;
                                            len -= op;
                                            loop {
                                                output[out] = window[from];
                                                out += 1;
                                                from += 1;
                                                op -= 1;
                                                if op == 0 {
                                                    break;
                                                }
                                            }
                                            from = out - dist as usize; // rest from output
                                            from_window = false;
                                        }
                                    }
                                } else {
                                    // contiguous in window
                                    from += (wnext - op) as usize;
                                    if op < len {
                                        // some from window
                                        len -= op;
                                        loop {
                                            output[out] = window[from];
                                            out += 1;
                                            from += 1;
                                            op -= 1;
                                            if op == 0 {
                                                break;
                                            }
                                        }
                                        from = out - dist as usize; // rest from output
                                        from_window = false;
                                    }
                                }
                                while len > 2 {
                                    for _ in 0..3 {
                                        output[out] = if from_window {
                                            window[from]
                                        } else {
                                            output[from]
                                        };
                                        out += 1;
                                        from += 1;
                                    }
                                    len -= 3;
                                }
                                if len != 0 {
                                    output[out] = if from_window {
                                        window[from]
                                    } else {
                                        output[from]
                                    };
                                    out += 1;
                                    from += 1;
                                    if len > 1 {
                                        output[out] = if from_window {
                                            window[from]
                                        } else {
                                            output[from]
                                        };
                                        out += 1;
                                        from += 1;
                                    }
                                }
                            } else {
                                let mut from = out - dist as usize; // copy direct from output
                                loop {
                                    // minimum length is three
                                    for _ in 0..3 {
                                        output[out] = output[from];
                                        out += 1;
                                        from += 1;
                                    }
                                    len = len.wrapping_sub(3);
                                    if len <= 2 {
                                        break;
                                    }
                                }
                                if len != 0 {
                                    output[out] = output[from];
                                    out += 1;
                                    from += 1;
                                    if len > 1 {
                                        output[out] = output[from];
                                        out += 1;
                                        from += 1;
                                    }
                                }
                            }
                            break;
                        } else if (op & 64) == 0 {
                            // 2nd level distance code
                            here = dcode
                                [here.val as usize + (hold as u32 & ((1u32 << op) - 1)) as usize];
                            continue;
                        } else {
                            new_msg = Some("invalid distance code");
                            new_mode = Some(Mode::Bad);
                            stop = true;
                            break;
                        }
                    }
                } else if (op & 64) == 0 {
                    // 2nd level length code
                    here = lcode[here.val as usize + (hold as u32 & ((1u32 << op) - 1)) as usize];
                    continue;
                } else if op & 32 != 0 {
                    // end-of-block
                    new_mode = Some(Mode::Type);
                    stop = true;
                } else {
                    new_msg = Some("invalid literal/length code");
                    new_mode = Some(Mode::Bad);
                    stop = true;
                }
                break;
            }
            if stop || !(inp < last && out < end) {
                break;
            }
        }

        // return unused bytes (on entry, bits < 8, so in won't go too far back)
        let len = bits >> 3;
        inp = inp.saturating_sub(len as usize);
        bits -= len << 3;
        hold &= (1u64 << bits) - 1;

        // update state and return
        io.next = inp;
        io.put = out;
        // C: avail_in = in < last ? 5 + (last - in) : 5 - (in - last)  ==  next0 + have0 - in
        io.have = (next_end as u32).wrapping_sub(inp as u32);
        io.left = (put_end as u32).wrapping_sub(out as u32);
        self.hold = hold;
        self.bits = bits;
        if let Some(m) = new_mode {
            self.mode = m;
        }
        if let Some(m) = new_msg {
            self.msg = Some(m);
        }
    }
}
