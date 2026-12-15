//! Shared helpers for the decoder differential tests.
#![allow(dead_code)]

use rs_zstd::common::buffer::{InBuffer, OutBuffer};
use rs_zstd::common::error::result_to_size_t;
use rs_zstd::dec::ctx::DCtx;
use rs_zstd::dec::ddict::DDict as MyDDict;
use rs_zstd::dec::stream::{DParameter, ResetDirective};
use std::os::raw::c_void;
use std::sync::Arc;
use zstd_oracle::safe::{DDict as ODDict, Dec as ODec};
use zstd_oracle::*;

pub struct Rng(pub u64);
impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    pub fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }
}

pub fn gen_text(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let words: Vec<Vec<u8>> = (0..400)
        .map(|_| {
            let l = 2 + r.below(9);
            (0..l).map(|_| b'a' + r.below(26) as u8).collect()
        })
        .collect();
    let mut out = Vec::with_capacity(n + 16);
    while out.len() < n {
        let w = &words[r.below(words.len()).min(r.below(words.len()))];
        out.extend_from_slice(w);
        out.push(match r.below(12) {
            0 => b'.',
            1 => b',',
            2 => b'\n',
            _ => b' ',
        });
    }
    out.truncate(n);
    out
}

pub fn gen_binary(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    (0..n).map(|_| r.byte()).collect()
}

pub fn gen_skewed(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    (0..n)
        .map(|_| {
            let a = r.byte();
            let b = r.byte();
            (a & b & r.byte()) % 40 + (r.below(6) as u8) * 3
        })
        .collect()
}

pub fn gen_records(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let mut out = Vec::new();
    let mut id = 1000u32;
    while out.len() < n {
        id += 1 + r.below(3) as u32;
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&(r.below(100) as u16).to_le_bytes());
        out.extend_from_slice(b"RECORD");
        out.push(r.below(5) as u8);
        out.extend_from_slice(&[0u8; 5]);
        if r.below(4) == 0 {
            out.extend((0..r.below(24)).map(|_| r.byte()));
        }
    }
    out.truncate(n);
    out
}

pub fn gen_zeros(n: usize) -> Vec<u8> {
    vec![0u8; n]
}

/// Long-distance repeats: random chunks recur far apart (exercises long offsets / LDM).
pub fn gen_far_repeats(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    let chunks: Vec<Vec<u8>> = (0..6)
        .map(|i| gen_binary(60_000 + i * 1000, seed + 1 + i as u64))
        .collect();
    let mut out = Vec::new();
    while out.len() < n {
        let c = &chunks[r.below(chunks.len())];
        out.extend_from_slice(c);
        out.extend(gen_text(2000 + r.below(3000), r.next()));
    }
    out.truncate(n);
    out
}

pub fn gen_mixed(n: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut r = Rng::new(seed);
    let mut i = 0u64;
    while out.len() < n {
        let len = 1000 + r.below(30_000);
        i += 1;
        match r.below(5) {
            0 => out.extend(gen_text(len, seed + i)),
            1 => out.extend(gen_binary(len / 4, seed + i)),
            2 => out.extend(gen_skewed(len, seed + i)),
            3 => out.extend(gen_records(len, seed + i)),
            _ => out.extend(gen_zeros(len / 8)),
        }
    }
    out.truncate(n);
    out
}

// ------------------------------------------------------------------------------------------
// Decoder configuration applied identically to the oracle and the port
// ------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Cfg {
    pub window_log_max: Option<i32>,
    pub format_magicless: bool,
    pub force_ignore_checksum: bool,
    pub stable_out: bool,
    pub dict: DictMode,
    pub max_window_size: Option<usize>,
}

#[derive(Clone, Debug, Default)]
pub enum DictMode {
    #[default]
    None,
    Load(Vec<u8>),
    Prefix(Vec<u8>),
    DDict(Vec<u8>),
}

pub struct Pair {
    pub o: ODec,
    pub oddict: Option<ODDict>,
    pub m: DCtx,
    pub mddict: Option<Arc<MyDDict>>,
    pub cfg: Cfg,
    /// Keeps by-reference prefix bytes alive for the oracle.
    pub prefix_keep: Vec<u8>,
}

fn r2(r: rs_zstd::common::error::ZResult<()>) -> usize {
    result_to_size_t(r.map(|_| 0))
}

impl Pair {
    /// Create both decoders and apply `cfg`; asserts that every setup return code agrees.
    pub fn new(cfg: &Cfg) -> Pair {
        let mut p = Pair {
            o: ODec::new(),
            oddict: None,
            m: DCtx::new(),
            mddict: None,
            cfg: cfg.clone(),
            prefix_keep: Vec::new(),
        };
        p.apply();
        p
    }

    pub fn apply(&mut self) {
        let cfg = self.cfg.clone();
        macro_rules! both {
            ($o:expr, $m:expr, $what:expr) => {{
                let a = $o;
                let b = $m;
                assert_eq!(a, b, "setup mismatch: {}", $what);
            }};
        }
        if let Some(w) = cfg.window_log_max {
            both!(
                self.o.set_param(ZSTD_d_windowLogMax, w),
                r2(self.m.set_parameter(DParameter::WindowLogMax, w)),
                "windowLogMax"
            );
        }
        if let Some(w) = cfg.max_window_size {
            both!(
                self.o.max_window(w),
                r2(self.m.set_max_window_size(w)),
                "maxWindowSize"
            );
        }
        if cfg.format_magicless {
            both!(
                self.o.set_param(ZSTD_d_format, 1),
                r2(self.m.set_parameter(DParameter::Format, 1)),
                "format"
            );
        }
        if cfg.force_ignore_checksum {
            both!(
                self.o.set_param(ZSTD_d_forceIgnoreChecksum, 1),
                r2(self.m.set_parameter(DParameter::ForceIgnoreChecksum, 1)),
                "forceIgnoreChecksum"
            );
        }
        if cfg.stable_out {
            both!(
                self.o.set_param(ZSTD_d_stableOutBuffer, 1),
                r2(self.m.set_parameter(DParameter::StableOutBuffer, 1)),
                "stableOutBuffer"
            );
        }
        match &cfg.dict {
            DictMode::None => {}
            DictMode::Load(d) => both!(
                self.o.load_dict(d),
                r2(self.m.load_dictionary(d)),
                "loadDictionary"
            ),
            DictMode::Prefix(d) => {
                self.prefix_keep = d.clone();
                both!(
                    self.o.ref_prefix(&self.prefix_keep),
                    r2(self.m.ref_prefix(d)),
                    "refPrefix"
                )
            }
            DictMode::DDict(d) => {
                self.oddict = ODDict::new(d);
                self.mddict = MyDDict::create(d).ok().map(Arc::new);
                assert_eq!(
                    self.oddict.is_some(),
                    self.mddict.is_some(),
                    "createDDict nullness"
                );
                if let (Some(od), Some(md)) = (&self.oddict, &self.mddict) {
                    both!(
                        self.o.ref_ddict(od),
                        r2(self.m.ref_ddict(Some(md))),
                        "refDDict"
                    );
                }
            }
        }
    }

    /// `ZSTD_DCtx_reset(session_only)` on both.
    pub fn reset_session(&mut self) {
        let a = self.o.reset(1);
        let b = r2(self.m.reset(ResetDirective::SessionOnly));
        assert_eq!(a, b);
    }

    #[allow(clippy::type_complexity)]
    /// One `decompressStream` call on both with identical buffers. Returns (oracle, port) results.
    pub fn stream_both(
        &mut self,
        out_len: usize,
        out_pos: usize,
        inp: &[u8],
        in_pos: usize,
    ) -> (
        (usize, usize, usize, Vec<u8>),
        (usize, usize, usize, Vec<u8>),
    ) {
        let mut oo = vec![0xAAu8; out_len];
        let (r, ip, op) = self.o.stream(&mut oo, out_pos, inp, in_pos);
        let mut mo = vec![0xAAu8; out_len];
        let mut ob = OutBuffer::new(&mut mo);
        ob.pos = out_pos;
        let mut ib = InBuffer::new(inp);
        ib.pos = in_pos;
        let mr = result_to_size_t(self.m.decompress_stream(&mut ob, &mut ib));
        let (mip, mop) = (ib.pos, ob.pos);
        ((r, ip, op, oo), (mr, mip, mop, mo))
    }
}

/// Run the full streaming loop on both decoders and compare every call (return value, input
/// position, output position) and the produced bytes. `stable` keeps one fixed output buffer.
/// Returns a description of the first divergence.
pub fn stream_compare(
    cfg: &Cfg,
    src: &[u8],
    in_chunk: usize,
    out_chunk: usize,
    expect_len: usize,
) -> Result<StreamSummary, String> {
    let mut p = Pair::new(cfg);
    let mut in_end = in_chunk.min(src.len());
    let mut in_pos = 0usize;
    let mut stagnant = 0u32;
    let mut produced: Vec<u8> = Vec::new();
    let mut calls = 0usize;
    #[allow(unused_assignments)]
    let mut last_ret = 0usize;
    let mut frames_done = 0usize;
    let stable_len = expect_len + 64;
    let mut stable_pos = 0usize;
    let mut stable_o = vec![0u8; if cfg.stable_out { stable_len } else { 0 }];
    let mut stable_m = vec![0u8; if cfg.stable_out { stable_len } else { 0 }];
    loop {
        calls += 1;
        if calls > 3_000_000 {
            return Err("loop did not terminate".into());
        }
        let inp = &src[..in_end];
        let prev_stable = stable_pos;
        let (a_ret, a_ip, a_op, m_ret, m_ip, m_op);
        if cfg.stable_out {
            let (r, ip, op) = p.o.stream(&mut stable_o, stable_pos, inp, in_pos);
            a_ret = r;
            a_ip = ip;
            a_op = op;
            let mut ob = OutBuffer::new(&mut stable_m);
            ob.pos = stable_pos;
            let mut ib = InBuffer::new(inp);
            ib.pos = in_pos;
            m_ret = result_to_size_t(p.m.decompress_stream(&mut ob, &mut ib));
            m_ip = ib.pos;
            m_op = ob.pos;
            if (a_ret, a_ip, a_op) != (m_ret, m_ip, m_op) {
                return Err(format!(
                    "call {calls}: oracle (ret={} [{}], in={}, out={}) vs port (ret={} [{}], in={}, out={})",
                    a_ret, rs_zstd::common::error::get_error_name(a_ret), a_ip, a_op, m_ret,
                    rs_zstd::common::error::get_error_name(m_ret), m_ip, m_op
                ));
            }
            if stable_o[..a_op] != stable_m[..a_op] {
                return Err(format!("call {calls}: stable output bytes differ"));
            }
            stable_pos = a_op;
        } else {
            let ((r, ip, op, oo), (mr, mip, mop, mo)) = p.stream_both(out_chunk, 0, inp, in_pos);
            a_ret = r;
            a_ip = ip;
            a_op = op;
            m_ret = mr;
            m_ip = mip;
            m_op = mop;
            if (a_ret, a_ip, a_op) != (m_ret, m_ip, m_op) {
                return Err(format!(
                    "call {calls}: oracle (ret={} [{}], in={}, out={}) vs port (ret={} [{}], in={}, out={})",
                    a_ret, rs_zstd::common::error::get_error_name(a_ret), a_ip, a_op, m_ret,
                    rs_zstd::common::error::get_error_name(m_ret), m_ip, m_op
                ));
            }
            if oo[..a_op] != mo[..a_op] {
                return Err(format!("call {calls}: output bytes differ"));
            }
            produced.extend_from_slice(&oo[..a_op]);
        }
        last_ret = a_ret;
        if rs_zstd::common::error::is_error(a_ret) {
            break;
        }
        let consumed_all = a_ip == in_end;
        let progress = a_ip != in_pos || a_op != if cfg.stable_out { prev_stable } else { 0 };
        if a_ret == 0 {
            frames_done += 1;
        }
        in_pos = a_ip;
        if consumed_all && in_end < src.len() {
            in_end = (in_end + in_chunk).min(src.len());
            stagnant = 0;
            continue;
        }
        if a_ret == 0 && in_pos == src.len() {
            break;
        }
        if !progress {
            stagnant += 1;
            if stagnant > 40 {
                break;
            }
        } else {
            stagnant = 0;
        }
    }
    if cfg.stable_out {
        produced = stable_o[..stable_pos].to_vec();
    }
    Ok(StreamSummary {
        produced,
        last_ret,
        calls,
        frames_done,
    })
}

pub struct StreamSummary {
    pub produced: Vec<u8>,
    pub last_ret: usize,
    pub calls: usize,
    pub frames_done: usize,
}

// ------------------------------------------------------------------------------------------
// One-shot comparison
// ------------------------------------------------------------------------------------------

pub fn oracle_plain(src: &[u8], cap: usize) -> (usize, Vec<u8>) {
    let mut dst = vec![0xAAu8; cap];
    // SAFETY: live slices.
    let r = unsafe {
        ZSTD_decompress(
            dst.as_mut_ptr() as *mut c_void,
            cap,
            src.as_ptr() as *const c_void,
            src.len(),
        )
    };
    (r, dst)
}

/// Compare `ZSTD_decompress`, `decompressDCtx` and (optionally) dict variants.
pub fn oneshot_compare(src: &[u8], cap: usize, dict: Option<&[u8]>) -> Result<(), String> {
    let (ro, oo) = oracle_plain(src, cap);
    let mut dm = vec![0xAAu8; cap];
    let rm = result_to_size_t(rs_zstd::dec::frame::decompress(&mut dm, src));
    cmp("decompress", ro, &oo, rm, &dm)?;

    let mut d = ODec::new();
    let mut od = vec![0xAAu8; cap];
    let ro = d.decompress_dctx(&mut od, src);
    let mut m = DCtx::new();
    let mut md = vec![0xAAu8; cap];
    let rm = result_to_size_t(m.decompress_dctx(&mut md, src));
    cmp("decompressDCtx", ro, &od, rm, &md)?;

    if let Some(dict) = dict {
        let mut d = ODec::new();
        let mut od = vec![0xAAu8; cap];
        let ro = d.decompress_using_dict(&mut od, src, dict);
        let mut m = DCtx::new();
        let mut md = vec![0xAAu8; cap];
        let rm = result_to_size_t(m.decompress_using_dict(&mut md, src, dict));
        cmp("usingDict", ro, &od, rm, &md)?;

        let odd = ODDict::new(dict);
        let mdd = MyDDict::create(dict).ok().map(Arc::new);
        if odd.is_some() != mdd.is_some() {
            return Err("DDict creation nullness differs".into());
        }
        if let (Some(odd), Some(mdd)) = (odd, mdd) {
            let mut d = ODec::new();
            let mut od = vec![0xAAu8; cap];
            let ro = d.decompress_using_ddict(&mut od, src, &odd);
            let mut m = DCtx::new();
            let mut md = vec![0xAAu8; cap];
            let rm = result_to_size_t(m.decompress_using_ddict(&mut md, src, Some(&mdd)));
            cmp("usingDDict", ro, &od, rm, &md)?;
        }
    }
    Ok(())
}

fn cmp(what: &str, ro: usize, oo: &[u8], rm: usize, mo: &[u8]) -> Result<(), String> {
    if ro != rm {
        return Err(format!(
            "{what}: oracle ret={} ({}), port ret={} ({})",
            ro,
            error_name(ro),
            rm,
            rs_zstd::common::error::get_error_name(rm)
        ));
    }
    if !rs_zstd::common::error::is_error(ro) && oo[..ro] != mo[..ro] {
        return Err(format!("{what}: output bytes differ"));
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------
// Frame-info API comparison
// ------------------------------------------------------------------------------------------

pub fn info_compare(src: &[u8]) -> Result<(), String> {
    use rs_zstd::dec::frame as f;
    let p = src.as_ptr() as *const c_void;
    // SAFETY: live slice.
    unsafe {
        let a = ZSTD_getFrameContentSize(p, src.len());
        let b = f::get_frame_content_size(src);
        if a != b {
            return Err(format!("getFrameContentSize {a} vs {b}"));
        }
        let a = ZSTD_getDecompressedSize(p, src.len());
        let b = f::get_decompressed_size(src);
        if a != b {
            return Err(format!("getDecompressedSize {a} vs {b}"));
        }
        let a = ZSTD_findFrameCompressedSize(p, src.len());
        let b = result_to_size_t(f::find_frame_compressed_size(src));
        if a != b {
            return Err(format!("findFrameCompressedSize {a} vs {b}"));
        }
        let a = ZSTD_isFrame(p, src.len()) != 0;
        if a != f::is_frame(src) {
            return Err("isFrame".into());
        }
        let a = ZSTD_isSkippableFrame(p, src.len()) != 0;
        if a != f::is_skippable_frame(src) {
            return Err("isSkippableFrame".into());
        }
        let a = ZSTD_getDictID_fromFrame(p, src.len());
        let b = f::get_dict_id_from_frame(src);
        if a != b {
            return Err(format!("getDictID_fromFrame {a} vs {b}"));
        }
        let a = ZSTD_decompressBound(p, src.len());
        let b = f::decompress_bound(src);
        if a != b {
            return Err(format!("decompressBound {a} vs {b}"));
        }
        let a = ZSTD_findDecompressedSize(p, src.len());
        let b = f::find_decompressed_size(src);
        if a != b {
            return Err(format!("findDecompressedSize {a} vs {b}"));
        }
        let a = ZSTD_frameHeaderSize(p, src.len());
        let b = result_to_size_t(f::frame_header_size(src));
        if a != b {
            return Err(format!("frameHeaderSize {a} vs {b}"));
        }
        let (ra, ha) = zstd_oracle::safe::get_frame_header(src);
        let mut hb = rs_zstd::common::frame::FrameHeader::default();
        let rb = result_to_size_t(f::get_frame_header(&mut hb, src));
        if ra != rb {
            return Err(format!("getFrameHeader ret {ra} vs {rb}"));
        }
        if ra == 0
            && (ha.frameContentSize != hb.frame_content_size
                || ha.windowSize != hb.window_size
                || ha.blockSizeMax != hb.block_size_max
                || ha.frameType != hb.frame_type as i32
                || ha.headerSize != hb.header_size
                || ha.dictID != hb.dict_id
                || (ha.checksumFlag != 0) != hb.checksum_flag)
        {
            return Err(format!("getFrameHeader fields {ha:?} vs {hb:?}"));
        }
        let mut oa = vec![0u8; src.len()];
        let mut mv = 0u32;
        let ra = ZSTD_readSkippableFrame(
            oa.as_mut_ptr() as *mut c_void,
            oa.len(),
            &mut mv,
            p,
            src.len(),
        );
        let mut ob = vec![0u8; src.len()];
        let rb = f::read_skippable_frame(&mut ob, src);
        match rb {
            Ok((n, mvb)) => {
                if ra != n || mv != mvb || oa[..n] != ob[..n] {
                    return Err(format!("readSkippableFrame {ra}/{mv} vs {n}/{mvb}"));
                }
            }
            Err(e) => {
                if ra != e.to_size_t() {
                    return Err(format!("readSkippableFrame {ra} vs {:?}", e));
                }
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------
// Mutation
// ------------------------------------------------------------------------------------------

pub fn mutate(orig: &[u8], r: &mut Rng) -> Vec<u8> {
    let mut v = orig.to_vec();
    if v.is_empty() {
        return v;
    }
    let pos = |r: &mut Rng, len: usize| -> usize {
        if r.below(2) == 0 {
            r.below(len.min(64))
        } else {
            r.below(len)
        }
    };
    match r.below(10) {
        0 => {
            let p = pos(r, v.len());
            v[p] ^= 1 << r.below(8);
        }
        1 => {
            let p = pos(r, v.len());
            v[p] = r.byte();
        }
        2 => {
            for _ in 0..1 + r.below(4) {
                let p = pos(r, v.len());
                v[p] = r.byte();
            }
        }
        3 => {
            let n = r.below(v.len());
            v.truncate(n);
        }
        4 => {
            let a = pos(r, v.len());
            let l = 1 + r.below(16);
            let b = (a + l).min(v.len());
            v.drain(a..b);
        }
        5 => {
            let a = pos(r, v.len());
            let l = 1 + r.below(16);
            let ins: Vec<u8> = (0..l).map(|_| r.byte()).collect();
            v.splice(a..a, ins);
        }
        6 => {
            let a = pos(r, v.len());
            let b = pos(r, v.len());
            v.swap(a, b);
        }
        7 => {
            let a = pos(r, v.len());
            let l = 1 + r.below(32);
            for x in v.iter_mut().skip(a).take(l) {
                *x = 0;
            }
        }
        8 => {
            let a = pos(r, v.len());
            let l = 1 + r.below(24);
            let b = (a + l).min(v.len());
            let seg: Vec<u8> = v[a..b].to_vec();
            let at = pos(r, v.len());
            v.splice(at..at, seg);
        }
        _ => {
            let a = pos(r, v.len());
            v[a] = v[a].wrapping_add(1);
            let n = (v.len() - r.below(8).min(v.len() - 1)).max(1);
            v.truncate(n);
        }
    }
    v
}

pub fn skippable_frame(variant: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = (0x184D_2A50u32 + variant).to_le_bytes().to_vec();
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.extend_from_slice(payload);
    f
}
