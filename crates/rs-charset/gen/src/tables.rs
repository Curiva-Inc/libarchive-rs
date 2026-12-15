//! Table builders and blob writers for single-byte and multibyte charsets.

use crate::probe::{all_cps, Probe};
use std::collections::BTreeMap;

#[path = "../../src/blob.rs"]
#[allow(dead_code)]
pub mod blob;
use blob::*;

fn p16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn p32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Build the two-stage section from `cp -> code` (codes never 0xFFFF).
fn build_enctab(map: &BTreeMap<u32, u16>) -> Vec<u8> {
    let max_hi = map
        .keys()
        .next_back()
        .map(|c| (c >> 8) as usize + 1)
        .unwrap_or(0);
    let mut pages: Vec<[u16; 256]> = Vec::new();
    let mut page_of: BTreeMap<Vec<u16>, u16> = BTreeMap::new();
    let mut index = vec![0u16; max_hi];
    for hi in 0..max_hi {
        let mut page = [NONE16; 256];
        let mut any = false;
        for lo in 0..256u32 {
            if let Some(&c) = map.get(&((hi as u32) << 8 | lo)) {
                assert_ne!(c, NONE16);
                page[lo as usize] = c;
                any = true;
            }
        }
        if !any {
            continue;
        }
        let key = page.to_vec();
        let n = *page_of.entry(key).or_insert_with(|| {
            pages.push(page);
            pages.len() as u16
        });
        index[hi] = n;
    }
    let mut v = Vec::new();
    p32(&mut v, max_hi as u32);
    p32(&mut v, pages.len() as u32);
    for i in &index {
        p16(&mut v, *i);
    }
    for pg in &pages {
        for c in pg {
            p16(&mut v, *c);
        }
    }
    v
}

pub struct SbcsDump {
    pub dec: [Option<u32>; 256],
    /// Bytes whose character glibc holds back waiting for a combining byte.
    pub cand: [bool; 256],
    /// (held cp, next byte) -> (resulting cp, whether it is held back again).
    pub comp: BTreeMap<(u32, u8), (u32, bool)>,
    /// cp -> one byte, or two bytes as `b1 << 8 | b2`.
    pub enc: BTreeMap<u32, u16>,
    /// cp -> three bytes (CP1255 presentation forms only).
    pub enc3: BTreeMap<u32, [u8; 3]>,
}

fn prefix_cps(p: &mut Probe, prefix: &[u8], _dec: &[Option<u32>; 256]) -> Vec<u32> {
    p.decode(prefix).unwrap()
}

pub fn dump_sbcs(name: &str) -> SbcsDump {
    let mut p = Probe::new(name).unwrap_or_else(|| panic!("glibc lacks {name}"));
    let mut dec = [None; 256];
    for b in 0..256usize {
        if let Some(cps) = p.decode(&[b as u8]) {
            assert_eq!(cps.len(), 1, "{name} byte {b:#x}");
            dec[b] = Some(cps[0]);
        }
    }
    let mut enc = BTreeMap::new();
    let mut enc3 = BTreeMap::new();
    for cp in all_cps() {
        if let Some(bs) = p.encode(cp) {
            match bs.len() {
                1 => {
                    enc.insert(cp, bs[0] as u16);
                }
                2 => {
                    enc.insert(cp, (bs[0] as u16) << 8 | bs[1] as u16);
                }
                3 => {
                    enc3.insert(cp, [bs[0], bs[1], bs[2]]);
                }
                _ => panic!("{name} cp {cp:#x} -> {} bytes", bs.len()),
            };
        }
    }
    // Hold-back / composition behaviour (CP1255, CP1258): a breadth-first walk
    // over the held-character states, each identified by the cp held back.
    let mut cand = [false; 256];
    let mut comp: BTreeMap<(u32, u8), (u32, bool)> = BTreeMap::new();
    for b in 0..256usize {
        if dec[b].is_some() {
            let (n, cps, ok) = p.decode_raw(&[b as u8]);
            assert!(ok && n == 1);
            cand[b] = cps.is_empty();
        }
    }
    // held cp -> shortest byte prefix that leaves exactly that cp held back.
    let mut states: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut queue: Vec<u32> = Vec::new();
    for b in 0..256usize {
        if cand[b] {
            let cp = dec[b].unwrap();
            if states.insert(cp, vec![b as u8]).is_none() {
                queue.push(cp);
            }
        }
    }
    while let Some(held) = queue.pop() {
        let prefix = states[&held].clone();
        for y in 0..256usize {
            let Some(cy) = dec[y] else { continue };
            let mut seq = prefix.clone();
            seq.push(y as u8);
            let (n, raw, ok) = p.decode_raw(&seq);
            assert!(ok && n == seq.len(), "{name} {seq:x?}");
            let full = p.decode(&seq).unwrap();
            // Expected outputs when nothing composes.
            let plain_full = [prefix_cps(&mut p, &prefix, &dec), vec![cy]].concat();
            if full == plain_full {
                // No composition; y is emitted or becomes the held char.
                if cand[y] {
                    assert_eq!(raw.len() + 1, full.len(), "{name} {seq:x?}");
                } else {
                    assert_eq!(raw, full, "{name} {seq:x?}");
                }
            } else {
                assert_eq!(full.len(), 1, "{name} {seq:x?}: {full:x?}");
                let n = full[0];
                let held_after = raw.is_empty();
                if !held_after {
                    assert_eq!(raw, full, "{name} {seq:x?}");
                }
                comp.insert((held, y as u8), (n, held_after));
                if held_after && !states.contains_key(&n) {
                    states.insert(n, seq);
                    queue.push(n);
                }
            }
        }
    }
    SbcsDump {
        dec,
        cand,
        comp,
        enc,
        enc3,
    }
}

pub fn write_sbcs(d: &SbcsDump) -> Vec<u8> {
    let mut v = Vec::new();
    for b in 0..256 {
        match d.dec[b] {
            Some(cp) => {
                assert!(cp < 0xFFFC, "sbcs cp too high");
                p16(&mut v, cp as u16)
            }
            None => p16(&mut v, NONE16),
        }
    }
    let mut bits = [0u8; 32];
    for b in 0..256 {
        if d.cand[b] {
            bits[b / 8] |= 1 << (b % 8);
        }
    }
    v.extend_from_slice(&bits);
    p32(&mut v, d.comp.len() as u32);
    for (&(held, y), &(cp, hold)) in &d.comp {
        assert!(cp < 0xFFFC && held < 0xFFFC);
        p16(&mut v, held as u16);
        v.push(y);
        v.push(hold as u8);
        p16(&mut v, cp as u16);
    }
    p32(&mut v, d.enc3.len() as u32);
    for (&cp, b) in &d.enc3 {
        p32(&mut v, cp);
        v.extend_from_slice(b);
        v.push(0);
    }
    v.extend(build_enctab(&d.enc));
    v
}

pub fn verify_sbcs(d: &SbcsDump, blob: &'static [u8]) {
    let s = Sbcs::parse(blob);
    for b in 0..256usize {
        assert_eq!(s.decode(b as u8), d.dec[b]);
    }
    for b in 0..256usize {
        assert_eq!(s.is_candidate(b as u8), d.cand[b]);
    }
    for (&(held, y), &(cp, hold)) in &d.comp {
        assert_eq!(s.compose(held, y), Some((cp, hold)));
    }
    assert_eq!(s.n_comp(), d.comp.len());
    for cp in all_cps() {
        let want = if let Some(&c) = d.enc.get(&cp) {
            Some(if c < 0x100 {
                vec![c as u8]
            } else {
                vec![(c >> 8) as u8, c as u8]
            })
        } else {
            d.enc3.get(&cp).map(|b| b.to_vec())
        };
        let got = s.encode(cp).map(|e| e.bytes[..e.len].to_vec());
        assert_eq!(got, want, "cp {cp:#x}");
    }
}

#[derive(Default)]
pub struct MbcsDump {
    pub single: Vec<Option<Vec<u32>>>,
    /// (b1,b2) -> cps
    pub two: BTreeMap<(u8, u8), Vec<u32>>,
    /// (b2,b3) after 0x8F
    pub three: BTreeMap<(u8, u8), Vec<u32>>,
    /// 4-byte linear index -> cp
    pub four: BTreeMap<u32, u32>,
    /// 4-byte prefixes (b1,b2) that have at least one valid completion
    pub four_prefix: std::collections::BTreeSet<(u8, u8)>,
    pub enc1: BTreeMap<u32, u8>,
    pub enc2: BTreeMap<u32, u16>,
    pub enc3: BTreeMap<u32, (u8, u8)>,
    pub enc4: BTreeMap<u32, u32>,
}

fn gb_lin(b: [u8; 4]) -> u32 {
    (((b[0] as u32 - 0x81) * 10 + (b[1] as u32 - 0x30)) * 126 + (b[2] as u32 - 0x81)) * 10
        + (b[3] as u32 - 0x30)
}

pub fn dump_mbcs(name: &str, euc_triple: bool, gb4: bool) -> MbcsDump {
    let mut p = Probe::new(name).unwrap_or_else(|| panic!("glibc lacks {name}"));
    let mut d = MbcsDump::default();
    for b in 0..256usize {
        d.single.push(p.decode(&[b as u8]));
    }
    for b1 in 0..256usize {
        if d.single[b1].is_some() {
            continue;
        }
        for b2 in 0..256usize {
            if let Some(c) = p.decode(&[b1 as u8, b2 as u8]) {
                d.two.insert((b1 as u8, b2 as u8), c);
            }
        }
    }
    if euc_triple {
        for b2 in 0..256usize {
            for b3 in 0..256usize {
                if let Some(c) = p.decode(&[0x8F, b2 as u8, b3 as u8]) {
                    assert_eq!(c.len(), 1);
                    d.three.insert((b2 as u8, b3 as u8), c);
                }
            }
        }
    }
    if gb4 {
        for b1 in 0x81..=0xFEu8 {
            for b2 in 0x30..=0x39u8 {
                for b3 in 0x81..=0xFEu8 {
                    for b4 in 0x30..=0x39u8 {
                        if let Some(c) = p.decode(&[b1, b2, b3, b4]) {
                            assert_eq!(c.len(), 1);
                            d.four.insert(gb_lin([b1, b2, b3, b4]), c[0]);
                            d.four_prefix.insert((b1, b2));
                        }
                    }
                }
            }
        }
    }
    for cp in all_cps() {
        if let Some(bs) = p.encode(cp) {
            match bs.len() {
                1 => {
                    d.enc1.insert(cp, bs[0]);
                }
                2 => {
                    d.enc2.insert(cp, (bs[0] as u16) << 8 | bs[1] as u16);
                }
                3 => {
                    assert!(euc_triple && bs[0] == 0x8F && bs[1] >= 0xA1 && bs[2] >= 0xA1);
                    d.enc3.insert(cp, (bs[1], bs[2]));
                }
                4 => {
                    d.enc4.insert(cp, gb_lin([bs[0], bs[1], bs[2], bs[3]]));
                }
                n => panic!("{name}: cp {cp:#x} encodes to {n} bytes"),
            }
        }
    }
    d
}

fn runs(m: &BTreeMap<u32, u32>) -> Vec<(u32, u32, u32)> {
    // (key_start, len, val_start) with val consecutive when key consecutive.
    let mut out: Vec<(u32, u32, u32)> = Vec::new();
    for (&k, &v) in m {
        if let Some(l) = out.last_mut() {
            if k == l.0 + l.1 && v == l.2 + l.1 {
                l.1 += 1;
                continue;
            }
        }
        out.push((k, 1, v));
    }
    out
}

pub fn write_mbcs(d: &MbcsDump, euc_triple: bool, gb4: bool) -> Vec<u8> {
    // Rows.
    let mut leads: Vec<u8> = d.two.keys().map(|k| k.0).collect();
    if gb4 {
        leads.extend(d.four_prefix.iter().map(|k| k.0));
    }
    leads.sort_unstable();
    leads.dedup();
    let mut tlo = 255u8;
    let mut thi = 0u8;
    for (&(_, b2), _) in &d.two {
        tlo = tlo.min(b2);
        thi = thi.max(b2);
    }
    for &(_, b2) in &d.four_prefix {
        tlo = tlo.min(b2);
        thi = thi.max(b2);
    }
    let rowlen = (thi - tlo) as usize + 1;
    assert!(leads.len() < 255);
    let mut ext: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
    let cell = |cps: &Vec<u32>, key: u32, ext: &mut BTreeMap<u32, (u32, u32)>| -> u16 {
        if cps.len() == 1 && cps[0] < 0xFFFC {
            cps[0] as u16
        } else {
            let c2 = if cps.len() == 2 { cps[1] } else { 0 };
            assert!(cps.len() <= 2);
            ext.insert(key, (cps[0], c2));
            DEC_EXT
        }
    };
    let mut single = Vec::new();
    for b in 0..256usize {
        let c = match &d.single[b] {
            Some(cps) => cell(cps, b as u32, &mut ext),
            None if leads.contains(&(b as u8)) => DEC_LEAD,
            None if euc_triple && b == 0x8F => DEC_MORE,
            None => NONE16,
        };
        single.push(c);
    }
    let mut lead_idx = vec![0u8; 256];
    for (i, &l) in leads.iter().enumerate() {
        lead_idx[l as usize] = i as u8 + 1;
    }
    let mut rows = vec![NONE16; leads.len() * rowlen];
    for (&(b1, b2), cps) in &d.two {
        let r = lead_idx[b1 as usize] as usize - 1;
        let c = cell(cps, (b1 as u32) << 8 | b2 as u32, &mut ext);
        rows[r * rowlen + (b2 - tlo) as usize] = c;
    }
    for &(b1, b2) in &d.four_prefix {
        let r = lead_idx[b1 as usize] as usize - 1;
        let slot = &mut rows[r * rowlen + (b2 - tlo) as usize];
        assert_eq!(*slot, NONE16, "gb4 prefix collides with a 2-byte cell");
        *slot = DEC_MORE;
    }
    // GB ranges.
    let gb_dec = runs(&d.four);
    let by_cp: BTreeMap<u32, u32> = d.enc4.iter().map(|(&c, &l)| (c, l)).collect();
    let gb_enc = runs(&by_cp);
    // Triple table.
    let (tri_lo, tri_hi) = if euc_triple {
        let lo = d.three.keys().map(|k| k.0.min(k.1)).min().unwrap();
        let hi = d.three.keys().map(|k| k.0.max(k.1)).max().unwrap();
        (lo as u32, hi as u32)
    } else {
        (0, 0)
    };
    let mut v = Vec::new();
    v.extend_from_slice(b"MBC1");
    p32(
        &mut v,
        (euc_triple as u32) * FLAG_EUC_TRIPLE | (gb4 as u32) * FLAG_GB4,
    );
    p32(&mut v, tlo as u32);
    p32(&mut v, thi as u32);
    p32(&mut v, leads.len() as u32);
    p32(&mut v, ext.len() as u32);
    p32(&mut v, if gb4 { gb_dec.len() as u32 } else { 0 });
    p32(&mut v, tri_lo);
    p32(&mut v, tri_hi);
    p32(&mut v, 0);
    for c in &single {
        p16(&mut v, *c);
    }
    v.extend_from_slice(&lead_idx);
    for c in &rows {
        p16(&mut v, *c);
    }
    for (k, (a, b)) in &ext {
        p32(&mut v, *k);
        p32(&mut v, *a);
        p32(&mut v, *b);
    }
    if gb4 {
        for (s, l, c) in &gb_dec {
            p32(&mut v, *s);
            p32(&mut v, *l);
            p32(&mut v, *c);
        }
        for (s, l, c) in &gb_enc {
            p32(&mut v, *s);
            p32(&mut v, *l);
            p32(&mut v, *c);
        }
    }
    if euc_triple {
        let w = (tri_hi - tri_lo + 1) as usize;
        let mut t = vec![NONE16; w * w];
        for (&(b2, b3), cps) in &d.three {
            assert!(cps[0] < 0xFFFC);
            t[(b2 as u32 - tri_lo) as usize * w + (b3 as u32 - tri_lo) as usize] = cps[0] as u16;
        }
        for c in t {
            p16(&mut v, c);
        }
    }
    // Encode table.
    let mut em: BTreeMap<u32, u16> = BTreeMap::new();
    for (&c, &b) in &d.enc1 {
        em.insert(c, b as u16);
    }
    for (&c, &x) in &d.enc2 {
        assert!(x >= 0x8000, "2-byte code below 0x8000");
        assert!(!em.contains_key(&c));
        em.insert(c, x);
    }
    for (&c, &(b2, b3)) in &d.enc3 {
        let code = ((b2 & 0x7F) as u16) << 8 | (b3 & 0x7F) as u16;
        assert!((0x100..0x8000).contains(&code));
        assert!(!em.contains_key(&c));
        em.insert(c, code);
    }
    v.extend(build_enctab(&em));
    v
}

pub fn verify_mbcs(d: &MbcsDump, blob: &'static [u8], euc_triple: bool, gb4: bool) {
    let m = Mbcs::parse(blob);
    for b in 0..256usize {
        let want = d.single[b]
            .as_ref()
            .map(|c| (c[0], c.get(1).copied().unwrap_or(0)));
        let got = m.decode(&[b as u8]).map(|r| (r.cp, r.cp2));
        assert_eq!(got, want, "single {b:#x}");
    }
    for b1 in 0..256usize {
        for b2 in 0..256usize {
            let want = d
                .two
                .get(&(b1 as u8, b2 as u8))
                .map(|c| (c[0], c.get(1).copied().unwrap_or(0)));
            let r = m.decode(&[b1 as u8, b2 as u8]);
            // A valid single byte followed by anything decodes as the single.
            if d.single[b1].is_some() {
                continue;
            }
            let got = r.map(|r| {
                assert_eq!(r.len, 2);
                (r.cp, r.cp2)
            });
            assert_eq!(got, want, "two {b1:#x} {b2:#x}");
        }
    }
    if euc_triple {
        for b2 in 0..256usize {
            for b3 in 0..256usize {
                let want = d.three.get(&(b2 as u8, b3 as u8)).map(|c| c[0]);
                let got = m.decode(&[0x8F, b2 as u8, b3 as u8]).map(|r| {
                    assert_eq!(r.len, 3);
                    r.cp
                });
                assert_eq!(got, want, "three {b2:#x} {b3:#x}");
            }
        }
    }
    if gb4 {
        for b1 in 0x81..=0xFEu8 {
            for b2 in 0x30..=0x39u8 {
                for b3 in 0x81..=0xFEu8 {
                    for b4 in 0x30..=0x39u8 {
                        let want = d.four.get(&gb_lin([b1, b2, b3, b4])).copied();
                        let got = m.decode(&[b1, b2, b3, b4]).map(|r| {
                            assert_eq!(r.len, 4);
                            r.cp
                        });
                        assert_eq!(got, want, "four {b1:x} {b2:x} {b3:x} {b4:x}");
                    }
                }
            }
        }
    }
    for cp in all_cps() {
        let want: Option<Vec<u8>> = if let Some(&b) = d.enc1.get(&cp) {
            Some(vec![b])
        } else if let Some(&x) = d.enc2.get(&cp) {
            Some(vec![(x >> 8) as u8, x as u8])
        } else if let Some(&(b2, b3)) = d.enc3.get(&cp) {
            Some(vec![0x8F, b2, b3])
        } else if let Some(&lin) = d.enc4.get(&cp) {
            let mut l = lin;
            let b4 = (l % 10) as u8 + 0x30;
            l /= 10;
            let b3 = (l % 126) as u8 + 0x81;
            l /= 126;
            let b2 = (l % 10) as u8 + 0x30;
            l /= 10;
            Some(vec![l as u8 + 0x81, b2, b3, b4])
        } else {
            None
        };
        let got = m.encode(cp).map(|e| e.bytes[..e.len].to_vec());
        assert_eq!(got, want, "enc {cp:#x}");
    }
}
