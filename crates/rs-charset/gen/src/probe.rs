//! Thin probing layer over glibc iconv: one decoder (-> UTF-32BE) and one
//! encoder (<- UTF-32BE) per charset.

use charset_oracle::{Iconv, IconvErr};

pub struct Probe {
    dec: Iconv,
    enc: Iconv,
    out: Vec<u8>,
}

impl Probe {
    pub fn new(name: &str) -> Option<Probe> {
        Some(Probe {
            dec: Iconv::open("UTF-32BE", name)?,
            enc: Iconv::open(name, "UTF-32BE")?,
            out: Vec::new(),
        })
    }

    /// Decode `bytes` as exactly one complete sequence. `Some(cps)` only when
    /// every byte was consumed without error.
    pub fn decode(&mut self, bytes: &[u8]) -> Option<Vec<u32>> {
        self.out.clear();
        self.dec.reset();
        let (n, e) = self.dec.step(bytes, &mut self.out);
        self.dec.flush(&mut self.out);
        if n == bytes.len() && e == IconvErr::None && !self.out.is_empty() {
            Some(
                self.out
                    .chunks(4)
                    .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        } else {
            None
        }
    }

    /// Raw decode without flushing: (consumed, cps emitted so far, clean).
    pub fn decode_raw(&mut self, bytes: &[u8]) -> (usize, Vec<u32>, bool) {
        self.out.clear();
        self.dec.reset();
        let (n, e) = self.dec.step(bytes, &mut self.out);
        let cps = self
            .out
            .chunks(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        self.dec.reset();
        (n, cps, e == IconvErr::None)
    }

    /// Encode one code point; `Some(bytes)` only when it converted cleanly.
    pub fn encode(&mut self, cp: u32) -> Option<Vec<u8>> {
        self.out.clear();
        self.enc.reset();
        let (n, e) = self.enc.step(&cp.to_be_bytes(), &mut self.out);
        self.enc.flush(&mut self.out);
        if n == 4 && e == IconvErr::None && !self.out.is_empty() {
            Some(self.out.clone())
        } else {
            None
        }
    }
}

/// Every Unicode scalar value (surrogates excluded).
pub fn all_cps() -> impl Iterator<Item = u32> {
    (0u32..0xD800).chain(0xE000..0x110000)
}
