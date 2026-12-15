//! Streaming buffers (C: ZSTD_inBuffer / ZSTD_outBuffer). `size` is the slice length.

/// C: `ZSTD_inBuffer { src, size, pos }`.
#[derive(Debug)]
pub struct InBuffer<'a> {
    pub src: &'a [u8],
    pub pos: usize,
}

impl<'a> InBuffer<'a> {
    pub fn new(src: &'a [u8]) -> Self {
        InBuffer { src, pos: 0 }
    }
    pub fn size(&self) -> usize {
        self.src.len()
    }
}

/// C: `ZSTD_outBuffer { dst, size, pos }`.
#[derive(Debug)]
pub struct OutBuffer<'a> {
    pub dst: &'a mut [u8],
    pub pos: usize,
}

impl<'a> OutBuffer<'a> {
    pub fn new(dst: &'a mut [u8]) -> Self {
        OutBuffer { dst, pos: 0 }
    }
    pub fn size(&self) -> usize {
        self.dst.len()
    }
}
