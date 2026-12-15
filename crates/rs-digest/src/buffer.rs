//! Block buffering shared by the Merkle-Damgard style digests.

#[derive(Clone)]
pub(crate) struct Buffer<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Buffer<N> {
    pub(crate) const fn new() -> Self {
        Buffer {
            buf: [0; N],
            len: 0,
        }
    }

    /// Feed `data`, calling `f` for every complete block.
    pub(crate) fn update<F: FnMut(&[u8; N])>(&mut self, mut data: &[u8], mut f: F) {
        if self.len > 0 {
            let take = (N - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
            if self.len < N {
                return;
            }
            f(&self.buf);
            self.len = 0;
        }
        while let Some((blk, rest)) = data.split_first_chunk::<N>() {
            f(blk);
            data = rest;
        }
        self.buf[..data.len()].copy_from_slice(data);
        self.len = data.len();
    }

    /// Standard padding: 0x80, zeros, then a `len_field` byte (8 or 16)
    /// message length in bits, big or little endian.
    pub(crate) fn pad<F: FnMut(&[u8; N])>(
        &mut self,
        total_bits: u128,
        len_field: usize,
        big_endian: bool,
        mut f: F,
    ) {
        self.buf[self.len] = 0x80;
        self.len += 1;
        if self.len > N - len_field {
            self.buf[self.len..].fill(0);
            f(&self.buf);
            self.len = 0;
        }
        self.buf[self.len..N - len_field].fill(0);
        let field = &mut self.buf[N - len_field..];
        if len_field == 16 {
            field.copy_from_slice(&total_bits.to_be_bytes());
        } else if big_endian {
            field.copy_from_slice(&(total_bits as u64).to_be_bytes());
        } else {
            field.copy_from_slice(&(total_bits as u64).to_le_bytes());
        }
        f(&self.buf);
        self.len = 0;
    }
}
