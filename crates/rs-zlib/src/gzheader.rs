// C: zlib.h:gz_header. Shared by deflate (header to write) and inflate (header being filled in).
// The C holds raw pointers plus lengths/limits; here the byte buffers are owned `Vec`s.

/// gzip header information (RFC 1952) for `Deflater::set_header` and `Inflater::get_header`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GzHeader {
    /// true if compressed data believed to be text
    pub text: i32,
    /// modification time
    pub time: u64,
    /// extra flags (not used when writing a gzip file)
    pub xflags: i32,
    /// operating system
    pub os: i32,
    /// deflate: extra field to write (`None` = no extra field); inflate: the extra field read so far
    pub extra: Option<Vec<u8>>,
    /// C: `extra_len`. deflate: number of bytes of the extra field to write (`extra` should hold at least that
    /// many; a shorter one is zero padded); inflate: length of the extra field in the stream (may exceed what was
    /// stored)
    pub extra_len: u32,
    /// inflate only: space available in `extra`'s buffer (C: `extra_max`)
    pub extra_max: u32,
    /// deflate: file name WITHOUT its terminating zero (writing stops at the first zero byte, as in C); inflate:
    /// the name read so far including its terminating zero, as the C stores it
    pub name: Option<Vec<u8>>,
    /// inflate only: space available in `name` (C: `name_max`)
    pub name_max: u32,
    /// like `name`, for the comment
    pub comment: Option<Vec<u8>>,
    /// inflate only: space available in `comment` (C: `comm_max`)
    pub comm_max: u32,
    /// true if there was or will be a header crc
    pub hcrc: i32,
    /// inflate only: true when done reading the gzip header (not used when writing a gzip file)
    pub done: i32,
}
