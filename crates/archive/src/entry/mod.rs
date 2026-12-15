// LOCAL TYPE-CHECK STUB (untracked; replaced by port/entry)
pub const AE_IFREG: u32 = 0o100000;
pub const AE_IFDIR: u32 = 0o040000;
pub const AE_IFLNK: u32 = 0o120000;
pub const AE_IFCHR: u32 = 0o020000;
pub const AE_IFBLK: u32 = 0o060000;
pub const AE_IFIFO: u32 = 0o010000;
pub const AE_IFSOCK: u32 = 0o140000;
#[derive(Default)]
pub struct Entry {
    path: String,
    mode: u32,
    size: Option<i64>,
}
impl Entry {
    pub fn new() -> Entry {
        Entry::default()
    }
    pub fn clear(&mut self) -> &mut Entry {
        *self = Entry::default();
        self
    }
    pub fn set_pathname(&mut self, p: &str) {
        self.path = p.to_string();
    }
    pub fn set_filetype(&mut self, t: u32) {
        self.mode = t;
    }
    pub fn set_perm(&mut self, p: u32) {
        self.mode |= p;
    }
    pub fn size_is_set(&self) -> bool {
        self.size.is_some()
    }
    pub fn size(&self) -> i64 {
        self.size.unwrap_or(0)
    }
    pub fn dev_is_set(&self) -> bool {
        false
    }
    pub fn ino_is_set(&self) -> bool {
        false
    }
    pub fn dev(&self) -> u64 {
        0
    }
    pub fn ino64(&self) -> i64 {
        0
    }
    pub fn filetype(&self) -> u32 {
        self.mode & 0o170000
    }
    pub fn pathname(&self) -> Option<String> {
        Some(self.path.clone())
    }
    pub fn mode(&self) -> u32 {
        self.mode
    }
}
