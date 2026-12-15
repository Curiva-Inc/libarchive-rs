//! Digested dictionary (C: lib/decompress/zstd_ddict.c).

use super::ctx::{load_d_entropy, Entropy};
use crate::common::consts::*;
use crate::common::error::ErrorCode;
use crate::common::mem::read_le32;

/// C: `ZSTD_dictContentType_e`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DictContentType {
    Auto = 0,
    RawContent = 1,
    FullDict = 2,
}

/// C: `ZSTD_DDict`. Note that, as in the C library, `content` is the whole dictionary buffer
/// (including the entropy header of a zstd-format dictionary).
#[derive(Debug)]
pub struct DDict {
    pub(crate) content: std::sync::Arc<Vec<u8>>,
    pub(crate) entropy: Entropy,
    pub(crate) dict_id: u32,
    pub(crate) entropy_present: bool,
}

impl DDict {
    /// C: `ZSTD_createDDict_advanced`. Errors correspond to the C `NULL` return.
    pub fn new(dict: &[u8], content_type: DictContentType) -> Result<DDict, ErrorCode> {
        let mut dd = DDict {
            content: std::sync::Arc::new(dict.to_vec()),
            entropy: Entropy::new(),
            dict_id: 0,
            entropy_present: false,
        };
        dd.load_entropy(content_type)?;
        Ok(dd)
    }

    /// C: `ZSTD_createDDict`.
    pub fn create(dict: &[u8]) -> Result<DDict, ErrorCode> {
        Self::new(dict, DictContentType::Auto)
    }

    /// C: `ZSTD_loadEntropy_intoDDict`.
    fn load_entropy(&mut self, content_type: DictContentType) -> Result<(), ErrorCode> {
        self.dict_id = 0;
        self.entropy_present = false;
        if content_type == DictContentType::RawContent {
            return Ok(());
        }
        let size = self.content.len();
        if size < 8 {
            if content_type == DictContentType::FullDict {
                return Err(ErrorCode::DictionaryCorrupted);
            }
            return Ok(());
        }
        if read_le32(&self.content, 0) != ZSTD_MAGIC_DICTIONARY {
            if content_type == DictContentType::FullDict {
                return Err(ErrorCode::DictionaryCorrupted);
            }
            return Ok(());
        }
        self.dict_id = read_le32(&self.content, ZSTD_FRAMEIDSIZE);
        let content = self.content.clone();
        load_d_entropy(&mut self.entropy, &content).map_err(|_| ErrorCode::DictionaryCorrupted)?;
        self.entropy_present = true;
        Ok(())
    }

    /// C: `ZSTD_getDictID_fromDDict`.
    pub fn dict_id(&self) -> u32 {
        self.dict_id
    }

    /// C: `ZSTD_DDict_dictSize`.
    pub fn dict_size(&self) -> usize {
        self.content.len()
    }
}
