//! `lzma_stream` + `lzma_code` (`common/common.c`). Rust shape: the caller passes the *remaining* input and the
//! *remaining* output window on every call and gets back `(ret, consumed, produced)`; `total_in`/`total_out` are
//! maintained like the C struct members.
use super::coder::NextCoder;
use super::types::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ISeq {
    Run,
    SyncFlush,
    FullFlush,
    Finish,
    FullBarrier,
    End,
    Error,
}

struct Internal {
    next: Box<dyn NextCoder>,
    supported_actions: [bool; 5],
    sequence: ISeq,
    avail_in: usize,
    allow_buf_error: bool,
}

/// `lzma_stream`.
#[derive(Default)]
pub struct Stream {
    pub total_in: u64,
    pub total_out: u64,
    internal: Option<Internal>,
}

impl Stream {
    /// `LZMA_STREAM_INIT`.
    pub fn new() -> Stream {
        Stream {
            total_in: 0,
            total_out: 0,
            internal: None,
        }
    }

    /// `lzma_strm_init` + installing the coder + `supported_actions` (the tail of every `lzma_*_decoder()` /
    /// `lzma_*_encoder()` entry point). `supported` lists the allowed actions.
    pub fn install(&mut self, next: Box<dyn NextCoder>, supported: &[Action]) {
        let mut sa = [false; 5];
        for a in supported {
            sa[*a as usize] = true;
        }
        self.internal = Some(Internal {
            next,
            supported_actions: sa,
            sequence: ISeq::Run,
            avail_in: 0,
            allow_buf_error: false,
        });
        self.total_in = 0;
        self.total_out = 0;
    }

    /// `lzma_end`.
    pub fn end(&mut self) {
        self.internal = None;
    }

    /// `lzma_code`. `input`/`output` are `next_in[..avail_in]` / `next_out[..avail_out]`.
    pub fn code(&mut self, action: Action, input: &[u8], output: &mut [u8]) -> (Ret, usize, usize) {
        let int = match self.internal.as_mut() {
            Some(i) => i,
            None => return (Ret::ProgError, 0, 0),
        };
        if !int.supported_actions[action as usize] {
            return (Ret::ProgError, 0, 0);
        }
        match int.sequence {
            ISeq::Run => match action {
                Action::Run => {}
                Action::SyncFlush => int.sequence = ISeq::SyncFlush,
                Action::FullFlush => int.sequence = ISeq::FullFlush,
                Action::Finish => int.sequence = ISeq::Finish,
                Action::FullBarrier => int.sequence = ISeq::FullBarrier,
            },
            ISeq::SyncFlush => {
                if action != Action::SyncFlush || int.avail_in != input.len() {
                    return (Ret::ProgError, 0, 0);
                }
            }
            ISeq::FullFlush => {
                if action != Action::FullFlush || int.avail_in != input.len() {
                    return (Ret::ProgError, 0, 0);
                }
            }
            ISeq::Finish => {
                if action != Action::Finish || int.avail_in != input.len() {
                    return (Ret::ProgError, 0, 0);
                }
            }
            ISeq::FullBarrier => {
                if action != Action::FullBarrier || int.avail_in != input.len() {
                    return (Ret::ProgError, 0, 0);
                }
            }
            ISeq::End => return (Ret::StreamEnd, 0, 0),
            ISeq::Error => return (Ret::ProgError, 0, 0),
        }

        let mut in_pos = 0usize;
        let mut out_pos = 0usize;
        let mut ret = int
            .next
            .code(input, &mut in_pos, output, &mut out_pos, action);

        self.total_in += in_pos as u64;
        self.total_out += out_pos as u64;
        int.avail_in = input.len() - in_pos;

        match ret {
            Ret::Ok => {
                if out_pos == 0 && in_pos == 0 {
                    if int.allow_buf_error {
                        ret = Ret::BufError;
                    } else {
                        int.allow_buf_error = true;
                    }
                } else {
                    int.allow_buf_error = false;
                }
            }
            Ret::SeekNeeded => {
                int.allow_buf_error = false;
                if int.sequence == ISeq::Finish {
                    int.sequence = ISeq::Run;
                }
            }
            Ret::StreamEnd => {
                if matches!(
                    int.sequence,
                    ISeq::SyncFlush | ISeq::FullFlush | ISeq::FullBarrier
                ) {
                    int.sequence = ISeq::Run;
                } else {
                    int.sequence = ISeq::End;
                }
                int.allow_buf_error = false;
            }
            Ret::NoCheck | Ret::UnsupportedCheck | Ret::GetCheck | Ret::MemlimitError => {
                int.allow_buf_error = false;
            }
            _ => {
                int.sequence = ISeq::Error;
            }
        }
        (ret, in_pos, out_pos)
    }

    /// `lzma_get_check`.
    pub fn get_check(&self) -> Check {
        match &self.internal {
            Some(i) => i.next.get_check(),
            None => Check::NONE,
        }
    }

    /// `lzma_get_progress` (default case: the totals).
    pub fn get_progress(&self) -> (u64, u64) {
        (self.total_in, self.total_out)
    }

    /// `lzma_memusage`.
    pub fn memusage(&mut self) -> u64 {
        let (mut mu, mut old) = (0u64, 0u64);
        match self.internal.as_mut() {
            Some(i) => {
                if i.next.memconfig(&mut mu, &mut old, 0) == Ret::Ok {
                    mu
                } else {
                    0
                }
            }
            None => 0,
        }
    }

    /// `lzma_memlimit_get`.
    pub fn memlimit_get(&mut self) -> u64 {
        let (mut mu, mut old) = (0u64, 0u64);
        match self.internal.as_mut() {
            Some(i) => {
                if i.next.memconfig(&mut mu, &mut old, 0) == Ret::Ok {
                    old
                } else {
                    0
                }
            }
            None => 0,
        }
    }

    /// `lzma_memlimit_set`.
    pub fn memlimit_set(&mut self, new_memlimit: u64) -> Ret {
        let (mut mu, mut old) = (0u64, 0u64);
        match self.internal.as_mut() {
            None => Ret::ProgError,
            Some(i) => {
                let nl = if new_memlimit == 0 { 1 } else { new_memlimit };
                i.next.memconfig(&mut mu, &mut old, nl)
            }
        }
    }
}
