//! The XML parser: one tokenizer modelled on expat's `xmltok`/`xmlparse`, with the libxml2-reader differences
//! switched on by [`Mode`].

use crate::chars::{decode, is_name_char, is_name_start, is_ws, Ch};
use crate::error::{Error, ErrorKind};
use crate::Event;
use dtd::Dtd;
use std::collections::VecDeque;
use std::rc::Rc;

mod attrs;
mod content;
mod decl;
mod dtd;

/// Which XML library's observable behaviour to reproduce.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// libexpat 2.6 as used by libarchive's `HAVE_EXPAT_H` XAR reader.
    Expat,
    /// libxml2 2.9 `xmlTextReader` as used by libarchive's `HAVE_LIBXML_XMLREADER_H` XAR reader.
    Libxml2,
}

/// Hard resource limits. Exceeding any of them is a parse error, never a panic or an unbounded allocation.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Maximum element nesting depth.
    pub max_depth: usize,
    /// Maximum total input bytes.
    pub max_input: u64,
    /// Largest single token (comment, PI, CDATA section, tag, DOCTYPE) kept buffered while waiting for more input.
    pub max_token: usize,
    /// Longest element, attribute or entity name.
    pub max_name: usize,
    /// Most attributes on one element.
    pub max_attrs: usize,
    /// Longest text node, attribute value, comment, PI or CDATA section (libxml2's `XML_MAX_TEXT_LENGTH`).
    pub max_text: usize,
    /// Deepest entity-in-entity nesting.
    pub max_entity_depth: usize,
    /// Expat's billion-laughs guard: once input plus expansion exceeds `amp_threshold` bytes, the ratio of the
    /// total to the directly-read input must stay at or below `amp_factor`.
    pub amp_factor: f32,
    pub amp_threshold: u64,
}

impl Limits {
    /// The defaults for `mode`: expat's behaviour has no format limits, so the caps are only DoS guards;
    /// libxml2's observable limits (depth 256, 10 MB text nodes, 50 000-byte names, entity depth 40) are mirrored.
    pub fn for_mode(mode: Mode) -> Limits {
        match mode {
            Mode::Expat => Limits {
                max_depth: 100_000,
                max_input: 1 << 30,
                max_token: 256 << 20,
                max_name: 1 << 20,
                max_attrs: 1 << 20,
                max_text: usize::MAX,
                max_entity_depth: 1000,
                amp_factor: 100.0,
                amp_threshold: 8 << 20,
            },
            Mode::Libxml2 => Limits {
                max_depth: 256,
                max_input: 1 << 30,
                max_token: 256 << 20,
                max_name: 50_000,
                max_attrs: 1 << 20,
                max_text: 10_000_000,
                max_entity_depth: 40,
                amp_factor: 10.0,
                amp_threshold: 10_000_000,
            },
        }
    }
}

/// The XML declaration, if the document had one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlDecl {
    pub version: String,
    pub encoding: Option<String>,
    pub standalone: Option<bool>,
}

pub(crate) enum Fail {
    More,
    Err(ErrorKind),
}
impl From<ErrorKind> for Fail {
    fn from(k: ErrorKind) -> Fail {
        Fail::Err(k)
    }
}
pub(crate) type R<T> = Result<T, Fail>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    Progress,
    More,
    Eof,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Start,
    Prolog,
    Content,
    Epilog,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Enc {
    Utf8,
    Latin1,
    Ascii,
}

struct Open {
    raw: Vec<u8>,
    ev: String,
    ns_mark: usize,
}

struct Frame {
    data: Rc<Vec<u8>>,
    pos: usize,
    name: String,
    base_depth: usize,
    silent: bool,
    x2_start: u64,
}

/// A scanned (not yet interpreted) start tag.
struct RawStart {
    name: (usize, usize),
    attrs: Vec<((usize, usize), (usize, usize))>,
    empty: bool,
    end: usize,
}

/// Push parser with a pull event queue.
pub struct Parser {
    pub(crate) mode: Mode,
    pub(crate) limits: Limits,
    buf: Vec<u8>,
    bpos: usize,
    base: u64,
    total_in: u64,
    fin: bool,
    failed: Option<Error>,
    done: bool,
    phase: Phase,
    bom_done: bool,
    decl_offset: u64,
    enc: Enc,
    events: VecDeque<Event>,
    stack: Vec<Open>,
    ns: Vec<(String, String)>,
    frames: Vec<Frame>,
    silent: usize,
    pending: Vec<u8>,
    cdata_buf: Vec<u8>,
    has_cdata: bool,
    dtd: Dtd,
    decl: Option<XmlDecl>,
    direct: u64,
    indirect: u64,
    pub(crate) x2_expanded: u64,
    restart: bool,
    cdata: bool,
    amp_charref: bool,
    /// Model of expat's input buffer (capacity, consumed offset, end offset) and its re-parse deferral heuristic.
    eb: ExpatBuf,
}

/// expat 2.6 does not re-tokenize a partial token until the buffered data has doubled; that makes its character
/// data chunking depend on how the input was split, so the same buffer arithmetic is reproduced here.
#[derive(Default)]
struct ExpatBuf {
    cap: usize,
    ptr: usize,
    end: usize,
    had_before: usize,
    last_req: usize,
    have_now: usize,
}

const XML_CONTEXT_BYTES: usize = 1024;

impl ExpatBuf {
    /// `XML_GetBuffer(len)` + `callProcessor`'s deferral test; true when the parse attempt is skipped.
    fn defer(&mut self, len: usize, is_final: bool) -> bool {
        if len > self.cap - self.end {
            let keep = self.ptr.min(XML_CONTEXT_BYTES);
            let needed = len + (self.end - self.ptr) + keep;
            if needed <= self.cap {
                if keep < self.ptr {
                    let off = self.ptr - keep;
                    self.end -= off;
                    self.ptr -= off;
                }
            } else {
                let mut bs = self.cap - self.ptr;
                if bs == 0 {
                    bs = 1024;
                }
                loop {
                    bs *= 2;
                    if bs >= needed {
                        break;
                    }
                }
                self.end = (self.end - self.ptr) + keep;
                self.ptr = keep;
                self.cap = bs;
            }
        }
        self.last_req = len;
        self.end += len;
        self.have_now = self.end - self.ptr;
        if is_final {
            return false;
        }
        let mut available = self.ptr - self.ptr.min(XML_CONTEXT_BYTES);
        available += self.cap - self.end;
        let enough = self.have_now >= 2 * self.had_before || self.last_req > available;
        !enough
    }

    /// After a processing attempt that consumed `c` bytes.
    fn consumed(&mut self, c: usize) {
        self.ptr += c;
        self.had_before = if c == 0 { self.have_now } else { 0 };
    }
}

impl Parser {
    pub fn new(mode: Mode) -> Parser {
        Parser::with_limits(mode, Limits::for_mode(mode))
    }

    pub fn with_limits(mode: Mode, limits: Limits) -> Parser {
        Parser {
            mode,
            limits,
            buf: Vec::new(),
            bpos: 0,
            base: 0,
            total_in: 0,
            fin: false,
            failed: None,
            done: false,
            phase: Phase::Start,
            bom_done: false,
            decl_offset: 0,
            enc: Enc::Utf8,
            events: VecDeque::new(),
            stack: Vec::new(),
            ns: Vec::new(),
            frames: Vec::new(),
            silent: 0,
            pending: Vec::new(),
            cdata_buf: Vec::new(),
            has_cdata: false,
            dtd: Dtd::default(),
            decl: None,
            direct: 0,
            indirect: 0,
            x2_expanded: 0,
            restart: false,
            cdata: false,
            amp_charref: false,
            eb: ExpatBuf::default(),
        }
    }

    /// The XML declaration, once it has been parsed.
    pub fn decl(&self) -> Option<&XmlDecl> {
        self.decl.as_ref()
    }

    /// True once the whole document has been accepted.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Next queued event.
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Feed input. `is_final` marks the last chunk (an empty final chunk is fine). Events produced so far stay
    /// available through [`Parser::next_event`] even after an error.
    pub fn feed(&mut self, data: &[u8], is_final: bool) -> Result<(), Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.fin {
            return Err(Error {
                kind: ErrorKind::Finished,
                offset: self.base + self.bpos as u64,
            });
        }
        self.total_in += data.len() as u64;
        if self.total_in > self.limits.max_input {
            return Err(self.fail(ErrorKind::TooLarge));
        }
        match self.enc {
            Enc::Utf8 => self.buf.extend_from_slice(data),
            Enc::Latin1 => latin1_to_utf8(data, &mut self.buf),
            Enc::Ascii => self
                .buf
                .extend(data.iter().map(|&b| if b >= 0x80 { 0xFF } else { b })),
        }
        if data.is_empty() && !is_final {
            return Ok(());
        }
        self.fin = is_final;
        let model = self.mode == Mode::Expat && !data.is_empty();
        if model && self.eb.defer(data.len(), is_final) {
            // expat would not even try to tokenize yet; the deferral never lets the backlog exceed ~2x the last
            // parse, so a backlog beyond twice `max_token` can only be an oversized token
            self.fin = false;
            if self.buf.len() - self.bpos > self.limits.max_token.saturating_mul(2) {
                return Err(self.fail(ErrorKind::TooLarge));
            }
            return Ok(());
        }
        let start_pos = self.bpos;
        let mut buf = std::mem::take(&mut self.buf);
        let mut pos = self.bpos;
        let r = loop {
            match self.run(&buf, &mut pos) {
                // the XML declaration switched the encoding: convert the unread tail and carry on
                Ok(true) => {
                    let tail = buf.split_off(pos);
                    match self.enc {
                        Enc::Latin1 => latin1_to_utf8(&tail, &mut buf),
                        _ => buf.extend(tail.iter().map(|&b| if b >= 0x80 { 0xFF } else { b })),
                    }
                }
                Ok(false) => break Ok(()),
                Err(k) => break Err(k),
            }
        };
        self.bpos = pos;
        self.buf = buf;
        if model {
            self.eb.consumed(pos - start_pos);
        }
        if let Err(k) = r {
            return Err(self.fail(k));
        }
        if self.bpos > 65536 && self.bpos > self.buf.len() / 2 {
            self.buf.drain(..self.bpos);
            self.base += self.bpos as u64;
            self.bpos = 0;
        }
        Ok(())
    }

    fn fail(&mut self, kind: ErrorKind) -> Error {
        let e = Error {
            kind,
            offset: self.base + self.bpos as u64,
        };
        self.failed = Some(e);
        e
    }

    // ---------------------------------------------------------------------------------------------
    // main loop
    // ---------------------------------------------------------------------------------------------

    fn run(&mut self, d: &[u8], pos: &mut usize) -> Result<bool, ErrorKind> {
        loop {
            if !self.frames.is_empty() {
                self.frame_step()?;
                self.check_amplification()?;
                continue;
            }
            let start = *pos;
            let step = match self.phase {
                Phase::Start => self.step_start(d, pos),
                Phase::Prolog => self.step_prolog(d, pos),
                Phase::Content => self.step_content(d, pos, self.fin, false),
                Phase::Epilog => self.step_epilog(d, pos),
            };
            // `step_start` may transcode the tail of the buffer; positions only ever advance.
            self.direct += pos.saturating_sub(start) as u64;
            match step {
                Ok(Step::Progress) => {
                    if self.restart {
                        self.restart = false;
                        return Ok(true);
                    }
                }
                Ok(Step::More) => {
                    if self.fin {
                        return Err(ErrorKind::UnclosedToken);
                    }
                    if d.len() - *pos > self.limits.max_token {
                        return Err(ErrorKind::TooLarge);
                    }
                    return Ok(false);
                }
                Ok(Step::Eof) => {
                    if self.fin {
                        if self.phase == Phase::Epilog {
                            self.flush_text()?;
                            self.done = true;
                            return Ok(false);
                        }
                        return Err(ErrorKind::NoElements);
                    }
                    return Ok(false);
                }
                Err(Fail::More) => {
                    if self.fin {
                        return Err(ErrorKind::UnclosedToken);
                    }
                    if d.len() - *pos > self.limits.max_token {
                        return Err(ErrorKind::TooLarge);
                    }
                    return Ok(false);
                }
                Err(Fail::Err(k)) => return Err(k),
            }
            self.check_amplification()?;
        }
    }

    fn check_amplification(&self) -> Result<(), ErrorKind> {
        match self.mode {
            Mode::Expat => {
                let total = self.direct + self.indirect;
                if total > self.limits.amp_threshold {
                    let f = if self.direct == 0 {
                        f32::INFINITY
                    } else {
                        total as f32 / self.direct as f32
                    };
                    if f > self.limits.amp_factor {
                        return Err(ErrorKind::Amplification);
                    }
                }
            }
            Mode::Libxml2 => {
                let x = self.x2_expanded;
                if x > self.limits.amp_threshold
                    && x as f64 > self.limits.amp_factor as f64 * self.direct as f64
                {
                    return Err(ErrorKind::Amplification);
                }
            }
        }
        Ok(())
    }

    fn abs(&self, pos: usize) -> u64 {
        self.base + pos as u64
    }

    // ---------------------------------------------------------------------------------------------
    // events
    // ---------------------------------------------------------------------------------------------

    fn emit(&mut self, ev: Event) {
        if self.silent == 0 {
            self.events.push_back(ev);
        }
    }

    /// Character data: one event per call in expat mode, accumulated into a text node in libxml2 mode.
    fn text(&mut self, bytes: &[u8]) -> Result<(), ErrorKind> {
        if self.silent > 0 || bytes.is_empty() {
            return Ok(());
        }
        match self.mode {
            Mode::Expat => self.events.push_back(Event::Text(lossy(bytes))),
            Mode::Libxml2 => {
                self.flush_cdata();
                if self.pending.len() + bytes.len() > self.limits.max_text {
                    return Err(ErrorKind::TooLarge);
                }
                self.pending.extend_from_slice(bytes);
            }
        }
        Ok(())
    }

    /// libxml2: add to the current CDATA node (adjacent CDATA sections merge into one node).
    fn cdata_text(&mut self, bytes: &[u8]) -> Result<(), ErrorKind> {
        if self.silent > 0 {
            return Ok(());
        }
        self.flush_text_part();
        if self.cdata_buf.len() + bytes.len() > self.limits.max_text {
            return Err(ErrorKind::TooLarge);
        }
        self.cdata_buf.extend_from_slice(bytes);
        self.has_cdata = true;
        Ok(())
    }

    fn flush_cdata(&mut self) {
        if self.has_cdata {
            let t = std::mem::take(&mut self.cdata_buf);
            self.has_cdata = false;
            self.events.push_back(Event::CData(lossy(&t)));
        }
    }

    fn flush_text_part(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let t = std::mem::take(&mut self.pending);
        let blank = t.iter().all(|&b| is_ws(b));
        let s = lossy(&t);
        self.events.push_back(if blank {
            Event::Whitespace(s)
        } else {
            Event::Text(s)
        });
    }

    /// End the current libxml2 text / CDATA node.
    fn flush_text(&mut self) -> Result<(), ErrorKind> {
        self.flush_text_part();
        self.flush_cdata();
        Ok(())
    }

    // ---------------------------------------------------------------------------------------------
    // start of document, prolog, epilog
    // ---------------------------------------------------------------------------------------------

    fn step_start(&mut self, d: &[u8], pos: &mut usize) -> R<Step> {
        if !self.bom_done {
            let a = &d[*pos..];
            const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
            if a.is_empty() {
                return Ok(Step::Eof);
            }
            if a[0] == 0xEF {
                if a.len() < 3 {
                    if BOM.starts_with(a) {
                        return Ok(Step::More);
                    }
                } else if a[..3] == BOM {
                    *pos += 3;
                }
            }
            self.bom_done = true;
            self.decl_offset = self.abs(*pos);
        }
        self.phase = Phase::Prolog;
        Ok(Step::Progress)
    }

    fn step_prolog(&mut self, d: &[u8], pos: &mut usize) -> R<Step> {
        if *pos >= d.len() {
            return Ok(Step::Eof);
        }
        let b = d[*pos];
        if is_ws(b) {
            while *pos < d.len() && is_ws(d[*pos]) {
                *pos += 1;
            }
            return Ok(Step::Progress);
        }
        if b != b'<' {
            return match decode(d, *pos) {
                Ch::Partial => Err(Fail::More),
                _ => Err(ErrorKind::InvalidToken.into()),
            };
        }
        let rest = &d[*pos..];
        if rest.len() < 2 {
            return Err(Fail::More);
        }
        match rest[1] {
            b'!' => {
                if rest.len() < 3 {
                    return Err(Fail::More);
                }
                if rest[2] == b'-' {
                    let end = self.scan_comment(d, *pos)?;
                    *pos = end;
                    Ok(Step::Progress)
                } else if rest[2] == b'D' {
                    let end = self.scan_doctype(d, *pos)?;
                    if self.dtd.seen_doctype {
                        return Err(ErrorKind::Syntax.into());
                    }
                    self.parse_doctype(&d[*pos..end])?;
                    *pos = end;
                    Ok(Step::Progress)
                } else {
                    Err(ErrorKind::InvalidToken.into())
                }
            }
            b'?' => {
                let first = self.abs(*pos) == self.decl_offset && self.decl.is_none();
                let end = self.scan_pi(d, *pos, first)?;
                *pos = end;
                Ok(Step::Progress)
            }
            _ => {
                // a start tag: the root element
                self.phase = Phase::Content;
                Ok(Step::Progress)
            }
        }
    }

    fn step_epilog(&mut self, d: &[u8], pos: &mut usize) -> R<Step> {
        if *pos >= d.len() {
            return Ok(Step::Eof);
        }
        let b = d[*pos];
        if is_ws(b) {
            while *pos < d.len() && is_ws(d[*pos]) {
                *pos += 1;
            }
            return Ok(Step::Progress);
        }
        if b != b'<' {
            return match decode(d, *pos) {
                Ch::Partial => Err(Fail::More),
                _ => Err(ErrorKind::JunkAfterDocElement.into()),
            };
        }
        let rest = &d[*pos..];
        if rest.len() < 2 {
            return Err(Fail::More);
        }
        match rest[1] {
            b'!' => {
                if rest.len() < 3 {
                    return Err(Fail::More);
                }
                if rest[2] == b'-' {
                    *pos = self.scan_comment(d, *pos)?;
                    Ok(Step::Progress)
                } else {
                    Err(ErrorKind::JunkAfterDocElement.into())
                }
            }
            b'?' => {
                *pos = self.scan_pi(d, *pos, false)?;
                Ok(Step::Progress)
            }
            _ => Err(ErrorKind::JunkAfterDocElement.into()),
        }
    }

    // ---------------------------------------------------------------------------------------------
    // scanners shared by prolog / content / epilog (all pure: they only read `d`)
    // ---------------------------------------------------------------------------------------------

    /// `Name` starting at `p`; returns its end. `More` when the name touches the end of the data.
    pub(crate) fn scan_name(&self, d: &[u8], p: usize) -> R<usize> {
        let mut q = p;
        match decode(d, q) {
            Ch::C(c, n) if is_name_start(self.mode, c) => q += n,
            Ch::Eof | Ch::Partial => return Err(Fail::More),
            _ => return Err(ErrorKind::InvalidToken.into()),
        }
        loop {
            match decode(d, q) {
                Ch::C(c, n) if is_name_char(self.mode, c) => q += n,
                Ch::Eof | Ch::Partial => return Err(Fail::More),
                _ => break,
            }
            if q - p > self.limits.max_name {
                return Err(ErrorKind::TooLarge.into());
            }
        }
        if q - p > self.limits.max_name {
            return Err(ErrorKind::TooLarge.into());
        }
        Ok(q)
    }

    /// `<!--` ... `-->` at `p`; returns the end.
    fn scan_comment(&self, d: &[u8], p: usize) -> R<usize> {
        // p at "<!-"; the second dash decides
        let a = &d[p..];
        if a.len() < 4 {
            return if b"<!--".starts_with(a) {
                Err(Fail::More)
            } else {
                Err(ErrorKind::InvalidToken.into())
            };
        }
        if &a[..4] != b"<!--" {
            return Err(ErrorKind::InvalidToken.into());
        }
        let mut q = p + 4;
        loop {
            let Some(&b) = d.get(q) else {
                return Err(Fail::More);
            };
            if b == b'-' {
                match d.get(q + 1) {
                    None => return Err(Fail::More),
                    Some(b'-') => match d.get(q + 2) {
                        None => return Err(Fail::More),
                        Some(b'>') => {
                            if q + 3 - p > self.limits.max_text.saturating_add(7) {
                                return Err(ErrorKind::TooLarge.into());
                            }
                            return Ok(q + 3);
                        }
                        Some(_) => return Err(ErrorKind::InvalidToken.into()),
                    },
                    Some(_) => q += 1,
                }
            } else if b < 0x80 {
                if b < 0x20 && !matches!(b, 9 | 10 | 13) {
                    return Err(ErrorKind::InvalidToken.into());
                }
                q += 1;
            } else {
                match decode(d, q) {
                    Ch::C(_, n) => q += n,
                    Ch::Partial | Ch::Eof => return Err(Fail::More),
                    Ch::Bad => return Err(ErrorKind::InvalidToken.into()),
                }
            }
            if q - p > self.limits.max_token {
                return Err(ErrorKind::TooLarge.into());
            }
        }
    }

    /// `<?target data?>` at `p`; handles the XML declaration when `decl_ok`; returns the end.
    fn scan_pi(&mut self, d: &[u8], p: usize, decl_ok: bool) -> R<usize> {
        let t0 = p + 2;
        let t1 = self.scan_name(d, t0)?;
        let target = &d[t0..t1];
        let is_xml = target.eq_ignore_ascii_case(b"xml") && target.len() == 3;
        let lower_xml = target == b"xml";
        if is_xml && !lower_xml {
            return Err(ErrorKind::InvalidToken.into());
        }
        // after the target: `?>` or white space then data
        let Some(&c) = d.get(t1) else {
            return Err(Fail::More);
        };
        let data_start;
        if c == b'?' {
            match d.get(t1 + 1) {
                None => return Err(Fail::More),
                Some(b'>') => {
                    if lower_xml {
                        return Err(ErrorKind::XmlDecl.into());
                    }
                    return Ok(t1 + 2);
                }
                Some(_) => return Err(ErrorKind::InvalidToken.into()),
            }
        } else if is_ws(c) {
            data_start = t1 + 1;
        } else {
            return Err(ErrorKind::InvalidToken.into());
        }
        // find `?>`
        let mut q = data_start;
        loop {
            let Some(&b) = d.get(q) else {
                return Err(Fail::More);
            };
            if b == b'?' {
                match d.get(q + 1) {
                    None => return Err(Fail::More),
                    Some(b'>') => break,
                    Some(_) => q += 1,
                }
            } else if b < 0x80 {
                if b < 0x20 && !matches!(b, 9 | 10 | 13) {
                    return Err(ErrorKind::InvalidToken.into());
                }
                q += 1;
            } else {
                match decode(d, q) {
                    Ch::C(_, n) => q += n,
                    Ch::Partial | Ch::Eof => return Err(Fail::More),
                    Ch::Bad => return Err(ErrorKind::InvalidToken.into()),
                }
            }
            if q - p > self.limits.max_token {
                return Err(ErrorKind::TooLarge.into());
            }
        }
        let end = q + 2;
        if lower_xml {
            if !decl_ok {
                return Err(ErrorKind::MisplacedXmlDecl.into());
            }
            self.parse_xml_decl(&d[t1..q])?;
            // a declared Latin-1/ASCII encoding applies to everything after the declaration
            if self.enc != Enc::Utf8 {
                self.restart = true;
            }
        } else if q - p > self.limits.max_text.saturating_add(16) {
            return Err(ErrorKind::TooLarge.into());
        }
        Ok(end)
    }
}

fn lossy(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_owned(),
        Err(_) => String::from_utf8_lossy(b).into_owned(),
    }
}

fn latin1_to_utf8(data: &[u8], out: &mut Vec<u8>) {
    for &b in data {
        if b < 0x80 {
            out.push(b);
        } else {
            out.push(0xC0 | (b >> 6));
            out.push(0x80 | (b & 0x3F));
        }
    }
}

/// Parse a complete document in one go; returns every event and the error, if any.
pub fn parse_all(mode: Mode, input: &[u8]) -> (Vec<Event>, Result<(), Error>) {
    let mut p = Parser::new(mode);
    let r = p.feed(input, true);
    let mut ev = Vec::new();
    while let Some(e) = p.next_event() {
        ev.push(e);
    }
    (ev, r)
}
