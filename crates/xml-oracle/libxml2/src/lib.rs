//! Dev-only oracle: system libxml2 2.9.x (xmlreader as libarchive's XAR reader uses it, and xmlTextWriter as the XAR
//! writer uses it) through hand-declared externs.
#![allow(clippy::unnecessary_cast)] // c_char is i8 on some targets, u8 on this one
use rs_xml::Event;
use std::ffi::{c_char, c_int, c_void, CStr};

type Reader = *mut c_void;
type Writer = *mut c_void;
type Buffer = *mut c_void;
type ReadCb = extern "C" fn(*mut c_void, *mut c_char, c_int) -> c_int;
type CloseCb = extern "C" fn(*mut c_void) -> c_int;
type ErrH = extern "C" fn(*mut c_void, *const c_char, c_int, *mut c_void);

extern "C" {
    fn xmlReaderForIO(
        ioread: ReadCb,
        ioclose: CloseCb,
        ioctx: *mut c_void,
        url: *const c_char,
        enc: *const c_char,
        options: c_int,
    ) -> Reader;
    fn xmlTextReaderRead(r: Reader) -> c_int;
    fn xmlTextReaderNodeType(r: Reader) -> c_int;
    fn xmlTextReaderConstLocalName(r: Reader) -> *const c_char;
    fn xmlTextReaderConstName(r: Reader) -> *const c_char;
    fn xmlTextReaderConstValue(r: Reader) -> *const c_char;
    fn xmlTextReaderIsEmptyElement(r: Reader) -> c_int;
    fn xmlTextReaderMoveToFirstAttribute(r: Reader) -> c_int;
    fn xmlTextReaderMoveToNextAttribute(r: Reader) -> c_int;
    fn xmlTextReaderSetErrorHandler(r: Reader, f: ErrH, arg: *mut c_void);
    fn xmlFreeTextReader(r: Reader);

    fn xmlBufferCreate() -> Buffer;
    fn xmlBufferFree(b: Buffer);
    fn xmlBufferContent(b: Buffer) -> *const u8;
    fn xmlBufferLength(b: Buffer) -> c_int;
    fn xmlNewTextWriterMemory(b: Buffer, compression: c_int) -> Writer;
    fn xmlFreeTextWriter(w: Writer);
    fn xmlTextWriterStartDocument(
        w: Writer,
        v: *const c_char,
        e: *const c_char,
        s: *const c_char,
    ) -> c_int;
    fn xmlTextWriterEndDocument(w: Writer) -> c_int;
    fn xmlTextWriterSetIndent(w: Writer, indent: c_int) -> c_int;
    fn xmlTextWriterStartElement(w: Writer, name: *const u8) -> c_int;
    fn xmlTextWriterEndElement(w: Writer) -> c_int;
    fn xmlTextWriterWriteAttribute(w: Writer, name: *const u8, content: *const u8) -> c_int;
    fn xmlTextWriterWriteString(w: Writer, content: *const u8) -> c_int;
    fn xmlTextWriterWriteRaw(w: Writer, content: *const u8) -> c_int;
    fn xmlTextWriterWriteBase64(w: Writer, data: *const c_char, start: c_int, len: c_int) -> c_int;
    fn xmlTextWriterWriteComment(w: Writer, content: *const u8) -> c_int;
    fn xmlTextWriterWriteCDATA(w: Writer, content: *const u8) -> c_int;
    fn xmlTextWriterWriteElement(w: Writer, name: *const u8, content: *const u8) -> c_int;
    fn xmlTextWriterFlush(w: Writer) -> c_int;
}

/// Result of one xmlreader run, driven exactly like `xml2_read_toc` in archive_read_support_format_xar.c.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub events: Vec<Event>,
    /// Final return of `xmlTextReaderRead` (0 = clean end of document, <0 = error).
    pub rc: i32,
}

struct Src<'a> {
    chunks: &'a [&'a [u8]],
    idx: usize,
    off: usize,
}

extern "C" fn read_cb(ctx: *mut c_void, buf: *mut c_char, len: c_int) -> c_int {
    // SAFETY: `ctx` is the `&mut Src` handed to xmlReaderForIO; `buf` has room for `len` bytes.
    let src = unsafe { &mut *(ctx as *mut Src) };
    while src.idx < src.chunks.len() && src.off >= src.chunks[src.idx].len() {
        src.idx += 1;
        src.off = 0;
    }
    if src.idx >= src.chunks.len() {
        return 0;
    }
    let c = src.chunks[src.idx];
    let n = (c.len() - src.off).min(len as usize);
    // SAFETY: n <= len and n <= remaining chunk bytes.
    unsafe { std::ptr::copy_nonoverlapping(c.as_ptr().add(src.off), buf as *mut u8, n) };
    src.off += n;
    n as c_int
}
extern "C" fn close_cb(_: *mut c_void) -> c_int {
    0
}
extern "C" fn err_cb(_: *mut c_void, _: *const c_char, _: c_int, _: *mut c_void) {}

fn cs(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: libxml2 returns NUL-terminated strings valid until the next reader call.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// Parse `doc` (delivered in `chunks`; the reader pulls them through its I/O callback).
pub fn parse_chunks(chunks: &[&[u8]]) -> Outcome {
    let mut src = Src {
        chunks,
        idx: 0,
        off: 0,
    };
    let mut events = Vec::new();
    let mut rc;
    // SAFETY: plain FFI use of the documented xmlreader API; `src` outlives the reader.
    unsafe {
        let r = xmlReaderForIO(
            read_cb,
            close_cb,
            &mut src as *mut Src as *mut c_void,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        assert!(!r.is_null());
        xmlTextReaderSetErrorHandler(r, err_cb, std::ptr::null_mut());
        loop {
            rc = xmlTextReaderRead(r);
            if rc != 1 {
                break;
            }
            let ty = xmlTextReaderNodeType(r);
            let name = cs(xmlTextReaderConstLocalName(r));
            match ty {
                1 => {
                    let empty = xmlTextReaderIsEmptyElement(r) != 0;
                    let mut attrs = Vec::new();
                    let mut a = xmlTextReaderMoveToFirstAttribute(r);
                    while a == 1 {
                        attrs.push((
                            cs(xmlTextReaderConstLocalName(r)),
                            cs(xmlTextReaderConstValue(r)),
                        ));
                        a = xmlTextReaderMoveToNextAttribute(r);
                    }
                    events.push(Event::Start { name, attrs, empty });
                }
                15 => events.push(Event::End { name }),
                3 => events.push(Event::Text(cs(xmlTextReaderConstValue(r)))),
                13 | 14 => events.push(Event::Whitespace(cs(xmlTextReaderConstValue(r)))),
                4 => events.push(Event::CData(cs(xmlTextReaderConstValue(r)))),
                5 => events.push(Event::EntityRef(name)),
                _ => {}
            }
        }
        let _ = xmlTextReaderConstName;
        xmlFreeTextReader(r);
    }
    Outcome { events, rc }
}

pub fn parse(doc: &[u8]) -> Outcome {
    parse_chunks(&[doc])
}

/// One recorded writer call. `r` results are libxml2's return values (negative = error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    StartDocument {
        version: Option<String>,
        encoding: Option<String>,
        standalone: Option<String>,
    },
    SetIndent(i32),
    StartElement(String),
    EndElement,
    Attribute(String, String),
    Str(String),
    Raw(String),
    Base64(Vec<u8>, usize, usize),
    Comment(String),
    CData(String),
    Element(String, String),
    EndDocument,
}

fn cstr(s: &str) -> std::ffi::CString {
    std::ffi::CString::new(s).expect("no NUL")
}

/// Replay `ops` through xmlTextWriter; returns each call's return value and the final buffer bytes.
pub fn write(ops: &[Op]) -> (Vec<i32>, Vec<u8>) {
    let mut rets = Vec::new();
    // SAFETY: plain FFI use of the documented xmlTextWriter API; all C strings outlive their calls.
    unsafe {
        let b = xmlBufferCreate();
        let w = xmlNewTextWriterMemory(b, 0);
        assert!(!w.is_null());
        for op in ops {
            let r = match op {
                Op::StartDocument {
                    version,
                    encoding,
                    standalone,
                } => {
                    let v = version.as_deref().map(cstr);
                    let e = encoding.as_deref().map(cstr);
                    let s = standalone.as_deref().map(cstr);
                    let p = |o: &Option<std::ffi::CString>| {
                        o.as_ref().map_or(std::ptr::null(), |c| c.as_ptr())
                    };
                    xmlTextWriterStartDocument(w, p(&v), p(&e), p(&s))
                }
                Op::SetIndent(i) => xmlTextWriterSetIndent(w, *i),
                Op::StartElement(n) => xmlTextWriterStartElement(w, cstr(n).as_ptr() as *const u8),
                Op::EndElement => xmlTextWriterEndElement(w),
                Op::Attribute(n, v) => xmlTextWriterWriteAttribute(
                    w,
                    cstr(n).as_ptr() as *const u8,
                    cstr(v).as_ptr() as *const u8,
                ),
                Op::Str(t) => xmlTextWriterWriteString(w, cstr(t).as_ptr() as *const u8),
                Op::Raw(t) => xmlTextWriterWriteRaw(w, cstr(t).as_ptr() as *const u8),
                Op::Base64(d, st, len) => xmlTextWriterWriteBase64(
                    w,
                    d.as_ptr() as *const c_char,
                    *st as c_int,
                    *len as c_int,
                ),
                Op::Comment(t) => xmlTextWriterWriteComment(w, cstr(t).as_ptr() as *const u8),
                Op::CData(t) => xmlTextWriterWriteCDATA(w, cstr(t).as_ptr() as *const u8),
                Op::Element(n, t) => xmlTextWriterWriteElement(
                    w,
                    cstr(n).as_ptr() as *const u8,
                    cstr(t).as_ptr() as *const u8,
                ),
                Op::EndDocument => xmlTextWriterEndDocument(w),
            };
            rets.push(r);
        }
        xmlTextWriterFlush(w);
        let n = xmlBufferLength(b) as usize;
        let out = if n == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(xmlBufferContent(b), n).to_vec()
        };
        xmlFreeTextWriter(w);
        xmlBufferFree(b);
        (rets, out)
    }
}
