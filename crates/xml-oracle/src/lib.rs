//! Dev-only oracle: system libexpat (2.6.x) through hand-declared externs.
//! Returns the same `rs_xml::Event` shapes the port produces, un-coalesced (one event per expat callback).
#![allow(clippy::unnecessary_cast)] // c_char is i8 on some targets, u8 on this one
use rs_xml::Event;
use std::ffi::{c_char, c_int, c_void, CStr};

type Parser = *mut c_void;
type StartH = extern "C" fn(*mut c_void, *const c_char, *mut *const c_char);
type EndH = extern "C" fn(*mut c_void, *const c_char);
type DataH = extern "C" fn(*mut c_void, *const c_char, c_int);

extern "C" {
    fn XML_ParserCreate(encoding: *const c_char) -> Parser;
    fn XML_ParserFree(p: Parser);
    fn XML_SetUserData(p: Parser, ud: *mut c_void);
    fn XML_SetElementHandler(p: Parser, s: StartH, e: EndH);
    fn XML_SetCharacterDataHandler(p: Parser, h: DataH);
    fn XML_Parse(p: Parser, s: *const c_char, len: c_int, is_final: c_int) -> c_int;
    fn XML_GetErrorCode(p: Parser) -> c_int;
    fn XML_GetCurrentByteIndex(p: Parser) -> i64;
    fn XML_SetBillionLaughsAttackProtectionMaximumAmplification(p: Parser, f: f32) -> u8;
    fn XML_SetBillionLaughsAttackProtectionActivationThreshold(p: Parser, t: u64) -> u8;
}

/// Result of one expat run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Events delivered before success/failure (expat's own chunking of character data).
    pub events: Vec<Event>,
    /// `Some(code)` = `XML_ERROR_*` of the first failing `XML_Parse`; `None` = accepted.
    pub error: Option<i32>,
    pub error_byte: i64,
}

fn s(p: *const c_char) -> String {
    // SAFETY: expat passes NUL-terminated UTF-8 strings valid for the callback duration.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

extern "C" fn on_start(ud: *mut c_void, name: *const c_char, atts: *mut *const c_char) {
    // SAFETY: `ud` is the `&mut Vec<Event>` we registered; `atts` is a NULL-terminated name/value array.
    let ev = unsafe { &mut *(ud as *mut Vec<Event>) };
    let mut attrs = Vec::new();
    let mut i = 0;
    loop {
        let n = unsafe { *atts.add(i) };
        if n.is_null() {
            break;
        }
        let v = unsafe { *atts.add(i + 1) };
        attrs.push((s(n), s(v)));
        i += 2;
    }
    ev.push(Event::Start {
        name: s(name),
        attrs,
        empty: false,
    });
}
extern "C" fn on_end(ud: *mut c_void, name: *const c_char) {
    // SAFETY: see on_start.
    let ev = unsafe { &mut *(ud as *mut Vec<Event>) };
    ev.push(Event::End { name: s(name) });
}
extern "C" fn on_data(ud: *mut c_void, d: *const c_char, len: c_int) {
    // SAFETY: `d` points at `len` bytes valid for the callback duration.
    let ev = unsafe { &mut *(ud as *mut Vec<Event>) };
    let b = unsafe { std::slice::from_raw_parts(d as *const u8, len as usize) };
    ev.push(Event::Text(String::from_utf8_lossy(b).into_owned()));
}

/// Feed `chunks` to expat exactly like libarchive does (`isFinal` only on the last call).
pub fn parse_chunks(chunks: &[&[u8]], max_amp: Option<f32>, threshold: Option<u64>) -> Outcome {
    let mut events: Vec<Event> = Vec::new();
    let mut error = None;
    let mut error_byte = -1;
    // SAFETY: plain FFI use of the documented expat API; the parser is freed before returning and the
    // callbacks only touch `events`, which outlives the parser.
    unsafe {
        let p = XML_ParserCreate(std::ptr::null());
        XML_SetUserData(p, &mut events as *mut Vec<Event> as *mut c_void);
        XML_SetElementHandler(p, on_start, on_end);
        XML_SetCharacterDataHandler(p, on_data);
        if let Some(f) = max_amp {
            XML_SetBillionLaughsAttackProtectionMaximumAmplification(p, f);
        }
        if let Some(t) = threshold {
            XML_SetBillionLaughsAttackProtectionActivationThreshold(p, t);
        }
        for (i, c) in chunks.iter().enumerate() {
            let fin = (i + 1 == chunks.len()) as c_int;
            if XML_Parse(p, c.as_ptr() as *const c_char, c.len() as c_int, fin) == 0 {
                error = Some(XML_GetErrorCode(p));
                error_byte = XML_GetCurrentByteIndex(p);
                break;
            }
        }
        if chunks.is_empty() && XML_Parse(p, std::ptr::null(), 0, 1) == 0 {
            error = Some(XML_GetErrorCode(p));
        }
        XML_ParserFree(p);
    }
    Outcome {
        events,
        error,
        error_byte,
    }
}

/// Whole document in one `XML_Parse(.., isFinal=1)` call.
pub fn parse(doc: &[u8]) -> Outcome {
    parse_chunks(&[doc], None, None)
}
