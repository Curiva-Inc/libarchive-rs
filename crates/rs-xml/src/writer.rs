//! `xmlTextWriter` (libxml2 2.9.x, memory buffer, UTF-8) reproduced byte for byte for the calls libarchive's XAR
//! writer makes: start/end document, start/end element, attribute, escaped string, base64, plus raw, comment, CDATA and
//! `WriteElement`. Results follow libxml2's sign convention reduced to `Result` (the byte counts libxml2 returns are
//! an artefact of its output buffering and carry no information libarchive uses).
//!
//! // C: libarchive/archive_write_set_format_xar.c:3299 (`struct xml_writer`) over libxml2 `xmlwriter.c`.
//!
//! DEVIATION: only the UTF-8 encoding is supported (`StartDocument` with another encoding fails); strings are taken
//! as C strings, so content is cut at the first NUL.
use std::fmt;

/// A writer call libxml2 rejects (it returns -1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriterError;

impl fmt::Display for WriterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("xml writer: operation not allowed in the current state")
    }
}

impl std::error::Error for WriterError {}

type R = Result<(), WriterError>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Name,
    Attribute,
    Text,
    Comment,
    CData,
}

struct Entry {
    name: String,
    state: State,
}

/// Builds an XML document in memory exactly as libxml2's `xmlTextWriter` does.
pub struct Writer {
    out: Vec<u8>,
    /// Innermost entry last (libxml2 keeps the list front-first).
    stack: Vec<Entry>,
    indent: bool,
    doindent: bool,
    /// An encoding was given to `start_document` (libxml2 then leaves non-ASCII attribute text as is).
    encoder: bool,
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

fn cstr(s: &str) -> &str {
    s.find('\0').map_or(s, |i| &s[..i])
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_LINELEN: usize = 72;

impl Writer {
    /// `xmlNewTextWriterMemory`.
    pub fn new() -> Writer {
        Writer {
            out: Vec::new(),
            stack: Vec::new(),
            indent: false,
            doindent: true,
            encoder: false,
        }
    }

    /// Bytes produced so far (`xmlBufferContent` / `xmlBufferLength`).
    pub fn as_bytes(&self) -> &[u8] {
        &self.out
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    fn put(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }

    /// `xmlTextWriterStartDocument`.
    pub fn start_document(
        &mut self,
        version: Option<&str>,
        encoding: Option<&str>,
        standalone: Option<&str>,
    ) -> R {
        if !self.stack.is_empty() {
            return Err(WriterError);
        }
        if let Some(e) = encoding {
            let e = cstr(e);
            if !(e.eq_ignore_ascii_case("UTF-8") || e.eq_ignore_ascii_case("UTF8")) {
                return Err(WriterError);
            }
        }
        self.put("<?xml version=\"");
        self.put(version.map_or("1.0", cstr));
        self.put("\"");
        if let Some(e) = encoding {
            self.put(" encoding=\"");
            self.put(&e.to_ascii_uppercase()); // libxml2 prints the encoding handler's name
            self.put("\"");
        }
        if let Some(s) = standalone {
            self.put(" standalone=\"");
            self.put(cstr(s));
            self.put("\"");
        }
        self.put("?>\n");
        self.encoder = encoding.is_some();
        Ok(())
    }

    /// `xmlTextWriterSetIndent` (any non-zero value turns indentation on; the indent string is one space).
    pub fn set_indent(&mut self, indent: i32) -> R {
        if indent < 0 {
            return Err(WriterError);
        }
        self.indent = indent != 0;
        self.doindent = true;
        Ok(())
    }

    fn write_indent(&mut self) {
        for _ in 1..self.stack.len() {
            self.out.push(b' ');
        }
    }

    /// `xmlTextWriterHandleStateDependencies`: finish an open start tag.
    fn state_deps(&mut self) {
        if let Some(p) = self.stack.last_mut() {
            if p.state == State::Name {
                p.state = State::Text;
                self.out.push(b'>');
            }
        }
    }

    /// `xmlTextWriterStartElement`.
    pub fn start_element(&mut self, name: &str) -> R {
        let name = cstr(name);
        if name.is_empty() {
            return Err(WriterError);
        }
        if let Some(p) = self.stack.last() {
            match p.state {
                State::Attribute | State::Name => {
                    if p.state == State::Attribute {
                        self.end_attribute()?;
                    }
                    self.out.push(b'>');
                    if self.indent {
                        self.out.push(b'\n');
                    }
                    if let Some(p) = self.stack.last_mut() {
                        p.state = State::Text;
                    }
                }
                State::Comment | State::CData => return Err(WriterError),
                State::Text => {}
            }
        }
        self.stack.push(Entry {
            name: name.to_string(),
            state: State::Name,
        });
        if self.indent {
            self.write_indent();
        }
        self.out.push(b'<');
        self.put(name);
        Ok(())
    }

    /// `xmlTextWriterEndElement`.
    pub fn end_element(&mut self) -> R {
        let Some(p) = self.stack.last() else {
            return Err(WriterError);
        };
        match p.state {
            State::Attribute | State::Name => {
                if p.state == State::Attribute {
                    self.end_attribute()?;
                }
                self.put("/>");
                self.doindent = true;
            }
            State::Text => {
                if self.indent && self.doindent {
                    self.write_indent();
                }
                self.doindent = true;
                let name = self
                    .stack
                    .last()
                    .map(|p| p.name.clone())
                    .unwrap_or_default();
                self.put("</");
                self.put(&name);
                self.put(">");
            }
            State::Comment | State::CData => return Err(WriterError),
        }
        if self.indent {
            self.out.push(b'\n');
        }
        self.stack.pop();
        Ok(())
    }

    /// `xmlTextWriterStartAttribute`.
    pub fn start_attribute(&mut self, name: &str) -> R {
        let name = cstr(name);
        if name.is_empty() {
            return Err(WriterError);
        }
        match self.stack.last().map(|p| p.state) {
            Some(State::Attribute) => self.end_attribute()?,
            Some(State::Name) => {}
            _ => return Err(WriterError),
        }
        self.put(" ");
        self.put(name);
        self.put("=\"");
        if let Some(p) = self.stack.last_mut() {
            p.state = State::Attribute;
        }
        Ok(())
    }

    /// `xmlTextWriterEndAttribute`.
    pub fn end_attribute(&mut self) -> R {
        match self.stack.last_mut() {
            Some(p) if p.state == State::Attribute => {
                p.state = State::Name;
                self.out.push(b'"');
                Ok(())
            }
            _ => Err(WriterError),
        }
    }

    /// `xmlTextWriterWriteAttribute` (also `xmlTextWriterWriteVFormatAttribute` once the caller has formatted).
    pub fn write_attribute(&mut self, name: &str, content: &str) -> R {
        self.start_attribute(name)?;
        self.write_string(content)?;
        self.end_attribute()
    }

    /// `xmlTextWriterWriteRaw`.
    pub fn write_raw(&mut self, content: &str) -> R {
        self.state_deps();
        if self.indent {
            self.doindent = false;
        }
        self.put(cstr(content));
        Ok(())
    }

    /// `xmlTextWriterWriteString`: escaped according to the current state.
    pub fn write_string(&mut self, content: &str) -> R {
        let content = cstr(content);
        let Some(state) = self.stack.last().map(|p| p.state) else {
            return self.write_raw(content); // no open element: libxml2 writes the text unescaped
        };
        match state {
            State::Name | State::Text => {
                let mut esc = String::with_capacity(content.len());
                for c in content.chars() {
                    match c {
                        '<' => esc.push_str("&lt;"),
                        '>' => esc.push_str("&gt;"),
                        '&' => esc.push_str("&amp;"),
                        '"' => esc.push_str("&quot;"),
                        '\r' => esc.push_str("&#13;"),
                        c => esc.push(c),
                    }
                }
                self.write_raw(&esc)
            }
            State::Attribute => {
                let mut esc = String::with_capacity(content.len());
                for c in content.chars() {
                    match c {
                        '<' => esc.push_str("&lt;"),
                        '>' => esc.push_str("&gt;"),
                        '&' => esc.push_str("&amp;"),
                        '"' => esc.push_str("&quot;"),
                        '\r' => esc.push_str("&#13;"),
                        '\n' => esc.push_str("&#10;"),
                        '\t' => esc.push_str("&#9;"),
                        c if !self.encoder && !c.is_ascii() => {
                            esc.push_str(&format!("&#x{:X};", c as u32))
                        }
                        c => esc.push(c),
                    }
                }
                // libxml2 serialises attribute text straight into the buffer (no doindent / state handling)
                self.put(&esc);
                Ok(())
            }
            State::Comment | State::CData => self.write_raw(content),
        }
    }

    /// `xmlTextWriterWriteBase64`: `data[start..start+len]`, 72 characters per line, lines joined by CRLF.
    pub fn write_base64(&mut self, data: &[u8], start: usize, len: usize) -> R {
        let end = start
            .checked_add(len)
            .filter(|&e| e <= data.len())
            .ok_or(WriterError)?;
        self.state_deps();
        if self.indent {
            self.doindent = false;
        }
        let mut linelen = 0;
        for chunk in data[start..end].chunks(3) {
            if linelen >= B64_LINELEN {
                self.out.extend_from_slice(b"\r\n");
                linelen = 0;
            }
            let b0 = chunk[0] as usize;
            let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
            let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
            self.out.push(B64[b0 >> 2]);
            self.out.push(B64[((b0 & 3) << 4) | (b1 >> 4)]);
            self.out.push(if chunk.len() > 1 {
                B64[((b1 & 15) << 2) | (b2 >> 6)]
            } else {
                b'='
            });
            self.out
                .push(if chunk.len() > 2 { B64[b2 & 63] } else { b'=' });
            linelen += 4;
        }
        Ok(())
    }

    /// `xmlTextWriterWriteComment`.
    pub fn write_comment(&mut self, content: &str) -> R {
        match self.stack.last().map(|p| p.state) {
            None | Some(State::Text) => {}
            Some(State::Name) => {
                self.out.push(b'>');
                if self.indent {
                    self.out.push(b'\n');
                }
                if let Some(p) = self.stack.last_mut() {
                    p.state = State::Text;
                }
            }
            Some(_) => return Err(WriterError),
        }
        self.stack.push(Entry {
            name: String::new(),
            state: State::Comment,
        });
        if self.indent {
            self.write_indent();
        }
        self.put("<!--");
        self.write_string(content)?;
        self.put("-->");
        if self.indent {
            self.out.push(b'\n');
        }
        self.stack.pop();
        Ok(())
    }

    /// `xmlTextWriterWriteCDATA` (content is not escaped, not even `]]>`).
    pub fn write_cdata(&mut self, content: &str) -> R {
        match self.stack.last().map(|p| p.state) {
            None | Some(State::Text) => {}
            Some(State::Name) => {
                self.out.push(b'>');
                if let Some(p) = self.stack.last_mut() {
                    p.state = State::Text;
                }
            }
            Some(_) => return Err(WriterError),
        }
        self.stack.push(Entry {
            name: String::new(),
            state: State::CData,
        });
        self.put("<![CDATA[");
        self.write_string(content)?;
        self.put("]]>");
        self.stack.pop();
        Ok(())
    }

    /// `xmlTextWriterWriteElement`.
    pub fn write_element(&mut self, name: &str, content: Option<&str>) -> R {
        self.start_element(name)?;
        if let Some(c) = content {
            self.write_string(c)?;
        }
        self.end_element()
    }

    /// `xmlTextWriterEndDocument`: close every open element, then a final newline unless indenting.
    pub fn end_document(&mut self) -> R {
        while let Some(p) = self.stack.last() {
            match p.state {
                State::Name | State::Attribute | State::Text => self.end_element()?,
                State::Comment | State::CData => {
                    self.stack.pop();
                }
            }
        }
        if !self.indent {
            self.out.push(b'\n');
        }
        Ok(())
    }
}
