//! Element content: tags, character data, references, CDATA sections and entity frames.

use super::*;
use crate::chars::is_xml_char;

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";

fn utf8(c: u32, out: &mut Vec<u8>) {
    let ch = char::from_u32(c).unwrap_or('\u{FFFD}');
    let mut b = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
}

/// `&#...;` at `p` (pointing at `&`): returns (code point, end). Invalid values are a `BadCharRef`.
pub(super) fn scan_char_ref(d: &[u8], p: usize) -> R<(u32, usize)> {
    let mut q = p + 2;
    let hex = match d.get(q) {
        None => return Err(Fail::More),
        Some(b'x') => {
            q += 1;
            true
        }
        Some(_) => false,
    };
    let mut v: u32 = 0;
    let mut n = 0;
    loop {
        let Some(&b) = d.get(q) else {
            return Err(Fail::More);
        };
        let dv = if hex {
            match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => 99,
            }
        } else if b.is_ascii_digit() {
            (b - b'0') as u32
        } else {
            99
        };
        if dv == 99 {
            break;
        }
        v = v
            .saturating_mul(if hex { 16 } else { 10 })
            .saturating_add(dv)
            .min(0x11_0000);
        n += 1;
        q += 1;
    }
    if n == 0 || d[q] != b';' {
        return Err(ErrorKind::InvalidToken.into());
    }
    if !is_xml_char(v) {
        return Err(ErrorKind::BadCharRef.into());
    }
    Ok((v, q + 1))
}

fn predefined(name: &[u8]) -> Option<u8> {
    match name {
        b"amp" => Some(b'&'),
        b"lt" => Some(b'<'),
        b"gt" => Some(b'>'),
        b"quot" => Some(b'"'),
        b"apos" => Some(b'\''),
        _ => None,
    }
}

impl Parser {
    pub(super) fn step_content(
        &mut self,
        d: &[u8],
        pos: &mut usize,
        fin: bool,
        in_frame: bool,
    ) -> R<Step> {
        if *pos >= d.len() {
            return Ok(Step::Eof);
        }
        if self.cdata {
            return self.cdata_step(d, pos, fin);
        }
        let b = d[*pos];
        match b {
            b'<' => self.content_lt(d, pos, fin),
            b'&' => self.content_amp(d, pos),
            b'\r' | b'\n' => {
                let mut n = 1;
                if b == b'\r' {
                    match d.get(*pos + 1) {
                        Some(b'\n') => n = 2,
                        Some(_) => {}
                        None => {
                            if !fin {
                                return Ok(Step::More);
                            }
                        }
                    }
                }
                *pos += n;
                self.text(b"\n")?;
                if n == 1 && b == b'\r' && *pos >= d.len() && !in_frame {
                    // trailing CR at the end of the final buffer inside the document element
                    return Err(ErrorKind::NoElements.into());
                }
                Ok(Step::Progress)
            }
            _ => self.content_data(d, pos, fin, in_frame),
        }
    }

    /// Character data run, with expat's token boundaries (`xmltok_impl.c: contentTok`).
    fn content_data(&mut self, d: &[u8], pos: &mut usize, fin: bool, in_frame: bool) -> R<Step> {
        let start = *pos;
        let mut q = start;
        if d[q] == b']' {
            // first-character handling of "]", "]]", "]]>"
            q += 1;
            match d.get(q) {
                None => return self.trailing_rsqb(d, pos, fin, in_frame),
                Some(b']') => {
                    q += 1;
                    match d.get(q) {
                        None => return self.trailing_rsqb(d, pos, fin, in_frame),
                        Some(b'>') => return Err(ErrorKind::InvalidToken.into()),
                        Some(_) => q -= 1,
                    }
                }
                Some(_) => {}
            }
        } else {
            match decode(d, q) {
                Ch::C(_, n) => q += n,
                Ch::Partial => {
                    return if fin {
                        Err(ErrorKind::PartialChar.into())
                    } else {
                        Ok(Step::More)
                    };
                }
                _ => return Err(ErrorKind::InvalidToken.into()),
            }
        }
        while let Some(&b) = d.get(q) {
            match b {
                b'&' | b'<' | b'\r' | b'\n' => break,
                b']' => {
                    // stop before "]" when it could start "]]>" (or the data ends right after it / "]]")
                    if q + 1 < d.len() {
                        if d[q + 1] != b']' {
                            q += 1;
                            continue;
                        }
                        if q + 2 < d.len() {
                            if d[q + 2] != b'>' {
                                q += 1;
                                continue;
                            }
                            // expat returns XML_TOK_INVALID for the whole run, the text before it is never reported
                            return Err(ErrorKind::InvalidToken.into());
                        }
                    }
                    break;
                }
                0x20..=0x7F | 9 => q += 1,
                0..=0x1F => break,
                _ => match decode(d, q) {
                    Ch::C(_, n) => q += n,
                    _ => break,
                },
            }
        }
        *pos = q;
        self.text(&d[start..q])?;
        Ok(Step::Progress)
    }

    /// `XML_TOK_TRAILING_RSQB`: wait for more input, or (end of an entity) report the bracket(s) as data.
    fn trailing_rsqb(&mut self, d: &[u8], pos: &mut usize, fin: bool, in_frame: bool) -> R<Step> {
        if !fin {
            return Ok(Step::More);
        }
        let s = *pos;
        *pos = d.len();
        self.text(&d[s..])?;
        if !in_frame {
            return Err(ErrorKind::NoElements.into());
        }
        Ok(Step::Progress)
    }

    fn cdata_step(&mut self, d: &[u8], pos: &mut usize, fin: bool) -> R<Step> {
        let _ = fin;
        if self.mode == Mode::Libxml2 {
            // libxml2 (push mode) hands the raw bytes between the delimiters to the reader as one CDATA node
            let start = *pos;
            let mut q = start;
            loop {
                let Some(&b) = d.get(q) else {
                    return Err(Fail::More);
                };
                if b == b']' {
                    match (d.get(q + 1), d.get(q + 2)) {
                        (None, _) | (Some(b']'), None) => return Err(Fail::More),
                        (Some(b']'), Some(b'>')) => break,
                        _ => q += 1,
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
                if q - start > self.limits.max_text {
                    return Err(ErrorKind::TooLarge.into());
                }
            }
            self.cdata_text(&d[start..q])?;
            *pos = q + 3;
            self.cdata = false;
            return Ok(Step::Progress);
        }
        // expat: cdataSectionTok
        let start = *pos;
        let mut q = start;
        match d[q] {
            b']' => {
                q += 1;
                match d.get(q) {
                    None => return Err(Fail::More),
                    Some(b']') => {
                        q += 1;
                        match d.get(q) {
                            None => return Err(Fail::More),
                            Some(b'>') => {
                                *pos = q + 1;
                                self.cdata = false;
                                return Ok(Step::Progress);
                            }
                            Some(_) => q -= 1,
                        }
                    }
                    Some(_) => {}
                }
            }
            b'\r' => {
                match d.get(q + 1) {
                    None => return Err(Fail::More),
                    Some(b'\n') => *pos += 2,
                    Some(_) => *pos += 1,
                }
                self.text(b"\n")?;
                return Ok(Step::Progress);
            }
            b'\n' => {
                *pos += 1;
                self.text(b"\n")?;
                return Ok(Step::Progress);
            }
            _ => match decode(d, q) {
                Ch::C(_, n) => q += n,
                Ch::Partial => return Err(Fail::More),
                _ => return Err(ErrorKind::InvalidToken.into()),
            },
        }
        while let Some(&b) = d.get(q) {
            match b {
                b']' | b'\r' | b'\n' => break,
                0x20..=0x7F | 9 => q += 1,
                0..=0x1F => break,
                _ => match decode(d, q) {
                    Ch::C(_, n) => q += n,
                    _ => break,
                },
            }
        }
        *pos = q;
        self.text(&d[start..q])?;
        Ok(Step::Progress)
    }

    fn content_lt(&mut self, d: &[u8], pos: &mut usize, _fin: bool) -> R<Step> {
        let rest = &d[*pos..];
        if rest.len() < 2 {
            return Err(Fail::More);
        }
        match rest[1] {
            b'!' => {
                if rest.len() < 3 {
                    return Err(Fail::More);
                }
                match rest[2] {
                    b'-' => {
                        let end = self.scan_comment(d, *pos)?;
                        self.flush_text()?;
                        *pos = end;
                        Ok(Step::Progress)
                    }
                    b'[' => {
                        const OPEN: &[u8] = b"<![CDATA[";
                        if rest.len() < OPEN.len() {
                            return if OPEN.starts_with(rest) {
                                Err(Fail::More)
                            } else {
                                Err(ErrorKind::InvalidToken.into())
                            };
                        }
                        if &rest[..OPEN.len()] != OPEN {
                            return Err(ErrorKind::InvalidToken.into());
                        }
                        if self.mode == Mode::Libxml2 {
                            // flush happens when the section is complete
                        }
                        *pos += OPEN.len();
                        self.cdata = true;
                        Ok(Step::Progress)
                    }
                    _ => Err(ErrorKind::InvalidToken.into()),
                }
            }
            b'?' => {
                let end = self.scan_pi(d, *pos, false)?;
                self.flush_text()?;
                *pos = end;
                Ok(Step::Progress)
            }
            b'/' => self.end_tag(d, pos),
            _ => self.start_tag(d, pos),
        }
    }

    // ---------------------------------------------------------------------------------------------
    // tags
    // ---------------------------------------------------------------------------------------------

    fn scan_start_tag(&self, d: &[u8], p: usize) -> R<RawStart> {
        let name_end = self.scan_name(d, p + 1)?;
        let mut q = name_end;
        let mut attrs = Vec::new();
        loop {
            let Some(&c0) = d.get(q) else {
                return Err(Fail::More);
            };
            let mut c = c0;
            let mut had_ws = false;
            if is_ws(c) {
                while d.get(q).is_some_and(|&b| is_ws(b)) {
                    q += 1;
                }
                had_ws = true;
                match d.get(q) {
                    None => return Err(Fail::More),
                    Some(&b) => c = b,
                }
            }
            match c {
                b'>' => {
                    return Ok(RawStart {
                        name: (p + 1, name_end),
                        attrs,
                        empty: false,
                        end: q + 1,
                    })
                }
                b'/' => match d.get(q + 1) {
                    None => return Err(Fail::More),
                    Some(b'>') => {
                        return Ok(RawStart {
                            name: (p + 1, name_end),
                            attrs,
                            empty: true,
                            end: q + 2,
                        })
                    }
                    Some(_) => return Err(ErrorKind::InvalidToken.into()),
                },
                _ => {
                    if !had_ws {
                        return Err(ErrorKind::InvalidToken.into());
                    }
                    let ae = self.scan_name(d, q)?;
                    let an = (q, ae);
                    q = ae;
                    while d.get(q).is_some_and(|&b| is_ws(b)) {
                        q += 1;
                    }
                    match d.get(q) {
                        None => return Err(Fail::More),
                        Some(b'=') => q += 1,
                        Some(_) => return Err(ErrorKind::InvalidToken.into()),
                    }
                    while d.get(q).is_some_and(|&b| is_ws(b)) {
                        q += 1;
                    }
                    let quote = match d.get(q) {
                        None => return Err(Fail::More),
                        Some(&b) if b == b'"' || b == b'\'' => b,
                        Some(_) => return Err(ErrorKind::InvalidToken.into()),
                    };
                    q += 1;
                    let vs = q;
                    loop {
                        let Some(&b) = d.get(q) else {
                            return Err(Fail::More);
                        };
                        if b == quote {
                            break;
                        }
                        if b == b'<' {
                            return Err(ErrorKind::InvalidToken.into());
                        }
                        if b < 0x80 {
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
                        if q - vs > self.limits.max_text {
                            return Err(ErrorKind::TooLarge.into());
                        }
                    }
                    attrs.push((an, (vs, q)));
                    q += 1;
                    if attrs.len() > self.limits.max_attrs {
                        return Err(ErrorKind::TooLarge.into());
                    }
                }
            }
        }
    }

    fn start_tag(&mut self, d: &[u8], pos: &mut usize) -> R<Step> {
        let raw = self.scan_start_tag(d, *pos)?;
        *pos = raw.end;
        if self.stack.len() >= self.limits.max_depth {
            return Err(ErrorKind::TooDeep.into());
        }
        let name = &d[raw.name.0..raw.name.1];
        self.flush_text()?;
        match self.mode {
            Mode::Expat => self.apply_start_expat(d, name, &raw)?,
            Mode::Libxml2 => self.apply_start_libxml2(d, name, &raw)?,
        }
        Ok(Step::Progress)
    }

    fn apply_start_expat(
        &mut self,
        d: &[u8],
        name: &[u8],
        raw: &RawStart,
    ) -> Result<(), ErrorKind> {
        let ename = lossy(name);
        let decls = self.dtd.attlist(&ename);
        let mut attrs: Vec<(String, String)> = Vec::with_capacity(raw.attrs.len());
        let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
        for &((ns, ne), (vs, ve)) in &raw.attrs {
            let an = &d[ns..ne];
            if raw.attrs.len() <= 8 {
                if raw
                    .attrs
                    .iter()
                    .take_while(|a| a.0 != (ns, ne))
                    .any(|a| &d[a.0 .0..a.0 .1] == an)
                {
                    return Err(ErrorKind::DuplicateAttribute);
                }
            } else if !seen.insert(an) {
                return Err(ErrorKind::DuplicateAttribute);
            }
            let aname = lossy(an);
            let cdata = decls
                .as_ref()
                .is_none_or(|v| v.iter().find(|a| a.name == aname).is_none_or(|a| a.cdata));
            let val = self.attr_value(&d[vs..ve], cdata)?;
            attrs.push((aname, val));
        }
        if let Some(v) = &decls {
            for a in v.iter() {
                if let Some(def) = &a.default {
                    if !attrs.iter().any(|(n, _)| *n == a.name) {
                        attrs.push((a.name.clone(), def.clone()));
                    }
                }
            }
        }
        // expat reports no "empty element" flag: `<a/>` is just a start followed by an end
        self.emit(Event::Start {
            name: ename.clone(),
            attrs,
            empty: false,
        });
        if raw.empty {
            self.emit(Event::End { name: ename });
            if self.stack.is_empty() {
                self.phase = Phase::Epilog;
            }
        } else {
            self.stack.push(Open {
                raw: name.to_vec(),
                ev: ename,
                ns_mark: 0,
            });
        }
        Ok(())
    }

    fn ns_lookup(&self, prefix: &str) -> bool {
        prefix == "xml" || self.ns.iter().rev().any(|(p, _)| p == prefix)
    }

    /// libxml2's `xmlParseQName` applied to a scanned `Name` run: (bytes consumed, prefix, local name).
    fn qname(&self, run: &str) -> Result<(Option<String>, String), ErrorKind> {
        let Some(i) = run.find(':') else {
            return Ok((None, run.to_owned()));
        };
        if i == 0 {
            return Ok((None, run.to_owned()));
        }
        let (p, rest) = (&run[..i], &run[i + 1..]);
        let ncstart = |c: char| c != ':' && is_name_start(self.mode, c as u32);
        match rest.chars().next() {
            None => return Ok((None, run.to_owned())),
            Some(c) if !ncstart(c) => return Ok((None, run.to_owned())),
            _ => {}
        }
        match rest.find(':') {
            None => Ok((Some(p.to_owned()), rest.to_owned())),
            Some(j) => {
                let l = &rest[..j];
                let after = &rest[j + 1..];
                match after.chars().next() {
                    None => Ok((Some(p.to_owned()), format!("{l}:"))),
                    Some(c) if is_name_start(self.mode, c as u32) => {
                        Ok((Some(p.to_owned()), format!("{l}:{after}")))
                    }
                    // the name stops after the second colon and the rest is stray text in the tag
                    Some(_) => Err(ErrorKind::InvalidToken),
                }
            }
        }
    }

    fn apply_start_libxml2(
        &mut self,
        d: &[u8],
        name: &[u8],
        raw: &RawStart,
    ) -> Result<(), ErrorKind> {
        let ename_raw = lossy(name);
        let (eprefix, elocal) = self.qname(&ename_raw)?;
        let decls = self.dtd.attlist(&ename_raw);
        let ns_mark = self.ns.len();
        let mut nsdecls: Vec<(String, String)> = Vec::new();
        let mut plain: Vec<(Option<String>, String, String)> = Vec::new();
        for &((ns, ne), (vs, ve)) in &raw.attrs {
            let aname_raw = lossy(&d[ns..ne]);
            let (aprefix, alocal) = self.qname(&aname_raw)?;
            let cdata = decls.as_ref().is_none_or(|v| {
                v.iter()
                    .find(|a| a.name == aname_raw)
                    .is_none_or(|a| a.cdata)
            });
            let is_ns = aname_raw == "xmlns" || aname_raw.starts_with("xmlns:");
            self.amp_charref = is_ns;
            let val = self.attr_value(&d[vs..ve], cdata);
            self.amp_charref = false;
            let val = val?;
            match (aprefix.as_deref(), alocal.as_str()) {
                (None, "xmlns") => {
                    if val == XML_NS || val == XMLNS_NS {
                        continue;
                    }
                    if nsdecls.iter().any(|(p, _)| p.is_empty()) {
                        return Err(ErrorKind::DuplicateAttribute);
                    }
                    self.ns.push((String::new(), val.clone()));
                    nsdecls.push((String::new(), val));
                }
                (Some("xmlns"), l) => {
                    if l == "xml"
                        || val == XML_NS
                        || l == "xmlns"
                        || val == XMLNS_NS
                        || val.is_empty()
                    {
                        continue;
                    }
                    if nsdecls.iter().any(|(p, _)| p == l) {
                        return Err(ErrorKind::DuplicateAttribute);
                    }
                    self.ns.push((l.to_owned(), val.clone()));
                    nsdecls.push((l.to_owned(), val));
                }
                _ => plain.push((aprefix, alocal, val)),
            }
        }
        for i in 1..plain.len() {
            if plain[..i]
                .iter()
                .any(|p| p.0 == plain[i].0 && p.1 == plain[i].1)
            {
                return Err(ErrorKind::DuplicateAttribute);
            }
        }
        let name_ev = match &eprefix {
            Some(p) if !self.ns_lookup(p) => format!("{p}:{elocal}"),
            _ => elocal,
        };
        let mut attrs: Vec<(String, String)> = Vec::with_capacity(nsdecls.len() + plain.len());
        for (p, u) in nsdecls {
            attrs.push((if p.is_empty() { "xmlns".to_owned() } else { p }, u));
        }
        for (p, l, v) in plain {
            let n = match &p {
                Some(p) if !self.ns_lookup(p) => format!("{p}:{l}"),
                _ => l,
            };
            attrs.push((n, v));
        }
        self.emit(Event::Start {
            name: name_ev.clone(),
            attrs,
            empty: raw.empty,
        });
        if raw.empty {
            self.ns.truncate(ns_mark);
            if self.stack.is_empty() {
                self.phase = Phase::Epilog;
            }
        } else {
            self.stack.push(Open {
                raw: name.to_vec(),
                ev: name_ev,
                ns_mark,
            });
        }
        Ok(())
    }

    fn end_tag(&mut self, d: &[u8], pos: &mut usize) -> R<Step> {
        let ne = self.scan_name(d, *pos + 2)?;
        let mut q = ne;
        while d.get(q).is_some_and(|&b| is_ws(b)) {
            q += 1;
        }
        match d.get(q) {
            None => return Err(Fail::More),
            Some(b'>') => {}
            Some(_) => return Err(ErrorKind::InvalidToken.into()),
        }
        let name = &d[*pos + 2..ne];
        if let Some(f) = self.frames.last() {
            if f.base_depth == self.stack.len() {
                return Err(ErrorKind::AsyncEntity.into());
            }
        }
        let Some(top) = self.stack.last() else {
            return Err(ErrorKind::TagMismatch.into());
        };
        if top.raw != name {
            return Err(ErrorKind::TagMismatch.into());
        }
        *pos = q + 1;
        self.flush_text()?;
        let top = self.stack.pop().unwrap_or(Open {
            raw: Vec::new(),
            ev: String::new(),
            ns_mark: 0,
        });
        self.ns.truncate(top.ns_mark);
        self.emit(Event::End { name: top.ev });
        if self.stack.is_empty() {
            self.phase = Phase::Epilog;
        }
        Ok(Step::Progress)
    }

    // ---------------------------------------------------------------------------------------------
    // references in content
    // ---------------------------------------------------------------------------------------------

    pub(super) fn undefined_is_error(&self, depth: usize) -> bool {
        match self.mode {
            Mode::Expat => {
                if self.dtd.standalone {
                    self.frames.is_empty() && depth == 0
                } else {
                    !(self.dtd.has_ext_subset || self.dtd.has_pe_refs)
                }
            }
            Mode::Libxml2 => {
                self.dtd.standalone || (!self.dtd.has_ext_subset && !self.dtd.has_pe_refs)
            }
        }
    }

    fn content_amp(&mut self, d: &[u8], pos: &mut usize) -> R<Step> {
        match d.get(*pos + 1) {
            None => return Err(Fail::More),
            Some(b'#') => {
                let (c, end) = scan_char_ref(d, *pos)?;
                let mut b = Vec::with_capacity(4);
                utf8(c, &mut b);
                *pos = end;
                self.text(&b)?;
                return Ok(Step::Progress);
            }
            Some(_) => {}
        }
        let ne = self.scan_name(d, *pos + 1)?;
        match d.get(ne) {
            None => return Err(Fail::More),
            Some(b';') => {}
            Some(_) => return Err(ErrorKind::InvalidToken.into()),
        }
        let name = &d[*pos + 1..ne];
        *pos = ne + 1;
        if let Some(c) = predefined(name) {
            self.text(&[c])?;
            return Ok(Step::Progress);
        }
        let name = lossy(name);
        self.entity_in_content(&name)?;
        Ok(Step::Progress)
    }

    fn entity_in_content(&mut self, name: &str) -> Result<(), ErrorKind> {
        let Some(e) = self.dtd.general.get(name) else {
            if self.undefined_is_error(0) {
                return Err(ErrorKind::UndefinedEntity);
            }
            if self.mode == Mode::Libxml2 {
                self.flush_text()?;
                self.emit(Event::EntityRef(name.to_owned()));
            }
            return Ok(());
        };
        let (open, ndata, in_pe, has_text, checked, size) = (
            e.open,
            e.ndata,
            e.in_pe,
            e.text.is_some(),
            e.checked,
            e.size,
        );
        if open {
            return Err(ErrorKind::RecursiveEntity);
        }
        if ndata {
            return Err(ErrorKind::BinaryEntityRef);
        }
        if self.mode == Mode::Expat
            && in_pe
            && !self.dtd.has_pe_refs
            && !self.dtd.has_ext_subset
            && !self.dtd.standalone
        {
            return Err(ErrorKind::UndefinedEntity);
        }
        match self.mode {
            Mode::Expat => {
                if has_text {
                    self.push_frame(name, false)?;
                }
            }
            Mode::Libxml2 => {
                self.flush_text()?;
                self.emit(Event::EntityRef(name.to_owned()));
                if has_text {
                    if checked {
                        self.x2_expanded = self.x2_expanded.saturating_add(size);
                    } else {
                        self.push_frame(name, true)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn push_frame(&mut self, name: &str, silent: bool) -> Result<(), ErrorKind> {
        if self.frames.len() >= self.limits.max_entity_depth {
            return Err(ErrorKind::RecursiveEntity);
        }
        let Some(e) = self.dtd.general.get_mut(name) else {
            return Err(ErrorKind::UndefinedEntity);
        };
        let Some(text) = e.text.clone() else {
            return Ok(());
        };
        e.open = true;
        self.frames.push(Frame {
            data: text,
            pos: 0,
            name: name.to_owned(),
            base_depth: self.stack.len(),
            silent,
            x2_start: self.x2_expanded,
        });
        if silent {
            self.silent += 1;
        }
        Ok(())
    }

    pub(super) fn frame_step(&mut self) -> Result<(), ErrorKind> {
        let idx = self.frames.len() - 1;
        let data = self.frames[idx].data.clone();
        let mut pos = self.frames[idx].pos;
        let start = pos;
        let silent = self.frames[idx].silent;
        let r = self.step_content(&data, &mut pos, true, true);
        self.frames[idx].pos = pos;
        let n = (pos - start) as u64;
        self.indirect += n;
        if silent {
            self.x2_expanded = self.x2_expanded.saturating_add(n);
        }
        match r {
            Ok(Step::Progress) => Ok(()),
            Ok(Step::More) | Err(Fail::More) => Err(ErrorKind::UnclosedToken),
            Err(Fail::Err(k)) => Err(k),
            Ok(Step::Eof) => {
                if self.cdata {
                    return Err(ErrorKind::UnclosedCdata);
                }
                let Some(f) = self.frames.pop() else {
                    return Ok(());
                };
                if self.stack.len() != f.base_depth {
                    return Err(ErrorKind::AsyncEntity);
                }
                if f.silent {
                    self.silent -= 1;
                }
                let size = self.x2_expanded.saturating_sub(f.x2_start);
                if let Some(e) = self.dtd.general.get_mut(&f.name) {
                    e.open = false;
                    if f.silent {
                        e.checked = true;
                        e.size = size;
                    }
                }
                Ok(())
            }
        }
    }
}
