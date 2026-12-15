//! `<!DOCTYPE ...>` with its internal subset: entity, attribute-list, element and notation declarations.
//! External subsets and external entities are never loaded (neither expat nor libarchive's use of libxml2 does).

use super::*;
use crate::chars::is_xml_char;
use std::collections::HashMap;

#[derive(Clone)]
pub(super) struct AttDef {
    pub name: String,
    pub cdata: bool,
    pub default: Option<String>,
}

pub(super) struct Entity {
    /// Replacement text of an internal entity; `None` for external entities.
    pub text: Option<Rc<Vec<u8>>>,
    /// Unparsed (`NDATA`) entity.
    pub ndata: bool,
    /// Declared inside a parameter entity.
    pub in_pe: bool,
    pub open: bool,
    /// libxml2: content already checked for well-formedness, and the bytes it expands to.
    pub checked: bool,
    pub size: u64,
}

pub(super) struct ParamEntity {
    pub text: Option<Rc<Vec<u8>>>,
    pub open: bool,
}

#[derive(Default)]
pub(super) struct Dtd {
    pub general: HashMap<String, Entity>,
    pub param: HashMap<String, ParamEntity>,
    attlists: HashMap<String, Rc<Vec<AttDef>>>,
    pub seen_doctype: bool,
    pub has_ext_subset: bool,
    pub has_pe_refs: bool,
    pub standalone: bool,
    /// expat: declarations after a skipped parameter-entity reference are parsed but not recorded.
    skip_decls: bool,
}

impl Dtd {
    pub(super) fn attlist(&self, elem: &str) -> Option<Rc<Vec<AttDef>>> {
        self.attlists.get(elem).cloned()
    }
}

/// Cursor over one declaration's text.
struct Dc<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Dc<'a> {
    fn peek(&self) -> Option<u8> {
        self.d.get(self.p).copied()
    }
    fn starts(&self, k: &[u8]) -> bool {
        self.d[self.p..].starts_with(k)
    }
    fn kw(&mut self, k: &[u8]) -> bool {
        if self.starts(k) {
            self.p += k.len();
            true
        } else {
            false
        }
    }
    fn ws(&mut self) -> bool {
        let s = self.p;
        while self.peek().is_some_and(is_ws) {
            self.p += 1;
        }
        self.p > s
    }
    fn req_ws(&mut self) -> Result<(), ErrorKind> {
        if self.ws() {
            Ok(())
        } else {
            Err(ErrorKind::Dtd)
        }
    }
    fn expect(&mut self, b: u8) -> Result<(), ErrorKind> {
        if self.peek() == Some(b) {
            self.p += 1;
            Ok(())
        } else {
            Err(ErrorKind::Dtd)
        }
    }
}

const MAX_MODEL_DEPTH: usize = 1000;

impl Parser {
    /// End of the `<!DOCTYPE ...>` token that starts at `p` (More while it is incomplete).
    pub(super) fn scan_doctype(&self, d: &[u8], p: usize) -> R<usize> {
        const KW: &[u8] = b"<!DOCTYPE";
        let a = &d[p..];
        if a.len() < KW.len() {
            return if KW.starts_with(a) {
                Err(Fail::More)
            } else {
                Err(ErrorKind::InvalidToken.into())
            };
        }
        if &a[..KW.len()] != KW {
            return Err(ErrorKind::InvalidToken.into());
        }
        let mut q = p + KW.len();
        loop {
            let Some(&b) = d.get(q) else {
                return Err(Fail::More);
            };
            match b {
                b'"' | b'\'' => {
                    let Some(e) = d[q + 1..].iter().position(|&x| x == b) else {
                        return Err(Fail::More);
                    };
                    q += e + 2;
                }
                b'[' => q = self.scan_subset_end(d, q + 1)?,
                b'>' => return Ok(q + 1),
                _ => q += 1,
            }
            if q - p > self.limits.max_token {
                return Err(ErrorKind::TooLarge.into());
            }
        }
    }

    /// Index just past the `]` that closes the internal subset starting at `q`.
    fn scan_subset_end(&self, d: &[u8], mut q: usize) -> R<usize> {
        loop {
            let Some(&b) = d.get(q) else {
                return Err(Fail::More);
            };
            match b {
                b']' => return Ok(q + 1),
                b'<' => {
                    let rest = &d[q..];
                    if rest.len() < 4 && (b"<!--".starts_with(rest) || b"<?".starts_with(rest)) {
                        return Err(Fail::More);
                    }
                    let (close, skip): (&[u8], usize) = if rest.starts_with(b"<!--") {
                        (b"-->", 4)
                    } else if rest.starts_with(b"<?") {
                        (b"?>", 2)
                    } else {
                        // a declaration: up to the next '>' outside quotes
                        let mut i = q + 1;
                        loop {
                            let Some(&c) = d.get(i) else {
                                return Err(Fail::More);
                            };
                            if c == b'"' || c == b'\'' {
                                let Some(e) = d[i + 1..].iter().position(|&x| x == c) else {
                                    return Err(Fail::More);
                                };
                                i += e + 2;
                            } else if c == b'>' {
                                break;
                            } else {
                                i += 1;
                            }
                        }
                        q = i + 1;
                        continue;
                    };
                    let Some(e) = find(&d[q + skip..], close) else {
                        return Err(Fail::More);
                    };
                    q += skip + e + close.len();
                }
                _ => q += 1,
            }
            if q > self.limits.max_token {
                return Err(ErrorKind::TooLarge.into());
            }
        }
    }

    /// Parse one complete `<!DOCTYPE ...>` token.
    pub(super) fn parse_doctype(&mut self, tok: &[u8]) -> Result<(), ErrorKind> {
        let mut c = Dc { d: tok, p: 9 };
        if self.mode == Mode::Libxml2 {
            // libxml2 2.9 (xmlParseDocTypeDecl) uses SKIP_BLANKS here: `<!DOCTYPEa>` is accepted.
            c.ws();
        } else {
            c.req_ws()?;
        }
        self.name(&mut c)?;
        let had_ws = c.ws();
        if matches!(c.peek(), Some(b'S') | Some(b'P')) {
            if !had_ws {
                return Err(ErrorKind::Dtd);
            }
            if c.kw(b"SYSTEM") {
                c.req_ws()?;
                self.quoted(&mut c)?;
            } else if c.kw(b"PUBLIC") {
                c.req_ws()?;
                self.pubid(&mut c)?;
                c.req_ws()?;
                self.quoted(&mut c)?;
            } else {
                return Err(ErrorKind::Dtd);
            }
            self.dtd.has_ext_subset = true;
            c.ws();
        }
        self.dtd.seen_doctype = true;
        if c.peek() == Some(b'[') {
            c.p += 1;
            let end = self.parse_subset(tok, c.p, false, 0)?;
            c.p = end + 1;
            c.ws();
        }
        c.expect(b'>')?;
        if c.p != tok.len() {
            return Err(ErrorKind::Dtd);
        }
        Ok(())
    }

    fn name(&self, c: &mut Dc) -> Result<String, ErrorKind> {
        match self.scan_name(c.d, c.p) {
            Ok(e) => {
                let s = lossy(&c.d[c.p..e]);
                c.p = e;
                Ok(s)
            }
            Err(Fail::Err(k)) if k == ErrorKind::TooLarge => Err(k),
            Err(_) => Err(ErrorKind::Dtd),
        }
    }

    /// A quoted literal: range of its content.
    fn quoted(&self, c: &mut Dc) -> Result<(usize, usize), ErrorKind> {
        let q = c
            .peek()
            .filter(|&b| b == b'"' || b == b'\'')
            .ok_or(ErrorKind::Dtd)?;
        c.p += 1;
        let s = c.p;
        loop {
            let Some(b) = c.peek() else {
                return Err(ErrorKind::Dtd);
            };
            if b == q {
                break;
            }
            match decode(c.d, c.p) {
                Ch::C(_, n) => c.p += n,
                _ => return Err(ErrorKind::Dtd),
            }
        }
        let e = c.p;
        c.p += 1;
        Ok((s, e))
    }

    fn pubid(&self, c: &mut Dc) -> Result<(), ErrorKind> {
        let (s, e) = self.quoted(c)?;
        let ok = c.d[s..e].iter().all(|&b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'\r'
                        | b'\n'
                        | b'-'
                        | b'\''
                        | b'('
                        | b')'
                        | b'+'
                        | b','
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b'?'
                        | b';'
                        | b'!'
                        | b'*'
                        | b'#'
                        | b'@'
                        | b'$'
                        | b'_'
                        | b'%'
                )
        });
        if ok {
            Ok(())
        } else {
            Err(ErrorKind::Dtd)
        }
    }

    /// The markup declarations of an internal subset (or of an internal parameter entity's text). Returns the
    /// index of the closing `]` (or the end of the text for a parameter entity).
    fn parse_subset(
        &mut self,
        d: &[u8],
        start: usize,
        in_pe: bool,
        depth: usize,
    ) -> Result<usize, ErrorKind> {
        let mut c = Dc { d, p: start };
        loop {
            c.ws();
            let Some(b) = c.peek() else {
                return if in_pe { Ok(c.p) } else { Err(ErrorKind::Dtd) };
            };
            match b {
                b']' => {
                    return if in_pe { Err(ErrorKind::Dtd) } else { Ok(c.p) };
                }
                b'%' => {
                    c.p += 1;
                    let name = self.name(&mut c)?;
                    c.expect(b';')?;
                    self.param_entity_ref(&name, depth)?;
                }
                b'<' => {
                    if c.starts(b"<!--") {
                        match self.scan_comment(d, c.p) {
                            Ok(e) => c.p = e,
                            Err(Fail::Err(k)) => return Err(k),
                            Err(Fail::More) => return Err(ErrorKind::Dtd),
                        }
                    } else if c.starts(b"<?") {
                        match self.scan_pi(d, c.p, false) {
                            Ok(e) => c.p = e,
                            Err(Fail::Err(k)) => return Err(k),
                            Err(Fail::More) => return Err(ErrorKind::Dtd),
                        }
                    } else if c.kw(b"<!ENTITY") {
                        self.decl_entity(&mut c, in_pe)?;
                    } else if c.kw(b"<!ATTLIST") {
                        self.decl_attlist(&mut c)?;
                    } else if c.kw(b"<!ELEMENT") {
                        self.decl_element(&mut c)?;
                    } else if c.kw(b"<!NOTATION") {
                        self.decl_notation(&mut c)?;
                    } else {
                        return Err(ErrorKind::Dtd);
                    }
                }
                _ => return Err(ErrorKind::Dtd),
            }
        }
    }

    fn param_entity_ref(&mut self, name: &str, depth: usize) -> Result<(), ErrorKind> {
        let known = self.dtd.param.get(name).map(|p| (p.open, p.text.clone()));
        let had_refs = self.dtd.has_pe_refs;
        self.dtd.has_pe_refs = true;
        if self.mode == Mode::Expat {
            // expat never expands parameter entities (not even internal ones) with its default settings: the
            // reference is skipped, and unless the document is standalone, so is everything declared after it
            self.dtd.skip_decls = !self.dtd.standalone;
            return Ok(());
        }
        match known {
            None => {
                let must_fail = match self.mode {
                    Mode::Expat => self.dtd.standalone,
                    Mode::Libxml2 => self.dtd.standalone || (!self.dtd.has_ext_subset && !had_refs),
                };
                if must_fail {
                    return Err(ErrorKind::UndefinedEntity);
                }
                if self.mode == Mode::Expat {
                    self.dtd.skip_decls = true;
                }
                Ok(())
            }
            Some((true, _)) => Err(ErrorKind::RecursiveEntity),
            Some((false, None)) => {
                if self.mode == Mode::Expat && !self.dtd.standalone {
                    self.dtd.skip_decls = true;
                }
                Ok(())
            }
            Some((false, Some(text))) => {
                if depth + 1 > self.limits.max_entity_depth {
                    return Err(ErrorKind::RecursiveEntity);
                }
                self.indirect += text.len() as u64;
                if let Some(p) = self.dtd.param.get_mut(name) {
                    p.open = true;
                }
                let r = self.parse_subset(&text, 0, true, depth + 1);
                if let Some(p) = self.dtd.param.get_mut(name) {
                    p.open = false;
                }
                r.map(|_| ())
            }
        }
    }

    /// An entity value literal's replacement text: character references and parameter-entity references are
    /// resolved, general-entity references kept as written, line ends normalised.
    fn entity_value(&mut self, raw: &[u8], in_pe: bool) -> Result<Vec<u8>, ErrorKind> {
        let mut out = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            let b = raw[i];
            match b {
                b'%' => {
                    if !in_pe {
                        return Err(ErrorKind::Dtd);
                    }
                    let ne = self.scan_name(raw, i + 1).map_err(|_| ErrorKind::Dtd)?;
                    if raw.get(ne) != Some(&b';') {
                        return Err(ErrorKind::Dtd);
                    }
                    let name = lossy(&raw[i + 1..ne]);
                    match self.dtd.param.get(&name) {
                        Some(p) if p.text.is_some() && !p.open => {
                            let t = p.text.clone().unwrap_or_default();
                            out.extend_from_slice(&t);
                        }
                        _ => return Err(ErrorKind::Dtd),
                    }
                    i = ne + 1;
                }
                b'&' => {
                    if raw.get(i + 1) == Some(&b'#') {
                        let (c, end) = match super::content::scan_char_ref(raw, i) {
                            Ok(v) => v,
                            Err(Fail::Err(k)) => return Err(k),
                            Err(Fail::More) => return Err(ErrorKind::Dtd),
                        };
                        let ch = char::from_u32(c).unwrap_or('\u{FFFD}');
                        let mut tmp = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                        i = end;
                    } else {
                        let ne = self.scan_name(raw, i + 1).map_err(|_| ErrorKind::Dtd)?;
                        if raw.get(ne) != Some(&b';') {
                            return Err(ErrorKind::Dtd);
                        }
                        out.extend_from_slice(&raw[i..=ne]);
                        i = ne + 1;
                    }
                }
                b'\r' => {
                    if raw.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    i += 1;
                    out.push(b'\n');
                }
                _ => {
                    out.push(b);
                    i += 1;
                }
            }
            if out.len() > self.limits.max_token {
                return Err(ErrorKind::TooLarge);
            }
        }
        Ok(out)
    }

    fn decl_entity(&mut self, c: &mut Dc, in_pe: bool) -> Result<(), ErrorKind> {
        c.req_ws()?;
        let is_param = if c.peek() == Some(b'%') {
            c.p += 1;
            c.req_ws()?;
            true
        } else {
            false
        };
        let name = self.name(c)?;
        c.req_ws()?;
        let mut text: Option<Vec<u8>> = None;
        let mut ndata = false;
        if matches!(c.peek(), Some(b'"') | Some(b'\'')) {
            let (s, e) = self.quoted(c)?;
            text = Some(self.entity_value(&c.d[s..e], in_pe)?);
        } else if c.kw(b"SYSTEM") {
            c.req_ws()?;
            self.quoted(c)?;
        } else if c.kw(b"PUBLIC") {
            c.req_ws()?;
            self.pubid(c)?;
            c.req_ws()?;
            self.quoted(c)?;
        } else {
            return Err(ErrorKind::Dtd);
        }
        let had_ws = c.ws();
        if text.is_none() && !is_param && had_ws && c.kw(b"NDATA") {
            c.req_ws()?;
            self.name(c)?;
            ndata = true;
            c.ws();
        }
        c.expect(b'>')?;
        if self.dtd.skip_decls {
            return Ok(());
        }
        let text = text.map(Rc::new);
        if is_param {
            self.dtd
                .param
                .entry(name)
                .or_insert(ParamEntity { text, open: false });
        } else if !matches!(name.as_str(), "lt" | "gt" | "amp" | "quot" | "apos") {
            self.dtd.general.entry(name).or_insert(Entity {
                text,
                ndata,
                in_pe,
                open: false,
                checked: false,
                size: 0,
            });
        }
        Ok(())
    }

    fn decl_attlist(&mut self, c: &mut Dc) -> Result<(), ErrorKind> {
        c.req_ws()?;
        let elem = self.name(c)?;
        let mut defs: Vec<AttDef> = Vec::new();
        loop {
            let had_ws = c.ws();
            if c.peek() == Some(b'>') {
                c.p += 1;
                break;
            }
            if !had_ws {
                return Err(ErrorKind::Dtd);
            }
            let aname = self.name(c)?;
            c.req_ws()?;
            let cdata = self.att_type(c)?;
            c.req_ws()?;
            let mut default_raw: Option<(usize, usize)> = None;
            if c.kw(b"#REQUIRED") || c.kw(b"#IMPLIED") {
            } else {
                if c.kw(b"#FIXED") {
                    c.req_ws()?;
                }
                default_raw = Some(self.quoted(c)?);
            }
            let default = match default_raw {
                Some((s, e)) => Some(self.attr_value(&c.d[s..e], cdata)?),
                None => None,
            };
            defs.push(AttDef {
                name: aname,
                cdata,
                default,
            });
        }
        if self.dtd.skip_decls {
            return Ok(());
        }
        let slot = self
            .dtd
            .attlists
            .entry(elem)
            .or_insert_with(|| Rc::new(Vec::new()));
        let v = Rc::make_mut(slot);
        for d in defs {
            if !v.iter().any(|x| x.name == d.name) {
                v.push(d);
            }
        }
        Ok(())
    }

    /// Attribute type; returns whether it is `CDATA`.
    fn att_type(&mut self, c: &mut Dc) -> Result<bool, ErrorKind> {
        if c.kw(b"CDATA") {
            return Ok(true);
        }
        for k in [
            &b"IDREFS"[..],
            b"IDREF",
            b"ID",
            b"ENTITIES",
            b"ENTITY",
            b"NMTOKENS",
            b"NMTOKEN",
        ] {
            if c.kw(k) {
                return Ok(false);
            }
        }
        if c.kw(b"NOTATION") {
            c.req_ws()?;
            self.enumeration(c, true)?;
            return Ok(false);
        }
        if c.peek() == Some(b'(') {
            self.enumeration(c, false)?;
            return Ok(false);
        }
        Err(ErrorKind::Dtd)
    }

    fn enumeration(&mut self, c: &mut Dc, names: bool) -> Result<(), ErrorKind> {
        c.expect(b'(')?;
        loop {
            c.ws();
            if names {
                self.name(c)?;
            } else {
                self.nmtoken(c)?;
            }
            c.ws();
            match c.peek() {
                Some(b'|') => c.p += 1,
                Some(b')') => {
                    c.p += 1;
                    return Ok(());
                }
                _ => return Err(ErrorKind::Dtd),
            }
        }
    }

    fn nmtoken(&self, c: &mut Dc) -> Result<(), ErrorKind> {
        let s = c.p;
        while let Ch::C(ch, n) = decode(c.d, c.p) {
            if !is_name_char(self.mode, ch) {
                break;
            }
            c.p += n;
        }
        if c.p == s {
            Err(ErrorKind::Dtd)
        } else {
            Ok(())
        }
    }

    fn decl_notation(&mut self, c: &mut Dc) -> Result<(), ErrorKind> {
        c.req_ws()?;
        self.name(c)?;
        c.req_ws()?;
        if c.kw(b"SYSTEM") {
            c.req_ws()?;
            self.quoted(c)?;
        } else if c.kw(b"PUBLIC") {
            c.req_ws()?;
            self.pubid(c)?;
            let save = c.p;
            if c.ws() && matches!(c.peek(), Some(b'"') | Some(b'\'')) {
                self.quoted(c)?;
            } else {
                c.p = save;
            }
        } else {
            return Err(ErrorKind::Dtd);
        }
        c.ws();
        c.expect(b'>')
    }

    fn decl_element(&mut self, c: &mut Dc) -> Result<(), ErrorKind> {
        c.req_ws()?;
        self.name(c)?;
        c.req_ws()?;
        if c.kw(b"EMPTY") || c.kw(b"ANY") {
        } else if c.peek() == Some(b'(') {
            c.p += 1;
            c.ws();
            if c.kw(b"#PCDATA") {
                let mut names = false;
                loop {
                    c.ws();
                    match c.peek() {
                        Some(b')') => {
                            c.p += 1;
                            if c.peek() == Some(b'*') {
                                c.p += 1;
                            } else if names {
                                return Err(ErrorKind::Dtd);
                            }
                            break;
                        }
                        Some(b'|') => {
                            c.p += 1;
                            c.ws();
                            self.name(c)?;
                            names = true;
                        }
                        _ => return Err(ErrorKind::Dtd),
                    }
                }
            } else {
                self.model_group(c, 1)?;
            }
        } else {
            return Err(ErrorKind::Dtd);
        }
        c.ws();
        c.expect(b'>')
    }

    /// Children content model, after the opening parenthesis.
    fn model_group(&mut self, c: &mut Dc, depth: usize) -> Result<(), ErrorKind> {
        if depth > MAX_MODEL_DEPTH {
            return Err(ErrorKind::Dtd);
        }
        let mut sep: Option<u8> = None;
        loop {
            c.ws();
            if c.peek() == Some(b'(') {
                c.p += 1;
                self.model_group(c, depth + 1)?;
            } else {
                self.name(c)?;
                if matches!(c.peek(), Some(b'?') | Some(b'*') | Some(b'+')) {
                    c.p += 1;
                }
            }
            c.ws();
            match c.peek() {
                Some(b')') => {
                    c.p += 1;
                    if matches!(c.peek(), Some(b'?') | Some(b'*') | Some(b'+')) {
                        c.p += 1;
                    }
                    return Ok(());
                }
                Some(s @ (b'|' | b',')) => {
                    if sep.is_some_and(|x| x != s) {
                        return Err(ErrorKind::Dtd);
                    }
                    sep = Some(s);
                    c.p += 1;
                }
                _ => return Err(ErrorKind::Dtd),
            }
        }
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

#[allow(dead_code)]
fn _unused(_: u32) -> bool {
    is_xml_char(0)
}
