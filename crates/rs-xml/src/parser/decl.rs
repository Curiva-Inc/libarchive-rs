//! The XML declaration (`<?xml version=... encoding=... standalone=...?>`).

use super::*;

fn is_sp(b: u8) -> bool {
    is_ws(b)
}

/// expat's `parsePseudoAttribute` (`xmltok.c`): `None` = malformed, `Some(None)` = no more attributes.
type Pseudo<'a> = Option<Option<(&'a [u8], &'a [u8])>>;

fn pseudo<'a>(b: &'a [u8], p: &mut usize) -> Pseudo<'a> {
    let end = b.len();
    if *p == end {
        return Some(None);
    }
    if !is_sp(b[*p]) {
        return None;
    }
    while *p < end && is_sp(b[*p]) {
        *p += 1;
    }
    if *p == end {
        return Some(None);
    }
    let ns = *p;
    let ne;
    loop {
        let c = *b.get(*p)?;
        if c == b'=' {
            ne = *p;
            break;
        }
        if is_sp(c) {
            ne = *p;
            while *p < end && is_sp(b[*p]) {
                *p += 1;
            }
            if b.get(*p) != Some(&b'=') {
                return None;
            }
            break;
        }
        *p += 1;
    }
    if *p == ns {
        return None;
    }
    *p += 1;
    while *p < end && is_sp(b[*p]) {
        *p += 1;
    }
    let open = *b.get(*p)?;
    if open != b'"' && open != b'\'' {
        return None;
    }
    *p += 1;
    let vs = *p;
    loop {
        let c = *b.get(*p)?;
        if c == open {
            break;
        }
        if !(c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_') {
            return None;
        }
        *p += 1;
    }
    let val = &b[vs..*p];
    *p += 1;
    Some(Some((&b[ns..ne], val)))
}

type DeclParts = (String, Option<String>, Option<bool>);

/// expat's `XmlParseXmlDecl`; `body` is everything between `<?xml` and `?>`.
fn decl_expat(body: &[u8]) -> Option<DeclParts> {
    let mut p = 0;
    let (name, val) = pseudo(body, &mut p)??;
    if name != b"version" {
        return None;
    }
    let version = lossy(val);
    let mut encoding = None;
    let Some((mut name, mut val)) = pseudo(body, &mut p)? else {
        return Some((version, None, None));
    };
    if name == b"encoding" {
        if !val.first().is_some_and(|c| c.is_ascii_alphabetic()) {
            return None;
        }
        encoding = Some(lossy(val));
        match pseudo(body, &mut p)? {
            None => return Some((version, encoding, None)),
            Some(nv) => {
                name = nv.0;
                val = nv.1;
            }
        }
    }
    if name != b"standalone" {
        return None;
    }
    let standalone = Some(match val {
        b"yes" => true,
        b"no" => false,
        _ => return None,
    });
    while p < body.len() && is_sp(body[p]) {
        p += 1;
    }
    if p != body.len() {
        return None;
    }
    Some((version, encoding, standalone))
}

/// libxml2's `xmlParseXMLDecl`.
fn decl_libxml2(body: &[u8]) -> Option<DeclParts> {
    let n = body.len();
    let mut p = 0;
    let skip = |p: &mut usize| {
        while *p < n && is_sp(body[*p]) {
            *p += 1;
        }
    };
    let kw = |p: usize, k: &[u8]| body.len() >= p + k.len() && &body[p..p + k.len()] == k;
    if p >= n || !is_sp(body[p]) {
        return None;
    }
    skip(&mut p);
    // VersionInfo
    if !kw(p, b"version") {
        return None;
    }
    p += 7;
    skip(&mut p);
    if body.get(p) != Some(&b'=') {
        return None;
    }
    p += 1;
    skip(&mut p);
    let q = *body.get(p)?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    p += 1;
    let vs = p;
    // VersionNum: [0-9] '.' [0-9]*
    if !body.get(p)?.is_ascii_digit() {
        return None;
    }
    p += 1;
    if body.get(p) != Some(&b'.') {
        return None;
    }
    p += 1;
    while p < n && body[p].is_ascii_digit() {
        p += 1;
    }
    let version = lossy(&body[vs..p]);
    if body.get(p) != Some(&q) {
        return None;
    }
    p += 1;
    if version != "1.0" && !version.starts_with("1.") {
        return None;
    }
    if p < n && !is_sp(body[p]) {
        return None;
    }
    skip(&mut p);
    // EncodingDecl
    let mut encoding = None;
    if kw(p, b"encoding") {
        p += 8;
        skip(&mut p);
        if body.get(p) != Some(&b'=') {
            return None;
        }
        p += 1;
        skip(&mut p);
        let q = *body.get(p)?;
        if q != b'"' && q != b'\'' {
            return None;
        }
        p += 1;
        let es = p;
        if !body.get(p)?.is_ascii_alphabetic() {
            return None;
        }
        while p < n && (body[p].is_ascii_alphanumeric() || matches!(body[p], b'.' | b'_' | b'-')) {
            p += 1;
        }
        let e = lossy(&body[es..p]);
        if body.get(p) != Some(&q) {
            return None;
        }
        p += 1;
        encoding = Some(e);
        if p < n && !is_sp(body[p]) {
            return None;
        }
        skip(&mut p);
    }
    // SDDecl
    let mut standalone = None;
    if kw(p, b"standalone") {
        p += 10;
        skip(&mut p);
        if body.get(p) != Some(&b'=') {
            return None;
        }
        p += 1;
        skip(&mut p);
        let q = *body.get(p)?;
        if q != b'"' && q != b'\'' {
            return None;
        }
        p += 1;
        if kw(p, b"no") {
            standalone = Some(false);
            p += 2;
        } else if kw(p, b"yes") {
            standalone = Some(true);
            p += 3;
        } else {
            return None;
        }
        if body.get(p) != Some(&q) {
            return None;
        }
        p += 1;
        skip(&mut p);
    }
    if p != n {
        return None;
    }
    Some((version, encoding, standalone))
}

impl Parser {
    /// Interpret the XML declaration; `body` is the text between `<?xml` and `?>`.
    pub(super) fn parse_xml_decl(&mut self, body: &[u8]) -> Result<(), ErrorKind> {
        let parsed = match self.mode {
            Mode::Expat => decl_expat(body),
            Mode::Libxml2 => decl_libxml2(body),
        };
        let (version, encoding, standalone) = parsed.ok_or(ErrorKind::XmlDecl)?;
        if let Some(name) = &encoding {
            let up = name.to_ascii_uppercase();
            let enc = match self.mode {
                Mode::Expat => match up.as_str() {
                    "UTF-8" => Enc::Utf8,
                    "ISO-8859-1" => Enc::Latin1,
                    "US-ASCII" => Enc::Ascii,
                    "UTF-16" | "UTF-16LE" | "UTF-16BE" => return Err(ErrorKind::IncorrectEncoding),
                    _ => return Err(ErrorKind::UnknownEncoding),
                },
                Mode::Libxml2 => match up.as_str() {
                    "UTF-8" | "UTF8" => Enc::Utf8,
                    "ISO-8859-1" | "ISO8859-1" | "ISO_8859-1" | "ISO88591" | "ISO-LATIN-1"
                    | "LATIN1" | "LATIN-1" | "L1" => Enc::Latin1,
                    "US-ASCII" | "ASCII" => Enc::Ascii,
                    _ => return Err(ErrorKind::UnknownEncoding),
                },
            };
            self.enc = enc;
        }
        self.dtd.standalone = standalone == Some(true);
        self.decl = Some(XmlDecl {
            version,
            encoding,
            standalone,
        });
        Ok(())
    }
}
