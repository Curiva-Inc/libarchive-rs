//! Attribute value processing: references, white-space normalisation, entity expansion.

use super::content::scan_char_ref;
use super::*;

impl Parser {
    /// The normalised value of an attribute whose raw text (between the quotes) is `raw`.
    pub(super) fn attr_value(&mut self, raw: &[u8], cdata: bool) -> Result<String, ErrorKind> {
        let mut out = Vec::with_capacity(raw.len());
        self.append_attr(raw, cdata, &mut out, 0)?;
        if !cdata && out.last() == Some(&b' ') {
            out.pop();
        }
        Ok(lossy(&out))
    }

    pub(super) fn append_attr(
        &mut self,
        raw: &[u8],
        cdata: bool,
        out: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), ErrorKind> {
        let mut i = 0;
        while i < raw.len() {
            let b = raw[i];
            match b {
                b'&' => {
                    if raw.get(i + 1) == Some(&b'#') {
                        let (c, end) = match scan_char_ref(raw, i) {
                            Ok(v) => v,
                            Err(Fail::More) => return Err(ErrorKind::InvalidToken),
                            Err(Fail::Err(k)) => return Err(k),
                        };
                        let ch = char::from_u32(c).unwrap_or('\u{FFFD}');
                        let mut tmp = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                        i = end;
                    } else {
                        let ne = match self.scan_name(raw, i + 1) {
                            Ok(e) => e,
                            Err(_) => return Err(ErrorKind::InvalidToken),
                        };
                        if raw.get(ne) != Some(&b';') {
                            return Err(ErrorKind::InvalidToken);
                        }
                        let name = &raw[i + 1..ne];
                        i = ne + 1;
                        let pre = match name {
                            b"amp" => Some(b'&'),
                            b"lt" => Some(b'<'),
                            b"gt" => Some(b'>'),
                            b"quot" => Some(b'"'),
                            b"apos" => Some(b'\''),
                            _ => None,
                        };
                        if let Some(c) = pre {
                            if c == b'&' && self.amp_charref {
                                // libxml2 (replaceEntities off) keeps `&amp;` as `&#38;` in namespace declarations
                                out.extend_from_slice(b"&#38;");
                            } else {
                                out.push(c);
                            }
                        } else {
                            let name = lossy(name);
                            self.entity_in_attr(&name, cdata, out, depth)?;
                        }
                    }
                }
                b'<' => return Err(ErrorKind::InvalidToken),
                b'\r' | b'\n' | b'\t' | b' ' => {
                    if b == b'\r' && raw.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    i += 1;
                    if !(!cdata && (out.is_empty() || out.last() == Some(&b' '))) {
                        out.push(b' ');
                    }
                }
                _ => {
                    out.push(b);
                    i += 1;
                }
            }
            if out.len() > self.limits.max_text {
                return Err(ErrorKind::TooLarge);
            }
        }
        Ok(())
    }

    fn entity_in_attr(
        &mut self,
        name: &str,
        cdata: bool,
        out: &mut Vec<u8>,
        depth: usize,
    ) -> Result<(), ErrorKind> {
        let Some(e) = self.dtd.general.get(name) else {
            if self.undefined_is_error(depth) {
                return Err(ErrorKind::UndefinedEntity);
            }
            return Ok(());
        };
        if e.open {
            return Err(ErrorKind::RecursiveEntity);
        }
        if e.ndata {
            return Err(ErrorKind::BinaryEntityRef);
        }
        let Some(text) = e.text.clone() else {
            return Err(ErrorKind::ExternalEntityInAttribute);
        };
        if depth + 1 > self.limits.max_entity_depth {
            return Err(ErrorKind::RecursiveEntity);
        }
        if let Some(e) = self.dtd.general.get_mut(name) {
            e.open = true;
        }
        self.indirect += text.len() as u64;
        self.x2_expanded = self.x2_expanded.saturating_add(text.len() as u64);
        let r = self.append_attr(&text, cdata, out, depth + 1);
        if let Some(e) = self.dtd.general.get_mut(name) {
            e.open = false;
        }
        r?;
        self.check_amplification()
    }
}
