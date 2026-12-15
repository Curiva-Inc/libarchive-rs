//! Shared test material: a fixed-seed RNG, hand-written documents, a random document generator and a mutator.
#![allow(dead_code)]

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    pub fn chance(&mut self, num: usize, den: usize) -> bool {
        self.below(den) < num
    }
    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
}

pub const NAMES: &[&str] = &[
    "a",
    "b",
    "xar",
    "toc",
    "file",
    "name",
    "data",
    "type",
    "length",
    "offset",
    "size",
    "x1",
    "x-y",
    "x.y",
    "_u",
    "é",
    "名前",
    "A",
    "creation-time",
    "checksum",
    "ea",
    "link",
    "mode",
    "uid",
    "gid",
    "user",
    "group",
    "mtime",
    "atime",
    "ctime",
    "inode",
    "deviceno",
    "encoding",
    "archived-checksum",
    "extracted-checksum",
    "FinderCreateTime",
    "com.apple.quarantine",
];

pub const TEXTS: &[&str] = &[
    "",
    "x",
    "hello world",
    "1234",
    "0755",
    "2024-01-02T03:04:05Z",
    "a&amp;b",
    "&lt;tag&gt;",
    "&#65;&#x42;&#x1F600;",
    "é日本語",
    "line1\nline2",
    "crlf\r\nx",
    "cr\rx",
    "tab\there",
    "  padded  ",
    "&apos;&quot;",
    "]]&gt;",
    "a]b]]c",
    "\u{FFFD}\u{10000}",
    "sha1",
    "directory",
    "file",
    "symlink",
    "ZGF0YQ==",
];

pub const ATTR_VALUES: &[&str] = &[
    "",
    "1",
    "sha1",
    "base64",
    "a b",
    "a  b",
    " lead",
    "trail ",
    "x&amp;y",
    "&lt;&gt;",
    "&quot;q&quot;",
    "&#10;nl",
    "&#9;tab",
    "tab\there",
    "nl\nhere",
    "crlf\r\nhere",
    "é",
    "名前",
    "&#x20;sp",
    "'single'",
    "a/b/c.txt",
];

fn name(r: &mut Rng) -> String {
    r.pick(NAMES).to_string()
}

fn ws(r: &mut Rng) -> &'static str {
    r.pick(&["", "", "", " ", "\n", "\n  ", "\t", "\r\n"])
}

fn attrs(r: &mut Rng, ns: bool) -> String {
    let mut s = String::new();
    let mut used = Vec::new();
    for _ in 0..r.below(4) {
        let n = if ns && r.chance(1, 4) {
            format!(
                "{}:{}",
                r.pick(&["p", "q", "xml", "xmlns"]),
                r.pick(&["a", "lang", "b"])
            )
        } else {
            name(r)
        };
        if used.contains(&n) {
            continue;
        }
        used.push(n.clone());
        let v = r.pick(ATTR_VALUES);
        let q = if v.contains('\'') {
            '"'
        } else {
            *r.pick(&['"', '\''])
        };
        let v = if q == '\'' {
            v.replace('\'', "&apos;")
        } else {
            v.to_string()
        };
        s.push_str(&format!(
            " {}{}={}{}{}{}",
            ws(r),
            n,
            ws(r).trim_start_matches('\n'),
            q,
            v,
            q
        ));
    }
    s
}

fn element(r: &mut Rng, depth: usize, out: &mut String, ns: bool, ents: &[&str]) {
    let n = name(r);
    let a = attrs(r, ns);
    if depth > 4 || r.chance(1, 5) {
        out.push_str(&format!(
            "<{n}{a}{}/>",
            if r.chance(1, 4) { " " } else { "" }
        ));
        return;
    }
    out.push_str(&format!("<{n}{a}>"));
    for _ in 0..r.below(5) {
        match r.below(10) {
            0..=3 => element(r, depth + 1, out, ns, ents),
            4..=5 => out.push_str(r.pick(TEXTS)),
            6 => out.push_str(ws(r)),
            7 => out.push_str(&format!(
                "<![CDATA[{}]]>",
                r.pick(&["", "x", "a\r\nb", "<>&", "]]", "]", "a]b"])
            )),
            8 => out.push_str(r.pick(&["<!-- c -->", "<!---->", "<?pi data?>", "<?pi?>"])),
            _ => {
                if ents.is_empty() {
                    out.push_str("&amp;")
                } else {
                    out.push_str(&format!("&{};", r.pick(ents)))
                }
            }
        }
    }
    out.push_str(&format!("</{n}{}>", ws(r).trim_start_matches('\n')));
}

/// A random well-formed document. `dtd` adds a DOCTYPE with entities; `ns` adds prefixed names and namespace declarations.
pub fn gen_valid(r: &mut Rng, dtd: bool, ns: bool) -> Vec<u8> {
    let mut s = String::new();
    if r.chance(1, 2) {
        s.push_str(r.pick(&[
            "<?xml version=\"1.0\"?>",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>",
            "<?xml  version = \"1.0\"  ?>",
        ]));
        s.push_str(ws(r));
    }
    let mut ents: Vec<&str> = Vec::new();
    if dtd {
        s.push_str("<!DOCTYPE xar [\n");
        s.push_str("<!ENTITY e1 \"entity one\">\n<!ENTITY e2 \"two &e1; &amp; &#65;\">\n<!ENTITY e3 \"<b>x</b>tail\">\n<!ELEMENT xar ANY>\n");
        s.push_str("<!ATTLIST file id CDATA #IMPLIED kind NMTOKEN \"plain\">\n<!-- comment -->\n<?pi in dtd?>\n]>");
        ents = vec!["e1", "e2", "e3"];
    }
    if r.chance(1, 3) {
        s.push_str("<!-- lead -->");
    }
    let mut body = String::new();
    if ns {
        body.push_str("<root xmlns=\"urn:d\" xmlns:p=\"urn:p\" xmlns:q='urn:q'>");
        for _ in 0..1 + r.below(3) {
            element(r, 1, &mut body, true, &ents);
        }
        body.push_str("</root>");
    } else {
        element(r, 0, &mut body, false, &ents);
    }
    s.push_str(&body);
    if r.chance(1, 3) {
        s.push_str(r.pick(&["\n", "<!-- tail -->", "<?pi?>", " \r\n"]));
    }
    s.into_bytes()
}

/// A xar-TOC-shaped document (what libarchive actually reads).
pub fn gen_toc(r: &mut Rng) -> Vec<u8> {
    let mut s = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar>\n <toc>\n  <creation-time>2024-01-02T03:04:05</creation-time>\n  <checksum style=\"sha1\">\n   <offset>0</offset>\n   <size>20</size>\n  </checksum>\n");
    for i in 0..1 + r.below(4) {
        s.push_str(&format!(
            "  <file id=\"{i}\">\n   <name{}>{}</name>\n   <type>{}</type>\n   <mode>0644</mode>\n   <uid>{}</uid>\n   <user>{}</user>\n   <mtime>2024-01-02T03:04:05Z</mtime>\n   <data>\n    <length>{}</length>\n    <offset>{}</offset>\n    <size>{}</size>\n    <encoding style=\"application/x-gzip\"/>\n    <archived-checksum style=\"sha1\">{:040x}</archived-checksum>\n   </data>\n   <ea id=\"{}\"><name>com.apple.x</name><length>3</length></ea>\n  </file>\n",
            if r.chance(1, 4) { " enctype=\"base64\"" } else { "" },
            r.pick(&["file.txt", "dir/a b", "caf\u{e9}", "a&amp;b", "x&lt;y"]),
            r.pick(&["file", "directory", "symlink", "hardlink"]),
            r.below(1000),
            r.pick(&["root", "user", "\u{540d}\u{524d}"]),
            r.below(100000),
            r.below(100000),
            r.below(100000),
            r.next(),
            r.below(10),
        ));
    }
    s.push_str(" </toc>\n</xar>\n");
    s.into_bytes()
}

const SPECIAL: &[&[u8]] = &[
    b"<",
    b">",
    b"&",
    b";",
    b"\"",
    b"'",
    b"/",
    b"</",
    b"/>",
    b"<!--",
    b"-->",
    b"--",
    b"<![CDATA[",
    b"]]>",
    b"]]",
    b"<?",
    b"?>",
    b"&#",
    b"&#x",
    b"&amp;",
    b"&lt;",
    b"&e1;",
    b"&nope;",
    b"=",
    b" ",
    b"\n",
    b"\r",
    b"\t",
    b"\0",
    b"\x01",
    b"\x0b",
    b"\x7f",
    b"\xc3",
    b"\xc3\xa9",
    b"\xe2\x82",
    b"\xff",
    b"\xfe",
    b"\xed\xa0\x80",
    b"\xef\xbf\xbe",
    b"\xef\xbf\xbf",
    b"\xf4\x90\x80\x80",
    b"\xc0\x80",
    b"\xf0\x9f\x98\x80",
    b":",
    b"xmlns",
    b"xmlns:p=\"u\"",
    b"<!DOCTYPE",
    b"<!ENTITY",
    b"%",
    b"[",
    b"]",
    b"#",
    b"x",
    b"1",
    b"-",
    b".",
    b"<a>",
    b"</a>",
    b"<a/>",
    b"<?xml version=\"1.0\"?>",
];

pub fn mutate(r: &mut Rng, doc: &[u8]) -> Vec<u8> {
    let mut d = doc.to_vec();
    let n = 1 + r.below(3);
    for _ in 0..n {
        if d.is_empty() {
            d.push(b'<');
            continue;
        }
        let i = r.below(d.len());
        match r.below(7) {
            0 => d[i] = r.next() as u8,
            1 => {
                d.remove(i);
            }
            2 | 3 => {
                let s = *r.pick(SPECIAL);
                for (k, &b) in s.iter().enumerate() {
                    d.insert(i + k, b);
                }
            }
            4 => {
                let l = 1 + r.below(8.min(d.len() - i));
                let chunk = d[i..i + l].to_vec();
                let at = r.below(d.len() + 1);
                for (k, b) in chunk.into_iter().enumerate() {
                    d.insert(at + k, b);
                }
            }
            5 => {
                let l = 1 + r.below(12.min(d.len() - i));
                d.drain(i..i + l);
            }
            _ => {
                let s = *r.pick(SPECIAL);
                let l = s.len().min(d.len() - i);
                d.splice(i..i + l, s.iter().copied());
            }
        }
    }
    d
}
