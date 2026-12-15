//! Differential tests: `rs_xml::Writer` against libxml2's `xmlTextWriter` (memory buffer), byte for byte.
#[path = "../../tests/common/mod.rs"]
mod common;
use common::*;
use rs_xml::Writer;
use xml_oracle_libxml2::Op;

/// Replay `ops` through our writer; returns per-op success and the bytes.
fn ours(ops: &[Op]) -> (Vec<bool>, Vec<u8>) {
    let mut w = Writer::new();
    let mut ok = Vec::new();
    for op in ops {
        let r = match op {
            Op::StartDocument {
                version,
                encoding,
                standalone,
            } => w.start_document(
                version.as_deref(),
                encoding.as_deref(),
                standalone.as_deref(),
            ),
            Op::SetIndent(i) => w.set_indent(*i),
            Op::StartElement(n) => w.start_element(n),
            Op::EndElement => w.end_element(),
            Op::Attribute(n, v) => w.write_attribute(n, v),
            Op::Str(t) => w.write_string(t),
            Op::Raw(t) => w.write_raw(t),
            Op::Base64(d, s, l) => w.write_base64(d, *s, *l),
            Op::Comment(t) => w.write_comment(t),
            Op::CData(t) => w.write_cdata(t),
            Op::Element(n, t) => w.write_element(n, Some(t)),
            Op::EndDocument => w.end_document(),
        };
        ok.push(r.is_ok());
    }
    (ok, w.into_bytes())
}

fn compare(ops: &[Op]) -> Option<String> {
    let (rets, bytes) = xml_oracle_libxml2::write(ops);
    let (ok, mine) = ours(ops);
    let theirs: Vec<bool> = rets.iter().map(|&r| r >= 0).collect();
    if theirs != ok || bytes != mine {
        return Some(format!(
            "ops {:?}\n  libxml2 ok={:?} {:?}\n  ours    ok={:?} {:?}",
            ops,
            theirs,
            String::from_utf8_lossy(&bytes),
            ok,
            String::from_utf8_lossy(&mine)
        ));
    }
    None
}

fn report(what: &str, bad: Vec<String>, total: usize) {
    if !bad.is_empty() {
        for b in bad.iter().take(8) {
            eprintln!("{b}");
        }
        panic!("{what}: {} of {total} cases differ", bad.len());
    }
    eprintln!("{what}: {total} cases identical");
}

fn doc_start() -> Op {
    Op::StartDocument {
        version: Some("1.0".into()),
        encoding: Some("UTF-8".into()),
        standalone: None,
    }
}

const WEIRD: &[&str] = &[
    "",
    "x",
    "<>&\"'",
    "\r\n\t",
    "a\rb\nc\td",
    "é日本😀",
    "]]>",
    "--",
    "<!-- -->",
    "&amp;",
    "&#13;",
    "\u{7f}\u{1}\u{1f}",
    "  lead and trail  ",
    "\u{feff}",
    "\u{2028}\u{85}",
];

fn text(r: &mut Rng) -> String {
    match r.below(4) {
        0 => (*r.pick(WEIRD)).to_string(),
        1 => (*r.pick(TEXTS)).to_string(),
        _ => {
            let n = r.below(30);
            (0..n)
                .map(|_| {
                    *r.pick(&[
                        'a', 'Z', '0', ' ', '<', '>', '&', '"', '\'', '\r', '\n', '\t', 'é', '😀',
                        '/',
                    ])
                })
                .collect()
        }
    }
}

/// A well-formed XAR-style call sequence (what archive_write_set_format_xar.c produces).
fn gen_tree(r: &mut Rng, ops: &mut Vec<Op>, depth: usize) {
    let n = 1 + r.below(4);
    for _ in 0..n {
        let name = (*r.pick(NAMES)).to_string();
        ops.push(Op::StartElement(name));
        for _ in 0..r.below(3) {
            ops.push(Op::Attribute((*r.pick(NAMES)).to_string(), text(r)));
        }
        match r.below(6) {
            0 => {}
            1 => ops.push(Op::Str(text(r))),
            2 => {
                let len = r.below(200);
                let d: Vec<u8> = (0..len).map(|_| r.below(256) as u8).collect();
                let l = d.len();
                ops.push(Op::Base64(d, 0, l));
            }
            _ => {
                if depth < 4 {
                    gen_tree(r, ops, depth + 1);
                } else {
                    ops.push(Op::Str(text(r)));
                }
            }
        }
        ops.push(Op::EndElement);
    }
}

#[test]
fn hand_written() {
    use Op::*;
    let s = |x: &str| StartElement(x.into());
    let cases: Vec<Vec<Op>> = vec![
        vec![
            doc_start(),
            s("a"),
            Str("<>&\"'\r\n\t é日😀 \u{7f}".into()),
            EndElement,
            EndDocument,
        ],
        vec![
            doc_start(),
            s("a"),
            Attribute("x".into(), "<>&\"'\r\n\t é日😀".into()),
            EndElement,
            EndDocument,
        ],
        vec![
            doc_start(),
            SetIndent(4),
            s("a"),
            s("b"),
            Str("t".into()),
            EndElement,
            s("c"),
            s("d"),
            EndElement,
            EndElement,
            EndElement,
            EndDocument,
        ],
        vec![
            doc_start(),
            SetIndent(1),
            s("a"),
            Attribute("k".into(), "v".into()),
            s("b"),
            Attribute("k".into(), "v".into()),
            EndElement,
            EndElement,
            EndDocument,
        ],
        vec![doc_start(), s("a"), EndDocument],
        vec![s("a"), s("b"), EndElement, EndElement],
        vec![
            doc_start(),
            s("a"),
            Raw("<x/>".into()),
            Comment("c".into()),
            CData("d]]>e".into()),
            Element("e".into(), "v&".into()),
            EndElement,
        ],
        vec![
            StartDocument {
                version: None,
                encoding: None,
                standalone: None,
            },
            s("a"),
            EndDocument,
        ],
        vec![
            StartDocument {
                version: Some("1.1".into()),
                encoding: Some("utf-8".into()),
                standalone: Some("yes".into()),
            },
            s("a"),
            EndDocument,
        ],
        vec![
            StartDocument {
                version: Some("1.0".into()),
                encoding: Some("UTF8".into()),
                standalone: Some("no".into()),
            },
            s("a"),
            EndDocument,
        ],
        vec![doc_start(), doc_start(), s("a")],
        vec![doc_start(), s("a"), doc_start()],
        vec![EndElement],
        vec![EndDocument],
        vec![Str("x".into())],
        vec![Str("<&\"\r".into())],
        vec![s("a"), EndElement, Str("<&".into())],
        vec![Raw("x".into())],
        vec![Attribute("a".into(), "b".into())],
        vec![s(""), s("a"), Attribute("".into(), "x".into()), EndElement],
        vec![
            doc_start(),
            SetIndent(-1),
            SetIndent(0),
            SetIndent(7),
            s("a"),
            Comment("c".into()),
            CData("x".into()),
            s("b"),
            EndElement,
            EndDocument,
        ],
    ];
    let bad: Vec<String> = cases.iter().filter_map(|c| compare(c)).collect();
    report("hand-written", bad, cases.len());
}

#[test]
fn base64_all_lengths() {
    let mut r = Rng(0xB64);
    let mut bad = Vec::new();
    let mut n = 0;
    for len in 0..400usize {
        let d: Vec<u8> = (0..len + 5).map(|_| r.below(256) as u8).collect();
        let start = r.below(6);
        let l = len.min(d.len() - start);
        n += 1;
        if let Some(m) = compare(&[
            doc_start(),
            Op::StartElement("a".into()),
            Op::Base64(d.clone(), start, l),
            Op::EndElement,
            Op::EndDocument,
        ]) {
            bad.push(m);
        }
    }
    report("base64", bad, n);
}

#[test]
fn random_xar_style_trees() {
    let mut r = Rng(0x5EED_2001);
    let mut bad = Vec::new();
    let n = 3000;
    for i in 0..n {
        let mut ops = vec![];
        let indent = [0, 4, 1][i % 3];
        ops.push(Op::SetIndent(indent));
        ops.push(doc_start());
        ops.push(Op::SetIndent(indent));
        ops.push(Op::StartElement("xar".into()));
        gen_tree(&mut r, &mut ops, 0);
        ops.push(Op::EndElement);
        ops.push(Op::EndDocument);
        if let Some(m) = compare(&ops) {
            bad.push(m);
        }
    }
    report("random trees", bad, n);
}

#[test]
fn random_arbitrary_call_sequences() {
    let mut r = Rng(0x5EED_2002);
    let mut bad = Vec::new();
    let n = 20_000;
    for _ in 0..n {
        let mut ops = Vec::new();
        if r.chance(3, 4) {
            ops.push(doc_start());
        }
        for _ in 0..r.below(14) {
            let t = text(&mut r);
            let name = if r.chance(1, 12) {
                String::new()
            } else {
                (*r.pick(NAMES)).to_string()
            };
            ops.push(match r.below(13) {
                0..=2 => Op::StartElement(name),
                3 | 4 => Op::EndElement,
                5 => Op::Attribute(name, t),
                6 | 7 => Op::Str(t),
                8 => Op::Raw(t),
                9 => {
                    let d: Vec<u8> = (0..r.below(80)).map(|_| r.below(256) as u8).collect();
                    let l = d.len();
                    Op::Base64(d, 0, l)
                }
                10 => Op::Comment(t),
                11 => {
                    if r.chance(1, 2) {
                        Op::CData(t)
                    } else {
                        Op::Element(name, t)
                    }
                }
                _ => {
                    if r.chance(1, 3) {
                        Op::SetIndent([0, 1, 4, -1][r.below(4)])
                    } else {
                        Op::EndDocument
                    }
                }
            });
        }
        if let Some(m) = compare(&ops) {
            bad.push(m);
        }
    }
    report("arbitrary sequences", bad, n);
}
