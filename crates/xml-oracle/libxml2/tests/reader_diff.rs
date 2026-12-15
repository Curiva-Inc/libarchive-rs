//! Differential tests: `rs_xml` in `Mode::Libxml2` against the system libxml2 xmlreader (as libarchive drives it).
#[path = "../../tests/common/mod.rs"]
mod common;
use common::*;
use rs_xml::{Event, Mode, Parser};

fn ours(doc: &[u8], chunk: usize) -> (Vec<Event>, bool) {
    let mut p = Parser::new(Mode::Libxml2);
    let mut ok = true;
    if chunk == 0 {
        ok = p.feed(doc, true).is_ok();
    } else {
        let mut i = 0;
        while i < doc.len() {
            let e = (i + chunk).min(doc.len());
            if p.feed(&doc[i..e], false).is_err() {
                ok = false;
                break;
            }
            i = e;
        }
        if ok {
            ok = p.feed(&[], true).is_ok();
        }
    }
    let mut ev = Vec::new();
    while let Some(e) = p.next_event() {
        ev.push(e);
    }
    (ev, ok)
}

fn show(d: &[u8]) -> String {
    let s = String::from_utf8_lossy(d);
    let mut t: String = s.chars().take(300).collect();
    if s.chars().count() > 300 {
        t.push('…');
    }
    format!("{:?}", t)
}

fn check_chunk(doc: &[u8], chunk: usize) -> Option<String> {
    if doc.starts_with(&[0xFE, 0xFF])
        || doc.starts_with(&[0xFF, 0xFE])
        || doc.starts_with(&[0, b'<'])
        || doc.starts_with(&[b'<', 0])
        || doc.starts_with(&[0, 0, 0, b'<'])
        || doc.starts_with(&[b'<', 0, 0, 0])
    {
        return None; // UTF-16/32 input is out of scope
    }
    let o = xml_oracle_libxml2::parse(doc);
    let (ev, ok) = ours(doc, chunk);
    if (o.rc == 0) != ok {
        return Some(format!(
            "decision differs (libxml2 rc {}, ours ok={ok}): {}",
            o.rc,
            show(doc)
        ));
    }
    if ok && o.events != ev {
        return Some(format!(
            "events differ:\n  doc {}\n  libxml2 {:?}\n  ours    {:?}",
            show(doc),
            o.events,
            ev
        ));
    }
    None
}

fn check(doc: &[u8]) -> Option<String> {
    check_chunk(doc, 0)
}

fn report(what: &str, bad: Vec<String>, total: usize) {
    if !bad.is_empty() {
        for b in bad.iter().take(12) {
            eprintln!("{b}");
        }
        panic!("{what}: {} of {total} cases differ", bad.len());
    }
    eprintln!("{what}: {total} cases identical");
}

const VALID: &[&str] = &[
    "<a/>",
    "<a></a>",
    "<a>text</a>",
    "<a b=\"1\" c='2'/>",
    "<a>&lt;&gt;&amp;&apos;&quot;</a>",
    "<a>&#65;&#x42;&#x1F600;</a>",
    "<?xml version=\"1.0\"?><a/>",
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><a/>",
    "<!-- c --><a/><!-- d -->",
    "<a><![CDATA[<>&]]></a>",
    "<a><![CDATA[]]></a>",
    "<a><![CDATA[x\r\ny\rz]]></a>",
    "<a>x\r\ny\rz\n</a>",
    "<a><?pi data?><?p?></a>",
    "\u{FEFF}<a/>",
    "<a>é日本語😀</a>",
    "<é名前 属性=\"値\"/>",
    "<a x:y=\"1\" xmlns:x=\"u\"><x:b/></a>",
    "<a:b:c/>",
    "<:a/>",
    "<a:/>",
    "<a   \n  b = \"1\"\t/>",
    "<a></a   >",
    "<a>]</a>",
    "<a>]]</a>",
    "<a>a]b]]c</a>",
    "<a>]x</a>",
    "<a>]]x</a>",
    "<a> </a>",
    "<a>\n  <b/>\n</a>",
    "<a b=\"&#10;x\ny\r\nz\tw\"/>",
    "<a b=\"&amp;#65;\"/>",
    "<a>\n\n</a>",
    "<a>\r</a>",
    "<a>\r\r\n\n</a>",
    "<a>x<!--c-->y<?p?>z</a>",
    "<a>x<![CDATA[y]]>z</a>",
    "<a xmlns=\"u\"><b xmlns=\"\"/></a>",
    "<p:a xmlns:p=\"u\" p:x=\"1\" y=\"2\"/>",
    "<p:a p:x=\"1\"/>",
    "<a xmlns:p=\"u\"><p:b p:c=\"1\"/></a>",
    "<a xml:lang=\"en\"/>",
    "<xml:a/>",
    "<a xmlns:xml=\"http://www.w3.org/XML/1998/namespace\"/>",
    "<a xmlns:p=\"u\" xmlns:q=\"u\" p:x=\"1\" q:y=\"2\"/>",
    "<!DOCTYPE a><a/>",
    "<!DOCTYPE a []><a/>",
    "<!DOCTYPE a SYSTEM \"x.dtd\"><a/>",
    "<!DOCTYPE a PUBLIC \"-//X//EN\" \"x.dtd\"><a/>",
    "<!DOCTYPE a [<!ENTITY e \"v\">]><a>&e;&e;</a>",
    "<!DOCTYPE a [<!ENTITY e \"<b/>x<c>y</c>\">]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY e \"&#38;#65;\">]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY e \"&f;\"><!ENTITY f \"g\">]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY e \"v\">]><a b=\"&e;&e;\"/>",
    "<!DOCTYPE a [<!ATTLIST a x CDATA \"d\" y NMTOKEN \" p  q \">]><a y=\" u  v \"/>",
    "<!DOCTYPE a [<!ATTLIST a x CDATA #IMPLIED>]><a x=\"1\"/>",
    "<!DOCTYPE a [<!ELEMENT a (b|c)*><!ELEMENT b EMPTY><!ELEMENT c (#PCDATA|b)*>]><a/>",
    "<!DOCTYPE a [<!NOTATION n SYSTEM \"x\"><!ENTITY u SYSTEM \"x\" NDATA n>]><a/>",
    "<!DOCTYPE a [<!ENTITY e SYSTEM \"x\">]><a>&e;</a>",
    "<!DOCTYPE a SYSTEM \"x\"><a>&e;</a>",
    "<!DOCTYPE a SYSTEM \"x\"><a b=\"&e;\"/>",
    "<!DOCTYPE a [<!ENTITY % p \"<!ENTITY e 'v'>\"> %p;]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY lt \"x\">]><a>&lt;</a>",
    "<!DOCTYPE a [ <!-- c --> <?pi x?> <!ENTITY e \"v\"> ]  ><a>&e;</a>",
    "<a b=\"1\"/>\n",
    "<a/><!-- x --><?pi?>\n\n",
    "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>\u{e9}</a>",
    "<?xml version=\"1.1\"?><a/>",
    "<?xml version=\"1.0\" encoding=\"utf8\"?><a/>",
    "<a b=\"\"/>",
    "<a><b><c><d/></c></b></a>",
    "<a><!----></a>",
    "<a><!-- a - b --></a>",
    "<?pi ?><a/>",
    "<a b='\"'/>",
    "<a b=\"'\"/>",
    "<a>&#x10FFFF;</a>",
    "<a>&#xD7FF;&#xE000;&#xFFFD;</a>",
    "<a>&#13;</a>",
    "<a>&#32;</a>",
    "<a>x&#32;</a>",
    "<a b=\"x\" c=\"y\"/>",
];

const INVALID: &[&str] = &[
    "",
    " ",
    "x",
    "<",
    "<a",
    "<a>",
    "<a></b>",
    "<a><b></a></b>",
    "<a/><b/>",
    "<a/>x",
    "x<a/>",
    "<a>&e;</a>",
    "<a>&;</a>",
    "<a>&</a>",
    "<a>& </a>",
    "<a>&#;</a>",
    "<a>&#x;</a>",
    "<a>&#0;</a>",
    "<a>&#xD800;</a>",
    "<a>&#x110000;</a>",
    "<a>&#1;</a>",
    "<a>&#xFFFE;</a>",
    "<a>&amp</a>",
    "<a>]]></a>",
    "<a b/>",
    "<a b=/>",
    "<a b=c/>",
    "<a b=\"1/>",
    "<a b=\"<\"/>",
    "<a b=\"1\"c=\"2\"/>",
    "<a b=\"1\" b=\"2\"/>",
    "<a b='1\"/>",
    "< a/>",
    "<a /",
    "<1/>",
    "<-a/>",
    "<a b-c d/>",
    "<a><!-- -- --></a>",
    "<a><!--></a>",
    "<a><!-- x --!></a>",
    "<a><![CDATA[x]]</a>",
    "<a><![CDATA[x</a>",
    "<a><?xml version=\"1.0\"?></a>",
    "<a><?XML x?></a>",
    "<a><? x?></a>",
    "<a><?pi</a>",
    "<?xml version=\"1.0\"?><?xml version=\"1.0\"?><a/>",
    " <?xml version=\"1.0\"?><a/>",
    "<?xml?><a/>",
    "<?xml version=\"1.0\" encoding=\"latin9x\"?><a/>",
    "<?xml encoding=\"UTF-8\" version=\"1.0\"?><a/>",
    "<?xml version=\"1.0\" standalone=\"maybe\"?><a/>",
    "<?xml version=\"1.0\"standalone=\"yes\"?><a/>",
    "<?xml version=\"1.0\" foo=\"x\"?><a/>",
    "<?xml version=\"2.0\"?><a/>",
    "<?xml version=\"\"?><a/>",
    "<?xml version=\"12.0\"?><a/>",
    "<!DOCTYPE a><!DOCTYPE a><a/>",
    "<a/><!DOCTYPE a>",
    "<!doctype a><a/>",
    "<!DOCTYPE><a/>",
    "<!DOCTYPE a [<!ENTITY e \"&e;\">]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY e \"&f;\"><!ENTITY f \"&e;\">]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY e \"<b>\">]><a>&e;</b></a>",
    "<!DOCTYPE a [<!ENTITY e \"<b>\">]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY e \"</a>\">]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY e SYSTEM \"x\" NDATA n>]><a>&e;</a>",
    "<!DOCTYPE a [<!ENTITY e SYSTEM \"x\">]><a b=\"&e;\"/>",
    "<!DOCTYPE a [<!ELEMENT a (b|c,d)>]><a/>",
    "<!DOCTYPE a [<!ELEMENT a (#PCDATA|b)>]><a/>",
    "<!DOCTYPE a [<!ATTLIST a x BOGUS #IMPLIED>]><a/>",
    "<!DOCTYPE a [<!FOO>]><a/>",
    "<!DOCTYPE a [<!ENTITY e \"x\">",
    "<a>\u{0}</a>",
    "<a>\u{1}</a>",
    "<a>\u{b}</a>",
    "<a>\u{ffff}</a>",
    "<a\u{1}/>",
    "<a b=\"\u{1}\"/>",
    "<!-- \u{1} --><a/>",
    "<?pi \u{1}?><a/>",
    "\u{FEFF}\u{FEFF}<a/>",
    "<a b=\"&e;\"/>",
    "<a b=\"&\"/>",
    "<a b=\"&#xZ;\"/>",
    "<a></a x>",
    "<a></ a>",
    "</a>",
    "<a><",
    "<a><!",
    "<a><![CDATA[",
    "<a><![CDAT[x]]></a>",
    "<a><!ELEMENT></a>",
    "<a>&lt</a>",
    "<?pi?>",
    "<!-- c -->",
    "<?xml version=\"1.0\"?>",
    "<a b=\"1\" c></a>",
    "<!DOCTYPE a [%p;]><a/>",
    "<a xmlns:p=\"u\" xmlns:p=\"v\"/>",
    "<a xmlns=\"u\" xmlns=\"v\"/>",
    "<p:a p:x=\"1\" p:x=\"2\"/>",
    "<a:b:1/>",
    "<a:b:/>",
];

#[test]
fn hand_written_valid() {
    let bad: Vec<String> = VALID.iter().filter_map(|d| check(d.as_bytes())).collect();
    report("hand-written valid", bad, VALID.len());
}

#[test]
fn hand_written_invalid() {
    let bad: Vec<String> = INVALID.iter().filter_map(|d| check(d.as_bytes())).collect();
    report("hand-written invalid", bad, INVALID.len());
}

#[test]
fn invalid_utf8_and_chars() {
    let cases: &[&[u8]] = &[
        b"<a>\xc3</a>",
        b"<a>\xc3(</a>",
        b"<a>\xe2\x82</a>",
        b"<a>\xed\xa0\x80</a>",
        b"<a>\xf4\x90\x80\x80</a>",
        b"<a>\xc0\x80</a>",
        b"<a>\xef\xbf\xbe</a>",
        b"<a>\xef\xbf\xbf</a>",
        b"<a>\xff</a>",
        b"<a>\xfe</a>",
        b"<a b=\"\xc3\"/>",
        b"<\xc3/>",
        b"<a \xc3=\"1\"/>",
        b"<!--\xc3-->",
        b"<?p \xc3?>",
        b"<a><![CDATA[\xc3]]></a>",
        b"<a>\xf0\x9f\x98\x80</a>",
        b"<a>\xf0\x9f\x98</a>",
        b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>\xe9\xff</a>",
        b"<?xml version=\"1.0\" encoding=\"US-ASCII\"?><a>\xe9</a>",
        b"<?xml version=\"1.0\" encoding=\"us-ascii\"?><a>x</a>",
        b"<?xml version=\"1.0\" encoding=\"utf-8\"?><a>x</a>",
        b"\xef\xbb<a/>",
        b"\xef<a/>",
    ];
    let bad: Vec<String> = cases.iter().filter_map(|d| check(d)).collect();
    report("invalid utf-8 / chars", bad, cases.len());
}

#[test]
fn random_valid_documents() {
    let mut r = Rng(0x5EED_1001);
    let mut bad = Vec::new();
    let mut n = 0;
    for i in 0..3000 {
        let d = match i % 4 {
            0 => gen_valid(&mut r, false, false),
            1 => gen_valid(&mut r, true, false),
            2 => gen_valid(&mut r, false, true),
            _ => gen_toc(&mut r),
        };
        n += 1;
        if let Some(m) = check(&d) {
            bad.push(m);
        }
        assert!(
            xml_oracle_libxml2::parse(&d).rc == 0,
            "generator made a doc libxml2 rejects: {}",
            show(&d)
        );
    }
    report("random valid", bad, n);
}

#[test]
fn chunked_feeding_is_transparent() {
    let mut r = Rng(0x5EED_1002);
    let mut bad = Vec::new();
    let mut n = 0;
    for i in 0..1500 {
        let mut d = match i % 3 {
            0 => gen_valid(&mut r, true, true),
            1 => gen_toc(&mut r),
            _ => gen_valid(&mut r, false, false),
        };
        if i % 5 == 4 {
            d = mutate(&mut r, &d);
        }
        let chunk = 1 + r.below(40);
        n += 1;
        if let Some(m) = check_chunk(&d, chunk) {
            bad.push(m);
        }
    }
    report("chunked", bad, n);
}

#[test]
fn mutation_corpus() {
    let mut r = Rng(0x5EED_1003);
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for _ in 0..12 {
        seeds.push(gen_toc(&mut r));
    }
    for _ in 0..8 {
        seeds.push(gen_valid(&mut r, false, false));
    }
    for _ in 0..8 {
        seeds.push(gen_valid(&mut r, true, false));
    }
    for _ in 0..8 {
        seeds.push(gen_valid(&mut r, false, true));
    }
    for d in VALID {
        seeds.push(d.as_bytes().to_vec());
    }
    let mut bad = Vec::new();
    let (mut n, mut acc) = (0, 0);
    while n < 12_000 {
        let s = &seeds[r.below(seeds.len())];
        let m = mutate(&mut r, s);
        n += 1;
        if xml_oracle_libxml2::parse(&m).rc == 0 {
            acc += 1;
        }
        if let Some(msg) = check(&m) {
            bad.push(msg);
        }
    }
    eprintln!(
        "mutation corpus: {n} mutants, {acc} accepted by libxml2, {} rejected",
        n - acc
    );
    report("mutation corpus", bad, n);
}

fn laughs(levels: usize, fan: usize) -> Vec<u8> {
    let mut s = String::from("<?xml version=\"1.0\"?>\n<!DOCTYPE lolz [\n <!ENTITY lol \"lol\">\n");
    for i in 1..=levels {
        let prev = if i == 1 {
            "lol".to_string()
        } else {
            format!("lol{}", i - 1)
        };
        s.push_str(&format!(
            " <!ENTITY lol{i} \"{}\">\n",
            format!("&{prev};").repeat(fan)
        ));
    }
    s.push_str(&format!("]>\n<lolz>&lol{levels};</lolz>\n"));
    s.into_bytes()
}

fn nest(n: usize) -> Vec<u8> {
    let mut d = "<a>".repeat(n).into_bytes();
    d.extend("</a>".repeat(n).bytes());
    d
}

fn blowup(attr: bool) -> Vec<u8> {
    let (pre, post) = if attr {
        ("<a b=\"", "\"/>")
    } else {
        ("<a>", "</a>")
    };
    let mut d = format!("<!DOCTYPE a [<!ENTITY x \"{}\">]>{pre}", "A".repeat(50_000)).into_bytes();
    d.extend("&x;".repeat(5000).bytes());
    d.extend(post.bytes());
    d
}

/// Hostile inputs: the oracle and the port must take the same accept/reject decision.
#[test]
fn limits_agree_with_oracle() {
    let oracle_ok = |d: &[u8]| xml_oracle_libxml2::parse(d).rc == 0;
    let ours_ok = |d: &[u8]| Parser::new(Mode::Libxml2).feed(d, true).is_ok();
    let mut cases: Vec<(String, Vec<u8>)> = vec![
        ("laughs 9x10".into(), laughs(9, 10)),
        ("laughs 12x10".into(), laughs(12, 10)),
        ("laughs 30x2".into(), laughs(30, 2)),
        ("laughs 3x10 (small)".into(), laughs(3, 10)),
        ("laughs 2x5 (small)".into(), laughs(2, 5)),
        ("quadratic attr".into(), blowup(true)),
        ("quadratic text".into(), blowup(false)),
        ("depth 100".into(), nest(100)),
        ("depth 255".into(), nest(255)),
        ("depth 300".into(), nest(300)),
        ("depth 5000".into(), nest(5000)),
    ];
    cases.push((
        "recursive".into(),
        b"<!DOCTYPE a [<!ENTITY a \"&b;\"><!ENTITY b \"&a;\">]><x>&a;</x>".to_vec(),
    ));
    cases.push((
        "self recursive attr".into(),
        b"<!DOCTYPE a [<!ENTITY a \"&a;\">]><x b=\"&a;\"/>".to_vec(),
    ));
    let mut bad = Vec::new();
    for (name, d) in &cases {
        let (o, m) = (oracle_ok(d), ours_ok(d));
        eprintln!("{name}: oracle accepts={o} ours accepts={m}");
        if o != m {
            bad.push(name.clone());
        }
    }
    assert!(bad.is_empty(), "decisions differ: {bad:?}");
}
