//! Oracle-free API tests for rs-xml: documents built with `Writer` parse back to the same structure in both parser
//! modes, chunked feeding equals one-shot parsing, XML 1.0 well-formedness errors are reported, and the writer
//! refuses calls that are invalid in its current state.

use rs_xml::{parse_all, ErrorKind, Event, Limits, Mode, Parser, Writer};

const MODES: [Mode; 2] = [Mode::Expat, Mode::Libxml2];

/// Simplified view of an event stream: adjacent text merged, CDATA treated as text, ignorable white space dropped,
/// and the implicit `End` of an empty element made explicit, so both modes compare equal.
#[derive(Debug, PartialEq, Eq)]
enum Ev {
    Start(String, Vec<(String, String)>),
    End(String),
    Text(String),
}

fn simplify(events: &[Event]) -> Vec<Ev> {
    let mut out: Vec<Ev> = Vec::new();
    let push_text = |out: &mut Vec<Ev>, s: &str| {
        if let Some(Ev::Text(t)) = out.last_mut() {
            t.push_str(s);
        } else {
            out.push(Ev::Text(s.to_string()));
        }
    };
    for (i, e) in events.iter().enumerate() {
        match e {
            Event::Start { name, attrs, empty } => {
                out.push(Ev::Start(name.clone(), attrs.clone()));
                // libxml2 mode reports no End for <a/>; expat mode does.
                let next_is_end =
                    matches!(events.get(i + 1), Some(Event::End { name: n }) if n == name);
                if *empty && !next_is_end {
                    out.push(Ev::End(name.clone()));
                }
            }
            Event::End { name } => out.push(Ev::End(name.clone())),
            Event::Text(t) | Event::CData(t) => push_text(&mut out, t),
            Event::Whitespace(_) | Event::EntityRef(_) => {}
        }
    }
    // drop white-space-only text (expat reports it as Text, libxml2 as Whitespace)
    out.retain(|e| !matches!(e, Ev::Text(t) if t.trim().is_empty()));
    out
}

fn parse_ok(mode: Mode, doc: &[u8]) -> Vec<Event> {
    let (ev, r) = parse_all(mode, doc);
    assert_eq!(r, Ok(()), "{mode:?}: {}", String::from_utf8_lossy(doc));
    ev
}

fn parse_err(mode: Mode, doc: &[u8]) -> ErrorKind {
    let (_, r) = parse_all(mode, doc);
    r.expect_err(&format!(
        "{mode:?} accepted {}",
        String::from_utf8_lossy(doc)
    ))
    .kind
}

fn sample_document(indent: bool) -> Vec<u8> {
    let mut w = Writer::new();
    w.start_document(None, Some("UTF-8"), None).unwrap();
    if indent {
        w.set_indent(1).unwrap();
    }
    w.start_element("xar").unwrap();
    w.start_element("toc").unwrap();
    w.write_attribute("id", "0").unwrap();
    w.write_element("name", Some("a <b> & \"c\" \u{e9}\u{4e2d}"))
        .unwrap();
    w.start_element("file").unwrap();
    w.write_attribute("note", "tab\there\nnewline & <x>")
        .unwrap();
    w.write_element("empty", None).unwrap();
    w.write_element("size", Some("12345")).unwrap();
    w.end_element().unwrap();
    w.end_element().unwrap();
    w.end_document().unwrap();
    w.into_bytes()
}

fn expected_sample() -> Vec<Ev> {
    let s = |x: &str| x.to_string();
    vec![
        Ev::Start(s("xar"), vec![]),
        Ev::Start(s("toc"), vec![(s("id"), s("0"))]),
        Ev::Start(s("name"), vec![]),
        Ev::Text(s("a <b> & \"c\" \u{e9}\u{4e2d}")),
        Ev::End(s("name")),
        Ev::Start(s("file"), vec![(s("note"), s("tab\there\nnewline & <x>"))]),
        Ev::Start(s("empty"), vec![]),
        Ev::End(s("empty")),
        Ev::Start(s("size"), vec![]),
        Ev::Text(s("12345")),
        Ev::End(s("size")),
        Ev::End(s("file")),
        Ev::End(s("toc")),
        Ev::End(s("xar")),
    ]
}

#[test]
fn writer_minimal_document_bytes() {
    let mut w = Writer::new();
    w.start_document(None, Some("UTF-8"), None).unwrap();
    w.start_element("a").unwrap();
    w.write_attribute("k", "v").unwrap();
    w.write_string("x").unwrap();
    w.end_element().unwrap();
    w.end_document().unwrap();
    assert_eq!(
        String::from_utf8(w.into_bytes()).unwrap(),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<a k=\"v\">x</a>\n"
    );
}

#[test]
fn writer_escapes_markup_characters() {
    let mut w = Writer::new();
    w.start_element("t").unwrap();
    w.write_string("1 < 2 && 3 > 2").unwrap();
    w.end_element().unwrap();
    let s = String::from_utf8(w.into_bytes()).unwrap();
    assert!(s.contains("1 &lt; 2 &amp;&amp; 3 &gt; 2"), "{s}");
    assert!(!s.contains("1 < 2"));
}

#[test]
fn write_then_parse_roundtrip_both_modes() {
    for indent in [false, true] {
        let doc = sample_document(indent);
        for mode in MODES {
            assert_eq!(
                simplify(&parse_ok(mode, &doc)),
                expected_sample(),
                "{mode:?} indent {indent}"
            );
        }
    }
}

#[test]
fn chunked_feeding_equals_one_shot() {
    let doc = sample_document(true);
    for mode in MODES {
        let whole = simplify(&parse_ok(mode, &doc));
        for chunk in [1, 2, 3, 7, 64] {
            let mut p = Parser::new(mode);
            let mut ev = Vec::new();
            let pieces: Vec<&[u8]> = doc.chunks(chunk).collect();
            for (i, piece) in pieces.iter().enumerate() {
                p.feed(piece, i + 1 == pieces.len()).unwrap();
                while let Some(e) = p.next_event() {
                    ev.push(e);
                }
            }
            assert!(p.is_done());
            assert_eq!(simplify(&ev), whole, "{mode:?} chunk {chunk}");
        }
    }
}

#[test]
fn base64_follows_rfc4648() {
    let mut w = Writer::new();
    w.start_element("d").unwrap();
    w.write_base64(b"Man", 0, 3).unwrap();
    w.write_string(" ").unwrap();
    w.write_base64(b"Ma", 0, 2).unwrap();
    w.write_string(" ").unwrap();
    w.write_base64(b"xMx", 1, 1).unwrap();
    w.end_element().unwrap();
    assert_eq!(
        String::from_utf8(w.into_bytes()).unwrap(),
        "<d>TWFu TWE= TQ==</d>"
    );

    // out-of-range slice is refused
    let mut w = Writer::new();
    w.start_element("d").unwrap();
    assert!(w.write_base64(b"abc", 2, 5).is_err());
}

#[test]
fn base64_long_data_is_wrapped_at_72_columns() {
    let data = vec![0u8; 200];
    let mut w = Writer::new();
    w.start_element("d").unwrap();
    w.write_base64(&data, 0, data.len()).unwrap();
    w.end_element().unwrap();
    let s = String::from_utf8(w.into_bytes()).unwrap();
    let body = &s["<d>".len()..s.len() - "</d>".len()];
    let lines: Vec<&str> = body.split("\r\n").collect();
    assert!(lines.len() > 1);
    assert!(lines[..lines.len() - 1].iter().all(|l| l.len() == 72));
    let total: usize = lines.iter().map(|l| l.len()).sum();
    assert_eq!(total, 200usize.div_ceil(3) * 4);
    assert!(lines
        .iter()
        .all(|l| l.bytes().all(|b| b == b'A' || b == b'=')));
}

#[test]
fn predefined_entities_and_char_refs() {
    let doc = b"<r a=\"&quot;&apos;\">&lt;&gt;&amp;&#65;&#x42;&#x4E2D;</r>";
    for mode in MODES {
        let ev = simplify(&parse_ok(mode, doc));
        assert_eq!(
            ev,
            vec![
                Ev::Start("r".into(), vec![("a".into(), "\"'".into())]),
                Ev::Text("<>&AB\u{4e2d}".into()),
                Ev::End("r".into()),
            ],
            "{mode:?}"
        );
    }
}

#[test]
fn internal_entity_expands() {
    let doc = b"<!DOCTYPE r [<!ENTITY who \"world\">]><r>hello &who;</r>";
    // expat delivers the replacement text as character data
    let ev = simplify(&parse_ok(Mode::Expat, doc));
    assert_eq!(ev[1], Ev::Text("hello world".into()));
    // the libxml2 reader (no entity substitution) reports an entity-reference node instead
    let ev = parse_ok(Mode::Libxml2, doc);
    assert!(ev.contains(&Event::Text("hello ".into())), "{ev:?}");
    assert!(ev.contains(&Event::EntityRef("who".into())), "{ev:?}");
}

#[test]
fn cdata_section_content_is_literal() {
    let doc = b"<r><![CDATA[<not> & markup]]></r>";
    for mode in MODES {
        let ev = simplify(&parse_ok(mode, doc));
        assert_eq!(ev[1], Ev::Text("<not> & markup".into()), "{mode:?}");
    }
    // libxml2 mode reports it as its own node type
    let (ev, _) = parse_all(Mode::Libxml2, doc);
    assert!(ev.contains(&Event::CData("<not> & markup".into())));
}

#[test]
fn xml_declaration_is_exposed() {
    for mode in MODES {
        let mut p = Parser::new(mode);
        p.feed(
            b"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><r/>",
            true,
        )
        .unwrap();
        let d = p.decl().expect("decl");
        assert_eq!(d.version, "1.0");
        assert_eq!(d.encoding.as_deref(), Some("UTF-8"));
        assert_eq!(d.standalone, Some(true));
    }
}

#[test]
fn latin1_declared_input_is_decoded() {
    let doc = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r>caf\xe9</r>";
    for mode in MODES {
        let ev = simplify(&parse_ok(mode, doc));
        assert_eq!(ev[1], Ev::Text("caf\u{e9}".into()), "{mode:?}");
    }
}

#[test]
fn well_formedness_errors() {
    for mode in MODES {
        assert_eq!(
            parse_err(mode, b"<a><b></a></b>"),
            ErrorKind::TagMismatch,
            "{mode:?}"
        );
        assert_eq!(
            parse_err(mode, b"<a/><b/>"),
            ErrorKind::JunkAfterDocElement,
            "{mode:?}"
        );
        assert_eq!(
            parse_err(mode, b"<a x=\"1\" x=\"2\"/>"),
            ErrorKind::DuplicateAttribute,
            "{mode:?}"
        );
        assert_eq!(
            parse_err(mode, b"<a>&nope;</a>"),
            ErrorKind::UndefinedEntity,
            "{mode:?}"
        );
        assert_eq!(parse_err(mode, b""), ErrorKind::NoElements, "{mode:?}");
        // unclosed element / truncated tag: some error, kind depends on the back end
        parse_err(mode, b"<a><b>text</b>");
        parse_err(mode, b"<a><b");
        parse_err(mode, b"<a>\xff\xfe</a>");
    }
}

#[test]
fn feed_after_final_is_finished() {
    for mode in MODES {
        let mut p = Parser::new(mode);
        p.feed(b"<a/>", true).unwrap();
        assert_eq!(
            p.feed(b"<b/>", false).unwrap_err().kind,
            ErrorKind::Finished
        );
    }
}

#[test]
fn error_reports_an_offset_inside_the_input() {
    let doc = b"<root><child></wrong></root>";
    for mode in MODES {
        let (_, r) = parse_all(mode, doc);
        let e = r.unwrap_err();
        assert!(e.offset <= doc.len() as u64, "{mode:?}: {e}");
        assert!(e.to_string().contains("XML parsing failed"));
    }
}

#[test]
fn custom_depth_limit() {
    let doc = format!("{}{}", "<a>".repeat(20), "</a>".repeat(20));
    for mode in MODES {
        let limits = Limits {
            max_depth: 10,
            ..Limits::for_mode(mode)
        };
        let mut p = Parser::with_limits(mode, limits);
        assert_eq!(
            p.feed(doc.as_bytes(), true).unwrap_err().kind,
            ErrorKind::TooDeep
        );
        // default limits accept it
        parse_ok(mode, doc.as_bytes());
    }
}

#[test]
fn writer_rejects_invalid_calls() {
    let mut w = Writer::new();
    assert!(w.end_element().is_err(), "nothing open");
    assert!(
        w.start_attribute("a").is_err(),
        "attribute outside an element"
    );
    assert!(w.start_element("").is_err(), "empty name");
    assert!(w.set_indent(-1).is_err());
    assert!(Writer::new()
        .start_document(None, Some("ISO-8859-1"), None)
        .is_err());

    let mut w = Writer::new();
    w.start_element("a").unwrap();
    w.write_string("text").unwrap();
    assert!(
        w.start_attribute("late").is_err(),
        "attribute after content"
    );
    assert!(
        w.start_document(None, None, None).is_err(),
        "document inside an element"
    );
}

#[test]
fn end_document_closes_open_elements() {
    let mut w = Writer::new();
    w.start_document(None, None, None).unwrap();
    w.start_element("a").unwrap();
    w.start_element("b").unwrap();
    w.write_string("x").unwrap();
    w.end_document().unwrap();
    let doc = w.into_bytes();
    for mode in MODES {
        assert_eq!(
            simplify(&parse_ok(mode, &doc)),
            vec![
                Ev::Start("a".into(), vec![]),
                Ev::Start("b".into(), vec![]),
                Ev::Text("x".into()),
                Ev::End("b".into()),
                Ev::End("a".into()),
            ]
        );
    }
}

#[test]
fn comments_and_cdata_from_writer_parse() {
    let mut w = Writer::new();
    w.start_element("r").unwrap();
    w.write_comment(" a comment ").unwrap();
    w.write_cdata("raw <stuff>").unwrap();
    w.end_element().unwrap();
    let doc = w.into_bytes();
    assert_eq!(doc, b"<r><!-- a comment --><![CDATA[raw <stuff>]]></r>");
    for mode in MODES {
        let ev = simplify(&parse_ok(mode, &doc));
        assert_eq!(ev[1], Ev::Text("raw <stuff>".into()), "{mode:?}");
    }
}
