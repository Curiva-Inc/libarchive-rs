//! Hostile-input behaviour of `rs_xml::Parser`: every case must be rejected (or bounded) quickly and cheaply.
use rs_xml::{ErrorKind, Event, Limits, Mode, Parser};
use std::time::{Duration, Instant};

const MODES: [Mode; 2] = [Mode::Expat, Mode::Libxml2];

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

/// Run the parser, draining events as a consumer would; returns (events seen, outcome kind, elapsed).
fn run(mode: Mode, doc: &[u8], chunk: usize) -> (usize, Option<ErrorKind>, Duration) {
    let t = Instant::now();
    let mut p = Parser::new(mode);
    let mut n = 0;
    let mut err = None;
    let mut i = 0;
    while i <= doc.len() {
        let e = (i + chunk).min(doc.len());
        let fin = e == doc.len();
        if let Err(x) = p.feed(&doc[i..e], fin) {
            err = Some(x.kind);
            break;
        }
        while p.next_event().is_some() {
            n += 1;
        }
        if fin {
            break;
        }
        i = e;
    }
    while p.next_event().is_some() {
        n += 1;
    }
    (n, err, t.elapsed())
}

#[test]
fn billion_laughs_rejected_fast() {
    for mode in MODES {
        // classic: 9 levels of 10 references = 10^9 expansions
        let (_, err, t) = run(mode, &laughs(9, 10), 1 << 20);
        assert!(err.is_some(), "{mode:?}: billion laughs accepted");
        assert!(t < Duration::from_secs(5), "{mode:?}: took {t:?}");
        // fed in tiny pieces
        let (_, err, t) = run(mode, &laughs(9, 10), 7);
        assert!(err.is_some(), "{mode:?}: billion laughs accepted (chunked)");
        assert!(t < Duration::from_secs(5), "{mode:?}: chunked took {t:?}");
        // deeper / wider variants
        for (l, f) in [(12, 10), (6, 40), (30, 2), (60, 3)] {
            let (_, err, t) = run(mode, &laughs(l, f), 1 << 20);
            assert!(
                err.is_some() || t < Duration::from_secs(5),
                "{mode:?} {l}x{f}"
            );
            assert!(t < Duration::from_secs(8), "{mode:?} {l}x{f}: took {t:?}");
        }
    }
}

#[test]
fn quadratic_blowup_bounded() {
    for mode in MODES {
        // one 50 kB entity referenced 5000 times in an attribute (250 MB expanded)
        let mut d = format!(
            "<!DOCTYPE a [<!ENTITY x \"{}\">]><a b=\"",
            "A".repeat(50_000)
        )
        .into_bytes();
        d.extend("&x;".repeat(5000).bytes());
        d.extend(b"\"/>");
        let (_, err, t) = run(mode, &d, 1 << 20);
        assert!(
            err.is_some(),
            "{mode:?}: quadratic attribute blowup accepted"
        );
        assert!(t < Duration::from_secs(5), "{mode:?}: took {t:?}");
        // same in content
        let mut d =
            format!("<!DOCTYPE a [<!ENTITY x \"{}\">]><a>", "A".repeat(50_000)).into_bytes();
        d.extend("&x;".repeat(5000).bytes());
        d.extend(b"</a>");
        let (_, err, t) = run(mode, &d, 1 << 20);
        assert!(err.is_some(), "{mode:?}: quadratic content blowup accepted");
        assert!(t < Duration::from_secs(5), "{mode:?}: took {t:?}");
    }
}

#[test]
fn recursive_entities_rejected() {
    for mode in MODES {
        let d = b"<!DOCTYPE a [<!ENTITY a \"&b;\"><!ENTITY b \"&a;\">]><x>&a;</x>";
        assert!(run(mode, d, 1 << 20).1.is_some(), "{mode:?}");
        let d = b"<!DOCTYPE a [<!ENTITY a \"&a;\">]><x b=\"&a;\"/>";
        assert!(run(mode, d, 1 << 20).1.is_some(), "{mode:?}");
    }
}

#[test]
fn deep_nesting_rejected() {
    for mode in MODES {
        let mut d = "<a>".repeat(2_000_000).into_bytes();
        d.extend("</a>".repeat(2_000_000).bytes());
        let (_, err, t) = run(mode, &d, 1 << 22);
        assert_eq!(err, Some(ErrorKind::TooDeep), "{mode:?}");
        assert!(t < Duration::from_secs(5), "{mode:?}: took {t:?}");
    }
    // the libxml2 limit is exactly 256 levels
    let ok = |n: usize| {
        let mut d = "<a>".repeat(n).into_bytes();
        d.extend("</a>".repeat(n).bytes());
        run(Mode::Libxml2, &d, 1 << 20).1
    };
    assert_eq!(ok(255), None);
    assert!(ok(257).is_some());
}

#[test]
fn oversized_tokens_rejected() {
    let lim = Limits {
        max_token: 1 << 16,
        max_name: 1 << 10,
        max_attrs: 100,
        max_input: 1 << 22,
        ..Limits::for_mode(Mode::Expat)
    };
    let go = |d: Vec<u8>| {
        let mut p = Parser::with_limits(Mode::Expat, lim.clone());
        // fed in 4 kB pieces, as a streaming reader would (max_token bounds what is buffered while a token is incomplete)
        let mut i = 0;
        while i < d.len() {
            let e = (i + 4096).min(d.len());
            if let Err(x) = p.feed(&d[i..e], e == d.len()) {
                return Some(x.kind);
            }
            i = e;
        }
        None
    };
    assert_eq!(
        go([b"<a b=\"".to_vec(), vec![b'x'; 300_000], b"\"/>".to_vec()].concat()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        go([
            b"<a><!--".to_vec(),
            vec![b'x'; 300_000],
            b"--></a>".to_vec()
        ]
        .concat()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        go([b"<".to_vec(), vec![b'n'; 2000], b"/>".to_vec()].concat()),
        Some(ErrorKind::TooLarge)
    );
    let many: String = (0..200).map(|i| format!(" a{i}=\"1\"")).collect();
    assert_eq!(
        go(format!("<a{many}/>").into_bytes()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(go(vec![b' '; 5 << 20]), Some(ErrorKind::TooLarge));
    // an unterminated token must not be buffered without bound while the producer keeps feeding
    let mut p = Parser::with_limits(Mode::Expat, lim.clone());
    p.feed(b"<a><!--", false).unwrap();
    let mut failed = false;
    for _ in 0..100 {
        if p.feed(&[b'x'; 4096], false).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "unterminated comment buffered without bound");
}

#[test]
fn error_is_sticky_and_total() {
    for mode in MODES {
        let mut p = Parser::new(mode);
        let first = p.feed(b"<a></b>", true).unwrap_err();
        // the error is sticky: later calls repeat it rather than resuming
        assert_eq!(p.feed(b"<a/>", true).unwrap_err().kind, first.kind);
        let mut q = Parser::new(mode);
        q.feed(b"<a/>", true).unwrap();
        assert_eq!(q.feed(b"<b/>", true).unwrap_err().kind, ErrorKind::Finished);
    }
}

#[test]
fn flat_event_flood_is_linear() {
    // many small elements: time stays linear (no quadratic re-scanning)
    for mode in MODES {
        let mut d = b"<r>".to_vec();
        for i in 0..400_000 {
            d.extend(format!("<e a=\"{i}\">t</e>").bytes());
        }
        d.extend(b"</r>");
        let (n, err, t) = run(mode, &d, 1 << 16);
        assert!(err.is_none(), "{mode:?}: {err:?}");
        assert!(n >= 400_000);
        assert!(t < Duration::from_secs(20), "{mode:?}: took {t:?}");
        let _ = Event::Text(String::new());
    }
}
