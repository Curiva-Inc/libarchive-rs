//! Write a small XML document with `Writer`, parse it back with `Parser` and print what was found.
//!
//! Run with `cargo run -p rs-xml --example basic`.

use rs_xml::{parse_all, Event, Mode, Writer};

fn main() {
    let mut w = Writer::new();
    w.start_document(None, Some("UTF-8"), None).unwrap();
    w.start_element("files").unwrap();
    for (name, size) in [("a.txt", "10"), ("b & c.txt", "2048")] {
        w.start_element("file").unwrap();
        w.write_attribute("size", size).unwrap();
        w.write_string(name).unwrap();
        w.end_element().unwrap();
    }
    w.end_element().unwrap();
    w.end_document().unwrap();
    let doc = w.into_bytes();

    let (events, result) = parse_all(Mode::Expat, &doc);
    result.expect("well-formed");

    // Collect (name, size) pairs back out of the event stream.
    let mut found = Vec::new();
    let mut size = String::new();
    let mut text = String::new();
    for e in events {
        match e {
            Event::Start { name, attrs, .. } if name == "file" => {
                size = attrs.into_iter().find(|(k, _)| k == "size").unwrap().1;
                text.clear();
            }
            Event::Text(t) => text.push_str(&t),
            Event::End { name } if name == "file" => found.push((text.clone(), size.clone())),
            _ => {}
        }
    }
    assert_eq!(
        found,
        [
            ("a.txt".to_string(), "10".to_string()),
            ("b & c.txt".to_string(), "2048".to_string())
        ]
    );

    println!(
        "xml: wrote {} bytes, parsed back {} <file> entries: {:?}",
        doc.len(),
        found.len(),
        found
    );
}
