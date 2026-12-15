use xml_oracle_libxml2::{write, Op};
fn show(ops: &[Op]) {
    let (r, o) = write(ops);
    println!(
        "{:?}\n  rets={:?}\n  out={:?}",
        ops,
        r,
        String::from_utf8_lossy(&o)
    );
}
fn main() {
    use Op::*;
    let sd = StartDocument {
        version: Some("1.0".into()),
        encoding: Some("UTF-8".into()),
        standalone: None,
    };
    let s = |x: &str| StartElement(x.into());
    show(&[
        sd.clone(),
        s("a"),
        Str("<>&\"'\r\n\t é日😀 \u{7f}\u{1}".into()),
        EndElement,
        EndDocument,
    ]);
    show(&[
        sd.clone(),
        s("a"),
        Attribute("x".into(), "<>&\"'\r\n\t é日😀 \u{7f}".into()),
        EndElement,
        EndDocument,
    ]);
    show(&[
        sd.clone(),
        SetIndent(1),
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
    ]);
    show(&[
        sd.clone(),
        SetIndent(1),
        s("a"),
        Attribute("k".into(), "v".into()),
        s("b"),
        Attribute("k".into(), "v".into()),
        EndElement,
        EndElement,
        EndDocument,
    ]);
    for n in [0usize, 1, 2, 3, 53, 54, 55, 56, 57, 100] {
        show(&[
            sd.clone(),
            s("a"),
            Base64((0..n as u8).collect(), 0, n),
            EndElement,
            EndDocument,
        ]);
    }
    show(&[sd.clone(), s("a"), EndDocument]);
    show(&[s("a"), s("b"), EndElement, EndElement]);
    show(&[
        sd.clone(),
        s("a"),
        Raw("<x/>".into()),
        Comment("c".into()),
        CData("d]]>e".into()),
        Element("e".into(), "v&".into()),
        EndElement,
    ]);
}
