#![allow(clippy::field_reassign_with_default)]
//! dump <file.uu|file.zip> [format] : condensed side-by-side of oracle and Rust reads.
use archive_oracle::*;
use archive_zip_difftest::*;
fn brief(r: &ReadReport) -> String {
    let mut s = String::new();
    for (i, e) in r.entries.iter().enumerate() {
        s += &format!(
            "#{i} hdr={} err={:?} path={:?} type={:o} mode={:o} size={:?} mt={:?} uid={} data={}b dataerr={:?} fmt={:?}\n",
            e.header.code, e.header.message, e.entry.pathname.mbs, e.entry.filetype, e.entry.mode,
            e.entry.size, e.entry.mtime, e.entry.uid, e.data.len(), e.data_error, e.format_name
        );
    }
    s += &format!(
        "end={:?}\nclose={:?}\nfmt={:?} setup={:?}\n",
        r.end, r.close, r.format_name, r.setup_errors
    );
    s
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mut b = std::fs::read(&a[1]).unwrap();
    if a[1].ends_with(".uu") {
        b = uudecode(&b);
    }
    let fmt = a.get(2).cloned().unwrap_or("zip".into());
    let mut o = ReadOptions::default();
    o.formats = vec![fmt];
    o.filters = vec!["none".into()];
    for p in a.iter().skip(3) {
        if let Some(x) = p.strip_prefix("pw=") {
            o.passphrases.push(x.into());
        } else {
            o.options.push(p.clone());
        }
    }
    let mut c = read_archive(&b, &o);
    normalize(&mut c);
    let mut r = rust_read(&b, &o);
    normalize(&mut r);
    println!("--- C\n{}--- Rust\n{}", brief(&c), brief(&r));
}
