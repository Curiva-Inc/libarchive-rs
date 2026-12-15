#![allow(clippy::for_kv_map)]
use charset_oracle::*;
use std::collections::BTreeMap;
// signature: decode of probes + encode of probes via UTF-32BE
fn sig(name: &str) -> Option<String> {
    let mut d = Iconv::open("UTF-32BE", name)?;
    let mut e = Iconv::open(name, "UTF-32BE")?;
    let mut s = String::new();
    let probes: Vec<Vec<u8>> = vec![
        vec![0x41, 0, 0x41],
        vec![0xC3, 0xA9],
        vec![0x00, 0x41, 0x00, 0x42],
        vec![0x41, 0x00, 0x42, 0x00],
        vec![0xFF, 0xFE, 0x41, 0x00],
        vec![0xFE, 0xFF, 0x00, 0x41],
        vec![0xE9],
        vec![0x80],
        vec![0xA4],
        vec![0x82],
        vec![0, 0, 0, 0x41],
        vec![0x41, 0, 0, 0],
        vec![0xD8, 0x00, 0xDC, 0x00],
        vec![0x00, 0x00, 0xFE, 0xFF],
        vec![0x81, 0x40],
        vec![0xA1, 0xA1],
        vec![0x8E, 0xA1],
    ];
    for p in probes {
        let mut out = Vec::new();
        let (n, er) = d.step(&p, &mut out);
        s += &format!("{:?}/{}/{:?};", out, n, er);
    }
    for cp in [0x41u32, 0xE9, 0x20AC, 0x3042, 0x4E00, 0x1F600, 0x80, 0xA4] {
        let mut out = Vec::new();
        let (n, er) = e.step(&cp.to_be_bytes(), &mut out);
        s += &format!("{:?}/{}/{:?};", out, n, er);
    }
    Some(s)
}
fn main() {
    let list = std::process::Command::new("iconv")
        .arg("-l")
        .output()
        .unwrap();
    let list = String::from_utf8(list.stdout).unwrap();
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for l in list.lines() {
        let n = l.trim();
        if let Some(s) = sig(n) {
            groups.entry(s).or_default().push(n.to_string());
        }
    }
    let want: Vec<String> = std::env::args().skip(1).collect();
    for (_s, names) in &groups {
        if want
            .iter()
            .any(|w| names.iter().any(|n| n.eq_ignore_ascii_case(w)))
        {
            println!("{}", names.join(" "));
        }
    }
}
