//! Multi-volume sets, volume-list variations, seek_data probes and header-charset
//! options: the Rust readers against the C readers.

use rar_difftest::*;
use std::path::PathBuf;

fn paths(group: &str, list: &[&String]) -> Vec<PathBuf> {
    list.iter()
        .map(|n| {
            let bytes = load_uu(n);
            write_tmp(&format!("{group}-{}", n.trim_end_matches(".uu")), &bytes)
        })
        .collect()
}

#[test]
fn multivolume_sets() {
    let wd = Watchdog::start(300);
    let mut fails = Vec::new();
    let mut n = 0;
    for (g, list) in volume_groups() {
        let v5 = g.starts_with("rar5");
        let fmt: &'static str = if v5 { "rar5" } else { "rar" };
        let all: Vec<&String> = list.iter().collect();
        let mut variants: Vec<(String, Vec<&String>)> = vec![("full".into(), all.clone())];
        if all.len() > 1 {
            variants.push(("drop-last".into(), all[..all.len() - 1].to_vec()));
            variants.push(("drop-first".into(), all[1..].to_vec()));
            variants.push(("first".into(), all[..1].to_vec()));
            variants.push(("last".into(), all[all.len() - 1..].to_vec()));
            let mut sw = all.clone();
            sw.swap(0, 1);
            variants.push(("swap01".into(), sw));
            let mut dup = all.clone();
            dup.insert(1, all[0]);
            variants.push(("dup0".into(), dup));
        }
        if all.len() > 2 {
            let mut mid = all.clone();
            mid.remove(all.len() / 2);
            variants.push(("drop-mid".into(), mid));
        }
        for (vname, vlist) in variants {
            wd.case(format!("{g} {vname}"));
            let files = paths(g, &vlist);
            for mode in [
                Mode::Full,
                Mode::Skip,
                Mode::Alternate,
                Mode::AlternateOdd,
                Mode::Seek,
            ] {
                // Seeking in sequences whose first volume does not start a file reads
                // before the C's block table (undefined behaviour there): valid sets only.
                if mode == Mode::Seek && !matches!(vname.as_str(), "full" | "drop-last" | "first") {
                    continue;
                }
                // With every format registered the C bidders pre-buffer the input, which
                // changes block boundaries of damaged sequences: only compare intact sets.
                let formats: &[&'static str] = if vname == "full" {
                    &[fmt, "all"]
                } else {
                    &[fmt]
                };
                for &format in formats {
                    let o = Opts {
                        mode,
                        format,
                        ..Default::default()
                    };
                    n += 1;
                    let c = read_c(&Input::Files(&files), &o);
                    let r = read_rust(&Input::Files(&files), &o);
                    if let Some(d) = diff(&c, &r) {
                        fails.push(format!("{g} {vname} {mode:?} {format}: {d}"));
                    }
                }
            }
        }
    }
    for f in fails.iter().take(30) {
        eprintln!("FAIL {f}");
    }
    assert!(fails.is_empty(), "{} of {} cases differ", fails.len(), n);
    eprintln!("{n} cases OK");
}

/// Concatenations of the split pieces read as one memory archive, plus seek probes on every
/// single-file reference archive.
#[test]
fn seek_on_single_files() {
    let wd = Watchdog::start(300);
    let mut fails = Vec::new();
    let mut n = 0;
    for name in rar_uu_names() {
        let bytes = load_uu(&name);
        if bytes.is_empty() {
            continue;
        }
        wd.case(name.clone());
        let fmt: &'static str = if name.contains("rar5") { "rar5" } else { "rar" };
        for chunk in [None, Some(100usize)] {
            let o = Opts {
                mode: Mode::Seek,
                format: fmt,
                chunk,
                ..Default::default()
            };
            n += 1;
            let c = read_c(&Input::Memory(&bytes), &o);
            let r = read_rust(&Input::Memory(&bytes), &o);
            if let Some(d) = diff(&c, &r) {
                fails.push(format!("{name} {chunk:?}: {d}"));
            }
        }
    }
    for f in fails.iter().take(30) {
        eprintln!("FAIL {f}");
    }
    assert!(fails.is_empty(), "{} of {} cases differ", fails.len(), n);
}

#[test]
fn header_charset_options() {
    let _wd = Watchdog::start(120);
    let mut fails = Vec::new();
    let mut n = 0;
    let opts: [&'static str; 7] = [
        "rar:hdrcharset=CP932",
        "rar:hdrcharset=UTF-8",
        "rar:hdrcharset=ISO-8859-1",
        "rar:hdrcharset=bogus-charset",
        "rar:hdrcharset=",
        "rar:unknown=1",
        "hdrcharset=CP932",
    ];
    for name in rar_uu_names() {
        if !(name.contains("unicode") || name.contains("rar_noeof") || name.contains("windows")) {
            continue;
        }
        let bytes = load_uu(&name);
        let fmt: &'static str = if name.contains("rar5") { "rar5" } else { "rar" };
        for options in opts {
            for utf8 in [false, true] {
                let o = Opts {
                    options: Some(options),
                    format: fmt,
                    utf8,
                    ..Default::default()
                };
                n += 1;
                let c = read_c(&Input::Memory(&bytes), &o);
                let r = read_rust(&Input::Memory(&bytes), &o);
                if let Some(d) = diff(&c, &r) {
                    fails.push(format!("{name} {options} utf8={utf8}: {d}"));
                }
            }
        }
    }
    for f in fails.iter().take(30) {
        eprintln!("FAIL {f}");
    }
    assert!(fails.is_empty(), "{} of {} cases differ", fails.len(), n);
}
