#![allow(clippy::needless_range_loop, clippy::for_kv_map, clippy::precedence)]
//! Generator for the checked-in `rs-charset` tables.
//!
//! Usage (from the workspace root):
//!
//! ```text
//! cargo run --release -p rs-charset-gen -- \
//!     [--out crates/rs-charset/src/tables] \
//!     [--header <libarchive>/libarchive/archive_string_composition.h] \
//!     [--gconv /usr/lib/aarch64-linux-gnu/gconv]
//! ```
//!
//! Single-byte and multibyte tables are dumped from glibc `iconv(3)` (so they
//! carry glibc's exact mappings, quirks included); the normalization tables are
//! parsed from libarchive's own header. Everything written is re-read through
//! the production readers and compared with the raw dump before it is saved.

mod names;
mod norm;
mod probe;
mod tables;

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::PathBuf;

/// glibc canonical name -> (file stem, kind).
#[derive(Clone, Copy)]
enum Kind {
    Sbcs,
    Mbcs { euc_triple: bool, gb4: bool },
}

const SBCS: &[&str] = &[
    "ANSI_X3.4-1968",
    "ISO-8859-1",
    "ISO-8859-2",
    "ISO-8859-3",
    "ISO-8859-4",
    "ISO-8859-5",
    "ISO-8859-6",
    "ISO-8859-7",
    "ISO-8859-8",
    "ISO-8859-9",
    "ISO-8859-10",
    "ISO-8859-11",
    "ISO-8859-13",
    "ISO-8859-14",
    "ISO-8859-15",
    "ISO-8859-16",
    "IBM437",
    "CP737",
    "CP775",
    "IBM850",
    "IBM852",
    "IBM855",
    "IBM857",
    "IBM858",
    "IBM860",
    "IBM861",
    "IBM862",
    "IBM863",
    "IBM864",
    "IBM865",
    "IBM866",
    "IBM869",
    "IBM874",
    "CP1250",
    "CP1251",
    "CP1252",
    "CP1253",
    "CP1254",
    "CP1255",
    "CP1256",
    "CP1257",
    "CP1258",
    "KOI8-R",
    "KOI8-U",
    "MACINTOSH",
    "TIS-620",
];

const MBCS: &[(&str, bool, bool)] = &[
    ("SJIS", false, false),
    ("CP932", false, false),
    ("EUC-JP", true, false),
    ("EUC-KR", false, false),
    ("UHC", false, false),
    ("EUC-CN", false, false),
    ("GBK", false, false),
    ("GB18030", false, true),
    ("BIG5", false, false),
    ("BIG5HKSCS", false, false),
];

/// Charsets implemented in code (no table blob). Aliases are glibc's
/// builtin ones (they are not in gconv-modules); each is validated against
/// `iconv_open` below.
const CODE_CHARSETS: &[(&str, &[&str])] = &[
    (
        "UTF-8",
        &[
            "UTF8",
            "ISO-10646/UTF8/",
            "ISO-10646/UTF-8/",
            "ISO-IR-193",
            "OSF05010001",
        ],
    ),
    ("UTF-16", &["UTF16"]),
    ("UTF-16LE", &["UTF16LE"]),
    ("UTF-16BE", &["UTF16BE"]),
    ("UTF-32", &["UTF32"]),
    ("UTF-32LE", &["UTF32LE"]),
    ("UTF-32BE", &["UTF32BE"]),
    (
        "UCS-2",
        &[
            "UCS2",
            "UCS-2LE",
            "UNICODELITTLE",
            "ISO-10646/UCS2/",
            "OSF00010100",
            "OSF00010101",
            "OSF00010102",
        ],
    ),
    ("UCS-2BE", &["UNICODEBIG"]),
    (
        "UCS-4",
        &[
            "UCS4",
            "UCS-4BE",
            "CSUCS4",
            "ISO-10646",
            "ISO-10646/UCS4/",
            "10646-1:1993",
            "10646-1:1993/UCS4/",
            "OSF00010104",
            "OSF00010105",
            "OSF00010106",
        ],
    ),
    ("UCS-4LE", &[]),
];

const ASCII_ALIASES: &[&str] = &[
    "ANSI_X3.4",
    "ANSI_X3.4-1986",
    "ASCII",
    "CP367",
    "CSASCII",
    "IBM367",
    "ISO-IR-6",
    "ISO646-US",
    "ISO_646.IRV:1991",
    "OSF00010020",
    "US",
    "US-ASCII",
];

fn stem(name: &str) -> String {
    name.to_ascii_lowercase().replace(['.', '_'], "-")
}

struct Built {
    canon: String,
    file: String,
    dir: &'static str,
    bytes: Vec<u8>,
}

fn build_one(name: &str, kind: Kind) -> Built {
    let t = std::time::Instant::now();
    let (bytes, dir) = match kind {
        Kind::Sbcs => {
            let d = tables::dump_sbcs(name);
            let b = tables::write_sbcs(&d);
            tables::verify_sbcs(&d, Box::leak(b.clone().into_boxed_slice()));
            (b, "sbcs")
        }
        Kind::Mbcs { euc_triple, gb4 } => {
            let d = tables::dump_mbcs(name, euc_triple, gb4);
            let b = tables::write_mbcs(&d, euc_triple, gb4);
            tables::verify_mbcs(&d, Box::leak(b.clone().into_boxed_slice()), euc_triple, gb4);
            (b, "mbcs")
        }
    };
    eprintln!(
        "{name}: {} bytes ({:.1}s)",
        bytes.len(),
        t.elapsed().as_secs_f32()
    );
    Built {
        canon: name.to_string(),
        file: format!("{}.bin", stem(name)),
        dir,
        bytes,
    }
}

fn arg(args: &[String], key: &str, default: &str) -> String {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
        .unwrap_or_else(|| default.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = PathBuf::from(arg(&args, "--out", "crates/rs-charset/src/tables"));
    let home = std::env::var("HOME").unwrap_or_default();
    let header = arg(
        &args,
        "--header",
        &format!("{home}/curiva/libarchive-rs-oracle-src/libarchive/libarchive/archive_string_composition.h"),
    );
    let gconv = arg(&args, "--gconv", "/usr/lib/aarch64-linux-gnu/gconv");
    let only_norm = args.iter().any(|a| a == "--norm-only");

    std::fs::create_dir_all(out.join("sbcs")).unwrap();
    std::fs::create_dir_all(out.join("mbcs")).unwrap();

    // Normalization tables.
    let hdr = std::fs::read_to_string(&header).expect("composition header");
    std::fs::write(out.join("norm.rs"), norm::generate(&hdr)).unwrap();
    if only_norm {
        return;
    }

    // Charset tables, one thread per charset.
    let mut jobs: Vec<(String, Kind)> = SBCS.iter().map(|n| (n.to_string(), Kind::Sbcs)).collect();
    for &(n, euc_triple, gb4) in MBCS {
        jobs.push((n.to_string(), Kind::Mbcs { euc_triple, gb4 }));
    }
    // Big ones first.
    jobs.sort_by_key(|(n, k)| {
        std::cmp::Reverse(matches!(k, Kind::Mbcs { .. }) as u8 * 2 + (n == "GB18030") as u8)
    });
    let jobs = std::sync::Mutex::new(jobs);
    let results = std::sync::Mutex::new(Vec::<Built>::new());
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| loop {
                let job = jobs.lock().unwrap().pop();
                let Some((n, k)) = job else { break };
                let b = build_one(&n, k);
                results.lock().unwrap().push(b);
            });
        }
    });
    let mut built = results.into_inner().unwrap();
    built.sort_by(|a, b| a.canon.cmp(&b.canon));
    for b in &built {
        std::fs::write(out.join(b.dir).join(&b.file), &b.bytes).unwrap();
    }

    // Aliases.
    let amap = names::gconv_aliases(&gconv);
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut add = |alias: &str, canon: &str| {
        let a = alias.to_ascii_uppercase();
        // Validate against glibc.
        assert!(
            charset_oracle::Iconv::open("UTF-8", &a).is_some(),
            "glibc rejects alias {a}"
        );
        if let Some(prev) = aliases.insert(a.clone(), canon.to_string()) {
            assert_eq!(prev, canon, "alias {a} claimed twice");
        }
    };
    let mut canons: Vec<String> = built.iter().map(|b| b.canon.clone()).collect();
    for (n, al) in CODE_CHARSETS {
        canons.push(n.to_string());
        add(n, n);
        for a in *al {
            add(a, n);
        }
    }
    for b in &built {
        add(&b.canon, &b.canon);
    }
    for a in ASCII_ALIASES {
        add(a, "ANSI_X3.4-1968");
    }
    for (alias, _) in &amap {
        let target = names::resolve(&amap, alias);
        if built.iter().any(|b| b.canon == target) {
            add(alias, &target);
        }
    }

    // catalog.rs
    let mut c = String::new();
    c.push_str("// @generated by crates/rs-charset/gen. Do not edit by hand.\n\n");
    c.push_str("/// Single-byte charsets: (glibc canonical name, blob).\n");
    c.push_str("pub static SBCS: &[(&str, &[u8])] = &[\n");
    for b in built.iter().filter(|b| b.dir == "sbcs") {
        writeln!(
            c,
            "    (\"{}\", include_bytes!(\"sbcs/{}\")),",
            b.canon, b.file
        )
        .unwrap();
    }
    c.push_str("];\n\n/// Multibyte charsets: (glibc canonical name, blob).\n");
    c.push_str("pub static MBCS: &[(&str, &[u8])] = &[\n");
    for b in built.iter().filter(|b| b.dir == "mbcs") {
        writeln!(
            c,
            "    (\"{}\", include_bytes!(\"mbcs/{}\")),",
            b.canon, b.file
        )
        .unwrap();
    }
    c.push_str("];\n\n/// Every accepted charset name (upper-case, without a trailing \"//\"),\n");
    c.push_str("/// sorted, with the canonical name it resolves to.\n");
    c.push_str("pub static ALIASES: &[(&str, &str)] = &[\n");
    for (a, t) in &aliases {
        writeln!(c, "    (\"{a}\", \"{t}\"),").unwrap();
    }
    c.push_str("];\n");
    std::fs::write(out.join("catalog.rs"), c).unwrap();
    std::fs::write(out.join("mod.rs"), "// @generated by crates/rs-charset/gen. Do not edit by hand.\n\n#[rustfmt::skip]\npub mod catalog;\n#[rustfmt::skip]\npub mod norm;\n").unwrap();
    let total: usize = built.iter().map(|b| b.bytes.len()).sum();
    eprintln!("blobs total {total} bytes, {} aliases", aliases.len());
}
