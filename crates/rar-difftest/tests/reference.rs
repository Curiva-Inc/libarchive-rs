use rar_difftest::*;

fn check(name: &str, bytes: &[u8], o: &Opts) -> Option<String> {
    let c = read_c(&Input::Memory(bytes), o);
    let r = read_rust(&Input::Memory(bytes), o);
    diff(&c, &r).map(|d| format!("{name} {:?}/{:?}/{:?}: {d}", o.format, o.mode, o.chunk))
}

#[test]
fn reference_single_files() {
    let wd = Watchdog::start(120);
    let mut fails = Vec::new();
    let mut n = 0;
    for utf8 in [false, true] {
        for name in rar_uu_names() {
            let bytes = load_uu(&name);
            if bytes.is_empty() || (std::env::var("RAR_ONLY5").is_ok() && !name.contains("rar5")) {
                continue;
            }
            wd.case(name.clone());
            if std::env::var("RAR_TRACE").is_ok() {
                eprintln!("case {name}");
            }
            // The format-specific setup reproduces the C block structure for every
            // chunk size; with every format registered (`all`) the other formats'
            // bidders pre-buffer the (small) inputs in the C, which only the
            // unchunked run is insensitive to.
            let only: &'static str = if name.contains("rar5") { "rar5" } else { "rar" };
            for (format, mode, chunk) in
                [Mode::Full, Mode::Skip, Mode::Alternate, Mode::AlternateOdd]
                    .into_iter()
                    .flat_map(|m| {
                        [None, Some(7usize), Some(1000)]
                            .into_iter()
                            .map(move |c| (only, m, c))
                            .chain(std::iter::once(("all", m, None)))
                    })
            {
                {
                    let o = Opts {
                        mode,
                        chunk,
                        format,
                        utf8,
                        ..Default::default()
                    };
                    n += 1;
                    if let Some(d) = check(&name, &bytes, &o) {
                        fails.push(d);
                    }
                }
            }
        }
    }
    for f in fails.iter().take(40) {
        eprintln!("FAIL {f}");
    }
    assert!(fails.is_empty(), "{} of {} cases differ", fails.len(), n);
    eprintln!("{n} cases OK");
}
