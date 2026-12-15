//! Repository automation: `cargo xtask <command>`.
//!
//! Commands:
//!   fetch-oracle      fetch the pinned C libarchive + reference codec headers
//!   upstream-tests    build and run libarchive's own C test suites (see docs/oracle.md)

mod cbuild;
mod fetch;
mod upstream;
mod util;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("fetch-oracle") => fetch::run(&args[1..]),
        Some("upstream-tests") => upstream::run(&args[1..]),
        _ => {
            eprintln!(
                "usage: cargo xtask <fetch-oracle | upstream-tests [--lib c-oracle|rust] \
                 [--suite libarchive|tar|cpio|cat|unzip|all] [--jobs N] [--only NAME] [--timeout SECS]>"
            );
            return ExitCode::from(2);
        }
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("xtask: error: {e}");
            ExitCode::from(1)
        }
    }
}
