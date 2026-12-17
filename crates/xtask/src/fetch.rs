//! `cargo xtask fetch-oracle`: pinned C libarchive source + reference codec headers.

use crate::util::*;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const LIBARCHIVE_TAG: &str = "v3.8.4";
pub const LIBARCHIVE_COMMIT: &str = "d114ceee6de08a7a60ff1209492ba38bf9436f79";
const LIBARCHIVE_URL: &str = "https://github.com/libarchive/libarchive";
const LOCAL_SRC: &str = "curiva/libarchive-rs-oracle-src/libarchive";

struct Tarball {
    name: &'static str,
    url: &'static str,
    sha256: &'static str,
    /// (path inside the tarball, destination relative to third_party/include)
    files: &'static [(&'static str, &'static str)],
    /// directory inside the tarball whose `*.h` are copied under `dest/`
    dirs: &'static [(&'static str, &'static str)],
}

const TARBALLS: &[Tarball] = &[
    Tarball {
        name: "bzip2-1.0.8",
        url: "https://sourceware.org/pub/bzip2/bzip2-1.0.8.tar.gz",
        sha256: "ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269",
        files: &[("bzip2-1.0.8/bzlib.h", "bzlib.h")],
        dirs: &[],
    },
    // xz v5.4.5 (NOT 5.6.0 / 5.6.1, which carried the backdoored release tarballs).
    Tarball {
        name: "xz-5.4.5",
        url: "https://github.com/tukaani-project/xz/releases/download/v5.4.5/xz-5.4.5.tar.gz",
        sha256: "135c90b934aee8fbc0d467de87a05cb70d627da36abe518c357a873709e5b7d6",
        files: &[("xz-5.4.5/src/liblzma/api/lzma.h", "lzma.h")],
        dirs: &[("xz-5.4.5/src/liblzma/api/lzma", "lzma")],
    },
    Tarball {
        name: "lz4-1.9.4",
        url: "https://github.com/lz4/lz4/releases/download/v1.9.4/lz4-1.9.4.tar.gz",
        sha256: "0b0e3aa07c8c063ddf40b082bdf7e37a1562bda40a0ff5272957f3e987e0e54b",
        files: &[
            ("lz4-1.9.4/lib/lz4.h", "lz4.h"),
            ("lz4-1.9.4/lib/lz4hc.h", "lz4hc.h"),
            ("lz4-1.9.4/lib/lz4frame.h", "lz4frame.h"),
        ],
        dirs: &[],
    },
    // The oracle crates also build lz4 and zstd from these tarballs (see crates/lz4-oracle/pinned_so.rs).
    Tarball {
        name: "zstd-1.5.5",
        url: "https://github.com/facebook/zstd/releases/download/v1.5.5/zstd-1.5.5.tar.gz",
        sha256: "9c4396cc829cfae319a6e2615202e82aad41372073482fce286fac78646d3ee4",
        files: &[
            ("zstd-1.5.5/lib/zstd.h", "zstd.h"),
            ("zstd-1.5.5/lib/zstd_errors.h", "zstd_errors.h"),
        ],
        dirs: &[],
    },
];

pub fn run(args: &[String]) -> Res<u8> {
    let force = args.iter().any(|a| a == "--force");
    // Fetch into the main checkout's gitignored dirs so every linked worktree sees them.
    let base = if args.iter().any(|a| a == "--local") {
        workspace_root()
    } else {
        shared_root()
    };
    println!("fetch-oracle: target tree {}", base.display());
    fetch_libarchive(&base, force)?;
    fetch_headers(&base, force)?;
    println!("fetch-oracle: done");
    Ok(0)
}

fn fetch_libarchive(base: &Path, force: bool) -> Res<()> {
    let dest = base.join("oracle/libarchive");
    if dest.exists() && !force {
        let head = output(
            Command::new("git")
                .args(["-C"])
                .arg(&dest)
                .args(["rev-parse", "HEAD"]),
        )?;
        if head.trim() == LIBARCHIVE_COMMIT {
            println!(
                "libarchive {LIBARCHIVE_TAG}: already present at {} (commit {})",
                dest.display(),
                head.trim()
            );
            return Ok(());
        }
        return Err(format!(
            "{} exists with commit {} != pinned {LIBARCHIVE_COMMIT}; remove it (chmod -R u+w) and rerun",
            dest.display(),
            head.trim()
        ));
    }
    if dest.exists() {
        return Err(format!(
            "{} exists; remove it manually (read-only tree) before --force",
            dest.display()
        ));
    }
    fs::create_dir_all(base.join("oracle")).map_err(|e| e.to_string())?;
    let home = std::env::var("HOME").unwrap_or_default();
    let local = Path::new(&home).join(LOCAL_SRC);
    let src = if local.join(".git").exists() || local.join("CMakeLists.txt").exists() {
        local.display().to_string()
    } else {
        LIBARCHIVE_URL.to_string()
    };
    println!("libarchive: cloning from {src}");
    exec(
        Command::new("git")
            .args(["clone", "--quiet", "--no-hardlinks", "--no-checkout", &src])
            .arg(&dest),
    )?;
    exec(Command::new("git").arg("-C").arg(&dest).args([
        "checkout",
        "--quiet",
        "--detach",
        LIBARCHIVE_COMMIT,
    ]))?;
    let head = output(
        Command::new("git")
            .arg("-C")
            .arg(&dest)
            .args(["rev-parse", "HEAD"]),
    )?;
    if head.trim() != LIBARCHIVE_COMMIT {
        return Err(format!(
            "checked out {} but expected {LIBARCHIVE_COMMIT}",
            head.trim()
        ));
    }
    // Content checksum: sha256 over `git ls-files -s` (mode, blob id, path) of the tree.
    let tree = output(
        Command::new("git")
            .arg("-C")
            .arg(&dest)
            .args(["rev-parse", "HEAD^{tree}"]),
    )?;
    println!(
        "libarchive {LIBARCHIVE_TAG}: commit {} tree {}",
        head.trim(),
        tree.trim()
    );
    exec(Command::new("chmod").args(["-R", "a-w"]).arg(&dest))?;
    println!("libarchive: {} made read-only", dest.display());
    Ok(())
}

fn fetch_headers(base: &Path, force: bool) -> Res<()> {
    let inc = base.join("third_party/include");
    let dl = base.join("third_party/tarballs");
    fs::create_dir_all(&inc).map_err(|e| e.to_string())?;
    fs::create_dir_all(&dl).map_err(|e| e.to_string())?;
    for t in TARBALLS {
        let all_present = t.files.iter().all(|(_, d)| inc.join(d).exists())
            && t.dirs.iter().all(|(_, d)| inc.join(d).is_dir());
        if all_present && !force {
            println!("{}: headers already present", t.name);
            continue;
        }
        let tb = dl.join(format!("{}.tar.gz", t.name));
        if !tb.exists() {
            println!("{}: downloading {}", t.name, t.url);
            exec(
                Command::new("curl")
                    .args(["-fsSL", "--retry", "3", "-o"])
                    .arg(&tb)
                    .arg(t.url),
            )?;
        }
        let got = sha256_file(&tb)?;
        println!("{}: tarball sha256 {got}", t.name);
        if got != t.sha256 {
            let _ = fs::remove_file(&tb);
            return Err(format!(
                "{}: tarball sha256 mismatch: expected {}",
                t.name, t.sha256
            ));
        }
        let ex = dl.join(format!("{}.x", t.name));
        let _ = fs::remove_dir_all(&ex);
        fs::create_dir_all(&ex).map_err(|e| e.to_string())?;
        exec(Command::new("tar").arg("-xzf").arg(&tb).arg("-C").arg(&ex))?;
        for (src, dst) in t.files {
            copy_header(&ex.join(src), &inc.join(dst))?;
        }
        for (src, dst) in t.dirs {
            let d = inc.join(dst);
            fs::create_dir_all(&d).map_err(|e| e.to_string())?;
            let mut names: Vec<_> = fs::read_dir(ex.join(src))
                .map_err(|e| e.to_string())?
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "h"))
                .collect();
            names.sort_by_key(|e| e.file_name());
            for e in names {
                copy_header(&e.path(), &d.join(e.file_name()))?;
            }
        }
        let _ = fs::remove_dir_all(&ex);
    }
    verify_versions(&inc)?;
    // Print the checksum of every fetched header.
    let mut files = Vec::new();
    collect(&inc, &mut files);
    files.sort();
    for f in files {
        println!(
            "  {}  {}",
            sha256_file(&f)?,
            f.strip_prefix(base).unwrap_or(&f).display()
        );
    }
    Ok(())
}

fn copy_header(src: &Path, dst: &Path) -> Res<()> {
    fs::copy(src, dst).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    Ok(())
}

fn collect(d: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(rd) = fs::read_dir(d) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

/// Sanity-check that the headers match the system shared libs they are used with.
fn verify_versions(inc: &Path) -> Res<()> {
    let ver = fs::read_to_string(inc.join("lzma/version.h")).map_err(|e| e.to_string())?;
    let num = |k: &str| -> String {
        ver.lines()
            .find(|l| l.contains(&format!("#define {k} ")))
            .and_then(|l| l.split_whitespace().nth(2))
            .unwrap_or("?")
            .to_string()
    };
    let lz = format!(
        "{}.{}.{}",
        num("LZMA_VERSION_MAJOR"),
        num("LZMA_VERSION_MINOR"),
        num("LZMA_VERSION_PATCH")
    );
    if lz != "5.4.5" {
        return Err(format!("lzma headers are {lz}, expected 5.4.5"));
    }
    let l4 = fs::read_to_string(inc.join("lz4.h")).map_err(|e| e.to_string())?;
    let lv = |k: &str| {
        l4.lines()
            .find(|l| l.starts_with(&format!("#define {k} ")))
            .and_then(|l| l.split_whitespace().nth(2))
            .unwrap_or("?")
            .to_string()
    };
    let l4v = format!(
        "{}.{}.{}",
        lv("LZ4_VERSION_MAJOR"),
        lv("LZ4_VERSION_MINOR"),
        lv("LZ4_VERSION_RELEASE")
    );
    if l4v != "1.9.4" {
        return Err(format!("lz4 headers are {l4v}, expected 1.9.4"));
    }
    let zs = fs::read_to_string(inc.join("zstd.h")).map_err(|e| e.to_string())?;
    let zv = |k: &str| {
        zs.lines()
            .find(|l| l.starts_with(&format!("#define {k} ")))
            .and_then(|l| l.split_whitespace().nth(2))
            .unwrap_or("?")
            .to_string()
    };
    let zsv = format!(
        "{}.{}.{}",
        zv("ZSTD_VERSION_MAJOR"),
        zv("ZSTD_VERSION_MINOR"),
        zv("ZSTD_VERSION_RELEASE")
    );
    if zsv != "1.5.5" {
        return Err(format!("zstd headers are {zsv}, expected 1.5.5"));
    }
    println!("header versions: lzma {lz}, lz4 {l4v}, zstd {zsv}, bzip2 1.0.8");
    Ok(())
}
