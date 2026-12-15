//! Small helpers shared by the xtask commands (std only).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub type Res<T> = Result<T, String>;

/// Workspace root (the directory holding the workspace `Cargo.toml`).
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

/// The main checkout, when this tree is a linked git worktree (else the tree itself).
/// `oracle/` and `third_party/` are gitignored, so linked worktrees fall back to it.
pub fn shared_root() -> PathBuf {
    let root = workspace_root();
    let out = Command::new("git")
        .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .current_dir(&root)
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if let Some(p) = Path::new(&s).parent() {
                return p.to_path_buf();
            }
        }
    }
    root
}

/// Locate a gitignored resource dir (`oracle/libarchive`, `third_party/include`): this tree first,
/// then the main checkout.
pub fn find_resource(rel: &str) -> Option<PathBuf> {
    for base in [workspace_root(), shared_root()] {
        let p = base.join(rel);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

pub fn exec(cmd: &mut Command) -> Res<()> {
    let st = cmd
        .status()
        .map_err(|e| format!("spawn {:?}: {e}", cmd.get_program()))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("{:?} failed: {st}", cmd.get_program()))
    }
}

pub fn output(cmd: &mut Command) -> Res<String> {
    let o = cmd
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("spawn {:?}: {e}", cmd.get_program()))?;
    if !o.status.success() {
        return Err(format!("{:?} failed: {}", cmd.get_program(), o.status));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

pub fn sha256_file(p: &Path) -> Res<String> {
    let s = output(Command::new("sha256sum").arg(p))?;
    Ok(s.split_whitespace().next().unwrap_or("").to_string())
}

pub fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}
