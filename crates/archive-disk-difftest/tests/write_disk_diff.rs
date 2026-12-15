mod common;
use archive::util::*;
use common::*;

fn tree() -> Vec<Spec> {
    let mut v = vec![
        Spec::dir("d", 0o755),
        Spec::file("d/a.txt", 0o644, b"hello world\n"),
        Spec::file("d/empty", 0o600, b""),
        Spec::file("d/exec", 0o755, &vec![7u8; 100_000]),
        Spec::symlink("d/link", "a.txt"),
        Spec::symlink("d/dangling", "nowhere"),
        Spec::hardlink("d/hard", "d/a.txt"),
        Spec::dir("d/sub", 0o700),
        Spec::file("d/sub/x", 0o640, b"x"),
        Spec::new("d/fifo", Kind::Fifo, 0o644),
        Spec::file("d/setuid", 0o4755, b"s"),
        Spec::file("d/sticky", 0o1777, b"t"),
    ];
    let mut x = Spec::file("d/xa", 0o644, b"xattr");
    x.xattrs.push(("user.one".into(), b"1".to_vec()));
    x.xattrs.push(("user.two".into(), vec![0, 1, 2, 3]));
    v.push(x);
    v
}

const STD: i32 = ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM | ARCHIVE_EXTRACT_XATTR;

#[test]
fn basic_tree() {
    compare_write("basic", &tree(), STD, |_| {});
}

#[test]
fn no_flags() {
    compare_write("noflags", &tree(), 0, |_| {});
}

#[test]
fn owner_time_perm_acl_fflags() {
    compare_write(
        "owner",
        &tree(),
        STD | ARCHIVE_EXTRACT_OWNER | ARCHIVE_EXTRACT_FFLAGS | ARCHIVE_EXTRACT_ACL,
        |_| {},
    );
}

#[test]
fn foreign_owner_fails_alike() {
    let mut s = Spec::file("o", 0o644, b"x");
    s.uid = 0;
    s.gid = 0;
    compare_write("foreign-owner", &[s], STD | ARCHIVE_EXTRACT_OWNER, |_| {});
}

#[test]
fn sparse_files() {
    let mut s = Spec::file("sp", 0o644, b"");
    s.size = Some(1 << 20);
    s.blocks = vec![
        (0, vec![1u8; 4096]),
        (500_000, vec![2u8; 8192]),
        ((1 << 20) - 100, vec![3u8; 100]),
    ];
    let mut z = Spec::file("zeros", 0o644, b"");
    z.size = Some(300_000);
    z.blocks = vec![
        (0, vec![0u8; 65536]),
        (65536, vec![0u8; 65536]),
        (131072, vec![9u8; 10]),
    ];
    let mut tail = Spec::file("holetail", 0o644, b"");
    tail.size = Some(100_000);
    tail.blocks = vec![(0, vec![5u8; 10])];
    for f in [0, ARCHIVE_EXTRACT_SPARSE] {
        compare_write(
            "sparse",
            &[s.clone(), z.clone(), tail.clone()],
            STD | f,
            |_| {},
        );
    }
}

#[test]
fn overwrite_and_options() {
    let setup = |root: &std::path::Path| {
        std::fs::write(root.join("a"), b"old").unwrap();
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("dir/inner"), b"i").unwrap();
        std::os::unix::fs::symlink("a", root.join("sl")).unwrap();
        std::fs::write(root.join("ro"), b"ro").unwrap();
    };
    let specs = vec![
        Spec::file("a", 0o600, b"new content"),
        Spec::file("dir", 0o600, b"file over dir"),
        Spec::file("sl", 0o600, b"through link"),
        Spec::symlink("newlink", "a"),
        Spec::dir("dir2", 0o755),
        Spec::file("ro", 0o400, b"readonly"),
    ];
    for flags in [
        STD,
        STD | ARCHIVE_EXTRACT_NO_OVERWRITE,
        STD | ARCHIVE_EXTRACT_UNLINK,
        STD | ARCHIVE_EXTRACT_NO_OVERWRITE_NEWER,
        STD | ARCHIVE_EXTRACT_SAFE_WRITES,
        STD | ARCHIVE_EXTRACT_SECURE_SYMLINKS,
        STD | ARCHIVE_EXTRACT_NO_AUTODIR,
    ] {
        compare_write(&format!("ow{flags}"), &specs, flags, setup);
    }
}

#[test]
fn secure_flags() {
    let setup = |root: &std::path::Path| {
        std::fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink("real", root.join("linkdir")).unwrap();
    };
    let specs = vec![
        Spec::file("linkdir/f", 0o644, b"via link"),
        Spec::file("real/../real/g", 0o644, b"dotdot"),
        Spec::file("a/./b/c", 0o644, b"autodir"),
        Spec::file("a//b//d", 0o644, b"slashes"),
        Spec::file("deep/x/y/z/w", 0o644, b"deep"),
    ];
    for flags in [
        STD,
        STD | ARCHIVE_EXTRACT_SECURE_SYMLINKS,
        STD | ARCHIVE_EXTRACT_SECURE_NODOTDOT,
        STD | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS,
        STD | ARCHIVE_EXTRACT_SECURE_SYMLINKS
            | ARCHIVE_EXTRACT_SECURE_NODOTDOT
            | ARCHIVE_EXTRACT_NO_AUTODIR,
    ] {
        compare_write(&format!("sec{flags}"), &specs, flags, setup);
    }
}

#[test]
fn directory_modes_and_times() {
    let specs = vec![
        Spec::dir("p", 0o500),
        Spec::dir("p/q", 0o755),
        Spec::dir("w", 0o311),
        Spec::dir("w/inner", 0o755),
        Spec::dir("p", 0o755),
    ];
    for flags in [STD, 0, ARCHIVE_EXTRACT_TIME, ARCHIVE_EXTRACT_PERM] {
        compare_write(&format!("dirs{flags}"), &specs, flags, |_| {});
    }
}

#[test]
fn hardlink_edge_cases() {
    let specs = vec![
        Spec::file("f", 0o644, b"data"),
        Spec::hardlink("h1", "f"),
        Spec::hardlink("h2", "h1"),
        Spec::hardlink("missing", "nonexistent"),
        Spec::hardlink("f", "h1"),
    ];
    compare_write("hardlinks", &specs, STD, |_| {});
    compare_write(
        "hardlinks-unlink",
        &specs,
        STD | ARCHIVE_EXTRACT_UNLINK,
        |_| {},
    );
}

#[test]
fn long_and_odd_names() {
    let long = "n".repeat(200);
    let deep = (0..40)
        .map(|_| "dd".to_string())
        .collect::<Vec<_>>()
        .join("/");
    let specs = vec![
        Spec::file(&long, 0o644, b"long"),
        Spec::file(&format!("{deep}/f"), 0o644, b"deep"),
        Spec::file("caf\u{e9} \u{65e5}\u{672c}", 0o644, b"utf8"),
        Spec::file("with space", 0o644, b"sp"),
        Spec::symlink("sl", &"t".repeat(300)),
    ];
    compare_write("names", &specs, STD, |_| {});
}

#[test]
fn modes_without_perm_flag() {
    let specs = vec![
        Spec::file("a", 0o777, b"a"),
        Spec::file("b", 0o4777, b"b"),
        Spec::file("c", 0o2755, b"c"),
        Spec::dir("d", 0o2777),
    ];
    compare_write("modes-noperm", &specs, 0, |_| {});
    compare_write("modes-perm", &specs, ARCHIVE_EXTRACT_PERM, |_| {});
}

#[test]
fn size_mismatches() {
    let mut over = Spec::file("over", 0o644, b"");
    over.size = Some(4);
    over.blocks = vec![(0, b"toolongdata".to_vec())];
    let mut under = Spec::file("under", 0o644, b"");
    under.size = Some(100);
    under.blocks = vec![(0, b"short".to_vec())];
    let mut gap = Spec::file("gap", 0o644, b"");
    gap.size = Some(100);
    gap.blocks = vec![(10, b"ab".to_vec()), (50, b"cd".to_vec())];
    compare_write("sizes", &[over, under, gap], STD, |_| {});
}
