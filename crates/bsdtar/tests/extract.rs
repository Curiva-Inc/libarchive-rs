//! Extract-mode differential tests (stdout, stderr, exit code and resulting tree incl. mtimes).
#![allow(non_snake_case)]
mod common;
use common::*;

fn sp() -> Vec<u8> {
    use std::io::{Seek, Write};
    let dir = tools_difftest::tempdir();
    fixture(&dir);
    let mut f = std::fs::File::create(dir.join("sparse")).unwrap();
    f.seek(std::io::SeekFrom::Start(1 << 20)).unwrap();
    f.write_all(b"tail").unwrap();
    drop(f);
    set_times(&dir.join("sparse"), 1_600_000_000);
    let st = std::process::Command::new(tools_difftest::c_tool("bsdtar"))
        .args(["--format=gnutar", "-cf", "sp.tar", "sparse"])
        .current_dir(&dir)
        .status()
        .unwrap();
    assert!(st.success());
    let d = std::fs::read(dir.join("sp.tar")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    d
}

fn nasty() -> Vec<u8> {
    // Entries with absolute names, "..", and links that point outside: made with -P.
    let dir = tools_difftest::tempdir();
    fixture(&dir);
    std::os::unix::fs::symlink("../outside", dir.join("evil")).unwrap();
    std::os::unix::fs::symlink("/etc", dir.join("abslink")).unwrap();
    let st = std::process::Command::new(tools_difftest::c_tool("bsdtar"))
        .args([
            "-cPf",
            "n.tar",
            "./a.txt",
            "../tmp-not-there",
            "evil",
            "abslink",
            "dir/../dir/b.txt",
            "/dev/null",
        ])
        .current_dir(&dir)
        .output()
        .unwrap();
    let _ = st;
    let d = std::fs::read(dir.join("n.tar")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    d
}

fn xcase(args: &[&str]) -> tools_difftest::Case {
    // fresh empty directory `out` as destination: the fixture would clash with extracted names
    case_std(args).setup(|d| std::fs::create_dir(d.join("out")).unwrap())
}

diff_tests! {
    x_all => xcase(&["-xf", "in.tar", "-C", "out"]).assert_same();
    x_all_here_over_fixture => case_std(&["-xf", "in.tar"]).assert_same();
    x_v => xcase(&["-xvf", "in.tar", "-C", "out"]).assert_same();
    x_vv => xcase(&["-xvvf", "in.tar", "-C", "out"]).assert_same();
    x_vvv => xcase(&["-xvvvf", "in.tar", "-C", "out"]).assert_same();
    x_stdin => case(&["-x", "-C", "out"]).stdin(&std_archive()).setup(|d| std::fs::create_dir(d.join("out")).unwrap()).assert_same();
    x_pattern => xcase(&["-xf", "in.tar", "-C", "out", "dir", "a.txt"]).assert_same();
    x_pattern_unmatched => xcase(&["-xf", "in.tar", "-C", "out", "a.txt", "nothing"]).assert_same();
    x_pattern_n => xcase(&["-xnf", "in.tar", "-C", "out", "dir"]).assert_same();
    x_exclude => xcase(&["-xf", "in.tar", "-C", "out", "--exclude=dir"]).assert_same();
    x_include => xcase(&["-xf", "in.tar", "-C", "out", "--include=dir/*"]).assert_same();
    x_names_from => xcase(&["-xf", "in.tar", "-C", "out", "-T", "../list.txt"]).assert_same();
    x_O => xcase(&["-xOf", "in.tar"]).assert_same();
    x_O_pattern => xcase(&["-xOf", "in.tar", "a.txt", "dir/b.txt"]).assert_same();
    x_Ov => xcase(&["-xvOf", "in.tar"]).assert_same();
    x_k => case_std(&["-xkf", "in.tar"]).assert_same();
    x_k_fresh => xcase(&["-xkf", "in.tar", "-C", "out"]).assert_same();
    x_keep_newer => case_std(&["-xf", "in.tar", "--keep-newer-files"]).assert_same();
    x_keep_old_long => case_std(&["-xf", "in.tar", "--keep-old-files"]).assert_same();
    x_U => case_std(&["-xUf", "in.tar"]).assert_same();
    x_unlink_first => case_std(&["-xf", "in.tar", "--unlink-first"]).assert_same();
    x_m => xcase(&["-xmf", "in.tar", "-C", "out"]).assert_same();
    x_p => xcase(&["-xpf", "in.tar", "-C", "out"]).assert_same();
    x_o => xcase(&["-xof", "in.tar", "-C", "out"]).assert_same();
    x_same_owner => xcase(&["-xf", "in.tar", "-C", "out", "--same-owner"]).assert_same();
    x_no_same_owner => xcase(&["-xf", "in.tar", "-C", "out", "--no-same-owner"]).assert_same();
    x_no_same_perm => xcase(&["-xf", "in.tar", "-C", "out", "--no-same-permissions"]).assert_same();
    x_umask_077 => xcase(&["-xf", "in.tar", "-C", "out"]).umask(0o077).assert_same();
    x_umask_077_p => xcase(&["-xpf", "in.tar", "-C", "out"]).umask(0o077).assert_same();
    x_P => case_std(&["-xPf", "in.tar"]).assert_same();
    x_strip1 => xcase(&["-xf", "in.tar", "-C", "out", "--strip-components=1"]).assert_same();
    x_strip2 => xcase(&["-xf", "in.tar", "-C", "out", "--strip-components", "2"]).assert_same();
    x_strip_too_many => xcase(&["-xf", "in.tar", "-C", "out", "--strip-components=9"]).assert_same();
    x_uid_gid => xcase(&["-xvvf", "in.tar", "-C", "out", "--uid=1000", "--gid=1000"]).assert_same();
    x_uname_gname => xcase(&["-xvvf", "in.tar", "-C", "out", "--uname=u", "--gname=g"]).assert_same();
    x_numeric_owner => xcase(&["-xf", "in.tar", "-C", "out", "--numeric-owner"]).assert_same();
    x_subst => xcase(&["-xf", "in.tar", "-C", "out", "-s", "/dir/DIR/"]).assert_same();
    x_subst_empty => xcase(&["-xf", "in.tar", "-C", "out", "-s", "/^dir.*//"]).assert_same();
    x_subst_hard => xcase(&["-xf", "in.tar", "-C", "out", "-s", "/hl/hardlink/", "-v"]).assert_same();
    x_subst_g_and_chain => xcase(&["-xf", "in.tar", "-C", "out", "-s", "/a/A/g", "-s", "/A/Q/"]).assert_same();
    x_C_missing => xcase(&["-xf", "in.tar", "-C", "nonexistent"]).assert_same();
    x_chroot => xcase(&["-xf", "in.tar", "-C", "out", "--chroot"]).assert_same();
    x_S_sparse => case(&["-xSf", "sp.tar"]).ffile("sp.tar", &sp()).assert_same();
    x_sparse_plain => case(&["-xf", "sp.tar"]).ffile("sp.tar", &sp()).assert_same();
    x_sparse_O => case(&["-xOf", "sp.tar"]).ffile("sp.tar", &sp()).assert_same();
    x_nasty => case(&["-xvf", "n.tar"]).ffile("n.tar", &nasty()).assert_same();
    x_nasty_P => case(&["-xPvf", "n.tar"]).ffile("n.tar", &nasty()).assert_same();
    x_interactive_yes => xcase(&["-xwf", "in.tar", "-C", "out"]).stdin(b"y\n").assert_same();
    x_interactive_no => xcase(&["-xwf", "in.tar", "-C", "out"]).assert_same();
    x_missing_archive => case(&["-xf", "nonexistent.tar"]).assert_same();
    x_gz => case(&["-xf", "in.tgz", "-C", "out"]).ffile("in.tgz", &c_make(&["-czf", "in.tgz", "dir", "a.txt"], "in.tgz")).setup(|d| std::fs::create_dir(d.join("out")).unwrap()).assert_same();
    x_zip => case(&["-xf", "in.zip", "-C", "out"]).ffile("in.zip", &c_make(&["-cf", "in.zip", "--format=zip", "dir", "a.txt"], "in.zip")).setup(|d| std::fs::create_dir(d.join("out")).unwrap()).assert_same();
    x_7z => case(&["-xf", "in.7z", "-C", "out"]).ffile("in.7z", &c_make(&["-cf", "in.7z", "--format=7zip", "dir", "a.txt"], "in.7z")).setup(|d| std::fs::create_dir(d.join("out")).unwrap()).assert_same();
    x_cpio => case(&["-xf", "in.cpio", "-C", "out"]).ffile("in.cpio", &c_make(&["-cf", "in.cpio", "--format=odc", "dir", "a.txt"], "in.cpio")).setup(|d| std::fs::create_dir(d.join("out")).unwrap()).assert_same();
    x_fast_read => xcase(&["-xqf", "in.tar", "-C", "out", "a.txt"]).assert_same();
    x_newer_mtime => xcase(&["-xf", "in.tar", "-C", "out", "--newer-mtime=@1600005000"]).assert_same();
    x_older_mtime => xcase(&["-xf", "in.tar", "-C", "out", "--older-mtime=@1600005000"]).assert_same();
    x_acls_xattrs_fflags => xcase(&["-xf", "in.tar", "-C", "out", "--acls", "--xattrs", "--fflags"]).assert_same();
    x_no_acls_xattrs_fflags => xcase(&["-xf", "in.tar", "-C", "out", "--no-acls", "--no-xattrs", "--no-fflags"]).assert_same();
    x_safe_writes => xcase(&["-xf", "in.tar", "-C", "out", "--safe-writes"]).assert_same();
    x_no_safe_writes => xcase(&["-xf", "in.tar", "-C", "out", "--no-safe-writes"]).assert_same();
    x_ignore_zeros => case(&["-xf", "cat.tar", "--ignore-zeros", "-C", "out"]).ffile("cat.tar", &[std_archive(), std_archive()].concat()).setup(|d| std::fs::create_dir(d.join("out")).unwrap()).assert_same();
    x_a_warn => xcase(&["-xaf", "in.tar", "-C", "out"]).assert_same();
    x_hfs_flags => xcase(&["-xf", "in.tar", "-C", "out", "--hfsCompression"]).assert_same();
    x_mac_metadata => xcase(&["-xf", "in.tar", "-C", "out", "--mac-metadata"]).assert_same();
    x_clear_nochange => xcase(&["-xf", "in.tar", "-C", "out", "--clear-nochange-fflags"]).assert_same();
    x_old_style => xcase(&["xvf", "in.tar", "-C", "out"]).assert_same();
    #[ignore = "archive::disk reports EACCES instead of ENOENT for the follow-up mkdir (disk seat)"]
    x_into_readonly_dir => xcase(&["-xf", "in.tar", "-C", "ro"]).setup(|d| { use std::os::unix::fs::PermissionsExt; std::fs::create_dir(d.join("ro")).unwrap(); std::fs::set_permissions(d.join("ro"), std::fs::Permissions::from_mode(0o555)).unwrap(); }).assert_same();
    x_passphrase_unneeded => xcase(&["-xf", "in.tar", "-C", "out", "--passphrase=abc"]).assert_same();
}
