//! List-mode differential tests.
#![allow(non_snake_case)]
mod common;
use common::*;

fn std_tar() -> Vec<u8> {
    std_archive()
}

diff_tests! {
    t_plain => case_std(&["-tf", "in.tar"]).assert_same();
    t_stdin => case(&["-t"]).stdin(&std_tar()).assert_same();
    t_stdin_dash => case(&["-tf", "-"]).stdin(&std_tar()).assert_same();
    t_v => case_std(&["-tvf", "in.tar"]).assert_same();
    t_vv => case_std(&["-tvvf", "in.tar"]).assert_same();
    t_vvv => case_std(&["-tvvvf", "in.tar"]).assert_same();
    t_long_list => case_std(&["--list", "--verbose", "--file", "in.tar"]).assert_same();
    t_pattern => case_std(&["-tf", "in.tar", "a.txt", "dir"]).assert_same();
    t_pattern_glob => case_std(&["-tf", "in.tar", "dir/*.txt"]).assert_same();
    t_pattern_unmatched => case_std(&["-tf", "in.tar", "a.txt", "nothere", "nothere2"]).assert_same();
    t_pattern_n => case_std(&["-tnf", "in.tar", "dir"]).assert_same();
    t_pattern_no_n => case_std(&["-tf", "in.tar", "dir"]).assert_same();
    t_exclude => case_std(&["-tf", "in.tar", "--exclude=dir*"]).assert_same();
    t_exclude_vcs => case_std(&["-tf", "in.tar", "--exclude-vcs"]).assert_same();
    t_include => case_std(&["-tf", "in.tar", "--include=a.txt"]).assert_same();
    t_exclude_from => case_std(&["-tf", "in.tar", "-X", "ex.lst"]).ffile("ex.lst", b"a.txt\nempty\n").assert_same();
    t_names_from => case_std(&["-tf", "in.tar", "-T", "list.txt"]).assert_same();
    t_names_from_null => case_std(&["-tf", "in.tar", "--null", "-T", "nl"]).ffile("nl", b"a.txt\0empty\0").assert_same();
    t_fast_read => case_std(&["-tqf", "in.tar", "a.txt"]).assert_same();
    t_fast_read_unmatched => case_std(&["-tqf", "in.tar", "nope"]).assert_same();
    t_O_to_stderr => case_std(&["-tOf", "in.tar"]).assert_same();
    t_Ov => case_std(&["-tvOf", "in.tar"]).assert_same();
    t_newer_mtime => case_std(&["-tf", "in.tar", "--newer-mtime=@1600005000"]).assert_same();
    t_older_mtime => case_std(&["-tf", "in.tar", "--older-mtime=@1600005000"]).assert_same();
    t_numeric_owner => case_std(&["-tvf", "in.tar", "--numeric-owner"]).assert_same();
    t_uid_gid => case_std(&["-tvf", "in.tar", "--uid=1234", "--gid=4321"]).assert_same();
    t_uname_gname => case_std(&["-tvf", "in.tar", "--uname=bob", "--gname=grp"]).assert_same();
    t_owner_group => case_std(&["-tvf", "in.tar", "--owner=zed:99", "--group=wheel:98"]).assert_same();
    t_gz => case(&["-tvf", "in.tgz"]).ffile("in.tgz", &c_make(&["-czf", "in.tgz", "dir", "a.txt"], "in.tgz")).assert_same();
    t_bz2 => case(&["-tvf", "in.tbz"]).ffile("in.tbz", &c_make(&["-cjf", "in.tbz", "dir"], "in.tbz")).assert_same();
    t_xz => case(&["-tvf", "in.txz"]).ffile("in.txz", &c_make(&["-cJf", "in.txz", "dir"], "in.txz")).assert_same();
    t_zstd => case(&["-tvf", "in.tzst"]).ffile("in.tzst", &c_make(&["-cf", "in.tzst", "--zstd", "dir"], "in.tzst")).assert_same();
    t_lz4 => case(&["-tvf", "in.lz4"]).ffile("in.lz4", &c_make(&["-cf", "in.lz4", "--lz4", "dir"], "in.lz4")).assert_same();
    t_lzma => case(&["-tvf", "in.lzma"]).ffile("in.lzma", &c_make(&["-cf", "in.lzma", "--lzma", "dir"], "in.lzma")).assert_same();
    t_Z => case(&["-tvf", "in.Z"]).ffile("in.Z", &c_make(&["-cZf", "in.Z", "dir"], "in.Z")).assert_same();
    t_z_flag_on_plain => case_std(&["-tzf", "in.tar"]).assert_same();
    t_zip => case(&["-tvf", "in.zip"]).ffile("in.zip", &c_make(&["-cf", "in.zip", "--format=zip", "dir", "a.txt"], "in.zip")).assert_same();
    t_7z => case(&["-tvf", "in.7z"]).ffile("in.7z", &c_make(&["-cf", "in.7z", "--format=7zip", "dir", "a.txt"], "in.7z")).assert_same();
    t_cpio => case(&["-tvf", "in.cpio"]).ffile("in.cpio", &c_make(&["-cf", "in.cpio", "--format=newc", "dir", "a.txt"], "in.cpio")).assert_same();
    t_ar => case(&["-tvf", "in.ar"]).ffile("in.ar", &c_make(&["-cf", "in.ar", "--format=ar", "a.txt", "x.sh"], "in.ar")).assert_same();
    t_mtree => case(&["-tvf", "in.mtree"]).ffile("in.mtree", &c_make(&["-cf", "in.mtree", "--format=mtree", "dir", "a.txt"], "in.mtree")).assert_same();
    t_vvv_format => case_std(&["-tvvvf", "in.tar"]).assert_same();
    t_empty_file => case(&["-tf", "zero.txt"]).assert_same();
    t_garbage => case(&["-tf", "big.txt"]).assert_same();
    t_truncated => case(&["-tvf", "cut.tar"]).ffile("cut.tar", &std_tar()[..1500]).assert_same();
    t_truncated_x => case(&["-xf", "cut.tar"]).ffile("cut.tar", &std_tar()[..1500]).assert_same();
    t_ignore_zeros => case(&["-tf", "cat.tar", "--ignore-zeros"]).ffile("cat.tar", &[std_tar(), std_tar()].concat()).assert_same();
    t_concatenated => case(&["-tf", "cat.tar"]).ffile("cat.tar", &[std_tar(), std_tar()].concat()).assert_same();
    t_block_size => case_std(&["-tf", "in.tar", "-b", "1"]).assert_same();
    t_options_read => case_std(&["-tf", "in.tar", "--options=read_concatenated_archives"]).assert_same();
    t_options_bad => case_std(&["-tf", "in.tar", "--options=bogus:x=1"]).assert_same();
    t_env_reader => case_std(&["-tf", "in.tar"]).env("TAR_READER_OPTIONS", "tar:compat-2x").assert_same();
    t_env_reader_bad => case_std(&["-tf", "in.tar"]).env("TAR_READER_OPTIONS", "tar:bogus").assert_same();
    t_old_style => case_std(&["tvf", "in.tar"]).assert_same();
    t_old_style_bf => case_std(&["tbf", "2", "in.tar"]).assert_same();
    t_old_then_new => case_std(&["tf", "in.tar", "-v"]).assert_same();
    t_interactive_ignored => case_std(&["-twf", "in.tar"]).assert_same();
    t_sparse => case(&["-tvf", "sp.tar"]).ffile("sp.tar", &c_make_sparse()).assert_same();
    t_gnutar_sparse => case(&["-tvf", "sp.tar"]).ffile("sp.tar", &c_make_sparse_gnu()).assert_same();
    t_dash_dash => case_std(&["-tf", "in.tar", "--", "-a"]).assert_same();
    t_subst => case_std(&["-tf", "in.tar", "-s", "/a/b/"]).assert_same();
    t_uppercase_locale => case_std(&["-tvf", "in.tar"]).env("LC_ALL", "en_US.UTF-8").assert_same();
    t_utf8_names => case(&["-tf", "u.tar"]).ffile("u.tar", &c_make_utf8()).env("LC_ALL", "C.UTF-8").assert_same();
    t_utf8_names_c_locale => case(&["-tvf", "u.tar"]).ffile("u.tar", &c_make_utf8()).assert_same();
    t_control_chars => case(&["-tvf", "u.tar"]).ffile("u.tar", &c_make_ctrl()).assert_same();
}

fn c_make_sparse() -> Vec<u8> {
    make_with_setup(&["-cf", "sp.tar", "sparse"], "sp.tar")
}
fn c_make_sparse_gnu() -> Vec<u8> {
    make_with_setup(&["-cf", "sp.tar", "--format=gnutar", "sparse"], "sp.tar")
}
fn c_make_utf8() -> Vec<u8> {
    make_with_setup(&["-cf", "u.tar", "caf\u{e9}.txt", "d\u{fc}r"], "u.tar")
}
fn c_make_ctrl() -> Vec<u8> {
    make_with_setup(&["-cf", "u.tar", "ctl\u{1}x\u{7}y", "back\\slash"], "u.tar")
}

/// Run the C bsdtar in a fixture directory extended with odd files.
fn make_with_setup(args: &[&str], out: &str) -> Vec<u8> {
    use std::io::{Seek, Write};
    let dir = tools_difftest::tempdir();
    fixture(&dir);
    let mut f = std::fs::File::create(dir.join("sparse")).unwrap();
    f.seek(std::io::SeekFrom::Start(1 << 20)).unwrap();
    f.write_all(b"tail").unwrap();
    drop(f);
    std::fs::write(dir.join("caf\u{e9}.txt"), b"x").unwrap();
    std::fs::create_dir(dir.join("d\u{fc}r")).unwrap();
    std::fs::write(dir.join("ctl\u{1}x\u{7}y"), b"x").unwrap();
    std::fs::write(dir.join("back\\slash"), b"x").unwrap();
    for n in [
        "sparse",
        "caf\u{e9}.txt",
        "d\u{fc}r",
        "ctl\u{1}x\u{7}y",
        "back\\slash",
    ] {
        set_times(&dir.join(n), 1_600_000_000);
    }
    let st = std::process::Command::new(tools_difftest::c_tool("bsdtar"))
        .args(args)
        .current_dir(&dir)
        .env("LC_ALL", "C")
        .status()
        .unwrap();
    assert!(st.success());
    let d = std::fs::read(dir.join(out)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    d
}
