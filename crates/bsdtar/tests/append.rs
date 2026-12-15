//! Append (-r) and update (-u) differential tests.
#![allow(non_snake_case)]
mod common;
use common::*;

fn case(args: &[&str]) -> tools_difftest::Case {
    common::case(args).compare_mtime(false)
}

fn base(fmt: &[&str]) -> Vec<u8> {
    let mut a = vec!["-cf", "in.tar"];
    a.extend_from_slice(fmt);
    a.extend_from_slice(&["a.txt", "dir"]);
    c_make(&a, "in.tar")
}

fn rcase(fmt: &[&str], args: &[&str]) -> tools_difftest::Case {
    case(args).ffile("in.tar", &base(fmt))
}

diff_tests! {
    r_basic => rcase(&[], &["-rf", "in.tar", "x.sh", "empty"]).assert_same();
    r_v => rcase(&[], &["-rvf", "in.tar", "x.sh", "dir/sub"]).assert_same();
    r_vv => rcase(&[], &["-rvvf", "in.tar", "x.sh"]).assert_same();
    r_ustar => rcase(&["--format=ustar"], &["-rf", "in.tar", "x.sh", "hl"]).assert_same();
    r_gnutar => rcase(&["--format=gnutar"], &["-rf", "in.tar", "x.sh"]).assert_same();
    r_format_mismatch => rcase(&["--format=ustar"], &["-rf", "in.tar", "--format=gnutar", "x.sh"]).assert_same();
    r_format_same => rcase(&["--format=ustar"], &["-rf", "in.tar", "--format=ustar", "x.sh"]).assert_same();
    r_new_file => case(&["-rf", "new.tar", "a.txt"]).assert_same();
    r_new_file_format => case(&["-rf", "new.tar", "--format=ustar", "a.txt"]).assert_same();
    r_empty_file => case(&["-rf", "new.tar", "a.txt"]).ffile("new.tar", b"").assert_same();
    r_empty_file_gnutar => case(&["-rf", "new.tar", "--format=gnutar", "a.txt"]).ffile("new.tar", b"").assert_same();
    r_at_archive => rcase(&[], &["-rf", "in.tar", "@in2.tar"]).ffile("in2.tar", &std_archive()).assert_same();
    r_C => rcase(&[], &["-rf", "in.tar", "-C", "dir", "b.txt"]).assert_same();
    r_T => rcase(&[], &["-rf", "in.tar", "-T", "list.txt"]).assert_same();
    r_no_files => rcase(&[], &["-rf", "in.tar"]).assert_same();
    r_exclude => rcase(&[], &["-rf", "in.tar", "--exclude=*.o", "dir", "skip.o"]).assert_same();
    r_compressed => case(&["-rf", "in.tgz", "a.txt"]).ffile("in.tgz", &c_make(&["-czf", "in.tgz", "dir"], "in.tgz")).assert_same();
    r_compressed_missing => case(&["-rf", "in.tar", "nonexistent"]).ffile("in.tar", &base(&[])).assert_same();
    r_zip_archive => case(&["-rf", "in.zip", "a.txt"]).ffile("in.zip", &c_make(&["-cf", "in.zip", "--format=zip", "dir"], "in.zip")).assert_same();
    r_block_size => rcase(&[], &["-rf", "in.tar", "-b", "1", "x.sh"]).assert_same();
    r_cpio_archive => case(&["-rf", "in.cpio", "a.txt"]).ffile("in.cpio", &c_make(&["-cf", "in.cpio", "--format=odc", "dir"], "in.cpio")).assert_same();
    r_totals => rcase(&[], &["-rf", "in.tar", "--totals", "x.sh"]).assert_same();
    r_interactive => rcase(&[], &["-rwf", "in.tar", "x.sh"]).stdin(b"y\ny\n").assert_same();
    r_check_links => rcase(&[], &["-rf", "in.tar", "--check-links", "hl", "a.txt"]).assert_same();
    u_basic => rcase(&[], &["-uf", "in.tar", "a.txt", "dir", "x.sh"]).assert_same();
    u_newer => rcase(&[], &["-uf", "in.tar", "a.txt", "dir"]).setup(|d| set_times(&d.join("a.txt"), 1_700_000_000)).assert_same();
    u_v => rcase(&[], &["-uvf", "in.tar", "a.txt", "dir", "x.sh"]).setup(|d| set_times(&d.join("a.txt"), 1_700_000_000)).assert_same();
    u_ustar => rcase(&["--format=ustar"], &["-uf", "in.tar", "a.txt", "x.sh"]).assert_same();
    u_gnutar => rcase(&["--format=gnutar"], &["-uf", "in.tar", "x.sh"]).assert_same();
    u_no_files => rcase(&[], &["-uf", "in.tar"]).assert_same();
    u_missing_archive => case(&["-uf", "nonexistent.tar", "a.txt"]).assert_same();
    u_compressed => case(&["-uf", "in.tgz", "a.txt"]).ffile("in.tgz", &c_make(&["-czf", "in.tgz", "dir"], "in.tgz")).assert_same();
    u_to_stdout => case(&["-u", "a.txt"]).assert_same();
    u_block => rcase(&[], &["-uf", "in.tar", "-b", "4", "x.sh"]).assert_same();
    u_C => rcase(&[], &["-uf", "in.tar", "-C", "dir", "b.txt"]).assert_same();
    u_not_regular => case(&["-uf", "dir", "a.txt"]).assert_same();
}
