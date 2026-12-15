//! Command line, usage, help and error-message differential tests.
#![allow(non_snake_case)]
mod common;
use common::*;

// Output files are created "now" by each tool: only contents are compared.
fn case(args: &[&str]) -> tools_difftest::Case {
    common::case(args).compare_mtime(false)
}

fn same(args: &[&str]) -> tools_difftest::Outcome {
    case(args).assert_same()
}

diff_tests! {
    no_args => same(&[]);
    help => same_nv(&["--help"]);
    help_abbrev => same_nv(&["--he"]);
    dash_h_alone => same_nv(&["-h"]);
    dash_h_with_mode => same(&["-tfh", "x"]);
    unknown_short => same(&["-Q"]);
    unknown_long => same(&["--bogus"]);
    ambiguous_long => same(&["--no"]);
    ambiguous_l => same(&["--l"]);
    long_no_arg_allowed => same(&["--create=1"]);
    long_needs_arg => same(&["--file"]);
    short_needs_arg => same(&["-f"]);
    old_style_needs_arg => same(&["xf"]);
    old_style_unknown => same(&["cQ"]);
    dash_w_option => same(&["-W", "create", "-f", "x.tar", "a.txt"]);
    dash_w_bad => same(&["-W", "bogus"]);
    no_mode => same(&["-v"]);
    two_modes => same(&["-cx"]);
    two_modes_tx => same(&["-t", "-x"]);
    create_no_files => same(&["-cf", "x.tar"]);
    bad_b_zero => same(&["-b0", "-cf", "x.tar", "a.txt"]);
    bad_b_big => same(&["-b", "9000", "-cf", "x.tar", "a.txt"]);
    bad_b_text => same(&["-b", "12x", "-cf", "x.tar", "a.txt"]);
    good_b => same(&["-b", "2", "-cf", "x.tar", "a.txt"]);
    empty_c => same(&["-cf", "x.tar", "-C", "", "a.txt"]);
    empty_c_long => same(&["-cf", "x.tar", "--directory=", "a.txt"]);
    bad_uid => same(&["-cf", "x.tar", "--uid=abc", "a.txt"]);
    bad_uid_neg => same(&["-cf", "x.tar", "--uid=-1", "a.txt"]);
    bad_gid => same(&["-cf", "x.tar", "--gid=", "a.txt"]);
    bad_owner_colon => same(&["-cf", "x.tar", "--owner=bob:", "a.txt"]);
    bad_owner_num => same(&["-cf", "x.tar", "--owner=bob:xyz", "a.txt"]);
    bad_group_colon => same(&["-cf", "x.tar", "--group=g:", "a.txt"]);
    bad_group_num => same(&["-cf", "x.tar", "--group=g:q", "a.txt"]);
    bad_strip => same(&["-xf", "x.tar", "--strip-components=-1"]);
    bad_strip2 => same(&["-xf", "x.tar", "--strip-components=zz"]);
    clamp_without_mtime => same(&["-cf", "x.tar", "--clamp-mtime", "a.txt"]);
    bad_mtime => same(&["-cf", "x.tar", "--mtime=garbage-date", "a.txt"]);
    two_compressions => same(&["-czj", "-f", "x.tar", "a.txt"]);
    two_compressions_long => same(&["-c", "--lzma", "--zstd", "-f", "x.tar", "a.txt"]);
    two_compressions_mixed => same(&["-c", "-z", "--xz", "-f", "x.tar", "a.txt"]);
    uu_and_b64 => same(&["-c", "--uuencode", "--b64encode", "-f", "x.tar", "a.txt"]);
    a_in_extract => same(&["-xaf", "x.tar"]);
    a_in_list => same(&["-taf", "x.tar"]);
    z_in_append => same(&["-rzf", "x.tar", "a.txt"]);
    o_in_list => same(&["-tof", "x.tar"]);
    big_o_in_create => same(&["-cOf", "x.tar", "a.txt"]);
    big_u_in_list => same(&["-tUf", "x.tar"]);
    format_in_extract => same(&["-x", "--format=ustar", "-f", "x.tar"]);
    h_in_extract => same(&["-xHf", "x.tar"]);
    fast_read_in_create => same(&["-cqf", "x.tar", "a.txt"]);
    one_fs_in_extract => same(&["-x", "--one-file-system", "-f", "x.tar"]);
    check_links_in_extract => same(&["-x", "--check-links", "-f", "x.tar"]);
    acls_in_list => same(&["-t", "--acls", "-f", "x.tar"]);
    multiple_options_warning => same(&["-cf", "x.tar", "--options=a", "--options=b", "a.txt"]);
    multiple_T => same(&["-cf", "x.tar", "-T", "list.txt", "-T", "list.txt"]);
    missing_archive_t => same(&["-tf", "nonexistent.tar"]);
    missing_archive_x => same(&["-xf", "nonexistent.tar"]);
    missing_file_create => same(&["-cf", "x.tar", "nonexistent"]);
    exclude_bad_empty => same(&["-cf", "x.tar", "--exclude=", "a.txt"]);
    newer_bad_date => same(&["-cf", "x.tar", "--newer-mtime=not a date at all", "a.txt"]);
    newer_than_missing => same(&["-cf", "x.tar", "--newer-mtime-than=nofile", "a.txt"]);
    exclude_from_missing => same(&["-cf", "x.tar", "-X", "nofile", "a.txt"]);
    files_from_missing => same(&["-cf", "x.tar", "-T", "nofile"]);
    unknown_format => same(&["-cf", "x.tar", "--format=bogus", "a.txt"]);
    unsupported_filter => same(&["-cf", "x.tar", "--lrzip", "a.txt"]);
    passphrase_ignored => same(&["-cf", "x.tar", "--passphrase=pw", "a.txt"]);
    bad_options => same(&["-cf", "x.tar", "--options=bogus-module:opt=1", "a.txt"]);
    append_no_file => same(&["-rf", "nonexistent.tar"]);
    append_to_stdout => same(&["-r", "a.txt"]);
    append_not_regular => same(&["-rf", "dir", "a.txt"]);
    append_compressed => same(&["-rf", "in.tar.gz", "a.txt"]);
}

#[test]
fn version_prefix() {
    let (c, r) = case(&["--version"]).run();
    assert_eq!(r.code, Some(0));
    assert!(String::from_utf8_lossy(&r.stdout).starts_with("bsdtar 3.8.4 - libarchive 3.8.4"));
    assert!(String::from_utf8_lossy(&c.stdout).starts_with("bsdtar 3.8.4 - libarchive 3.8.4"));
    assert!(r.stdout.ends_with(b" \n"));
}

#[test]
fn version_via_help_tail() {
    // --help prints the help text and then the version line; compare all but the version line.
    let (c, r) = case(&["--help"]).run();
    let strip = |o: &tools_difftest::Outcome| {
        let s = String::from_utf8_lossy(&o.stdout).into_owned();
        s.lines()
            .take_while(|l| !l.starts_with("bsdtar 3.8.4 - "))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(strip(&c), strip(&r));
}
