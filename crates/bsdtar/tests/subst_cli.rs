//! `-s` substitution differential tests: the C bsdtar against the Rust bsdtar on the real CLI
//! (list, create and extract, with symlink / hardlink targets, `p` printing and bad rules).
#![allow(non_snake_case)]
mod common;
use common::*;

fn case(args: &[&str]) -> tools_difftest::Case {
    common::case(args).compare_mtime(false)
}

diff_tests! {
    list_plain => case_std(&["-tf", "in.tar", "-s", ",a,b,"]).assert_same();
    list_global => case_std(&["-tf", "in.tar", "-s", ",[aeiou],_,g"]).assert_same();
    list_verbose_links => case_std(&["-tvf", "in.tar", "-s", ",a,X,"]).assert_same();
    list_groups => case_std(&["-tf", "in.tar", "-s", r",\(.*\)/\(.*\),\2/\1,"]).assert_same();
    list_anchor_begin => case_std(&["-tf", "in.tar", "-s", ",^,pre/,"]).assert_same();
    list_anchor_global => case_std(&["-tf", "in.tar", "-s", ",^,pre/,g"]).assert_same();
    list_zero_len_global => case_std(&["-tf", "in.tar", "-s", ",x*,-,g"]).assert_same();
    list_tilde => case_std(&["-tf", "in.tar", "-s", ",a,[~],g"]).assert_same();
    list_escapes => case_std(&["-tf", "in.tar", "-s", r",a,\~\\\q,g"]).assert_same();
    list_two_rules => case_std(&["-tf", "in.tar", "-s", ",a,b,", "-s", ",b,c,g"]).assert_same();
    list_from_begin => case_std(&["-tf", "in.tar", "-s", ",a,b,", "-s", ",^,X,b"]).assert_same();
    list_flag_R => case_std(&["-tf", "in.tar", "-s", ",a,b,R"]).assert_same();
    list_flag_S_H => case_std(&["-tvf", "in.tar", "-s", ",a,b,SH"]).assert_same();
    list_flag_p => case_std(&["-tf", "in.tar", "-s", ",a,b,p"]).assert_same();
    list_other_delims => case_std(&["-tf", "in.tar", "-s", "|a|b|g", "-s", "#t#T#g"]).assert_same();
    list_backref_too_big => case_std(&["-tf", "in.tar", "-s", r",a,\1,"]).assert_same();
    list_no_match => case_std(&["-tf", "in.tar", "-s", ",zzz,b,"]).assert_same();
    list_patterns_after => case_std(&["-tf", "in.tar", "-s", ",a,b,", "a.txt"]).assert_same();
    err_empty => case_std(&["-tf", "in.tar", "-s", ""]).assert_same();
    err_no_delim => case_std(&["-tf", "in.tar", "-s", "abc"]).assert_same();
    err_one_delim => case_std(&["-tf", "in.tar", "-s", ",a,b"]).assert_same();
    err_bad_regex => case_std(&["-tf", "in.tar", "-s", r",\(a,b,"]).assert_same();
    err_bad_regex2 => case_std(&["-tf", "in.tar", "-s", ",[a,b,"]).assert_same();
    err_bad_flag => case_std(&["-tf", "in.tar", "-s", ",a,b,gq"]).assert_same();
    extract_plain => case_std(&["-xf", "in.tar", "-s", ",a.txt,renamed.txt,"]).assert_same();
    extract_dir => case_std(&["-xf", "in.tar", "-s", ",^dir,newdir,"]).assert_same();
    extract_verbose => case_std(&["-xvf", "in.tar", "-s", ",x,y,g"]).assert_same();
    extract_p => case_std(&["-xf", "in.tar", "-s", ",txt,text,p"]).assert_same();
    create_list => case(&["-cf", "out.tar", "-s", ",a,b,", "a.txt", "dir", "sl", "hl"]).assert_same();
    create_global => case(&["-cf", "out.tar", "-s", ",[ae],_,g", "a.txt", "dir", "empty", "sl", "hl"]).assert_same();
    create_links_only_symlink => case(&["-cf", "out.tar", "-s", ",a,b,Hr", "a.txt", "sl", "hl"]).assert_same();
    create_links_not_symlink => case(&["-cf", "out.tar", "-s", ",a,b,S", "a.txt", "sl", "hl"]).assert_same();
    create_print => case(&["-cf", "out.tar", "-s", ",a,b,p", "a.txt", "dir"]).assert_same();
}
