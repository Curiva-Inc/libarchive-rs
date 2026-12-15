//! Create-mode differential tests (archive bytes, stderr, exit code, resulting tree).
#![allow(non_snake_case)]
mod common;
use common::*;

fn case(args: &[&str]) -> tools_difftest::Case {
    common::case(args).compare_mtime(false)
}

const FILES: &[&str] = &[
    "a.txt", "dir", "empty", "x.sh", "bin.dat", "big.txt", "zero.txt", "sl", "dirlink", "hl",
];

fn with(prefix: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = prefix.iter().map(|s| s.to_string()).collect();
    v.extend(FILES.iter().map(|s| s.to_string()));
    v
}

fn bytes_same(prefix: &[&str]) {
    let v = with(prefix);
    let r: Vec<&str> = v.iter().map(|s| s.as_str()).collect();
    assert_same_bytes(&r);
}

fn listing_same(prefix: &[&str]) {
    let v = with(prefix);
    let r: Vec<&str> = v.iter().map(|s| s.as_str()).collect();
    assert_same_listing(&r);
}

macro_rules! fmt_bytes {
    ($($(#[$m:meta])* $name:ident => $opts:expr;)*) => { $( $(#[$m])* #[test] fn $name() { bytes_same(&$opts); } )* };
}
macro_rules! fmt_list {
    ($($(#[$m:meta])* $name:ident => $opts:expr;)*) => { $( $(#[$m])* #[test] fn $name() { listing_same(&$opts); } )* };
}

fmt_bytes! {
    default_paxr => ["-cf", "out.arc"];
    fmt_ustar => ["-cf", "out.arc", "--format=ustar"];
    fmt_v7tar => ["-cf", "out.arc", "--format=v7tar"];
    fmt_gnutar => ["-cf", "out.arc", "--format=gnutar"];
    fmt_paxr => ["-cf", "out.arc", "--format=paxr"];
    fmt_pax_restricted_alias => ["-cf", "out.arc", "--format", "pax restricted"];
    fmt_oldtar_o => ["-cof", "out.arc"];
    fmt_shar => ["-cf", "out.arc", "--format=shar"];
    fmt_shardump => ["-cf", "out.arc", "--format=shardump"];
    fmt_ar => ["-cf", "out.arc", "--format=ar"];
    #[ignore = "zip writer not on this branch yet"]
    fmt_zip => ["-cf", "out.arc", "--format=zip"];
    fmt_mtree => ["-cf", "out.arc", "--format=mtree"];
    fmt_raw => ["-cf", "out.arc", "--format=raw"];
    f_gzip => ["-czf", "out.arc"];
    f_bzip2 => ["-cjf", "out.arc"];
    f_xz => ["-cJf", "out.arc"];
    f_lzma => ["-cf", "out.arc", "--lzma"];
    f_lzip => ["-cf", "out.arc", "--lzip"];
    f_zstd => ["-cf", "out.arc", "--zstd"];
    f_lz4 => ["-cf", "out.arc", "--lz4"];
    f_compress => ["-cZf", "out.arc"];
    f_bunzip2_long => ["-cf", "out.arc", "--bzip2"];
    f_gzip_long => ["-cf", "out.arc", "--gzip"];
    f_xz_long => ["-cf", "out.arc", "--xz"];
    f_uuencode => ["-cf", "out.arc", "--uuencode"];
    f_b64encode => ["-cf", "out.arc", "--b64encode"];
    f_gzip_uuencode => ["-czf", "out.arc", "--uuencode"];
    f_y => ["-cyf", "out.arc"];
    f_program_cat => ["-cf", "out.arc", "--use-compress-program", "cat"];
    block_b1 => ["-cf", "out.arc", "-b", "1"];
    block_b2 => ["-cf", "out.arc", "-b", "2"];
    block_b64 => ["-cf", "out.arc", "-b64"];
    block_ustar_b3 => ["-cf", "out.arc", "--format=ustar", "-b", "3"];
    block_gzip_b4 => ["-czf", "out.arc", "-b", "4"];
    auto_tar_gz => ["-caf", "out.arc.tar.gz"];
    mtime_fixed => ["-cf", "out.arc", "--mtime=2020-01-02 03:04:05 UTC"];
    mtime_clamp => ["-cf", "out.arc", "--mtime=@1600005000", "--clamp-mtime"];
    uid_gid => ["-cf", "out.arc", "--uid=123", "--gid=456"];
    uname_gname => ["-cf", "out.arc", "--uname=bob", "--gname=staff"];
    owner_group => ["-cf", "out.arc", "--owner=bob:77", "--group=staff:88"];
    owner_num => ["-cf", "out.arc", "--owner=5", "--group=6"];
    numeric_owner => ["-cf", "out.arc", "--numeric-owner"];
    uid_only_uname_lookup => ["-cf", "out.arc", "--uid=0"];
    deref_h => ["-cf", "out.arc", "-H"];
    deref_l => ["-cf", "out.arc", "-L"];
    deref_h_long => ["-cf", "out.arc", "-h"];
    deref_dereference => ["-cf", "out.arc", "--dereference"];
    no_recursion => ["-cf", "out.arc", "-n"];
    norecurse_long => ["-cf", "out.arc", "--norecurse"];
    exclude_o => ["-cf", "out.arc", "--exclude=*.o"];
    exclude_dir => ["-cf", "out.arc", "--exclude=dir"];
    exclude_two => ["-cf", "out.arc", "--exclude=*.o", "--exclude=empty"];
    exclude_vcs => ["-cf", "out.arc", "--exclude-vcs"];
    include_only => ["-cf", "out.arc", "--include=a.txt"];
    absolute_p => ["-cPf", "out.arc"];
    strip_write => ["-cf", "out.arc", "--strip-components=1"];
    verbose_c => ["-cvf", "out.arc"];
    verbose_cvv => ["-cvvf", "out.arc"];
    totals => ["-cf", "out.arc", "--totals"];
    nodump => ["-cf", "out.arc", "--nodump"];
    read_sparse => ["-cf", "out.arc", "--read-sparse"];
    no_read_sparse => ["-cf", "out.arc", "--no-read-sparse"];
    no_xattrs => ["-cf", "out.arc", "--no-xattrs"];
    no_acls => ["-cf", "out.arc", "--no-acls"];
    no_fflags => ["-cf", "out.arc", "--no-fflags"];
    xattrs => ["-cf", "out.arc", "--xattrs"];
    options_ustar_hdrcharset => ["-cf", "out.arc", "--format=ustar", "--options=hdrcharset=UTF-8"];
    options_gzip_level => ["-czf", "out.arc", "--options=gzip:compression-level=1"];
    options_gzip_level9 => ["-czf", "out.arc", "--options=gzip:compression-level=9"];
    options_xz_level => ["-cJf", "out.arc", "--options=xz:compression-level=1"];
    #[ignore = "zip writer not on this branch yet"]
    options_zip_store => ["-cf", "out.arc", "--format=zip", "--options=zip:compression=store"];
    options_pax_none => ["-cf", "out.arc", "--format=pax", "--options=!xattr"];
    interactive_empty_stdin => ["-cwf", "out.arc"];
}

fmt_list! {
    // Formats whose bytes embed inode/ctime/now: compare what the C lister reads back.
    fmt_pax_interchange => ["-cf", "out.arc", "--format=pax"];
    fmt_posix => ["-cf", "out.arc", "--posix"];
    fmt_cpio => ["-cf", "out.arc", "--format=cpio"];
    fmt_cpio_newc => ["-cf", "out.arc", "--format=newc"];
    fmt_odc => ["-cf", "out.arc", "--format=odc"];
    fmt_iso => ["-cf", "out.arc", "--format=iso9660"];
    fmt_warc => ["-cf", "out.arc", "--format=warc"];
    #[ignore = "xar writer not on this branch yet"]
    fmt_xar => ["-cf", "out.arc", "--format=xar"];
    fmt_7zip => ["-cf", "out.arc", "--format=7zip"];
    // The synthesised "." entry carries the current time.
    fmt_mtree_classic => ["-cf", "out.arc", "--format=mtree-classic"];
    auto_cpio => ["-caf", "out.arc.cpio"];
    #[ignore = "zip writer not on this branch yet"]
    auto_zip => ["-caf", "out.arc.zip"];
    auto_7z => ["-caf", "out.arc.7z"];
}

#[test]
fn auto_compress_suffixes() {
    // `-a` picks the format/filter from the *archive name*, so the name is the output.
    // Archive bytes are compared except for formats embedding inode numbers / other host data.
    for (name, bytes) in [
        ("o.tar", true),
        ("o.tar.gz", true),
        ("o.tgz", true),
        ("o.tar.bz2", true),
        ("o.tbz2", true),
        ("o.tar.xz", true),
        ("o.txz", true),
        ("o.tar.lzma", true),
        ("o.tlz", true),
        ("o.tar.Z", true),
        ("o.taZ", true),
        ("o.tar.zst", true),
        ("o.tzst", true),
        ("o.tar.lz4", true),
        ("o.tar.lz", true),
        ("o.tar.uu", true),
        ("o.7z", false),
        ("o.cpio", false),
        ("o.shar", true),
        ("o.mtree", true),
        ("o.ar", true),
        ("o.gz", true),
        ("o.unknown", true),
    ] {
        let mut a = vec!["-caf", name];
        a.extend_from_slice(FILES);
        assert_same_named(&a, name, bytes);
    }
}

diff_tests! {
    stdout_default => case(&["-cf", "-", "a.txt", "dir"]).assert_same();
    stdout_no_f => case(&["-c", "a.txt", "dir"]).assert_same();
    stdout_gz => case(&["-czf", "-", "a.txt"]).assert_same();
    stdout_format_cpio_listing => case(&["-c", "--format=odc", "a.txt"]).assert_same();
    t_names_file => case(&["-cf", "out.tar", "-T", "list.txt"]).assert_same();
    t_names_file_null => case(&["-cf", "out.tar", "--null", "-T", "nul.lst"]).ffile("nul.lst", b"a.txt\0dir/b.txt\0").assert_same();
    t_names_stdin => case(&["-cf", "out.tar", "-T", "-"]).stdin(b"a.txt\nempty\n").assert_same();
    t_names_with_C => case(&["-cf", "out.tar", "-T", "cl.lst"]).ffile("cl.lst", b"a.txt\n-C\ndir\nb.txt\nsub\n").assert_same();
    t_names_C_missing_dir => case(&["-cf", "out.tar", "-T", "cl.lst"]).ffile("cl.lst", b"a.txt\n-C\n").assert_same();
    t_names_C_empty_dir => case(&["-cf", "out.tar", "-T", "cl.lst"]).ffile("cl.lst", b"-C\n\nx\n").assert_same();
    t_names_null_C_is_file => case(&["-cf", "out.tar", "--null", "-T", "cl.lst"]).ffile("cl.lst", b"a.txt\0-C\0").assert_same();
    t_names_crlf => case(&["-cf", "out.tar", "-T", "cl.lst"]).ffile("cl.lst", b"a.txt\r\ndir/b.txt\r\n\r\nempty\n").assert_same();
    big_i_names => case(&["-cf", "out.tar", "-I", "list.txt"]).assert_same();
    x_exclude_from => case(&["-cf", "out.tar", "-X", "ex.lst", "a.txt", "dir"]).ffile("ex.lst", b"*.o\nempty\n").assert_same();
    c_dir => case(&["-cf", "out.tar", "-C", "dir", "b.txt", "sub"]).assert_same();
    c_dir_run_in => case(&["-cf", "out.tar", "-Cdir", "b.txt"]).assert_same();
    c_twice => case(&["-cf", "out.tar", "-C", "dir", "-C", "sub", "c.txt"]).assert_same();
    c_abs_override => case(&["-cf", "out.tar", "-C", "dir", "-C", "/", "a.txt"]).assert_same();
    c_in_args => case(&["-cf", "out.tar", "a.txt", "-C", "dir", "b.txt", "-C", "..", "empty"]).assert_same();
    c_arg_missing => case(&["-cf", "out.tar", "a.txt", "-C"]).assert_same();
    c_arg_empty => case(&["-cf", "out.tar", "a.txt", "-C", ""]).assert_same();
    c_nonexistent => case(&["-cf", "out.tar", "-C", "nonexistent", "a.txt"]).assert_same();
    c_nonexistent_but_abs => case(&["-cf", "out.tar", "-C", "nonexistent", "/etc/hostname-not-there"]).assert_same();
    at_archive => case(&["-cf", "out.tar", "@in.tar", "a.txt"]).ffile("in.tar", &std_archive()).assert_same();
    at_archive_only => case(&["-cf", "out.tar", "@in.tar"]).ffile("in.tar", &std_archive()).assert_same();
    at_archive_stdin => case(&["-cf", "out.tar", "@-"]).stdin(&std_archive()).assert_same();
    at_archive_exclude => case(&["-cf", "out.tar", "--exclude=a.txt", "@in.tar"]).ffile("in.tar", &std_archive()).assert_same();
    at_archive_missing => case(&["-cf", "out.tar", "@nonexistent.tar"]).assert_same();
    at_archive_verbose => case(&["-cvvf", "out.tar", "@in.tar"]).ffile("in.tar", &std_archive()).assert_same();
    at_archive_strip => case(&["-cf", "out.tar", "--strip-components=1", "@in.tar"]).ffile("in.tar", &std_archive()).assert_same();
    at_archive_mtime => case(&["-cf", "out.tar", "--mtime=@1000000000", "@in.tar"]).ffile("in.tar", &std_archive()).assert_same();
    at_archive_passphrase => case(&["-cf", "out.tar", "--passphrase=x", "@in.tar"]).ffile("in.tar", &std_archive()).assert_same();
    at_archive_gz => case(&["-cf", "out.tar", "@in.tar.gz"]).ffile("in.tar.gz", &c_make(&["-czf", "in.tar.gz", "dir"], "in.tar.gz")).assert_same();
    at_archive_zip => case(&["-cf", "out.tar", "@in.zip"]).ffile("in.zip", &c_make(&["-cf", "in.zip", "--format=zip", "dir", "a.txt"], "in.zip")).assert_same();
    newer_mtime => case(&["-cf", "out.tar", "--newer-mtime=@1600005000", "a.txt", "dir", "empty", "x.sh"]).assert_same();
    older_mtime => case(&["-cf", "out.tar", "--older-mtime=@1600005000", "a.txt", "dir", "empty", "x.sh"]).assert_same();
    newer_mtime_than => case(&["-cf", "out.tar", "--newer-mtime-than=a.txt", "a.txt", "dir", "empty", "x.sh"]).assert_same();
    older_mtime_than => case(&["-cf", "out.tar", "--older-mtime-than=x.sh", "a.txt", "dir", "empty", "x.sh"]).assert_same();
    newer_ctime => case(&["-cf", "out.tar", "--newer-ctime=@1", "a.txt"]).assert_same();
    older_ctime => case(&["-cf", "out.tar", "--older-ctime=@1", "a.txt"]).assert_same();
    subst_simple => case(&["-cf", "out.tar", "-s", "/a.txt/renamed.txt/", "a.txt", "dir"]).assert_same();
    subst_global => case(&["-cf", "out.tar", "-s", "/b/B/g", "dir"]).assert_same();
    subst_empty_result => case(&["-cf", "out.tar", "-s", "/^a.txt$//", "a.txt", "dir"]).assert_same();
    subst_hardlink => case(&["-cf", "out.tar", "-s", "/hl/HL/", "a.txt", "hl"]).assert_same();
    subst_symlink => case(&["-cf", "out.tar", "-s", "/a.txt/z.txt/S", "a.txt", "sl"]).assert_same();
    subst_bad => case(&["-cf", "out.tar", "-s", "/a/b", "a.txt"]).assert_same();
    absolute_paths_default_warn => case(&["-cf", "out.tar", "/etc/passwd"]).assert_same();
    absolute_paths_P => case(&["-cPf", "out.tar", "/etc/passwd"]).assert_same();
    dotdot_names => case(&["-cf", "out.tar", "dir/../a.txt", "./dir//b.txt"]).assert_same();
    dup_names => case(&["-cf", "out.tar", "a.txt", "a.txt", "hl"]).assert_same();
    hardlinks_same_dir => case(&["-cf", "out.tar", "hl", "a.txt", "dir"]).assert_same();
    hardlinks_ustar => case(&["-cf", "out.tar", "--format=ustar", "hl", "a.txt"]).assert_same();
    interactive_yes => case(&["-cwf", "out.tar", "a.txt", "dir"]).stdin(b"y\ny\ny\ny\ny\ny\n").assert_same();
    interactive_no => case(&["-cwf", "out.tar", "a.txt", "dir"]).assert_same();
    unreadable_file => case(&["-cf", "out.tar", "locked", "a.txt"]).setup(|d| { use std::os::unix::fs::PermissionsExt; std::fs::write(d.join("locked"), b"x").unwrap(); set_times(&d.join("locked"), 1_600_000_000); std::fs::set_permissions(d.join("locked"), std::fs::Permissions::from_mode(0o000)).unwrap(); }).assert_same();
    fifo_and_big_name => case(&["-cf", "out.tar", "longnames"]).setup(|d| { let n = "n".repeat(120); std::fs::create_dir_all(d.join("longnames").join(&n)).unwrap(); std::fs::write(d.join("longnames").join(&n).join("f".repeat(100)), b"x").unwrap(); for p in [d.join("longnames").join(&n).join("f".repeat(100)), d.join("longnames").join(&n), d.join("longnames")] { set_times(&p, 1_600_000_000); } }).assert_same();
    long_names_ustar => case(&["-cf", "out.tar", "--format=ustar", "longnames"]).setup(|d| { let n = "n".repeat(120); std::fs::create_dir_all(d.join("longnames").join(&n)).unwrap(); set_times(&d.join("longnames").join(&n), 1_600_000_000); set_times(&d.join("longnames"), 1_600_000_000); }).assert_same();
    sparse_file => case(&["-cf", "out.tar", "sparse"]).setup(|d| { use std::io::{Seek, Write}; let mut f = std::fs::File::create(d.join("sparse")).unwrap(); f.seek(std::io::SeekFrom::Start(1 << 20)).unwrap(); f.write_all(b"tail").unwrap(); drop(f); set_times(&d.join("sparse"), 1_600_000_000); }).assert_same();
    sparse_gnutar => case(&["-cf", "out.tar", "--format=gnutar", "sparse"]).setup(|d| { use std::io::{Seek, Write}; let mut f = std::fs::File::create(d.join("sparse")).unwrap(); f.seek(std::io::SeekFrom::Start(1 << 20)).unwrap(); f.write_all(b"tail").unwrap(); drop(f); set_times(&d.join("sparse"), 1_600_000_000); }).assert_same();
    nonutf8_name => case(&["-cf", "out.tar", "a.txt"]).setup(|d| { use std::os::unix::ffi::OsStrExt; std::fs::write(d.join(std::ffi::OsStr::from_bytes(b"caf\xe9.txt")), b"x").unwrap(); set_times(&d.join(std::ffi::OsStr::from_bytes(b"caf\xe9.txt")), 1_600_000_000); }).assert_same();
    totals_with_v => case(&["-cvf", "out.tar", "--totals", "a.txt", "dir"]).assert_same();
    tmp_perms_umask => case(&["-cf", "out.tar", "a.txt"]).umask(0o077).assert_same();
    update_old_style_c => case(&["cf", "out.tar", "a.txt", "dir"]).assert_same();
    old_style_cvf => case(&["cvf", "out.tar", "a.txt"]).assert_same();
    env_writer_options => case(&["-czf", "out.tar", "a.txt"]).env("TAR_WRITER_OPTIONS", "gzip:compression-level=1").assert_same();
    env_writer_options_bad => case(&["-czf", "out.tar", "a.txt"]).env("TAR_WRITER_OPTIONS", "bogus:x=1").assert_same();
    tape_env => case(&["-c", "a.txt"]).env("TAPE", "tape.tar").assert_same();
}
