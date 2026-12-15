//! Differential tests of the mtree reader against the C oracle.
mod xm_common;
use archive_oracle::{DataMode, ReadOptions};
use xm_common::*;

fn opts_mtree() -> ReadOptions {
    ReadOptions {
        formats: vec!["mtree".into()],
        filters: vec!["none".into()],
        ..Default::default()
    }
}

/// All formats, but only the pass-through filter: the filter bidders of the other workers' ports
/// influence read-ahead buffering (and therefore format bids), so they are not enabled here.
fn opts_all() -> ReadOptions {
    ReadOptions {
        filters: vec!["none".into()],
        ..Default::default()
    }
}

fn check(name: &str, data: &[u8], o: &ReadOptions) {
    if let Some(d) = diff_read(data, o) {
        panic!("{name}: {d}");
    }
}

#[test]
fn uu_reference_files() {
    let names = list_uu("mtree");
    assert!(names.len() >= 6, "{names:?}");
    for n in names {
        let data = uudecode_file(&n);
        for o in [opts_all(), opts_mtree()] {
            check(&n, &data, &o);
            let mut o2 = o.clone();
            o2.chunk_size = Some(7);
            check(&format!("{n} chunk7"), &data, &o2);
            let mut o3 = o.clone();
            o3.data_mode = DataMode::Read(5);
            o3.header2 = true;
            check(&format!("{n} read5"), &data, &o3);
        }
    }
}

const CORPUS: &[&str] = &[
    "#mtree\n./a type=file size=3 mode=0644 uid=1 gid=2 time=100.5\n./b type=dir\n",
    "#mtree\n/set type=file uid=18 mode=0123 gid=0\nfile size=3\n",
    "#mtree\n/set type=file mode=0644\n/set uname=root gname=wheel\na size=1\nb size=2 mode=0600\n/unset uname\nc size=3\n/unset all\nd type=file\n",
    "#mtree\n/set type=dir\n. type=dir\ndir1 type=dir\n    sub type=file size=1\n..\n    file2 type=file\n..\ndir2\n..\n",
    "#mtree\na type=file size=10 \\\n  mode=0755 \\\n  time=1.0\nb type=file\n",
    "#mtree\n# comment\n\n   \na\\040b type=file\na\\sc type=file\nd\\x type=file\n\\101\\102 type=file\n\\0 type=file\ne\\012f type=file\n",
    "#mtree\nx type=file link=a\\040b contents=foo\\040bar\n",
    "#mtree\nl type=link link=target\nl2 type=link link=\n",
    "#mtree\ncdev type=char device=native,10,20\nbdev type=block device=linux,8,1\nfdev type=char device=bsdos,1,2,3\nndev type=block device=netbsd,5,6\nrdev type=char device=0x1234\nodev type=char device=12345\n",
    "#mtree\nd1 type=char device=freebsd,10,20\nd2 type=char device=ultrix,1,2\nd3 type=char device=386bsd,1,2\nd4 type=char device=bsdos,1,2\nd5 type=char device=unknown,1,2\nd6 type=char device=linux,1\nd7 type=char device=linux,1,2,3,4\nd8 type=char device=linux,,2\nd9 type=char device=linux,1,2,\nd10 type=char device=linux,300,2\nd11 type=char device=linux,1,300\nd12 type=char device=native,70000,5\nd13 type=char device=netbsd,5000,1\nd14 type=char device=freebsd,300,1\n",
    "#mtree\nf type=file md5=00112233445566778899aabbccddeeff sha1=00112233445566778899aabbccddeeff00112233 rmd160digest=00112233445566778899aabbccddeeff00112233 sha256=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n",
    "#mtree\nf type=file sha384=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff sha512digest=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n",
    "#mtree\nf type=file md5=00112233445566778899aabbccddeef\ng type=file md5=00112233445566778899aabbccddeeFF\nh type=file sha1=zz112233445566778899aabbccddeeff00112233\n",
    "#mtree\nf type=file nochange optional ignore tags=a,b cksum=123 inode=5 nlink=3 resdevice=native,1,2 flags=uchg,nodump\n",
    "#mtree\nf type=file time=1234567890.123456789 size=0x10\ng type=file time=-5.1 size=-3\nh type=file time=99999999999999999999 size=99999999999999999999\ni type=file time=1.99999999999 uid=-1\nj type=file time=1.-4\n",
    "#mtree\nf type=bogus\ng type=file\nh\ni type=fifo\nj type=socket\nk type=block\nl type=char\n",
    "#mtree\nf type=file unknownkey=3\ng type=file mode=abc\nh type=file mode=0x1ff\ni type=file mode=7777\nj type=file mode=\n",
    "#mtree\nf mode=0644\n",
    "#mtree\n/set\n/set type=file\n/set foo\n/set  a=1 b\nf\n/set type=dir\ng\n",
    "#mtree\n/unset type=file\n",
    "#mtree\n/unset all\n/unset\nf type=file\n/unsetx type=file\n",
    "#mtree\n/setx type=file\n",
    "#mtree\n/bogus\n",
    "#mtree\r\n/set type=file\r\na size=1\r\nb size=2 \\\r\n  mode=0644\r\n",
    "type=file\n",
    "a type=file size=1\nb type=file size=2\nc type=file size=3\nd type=file\n",
    "a type=file size=1\nb type=file size=2\nc type=file size=3\nd type=dir\n",
    "./a type=file size=1\n./a type=file size=2 mode=0600\n./b type=dir\n./b type=dir uid=5\n",
    "a type=file size=1\na type=file size=2\n",
    "./.dotdir type=dir\n./x/y/z type=file size=2\nx/y type=dir\nx/y/z type=file size=4\n",
    ". type=dir\n./a type=file\n",
    "#mtree\n  \t a type=file size=1\n\ta2 type=file\n",
    "#mtree\nname-with-#hash type=file\nx type=file # trailing comment\ny type=file\n",
    "#mtree\nx type=file \\\n# comment continuation\n  size=3\ny type=file\n",
    "#mtree\n/set type=file\na \\\n size=1 \\\n mode=0755\n",
    "#mtree\nfoo/bar uid=1 gid=2 mode=0644 type=file size=5\n",
    "#mtree\n  size=5 type=file  ./foo/bar\n",
    "./foo/bar type=file size=5\n./baz/qux type=file size=6\n",
    "size=5 type=file ./foo/bar\nsize=6 type=file ./baz/qux\nsize=7 type=file ./baz/quux\n",
    "uid=0 gid=0 mode=0755 type=dir ./a/b\nuid=0 gid=0 mode=0644 type=file size=3 ./a/b/c\nuid=0 gid=0 mode=0644 type=file size=4 ./a/b/d\n",
    "#mtree\nname\twith\ttab type=file\n",
    "#mtree\nf type=file\tsize=3\tmode=0644\n",
    "#mtree\nf type=file size=3\nbad\x01char type=file\n",
    "#mtree\nnul\0byte type=file\nf type=file\n",
    "#mtree\nf type=file size=3\n\0",
    "#mtree\nf type=file size=3",
    "#mtree\nf type=file size=3\ng type=file size=4",
    "#mtree\n\\\n",
    "#mtree\nf type=file \\",
    "#mtree\nf type=file \\\n",
    "#mtree\nf\\\ng type=file\n",
    "#mtree\n..\n..\na type=dir\n..\n..\n",
    "#mtree\na type=dir\nb type=file\n..\nc type=file\n",
    "#mtree\na/b type=dir\n..\nc type=file\n",
    "",
    "\n\n\n",
    "#mtree\n",
    "#mtree",
    "# not mtree\n",
    "/set type=file\n",
    "#mtree\nf type=file uname=bob gname=\ng type=file uname=a\\040b\n",
    "#mtree\nf type=file flags=uchg\ng type=file flags=none\nh type=file flags=nodump,schg,bogus\n",
    "#mtree\nf type=file contents=/nonexistent/path\n",
    "#mtree\nf type=file nlink=0x10 inode=0x20 size=0xff\n",
];

#[test]
fn corpus() {
    for (i, c) in CORPUS.iter().enumerate() {
        for o in [opts_all(), opts_mtree()] {
            check(&format!("corpus[{i}] {c:?}"), c.as_bytes(), &o);
            let mut o2 = o.clone();
            o2.chunk_size = Some(3);
            check(&format!("corpus[{i}] chunk3 {c:?}"), c.as_bytes(), &o2);
        }
    }
}

fn corpus_all() -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = CORPUS.iter().map(|s| s.as_bytes().to_vec()).collect();
    for n in list_uu("mtree") {
        v.push(load_uu(&n));
    }
    v
}

#[test]
fn mutations() {
    let corpus = corpus_all();
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut n = 0;
    for round in 0..3000 {
        let base = &corpus[rng.below(corpus.len())];
        let m = mutate(base, &mut rng);
        let mut o = opts_mtree();
        if round % 5 == 0 {
            o.chunk_size = Some(1 + rng.below(40));
        }
        if let Some(d) = diff_read(&m, &o) {
            let _ = std::fs::write(
                std::env::var("XM_DUMP").unwrap_or("/tmp/xm_fail.bin".into()),
                &m,
            );
            panic!("mutation {round}: {d}");
        }
        n += 1;
    }
    assert_eq!(n, 3000);
}

/// Random generated specs from the keyword grammar.
#[test]
fn generated() {
    let kws = [
        "type=file",
        "type=dir",
        "type=link",
        "type=fifo",
        "type=char",
        "type=block",
        "type=x",
        "size=",
        "mode=",
        "uid=",
        "gid=",
        "uname=",
        "gname=",
        "time=",
        "nlink=",
        "link=",
        "device=",
        "flags=",
        "md5=",
        "sha1=",
        "inode=",
        "optional",
        "nochange",
        "ignore",
        "tags=",
        "cksum=",
        "contents=",
        "foo",
        "resdevice=",
        "rmd160=",
    ];
    let vals = [
        "0",
        "1",
        "12",
        "0644",
        "0755",
        "abc",
        "-1",
        "x",
        "1.5",
        "1.1000000000",
        "99999999999",
        "native,1,2",
        "linux,8,1",
        "bsdos,1,2,3",
        "root",
        "a\\040b",
        "deadbeef",
        "00112233445566778899aabbccddeeff",
        "",
        "0x10",
        "uchg",
        "/tmp/x",
    ];
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for it in 0..600 {
        let mut s = String::from(if rng.below(3) == 0 { "" } else { "#mtree\n" });
        for _ in 0..(1 + rng.below(12)) {
            match rng.below(10) {
                0 => {
                    s.push_str("/set");
                    for _ in 0..rng.below(4) {
                        s.push(' ');
                        let k = kws[rng.below(kws.len())];
                        s.push_str(k);
                        if k.ends_with('=') {
                            s.push_str(vals[rng.below(vals.len())]);
                        }
                    }
                    s.push('\n');
                }
                1 => {
                    s.push_str("/unset");
                    for _ in 0..rng.below(3) {
                        s.push(' ');
                        let k = kws[rng.below(kws.len())];
                        s.push_str(k.trim_end_matches('='));
                    }
                    if rng.below(4) == 0 {
                        s.push_str(" all");
                    }
                    s.push('\n');
                }
                2 => s.push_str("..\n"),
                _ => {
                    let names = [
                        "a", "b", "./c", "d/e", "f g", "h\\040i", ".", "..", "x/y/z", "a",
                    ];
                    s.push_str(names[rng.below(names.len())].replace(' ', "\\040").as_str());
                    for _ in 0..rng.below(7) {
                        s.push(if rng.below(10) == 0 { '\t' } else { ' ' });
                        let k = kws[rng.below(kws.len())];
                        s.push_str(k);
                        if k.ends_with('=') {
                            s.push_str(vals[rng.below(vals.len())]);
                        }
                    }
                    if rng.below(8) == 0 {
                        s.push_str(" \\\n   mode=0600");
                    }
                    s.push('\n');
                }
            }
        }
        check(
            &format!("generated {it}: {s:?}"),
            s.as_bytes(),
            &opts_mtree(),
        );
        let mut o = opts_all();
        o.chunk_size = Some(1 + rng.below(30));
        check(&format!("generated all {it}: {s:?}"), s.as_bytes(), &o);
    }
}

#[test]
fn checkfs() {
    use std::os::unix::fs::symlink;
    let base = std::env::temp_dir().join(format!("xm-mtree-checkfs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("d/sub")).unwrap();
    std::fs::write(base.join("d/f1"), b"hello world").unwrap();
    std::fs::write(base.join("d/big"), vec![7u8; 200_000]).unwrap();
    std::fs::write(base.join("d/sub/f2"), b"second").unwrap();
    std::fs::hard_link(base.join("d/f1"), base.join("d/f1-link")).unwrap();
    symlink("f1", base.join("d/sl")).unwrap();
    std::env::set_current_dir(&base).unwrap();
    let b = ".";
    let ab = base.to_str().unwrap();
    let specs = [
        format!("#mtree\n{b}/d type=dir\n{b}/d/f1 type=file\n{b}/d/f1-link type=file\n{b}/d/big type=file\n{b}/d/sub/f2 type=file size=2\n{b}/d/sl type=link\n"),
        format!("#mtree\n{b}/d/f1 type=file nochange size=3 uid=77 mode=0600 time=5\n{b}/d/missing type=file optional\n{b}/d/missing2 type=file\n"),
        format!("#mtree\n{b}/d/f1 type=dir\n{b}/d/f1 type=dir optional\n{b}/d type=file\n"),
        format!("#mtree\n/set type=file\nsomething type=file contents={ab}/d/f1\nother type=file contents={ab}/d/nonexistent\n"),
        format!("#mtree\n{b}/d/sub/f2 type=file md5=00112233445566778899aabbccddeeff\n{b}/d type=dir time=1.5\n"),
        format!("#mtree\n{b}/d type=dir\n{b}/d/sub type=dir\n{b}/d/sub/f2 type=file\n"),
        format!("#mtree\n/set type=dir\n{b}\n./d\n  ./sub\n  ..\n..\n"),
    ];
    {
        let mut o = opts_mtree();
        o.options = vec!["mtree:checkfs".into()];
        let rep = archive_oracle::read_archive(specs[0].as_bytes(), &o);
        let lens: Vec<usize> = rep.entries.iter().map(|e| e.data.len()).collect();
        assert_eq!(lens, vec![0, 11, 11, 200_000, 6, 0], "{:?}", rep.end);
    }
    for (i, s) in specs.iter().enumerate() {
        for chunk in [None, Some(5)] {
            let mut o = opts_mtree();
            o.options = vec!["mtree:checkfs".into()];
            o.chunk_size = chunk;
            if let Some(d) = diff_read(s.as_bytes(), &o) {
                panic!("checkfs spec {i}: {d}");
            }
            o.data_mode = DataMode::Read(1000);
            if let Some(d) = diff_read(s.as_bytes(), &o) {
                panic!("checkfs read spec {i}: {d}");
            }
        }
    }
    // relative specs read with the cwd set: the options string without a value disables checkfs
    let mut o = opts_mtree();
    o.options = vec!["mtree:!checkfs".into()];
    check("checkfs off", specs[0].as_bytes(), &o);
    let _ = std::fs::remove_dir_all(&base);
}
