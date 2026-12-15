//! bsdunzip: list, test and extract zip archives (Info-ZIP `unzip` compatible subset).
//!
//! C: libarchive/unzip/bsdunzip.c

mod cmdline;
mod fnmatch;
mod out;
mod sys;

use std::fs::{File, OpenOptions};
use std::io::{BufRead, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use archive::entry::{AE_IFDIR, AE_IFLNK, AE_IFREG};
use archive::read::format::zip;
use libarchive_fe::api::*;
use libarchive_fe::err::{getprogname, setprogname};
use libarchive_fe::lafe_warnc;
use out::{cat, debug, error, errorx, info, printf, warning, warningx};

use cmdline::{Bsdunzip, OPTION_NONE, OPTION_VERSION};

/// `BSDUNZIP_VERSION_STRING` (CMake `${VERSION}`).
const BSDUNZIP_VERSION_STRING: &str = "3.8.4";

/// Command-line options (the C file-scope statics).
#[derive(Default)]
struct Opts {
    a_opt: bool,
    cap_c_opt: bool,
    c_opt: bool,
    d_arg: Option<Vec<u8>>,
    f_opt: bool,
    cap_o_arg: Option<Vec<u8>>,
    j_opt: bool,
    cap_l_opt: bool,
    n_opt: bool,
    o_opt: bool,
    p_opt: bool,
    cap_p_arg: Option<Vec<u8>>,
    q_opt: bool,
    t_opt: bool,
    u_opt: bool,
    v_opt: i32,
    y_str: &'static str,
    z1_opt: bool,
    version_opt: bool,
    zipinfo_mode: bool,
    tty: bool,
    exclude_mode: bool,
    include: Vec<Vec<u8>>,
    exclude: Vec<Vec<u8>>,
}

fn s(b: &[u8]) -> &[u8] {
    b
}

/// `ac(call)`: any status other than ARCHIVE_OK is fatal.
fn ac(a: &ArchiveRead, r: Status) {
    if r != Status::Ok {
        errorx(a.error_string().unwrap_or("(null)").as_bytes());
    }
}

/// `pathdup`: strip trailing slashes, optionally lowercase; `None` for NULL / empty input.
fn pathdup(o: &Opts, path: Option<&[u8]>) -> Option<Vec<u8>> {
    // C: libarchive/unzip/bsdunzip.c:222
    let path = path?;
    if path.is_empty() {
        return None;
    }
    let mut len = path.len();
    while len > 0 && path[len - 1] == b'/' {
        len -= 1;
    }
    let mut v = path[..len].to_vec();
    if o.cap_l_opt {
        v.make_ascii_lowercase();
    }
    Some(v)
}

/// `pathcat`.
fn pathcat(prefix: Option<&[u8]>, path: &[u8]) -> Vec<u8> {
    // C: libarchive/unzip/bsdunzip.c:249
    let mut v = Vec::new();
    if let Some(p) = prefix {
        v.extend_from_slice(p);
        v.push(b'/');
    }
    v.extend_from_slice(path);
    v
}

fn add_pattern(list: &mut Vec<Vec<u8>>, pattern: &[u8]) {
    // C: libarchive/unzip/bsdunzip.c:290
    debug(&cat(&[b"adding pattern '", pattern, b"'\n"]), true);
    list.push(pattern.to_vec());
}

fn match_pattern(o: &Opts, list: &[Vec<u8>], st: &[u8]) -> bool {
    // C: libarchive/unzip/bsdunzip.c:312
    list.iter()
        .any(|p| fnmatch::fnmatch(p, st, o.cap_c_opt))
}

fn accept_pathname(o: &Opts, pathname: &[u8]) -> bool {
    // C: libarchive/unzip/bsdunzip.c:333
    if !o.include.is_empty() && !match_pattern(o, &o.include, pathname) {
        return false;
    }
    if !o.exclude.is_empty() && match_pattern(o, &o.exclude, pathname) {
        return false;
    }
    true
}

fn os(p: &[u8]) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(p))
}

fn errno_of(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

fn make_dir(path: &[u8], mode: u32) {
    // C: libarchive/unzip/bsdunzip.c:350
    if let Ok(sb) = std::fs::symlink_metadata(os(path)) {
        if sb.file_type().is_dir() {
            return;
        }
        let _ = std::fs::remove_file(os(path));
    }
    if let Err(e) = std::fs::DirBuilder::new().mode(mode).create(os(path)) {
        if e.raw_os_error() != Some(libc::EEXIST) {
            error(&cat(&[b"mkdir('", path, b"')"]), errno_of(&e));
        }
    }
}

fn make_parent(path: &mut Vec<u8>) {
    // C: libarchive/unzip/bsdunzip.c:384
    let Some(sep) = path.iter().rposition(|&c| c == b'/') else {
        return;
    };
    if sep == 0 {
        return;
    }
    let tail = path.split_off(sep);
    if let Ok(sb) = std::fs::symlink_metadata(os(path)) {
        if sb.file_type().is_dir() {
            path.extend_from_slice(&tail);
            return;
        }
        let _ = std::fs::remove_file(os(path));
    }
    make_parent(path);
    let _ = std::fs::DirBuilder::new().mode(0o755).create(os(path));
    path.extend_from_slice(&tail);
}

fn extract_dir(a: &mut ArchiveRead, e: &Entry, path: &[u8]) {
    // C: libarchive/unzip/bsdunzip.c:424
    // Dropbox likes to create '/' directory entries, just ignore such junk.
    if path.is_empty() {
        return;
    }
    let mut mode = e.mode() & 0o777;
    if mode == 0 {
        mode = 0o755;
    }
    // Whack the permissions into shape (see the C comment).
    mode |= 0o700;
    if mode & 0o040 != 0 {
        mode |= 0o010;
    }
    if mode & 0o004 != 0 {
        mode |= 0o001;
    }
    info(&cat(&[b"   creating: ", path, b"/\n"]), true);
    make_dir(path, mode);
    let r = a.data_skip();
    ac(a, r);
}

const SPINNER: [u8; 4] = [b'|', b'/', b'-', b'\\'];

fn read_stdin_fgets(n: usize) -> Option<Vec<u8>> {
    // fgets(buf, n, stdin): at most n-1 bytes, stopping after a newline.
    let mut lock = std::io::stdin().lock();
    let mut out = Vec::new();
    while out.len() < n - 1 {
        let (take, done) = {
            let avail = match lock.fill_buf() {
                Ok(b) => b,
                Err(_) => break,
            };
            if avail.is_empty() {
                break;
            }
            let room = n - 1 - out.len();
            let lim = avail.len().min(room);
            match avail[..lim].iter().position(|&c| c == b'\n') {
                Some(i) => {
                    out.extend_from_slice(&avail[..=i]);
                    (i + 1, true)
                }
                None => {
                    out.extend_from_slice(&avail[..lim]);
                    (lim, false)
                }
            }
        };
        lock.consume(take);
        if done {
            break;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn read_stdin_getline() -> Option<Vec<u8>> {
    let mut v = Vec::new();
    match std::io::stdin().lock().read_until(b'\n', &mut v) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(v),
    }
}

/// `handle_existing_file`: 1 = overwrite, 0 = renamed (re-check), -1 = skip.
fn handle_existing_file(o: &mut Opts, path: &mut Vec<u8>) -> i32 {
    // C: libarchive/unzip/bsdunzip.c:468
    loop {
        {
            let mut e = std::io::stderr().lock();
            let _ = e.write_all(b"replace ");
            let _ = e.write_all(path);
            let _ = e.write_all(b"? [y]es, [n]o, [A]ll, [N]one, [r]ename: ");
            let _ = e.flush();
        }
        let Some(buf) = read_stdin_fgets(4) else {
            return stdin_err(o);
        };
        match buf[0] {
            b'A' | b'y' | b'Y' => {
                if buf[0] == b'A' {
                    o.o_opt = true;
                }
                let _ = std::fs::remove_file(os(path));
                return 1;
            }
            b'N' | b'n' => {
                if buf[0] == b'N' {
                    o.n_opt = true;
                }
                return -1;
            }
            b'r' | b'R' => {
                printf(b"New name: ");
                out::flush();
                let Some(mut line) = read_stdin_getline() else {
                    return stdin_err(o);
                };
                if line.last() == Some(&b'\n') {
                    line.pop();
                }
                *path = line;
                return 0;
            }
            _ => {}
        }
    }
}

fn stdin_err(o: &mut Opts) -> i32 {
    printf(b"NULL\n(EOF or read error, treating as \"[N]one\"...)\n");
    o.n_opt = true;
    -1
}

// C: libarchive/unzip/bsdunzip.c:540
fn byte_is_binary(x: u8) -> bool {
    x < 32 && (0xf3ffc07fu32 & (1u32 << x)) != 0
}
fn byte_is_text(x: u8) -> bool {
    x >= 32 || (0x00002600u32 & (1u32 << x)) != 0
}

fn check_binary(buf: &[u8]) -> bool {
    // C: libarchive/unzip/bsdunzip.c:543
    let mut rv = true;
    for &b in buf {
        if byte_is_binary(b) {
            return true;
        }
        if byte_is_text(b) {
            rv = false;
        }
    }
    rv
}

/// Where `extract2fd` writes: stdout (raw `write(1, ..)`) or an open file.
enum Fd<'a> {
    Stdout,
    File(&'a mut File),
}

impl Fd<'_> {
    fn write(&mut self, data: &[u8]) -> Result<(), i32> {
        match self {
            Fd::Stdout => {
                out::flush();
                sys::write_stdout(data)
            }
            Fd::File(f) => f.write_all(data).map_err(|e| errno_of(&e)),
        }
    }
}

/// `extract2fd`: returns whether the file was treated as text.
fn extract2fd(o: &Opts, a: &mut ArchiveRead, pathname: &[u8], mut fd: Fd<'_>) -> bool {
    // C: libarchive/unzip/bsdunzip.c:562
    let is_stdout = matches!(fd, Fd::Stdout);
    let mut text = o.a_opt;
    let mut warn = false;
    let mut cr = false;
    let mut buffer = [0u8; 8192];
    let werr = |e: i32| -> ! { error(&cat(&[b"write('", pathname, b"')"]), e) };

    let mut n: usize = 0;
    loop {
        if !is_stdout && o.tty && n % 4 == 0 {
            info(&[b' ', SPINNER[(n / 4) % SPINNER.len()], 8, 8], false);
        }

        let len = a.read_data(&mut buffer);
        if len < 0 {
            ac(a, status_of(len));
        }
        let len = len as usize;

        // left over CR from previous buffer
        if o.a_opt && cr {
            if len == 0 || buffer[0] != b'\n' {
                if let Err(e) = fd.write(b"\r") {
                    werr(e);
                }
            }
            cr = false;
        }

        // EOF
        if len == 0 {
            break;
        }
        let end = len;

        // Detect whether this is a text file (heuristic, see the C comment).
        if o.a_opt && n == 0 && check_binary(&buffer[..len]) {
            text = false;
        }

        // simple case
        if !o.a_opt || !text {
            if let Err(e) = fd.write(&buffer[..len]) {
                werr(e);
            }
            n += 1;
            continue;
        }

        // hard case: convert \r\n to \n (sigh...)
        let mut p = 0usize;
        while p < end {
            let mut q = p;
            while q < end {
                if !warn && byte_is_binary(buffer[q]) {
                    warningx(&cat(&[
                        pathname,
                        b" may be corrupted due to weak text file detection heuristic",
                    ]));
                    warn = true;
                }
                if buffer[q] != b'\r' {
                    q += 1;
                    continue;
                }
                if q + 1 == end {
                    cr = true;
                    break;
                }
                if buffer[q + 1] == b'\n' {
                    break;
                }
                q += 1;
            }
            if let Err(e) = fd.write(&buffer[p..q]) {
                werr(e);
            }
            p = q + 1;
        }
        n += 1;
    }

    text
}

/// A negative `archive_read_data` result as the status it encodes.
fn status_of(len: isize) -> Status {
    match len as i32 {
        -10 => Status::Retry,
        -20 => Status::Warn,
        -25 => Status::Failed,
        _ => Status::Fatal,
    }
}

fn extract_file(o: &mut Opts, a: &mut ArchiveRead, e: &Entry, path: &mut Vec<u8>) {
    // C: libarchive/unzip/bsdunzip.c:677
    let mut mode = e.mode() & 0o777;
    if mode == 0 {
        mode = 0o644;
    }
    let mtime_sec = e.mtime();
    let mtime_nsec = e.mtime_nsec();

    // look for existing file of same name
    loop {
        if let Ok(sb) = std::fs::symlink_metadata(os(path)) {
            if o.u_opt || o.f_opt {
                // check if up-to-date
                if sb.file_type().is_file()
                    && (sb.mtime() > mtime_sec
                        || (sb.mtime() == mtime_sec && sb.mtime_nsec() >= mtime_nsec))
                {
                    return;
                }
                let _ = std::fs::remove_file(os(path));
            } else if o.o_opt {
                let _ = std::fs::remove_file(os(path));
            } else if o.n_opt {
                return;
            } else {
                let check = handle_existing_file(o, path);
                if check == 0 {
                    continue;
                }
                if check == -1 {
                    return; // do not overwrite
                }
            }
        } else if o.f_opt {
            return;
        }
        break;
    }

    // process symlinks
    if let Some(linkname) = e.symlink() {
        if let Err(er) = std::os::unix::fs::symlink(os(linkname), os(path)) {
            error(&cat(&[b"symlink('", path, b"')"]), errno_of(&er));
        }
        info(&cat(&[b" extracting: ", path, b" -> ", linkname, b"\n"]), true);
        if let Err(er) = sys::lchmod(path, mode) {
            warning(&cat(&[b"Cannot set mode for '", path, b"'"]), er);
        }
        // set access and modification time
        if let Err(er) = sys::utimensat_nofollow(path, mtime_sec, mtime_nsec) {
            warning(&cat(&[b"utimensat('", path, b"')"]), er);
        }
        return;
    }

    let mut f = match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(os(path))
    {
        Ok(f) => f,
        Err(er) => error(&cat(&[b"open('", path, b"')"]), errno_of(&er)),
    };

    info(&cat(&[b" extracting: ", path]), false);

    let text = extract2fd(o, a, path, Fd::File(&mut f));

    if o.tty {
        info(b"  \x08\x08", false);
    }
    if text {
        info(b" (text)", false);
    }
    info(b"\n", true);

    // set access and modification time
    if let Err(er) = sys::futimens(&f, mtime_sec, mtime_nsec) {
        error(&cat(&[b"futimens('", path, b"')"]), er);
    }
    drop(f);
}

fn extract(o: &mut Opts, a: &mut ArchiveRead, e: &Entry) {
    // C: libarchive/unzip/bsdunzip.c:812
    let Some(pathname) = pathdup(o, e.pathname()) else {
        warningx(b"skipping empty or unreadable filename entry");
        let r = a.data_skip();
        ac(a, r);
        return;
    };
    let filetype = e.filetype();

    // sanity checks
    if pathname[0..].first() == Some(&b'/')
        || pathname.starts_with(b"../")
        || pathname.windows(4).any(|w| w == b"/../")
    {
        warningx(&cat(&[b"skipping insecure entry '", &pathname, b"'"]));
        let r = a.data_skip();
        ac(a, r);
        return;
    }

    // I don't think this can happen in a zipfile..
    if filetype != AE_IFDIR && filetype != AE_IFREG && filetype != AE_IFLNK {
        warningx(&cat(&[b"skipping non-regular entry '", &pathname, b"'"]));
        let r = a.data_skip();
        ac(a, r);
        return;
    }

    // skip directories in -j case
    if filetype == AE_IFDIR && o.j_opt {
        let r = a.data_skip();
        ac(a, r);
        return;
    }

    // apply include / exclude patterns
    if !accept_pathname(o, &pathname) {
        let r = a.data_skip();
        ac(a, r);
        return;
    }

    // apply -j and -d
    let mut realpathname = if o.j_opt {
        let q = match pathname.iter().rposition(|&c| c == b'/') {
            Some(i) => i + 1,
            None => 0,
        };
        pathcat(o.d_arg.as_deref(), &pathname[q..])
    } else {
        pathcat(o.d_arg.as_deref(), &pathname)
    };

    // ensure that parent directory exists
    make_parent(&mut realpathname);

    if filetype == AE_IFDIR {
        extract_dir(a, e, &realpathname);
    } else {
        extract_file(o, a, e, &mut realpathname);
    }
}

fn extract_stdout(o: &Opts, a: &mut ArchiveRead, e: &Entry) {
    // C: libarchive/unzip/bsdunzip.c:896
    let Some(pathname) = pathdup(o, e.pathname()) else {
        warningx(b"skipping empty or unreadable filename entry");
        let r = a.data_skip();
        ac(a, r);
        return;
    };
    let filetype = e.filetype();

    // I don't think this can happen in a zipfile..
    if filetype != AE_IFDIR && filetype != AE_IFREG && filetype != AE_IFLNK {
        warningx(&cat(&[b"skipping non-regular entry '", &pathname, b"'"]));
        let r = a.data_skip();
        ac(a, r);
        return;
    }

    // skip directories
    if filetype == AE_IFDIR {
        let r = a.data_skip();
        ac(a, r);
        return;
    }

    // apply include / exclude patterns
    if !accept_pathname(o, &pathname) {
        let r = a.data_skip();
        ac(a, r);
        return;
    }

    if o.c_opt {
        info(&cat(&[b"x ", &pathname, b"\n"]), true);
    }

    let _ = extract2fd(o, a, &pathname, Fd::Stdout);
}

fn list(o: &Opts, a: &mut ArchiveRead, e: &Entry) {
    // C: libarchive/unzip/bsdunzip.c:943
    let mtime = e.mtime();
    let fmt: &std::ffi::CStr = if o.y_str.is_empty() {
        c"%m-%d-%g %R"
    } else {
        c"%m-%d-%G %R"
    };
    let buf = sys::local_strftime(mtime, fmt);

    let pathname: &[u8] = e.pathname().unwrap_or(b"");
    let size = e.size() as u64;
    if !o.zipinfo_mode {
        if o.v_opt == 1 {
            printf(&cat(&[
                format!(" {size:>8}  ").as_bytes(),
                &buf,
                b"   ",
                pathname,
                b"\n",
            ]));
        } else if o.v_opt == 2 {
            printf(&cat(&[
                format!("{size:>8}  Stored  {size:>7}   0%  ").as_bytes(),
                &buf,
                format!("  {:08x}  ", 0u32).as_bytes(),
                pathname,
                b"\n",
            ]));
        }
    } else if o.z1_opt {
        printf(&cat(&[pathname, b"\n"]));
    }
    let r = a.data_skip();
    ac(a, r);
}

fn test(a: &mut ArchiveRead, e: &Entry) -> u64 {
    // C: libarchive/unzip/bsdunzip.c:991
    let mut error_count = 0;
    if e.filetype() == AE_IFDIR {
        return 0;
    }
    let mut buffer = [0u8; 8192];

    info(
        &cat(&[b"    testing: ", e.pathname().unwrap_or(b"(null)"), b"\t"]),
        false,
    );
    let mut len;
    loop {
        len = a.read_data(&mut buffer);
        if len <= 0 {
            break;
        }
    }
    if len < 0 {
        info(
            &cat(&[
                b" ",
                a.error_string().unwrap_or("(null)").as_bytes(),
                b"\n",
            ]),
            true,
        );
        error_count += 1;
    } else {
        info(b" OK\n", true);
    }

    // shouldn't be necessary, but it doesn't hurt
    let r = a.data_skip();
    ac(a, r);

    error_count
}

const PPBUFF_SIZE: usize = 1024;

/// `passphrase_callback`.
fn passphrase_callback(_a: &mut Archive) -> Option<String> {
    // C: libarchive/unzip/bsdunzip.c:1030
    // `lafe_readpassphrase` exits by itself on real errors; `None` means EINTR.
    libarchive_fe::passphrase::readpassphrase("\nEnter password: ", PPBUFF_SIZE)
        .map(|p| String::from_utf8_lossy(&p).into_owned())
}

fn unzip(o: &mut Opts, fname: Option<&[u8]>) {
    // C: libarchive/unzip/bsdunzip.c:1061
    let mut a = ArchiveRead::new();

    let r = zip::support(&mut a);
    ac(&a, r);

    if let Some(oa) = &o.cap_o_arg {
        let v = String::from_utf8_lossy(oa).into_owned();
        let r = a.set_format_option(Some("zip"), Some("hdrcharset"), Some(&v));
        ac(&a, r);
    }

    if let Some(pa) = &o.cap_p_arg {
        let _ = a.add_passphrase(Some(&String::from_utf8_lossy(pa)));
    } else {
        a.set_passphrase_callback(Box::new(passphrase_callback));
    }

    let fn_lossy = fname.map(|f| String::from_utf8_lossy(f).into_owned());
    let r = a.open_filename(fn_lossy.as_deref(), 8192);
    ac(&a, r);
    let fn_disp: &[u8] = fname.unwrap_or(b"(null)");
    if !o.zipinfo_mode {
        if !o.p_opt && !o.q_opt {
            printf(&cat(&[b"Archive:  ", fn_disp, b"\n"]));
        }
        let y = o.y_str.as_bytes();
        if o.v_opt == 1 {
            printf(&cat(&[b"  Length     ", y, b"Date   Time    Name\n"]));
            printf(&cat(&[b" --------    ", y, b"----   ----    ----\n"]));
        } else if o.v_opt == 2 {
            printf(&cat(&[
                b" Length   Method    Size  Ratio   ",
                y,
                b"Date   Time   CRC-32    Name\n",
            ]));
            printf(&cat(&[
                b"--------  ------  ------- -----   ",
                y,
                b"----   ----   ------    ----\n",
            ]));
        }
    }

    let mut total_size: u64 = 0;
    let mut file_count: u64 = 0;
    let mut error_count: u64 = 0;
    let mut e = Entry::new();
    loop {
        let ret = a.next_header2(&mut e);
        if ret == Status::Eof {
            break;
        }
        ac(&a, ret);
        if !o.zipinfo_mode {
            if o.t_opt {
                error_count += test(&mut a, &e);
            } else if o.v_opt != 0 {
                list(o, &mut a, &e);
            } else if o.p_opt || o.c_opt {
                extract_stdout(o, &mut a, &e);
            } else {
                extract(o, &mut a, &e);
            }
        } else if o.z1_opt {
            list(o, &mut a, &e);
        }

        total_size = total_size.wrapping_add(e.size() as u64);
        file_count += 1;
    }

    if o.zipinfo_mode {
        let y = o.y_str.as_bytes();
        let plural: &[u8] = if file_count != 1 { b"s" } else { b"" };
        if o.v_opt == 1 {
            printf(&cat(&[b" --------                   ", y, b"-------\n"]));
            printf(&cat(&[
                format!(" {total_size:>8}                   ").as_bytes(),
                y,
                format!("{file_count} file").as_bytes(),
                plural,
                b"\n",
            ]));
        } else if o.v_opt == 2 {
            printf(&cat(&[
                b"--------          -------  ---                            ",
                y,
                b"-------\n",
            ]));
            printf(&cat(&[
                format!("{total_size:>8}          {total_size:>7}   0%                            ")
                    .as_bytes(),
                y,
                format!("{file_count} file").as_bytes(),
                plural,
                b"\n",
            ]));
        }
    }

    let msg = a.error_string().map(|m| m.to_string());
    if a.free() != Status::Ok {
        errorx(msg.as_deref().unwrap_or("(null)").as_bytes());
    }

    if o.t_opt {
        if error_count > 0 {
            errorx(format!("{error_count} checksum error(s) found.").as_bytes());
        } else {
            printf(&cat(&[
                b"No errors detected in compressed data of ",
                fn_disp,
                b".\n",
            ]));
        }
    }
}

fn usage() -> ! {
    // C: libarchive/unzip/bsdunzip.c:1170
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(
        b"Usage: unzip [-aCcfjLlnopqtuvyZ1] [{-O|-I} encoding] [-d dir] [-x pattern] [-P password] zipfile\n             [member ...]\n",
    );
    let _ = e.flush();
    out::exit(1)
}

fn version() -> ! {
    // C: libarchive/unzip/bsdunzip.c:1181
    printf(
        format!(
            "bsdunzip {} - {} \n",
            BSDUNZIP_VERSION_STRING,
            archive_version_details()
        )
        .as_bytes(),
    );
    out::exit(0)
}

/// `getopts(argc, argv)` over `argv` (whose element 0 is skipped); returns `bsdunzip_optind`.
fn getopts(o: &mut Opts, argv: &[Vec<u8>]) -> usize {
    // C: libarchive/unzip/bsdunzip.c:1190
    let mut b = Bsdunzip::new(argv.to_vec());
    loop {
        let opt = b.getopt();
        if opt == -1 {
            break;
        }
        o.exclude_mode = false;
        let arg = b.argument.clone();
        match u8::try_from(opt).ok() {
            Some(b'a') => o.a_opt = true,
            Some(b'C') => o.cap_c_opt = true,
            Some(b'c') => o.c_opt = true,
            Some(b'd') => o.d_arg = arg,
            Some(b'f') => o.f_opt = true,
            Some(b'I') | Some(b'O') => o.cap_o_arg = arg,
            Some(b'j') => o.j_opt = true,
            Some(b'L') => o.cap_l_opt = true,
            Some(b'l') => {
                if o.v_opt == 0 {
                    o.v_opt = 1;
                }
            }
            Some(b'n') => o.n_opt = true,
            Some(b'o') => {
                o.o_opt = true;
                o.q_opt = true;
            }
            Some(b'p') => o.p_opt = true,
            Some(b'P') => o.cap_p_arg = arg,
            Some(b'q') => o.q_opt = true,
            Some(b't') => o.t_opt = true,
            Some(b'u') => o.u_opt = true,
            Some(b'v') => o.v_opt = 2,
            Some(b'x') => {
                add_pattern(&mut o.exclude, arg.as_deref().unwrap_or(b""));
                o.exclude_mode = true;
            }
            Some(b'y') => o.y_str = "  ",
            Some(b'Z') => {
                o.zipinfo_mode = true;
                if arg.as_deref() == Some(b"1") {
                    o.z1_opt = true;
                }
            }
            _ if opt == OPTION_VERSION => o.version_opt = true,
            _ if opt == OPTION_NONE => {}
            _ => usage(),
        }
        if opt == OPTION_NONE {
            break;
        }
    }
    b.optind
}

fn main() {
    // C: libarchive/unzip/bsdunzip.c:1263
    let argv: Vec<Vec<u8>> = std::env::args_os()
        .map(|a| a.as_bytes().to_vec())
        .collect();
    let argc = argv.len();
    // SIGCHLD is left at its default disposition by Rust's runtime.

    let arg0 = argv.first().map(|a| String::from_utf8_lossy(a).into_owned());
    setprogname(arg0.as_deref(), "bsdunzip");
    let _ = getprogname;

    if !sys::setlocale_all() {
        lafe_warnc!(0, "Failed to set default locale");
    }

    let mut o = Opts::default();
    if sys::stdout_is_tty() {
        o.tty = true;
    }

    if std::env::var_os("UNZIP_DEBUG").is_some() {
        out::set_debug(true);
    }
    for (i, a) in argv.iter().enumerate() {
        let sep: &[u8] = if i + 1 < argc { b" " } else { b"\n" };
        debug(&cat(&[s(a), sep]), false);
    }

    // DEVIATION: the C sets POSIXLY_CORRECT for glibc getopt(3); here it only matters to
    // fnmatch, whose behaviour for it is built into `fnmatch.rs`.

    // Info-ZIP's unzip(1) expects certain options to come before the zipfile name, and others
    // after; we accept all options both before and after the zipfile name.
    let mut nopts = getopts(&mut o, &argv);

    if o.version_opt {
        version();
    }

    // When more of the zipinfo mode options are implemented, this will need to change.
    if o.zipinfo_mode && !o.z1_opt {
        printf(b"Zipinfo mode needs additional options\n");
        out::exit(1);
    }

    if argc <= nopts {
        usage();
    }
    let zipfile_arg = argv[nopts].clone();
    nopts += 1;
    let zipfile: Option<&[u8]> = if zipfile_arg == b"-" {
        None // STDIN
    } else {
        Some(&zipfile_arg)
    };

    o.exclude_mode = false;

    while nopts < argc && argv[nopts].first() != Some(&b'-') {
        add_pattern(&mut o.include, &argv[nopts]);
        nopts += 1;
    }

    nopts -= 1; // fake argv[0]
    nopts += getopts(&mut o, &argv[nopts..]);

    // For compatibility with Info-ZIP's unzip(1) we need to treat non-option arguments
    // following an -x after the zipfile as exclude list members.
    if o.exclude_mode {
        while nopts < argc && argv[nopts].first() != Some(&b'-') {
            add_pattern(&mut o.exclude, &argv[nopts]);
            nopts += 1;
        }
        nopts -= 1; // fake argv[0]
        nopts += getopts(&mut o, &argv[nopts..]);
    }

    // There may be residual arguments if we encountered --
    while nopts < argc {
        add_pattern(&mut o.include, &argv[nopts]);
        nopts += 1;
    }

    if u32::from(o.n_opt) + u32::from(o.o_opt) + u32::from(o.u_opt) > 1 {
        errorx(b"-n, -o and -u are contradictory");
    }

    out::set_quiet(o.q_opt);
    unzip(&mut o, zipfile);

    out::exit(0);
}
