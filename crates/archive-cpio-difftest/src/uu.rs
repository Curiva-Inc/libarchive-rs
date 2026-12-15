//! A small `uudecode` for the upstream `.uu` reference files.

/// Decode the first `begin MODE NAME` ... `end` block of `text`: `(name, mode, bytes)`.
pub fn uudecode(text: &[u8]) -> Option<(String, u32, Vec<u8>)> {
    let mut lines = text.split(|&b| b == b'\n');
    let mut name = String::new();
    let mut mode = 0u32;
    for l in lines.by_ref() {
        if l.starts_with(b"begin ") {
            let s = String::from_utf8_lossy(l).into_owned();
            let mut it = s.splitn(3, ' ');
            it.next();
            mode = u32::from_str_radix(it.next()?, 8).ok()?;
            name = it.next()?.trim_end().to_string();
            break;
        }
    }
    if name.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for l in lines {
        let l = if l.last() == Some(&b'\r') {
            &l[..l.len() - 1]
        } else {
            l
        };
        if l == b"end" {
            return Some((name, mode, out));
        }
        if l.is_empty() {
            continue;
        }
        let n = ((l[0].wrapping_sub(b' ')) & 0x3f) as usize;
        if n == 0 {
            continue;
        }
        let mut dec = Vec::new();
        let mut i = 1;
        while dec.len() < n && i + 3 < l.len() + 3 {
            let g = |k: usize| -> u32 {
                (l.get(i + k).copied().unwrap_or(b' ').wrapping_sub(b' ') & 0x3f) as u32
            };
            let v = (g(0) << 18) | (g(1) << 12) | (g(2) << 6) | g(3);
            dec.push((v >> 16) as u8);
            dec.push((v >> 8) as u8);
            dec.push(v as u8);
            i += 4;
        }
        dec.truncate(n);
        out.extend_from_slice(&dec);
    }
    Some((name, mode, out))
}
