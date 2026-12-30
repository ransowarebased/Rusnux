//! Decode the interpreter and optional argument of a #! script.
use alloc::string::String;
use rusnux_linux_compat::errno::Errno;
pub(crate) fn parse_shebang(bytes: &[u8]) -> Result<Option<(String, Option<String>)>, Errno> {
    if !bytes.starts_with(b"#!") {
        return Ok(None);
    }
    // Do not execute a prefix of a truncated interpreter name.
    let rest = &bytes[2..bytes.len().min(256)];
    let end = rest.iter().position(|&b| b == b'\n');
    if end.is_none() && bytes.len() > 256 {
        return Err(Errno::ENOEXEC);
    }
    let mut line = &rest[..end.unwrap_or(rest.len())];
    if line.contains(&0) {
        return Err(Errno::ENOEXEC);
    }
    while let Some(&b) = line.last() {
        if matches!(b, b'\r' | b' ' | b'\t') {
            line = &line[..line.len() - 1];
        } else {
            break;
        }
    }
    while let Some(&b) = line.first() {
        if matches!(b, b' ' | b'\t') {
            line = &line[1..];
        } else {
            break;
        }
    }
    if line.is_empty() {
        return Err(Errno::ENOEXEC);
    }
    let s = core::str::from_utf8(line).map_err(|_| Errno::ENOEXEC)?;
    let (interp, opt) = match s.find([' ', '\t']) {
        Some(idx) => {
            let arg = s[idx..].trim_start_matches([' ', '\t']);
            (&s[..idx], (!arg.is_empty()).then(|| String::from(arg)))
        }
        None => (s, None),
    };
    Ok(Some((String::from(interp), opt)))
}
