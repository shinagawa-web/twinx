#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Ok,
    NotFound,
    BadRequest,
}

pub struct Request {
    pub reply: Reply,
    pub head_only: bool,
    pub close: bool,
}

const BAD: Request = Request { reply: Reply::BadRequest, head_only: false, close: true };

fn contains(value: &[u8], word: &[u8]) -> bool {
    value.windows(word.len()).any(|w| w.eq_ignore_ascii_case(word))
}

fn request_line(line: &[u8]) -> Option<Request> {
    let mut parts = line.split(|&b| b == b' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || method.is_empty() || !method.iter().all(|b| b.is_ascii_uppercase() || *b == b'_') {
        return None;
    }
    let close = match version {
        b"HTTP/1.1" => false,
        b"HTTP/1.0" => true,
        _ => return None,
    };
    let path = target.split(|&b| b == b'?').next()?;
    let reply = if path == b"/return" { Reply::Ok } else { Reply::NotFound };
    Some(Request { reply, head_only: method == b"HEAD", close })
}

pub fn parse(data: &[u8]) -> Option<(Request, usize)> {
    let mut request: Option<Request> = None;
    let mut has_body = false;
    let mut at = 0;
    loop {
        let end = at + data[at..].iter().position(|&b| b == b'\n')?;
        let line = data[at..end].strip_suffix(b"\r").unwrap_or(&data[at..end]);
        at = end + 1;
        let Some(request) = &mut request else {
            if line.is_empty() {
                continue;
            }
            match request_line(line) {
                Some(r) => request = Some(r),
                None => return Some((BAD, at)),
            }
            continue;
        };
        if line.is_empty() {
            request.close |= has_body;
            let Request { reply, head_only, close } = *request;
            return Some((Request { reply, head_only, close }, at));
        }
        if !matches!(line[0] | 0x20, b'c' | b't') {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"connection") {
            if contains(value, b"close") {
                request.close = true;
            } else if contains(value, b"keep-alive") {
                request.close = false;
            }
        } else if name.eq_ignore_ascii_case(b"content-length") {
            has_body |= value.trim_ascii() != b"0";
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            has_body = true;
        }
    }
}
