use super::Layer;
pub(super) fn parse(b: &[u8], base: usize) -> Option<Layer> {
    if b.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        let mut h = Layer::new("http2", base, 24);
        h.push("http2.preface", "PRI * HTTP/2.0", 0, 14);
        return Some(h);
    }
    if !b.first()?.is_ascii_uppercase() || !b.get(..b.len().min(20))?.contains(&b' ') {
        return None;
    }
    let b = &b[..b.len().min(65536)];
    let mut slots = [httparse::EMPTY_HEADER; 128];
    let mut d = Layer::new("http", base, b.len());
    let offset = |part: &[u8]| part.as_ptr() as usize - b.as_ptr() as usize;
    let mut req = httparse::Request::new(&mut slots);
    let headers = if b.starts_with(b"HTTP/1.") {
        let mut slots2 = [httparse::EMPTY_HEADER; 128];
        let mut resp = httparse::Response::new(&mut slots2);
        let httparse::Status::Complete(n) = resp.parse(b).ok()? else {
            return None;
        };
        d.end = base + n;
        let start = b.iter().position(|c| *c == b'H')?;
        d.push(
            "http.version",
            format!("HTTP/1.{}", resp.version?),
            start,
            8,
        );
        d.push("http.status", resp.code?, start + 9, 3);
        resp.headers.to_vec()
    } else {
        let httparse::Status::Complete(n) = req.parse(b).ok()? else {
            return None;
        };
        d.end = base + n;
        let method = req.method?;
        let path = req.path?;
        if !method.bytes().all(|c| c.is_ascii_uppercase() || c == b'-') {
            return None;
        }
        d.push(
            "http.method",
            method,
            offset(method.as_bytes()),
            method.len(),
        );
        d.push("http.uri", path, offset(path.as_bytes()), path.len());
        d.push(
            "http.version",
            format!("HTTP/1.{}", req.version?),
            offset(path.as_bytes()) + path.len() + 1,
            8,
        );
        req.headers.to_vec()
    };
    let mut upgrade = false;
    for h in headers {
        if h.value.is_empty() {
            continue;
        }
        let key = match h.name.to_ascii_lowercase().as_str() {
            "host" => "http.host",
            "user-agent" => "http.user_agent",
            "alt-svc" => "http.alt_svc",
            "content-type" => "http.content_type",
            "content-length" if h.value.iter().all(u8::is_ascii_digit) => "http.content_length",
            "upgrade" if h.value.eq_ignore_ascii_case(b"websocket") => {
                upgrade = true;
                "http.upgrade"
            }
            _ => continue,
        };
        d.push(
            key,
            String::from_utf8_lossy(h.value),
            offset(h.value),
            h.value.len(),
        );
    }
    if upgrade {
        d.name = "websocket".into()
    }
    Some(d)
}
