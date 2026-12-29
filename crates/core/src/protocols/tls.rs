use super::{Layer, u16be};

fn version(n: usize) -> String {
    match n {
        0x0301 => "1.0",
        0x0302 => "1.1",
        0x0303 => "1.2",
        0x0304 => "1.3",
        _ => return format!("0x{n:04x}"),
    }
    .into()
}
fn vector(bytes: &[u8], i: &mut usize, width: usize) -> Option<(usize, usize)> {
    let len = if width == 1 {
        *bytes.get(*i)? as usize
    } else {
        u16be(bytes, *i)?
    };
    let start = *i + width;
    *i = start + len;
    (*i <= bytes.len()).then_some((start, *i))
}
fn hello(d: &mut Layer, b: &[u8], client: bool, offset: usize) -> Option<()> {
    let legacy = u16be(b, 0)?;
    let mut i = 34;
    vector(b, &mut i, 1)?;
    let (first, last) = if client {
        vector(b, &mut i, 2)?
    } else {
        i += 2;
        (i - 2, i)
    };
    if !(last - first).is_multiple_of(2) || last == first {
        return None;
    }
    for j in (first..last).step_by(2).take(100) {
        d.push(
            "tls.cipher",
            format!("0x{:04x}", u16be(b, j)?),
            offset + j,
            2,
        )
    }
    if client {
        vector(b, &mut i, 1)?;
    } else {
        i += 1;
    }
    let mut supported = false;
    if i < b.len() {
        let (mut j, end) = vector(b, &mut i, 2)?;
        if end != b.len() {
            return None;
        }
        while j < end {
            let kind = u16be(b, j)?;
            j += 2;
            let (start, stop) = vector(b, &mut j, 2)?;
            let ext = &b[start..stop];
            let pos = offset + start;
            let mut p = 0;
            match kind {
                0 if client => {
                    let (mut k, limit) = vector(ext, &mut p, 2)?;
                    while k < limit {
                        let ty = ext[k];
                        k += 1;
                        let (s, e) = vector(ext, &mut k, 2)?;
                        if ty == 0
                            && e <= limit
                            && e - s <= 253
                            && ext[s..e].iter().all(u8::is_ascii_graphic)
                        {
                            d.push(
                                "tls.sni",
                                std::str::from_utf8(&ext[s..e]).ok()?,
                                pos + s,
                                e - s,
                            )
                        }
                    }
                }
                16 => {
                    let (mut k, limit) = vector(ext, &mut p, 2)?;
                    while k < limit {
                        let (s, e) = vector(ext, &mut k, 1)?;
                        if e > limit {
                            return None;
                        }
                        d.push(
                            "tls.alpn",
                            String::from_utf8_lossy(&ext[s..e]),
                            pos + s,
                            e - s,
                        )
                    }
                }
                43 => {
                    let (s, e) = if client {
                        vector(ext, &mut p, 1)?
                    } else {
                        (0, ext.len())
                    };
                    if !(e - s).is_multiple_of(2) || s == e {
                        return None;
                    }
                    for k in (s..e).step_by(2) {
                        d.push("tls.version", version(u16be(ext, k)?), pos + k, 2);
                    }
                    supported = true;
                }
                _ => {}
            }
        }
    }
    if i != b.len() {
        return None;
    }
    if !supported {
        d.push("tls.version", version(legacy), offset, 2)
    }
    Some(())
}

pub(super) fn records(mut bytes: &[u8], mut base: usize) -> Vec<Layer> {
    let mut out = vec![];
    while bytes.len() >= 5 && out.len() < 16 {
        let kind = bytes[0];
        let v = u16be(bytes, 1).unwrap();
        let len = u16be(bytes, 3).unwrap();
        if !(20..=24).contains(&kind)
            || !(0x0301..=0x0303).contains(&v)
            || len > 18432
            || len + 5 > bytes.len()
            || len == 0
        {
            break;
        }
        let mut d = Layer::new("tls", base, 5 + len);
        d.push("tls.record.type", kind, 0, 1);
        d.push("tls.record.version", version(v), 1, 2);
        d.push("tls.record.length", len, 3, 2);
        if kind == 22 {
            let data = &bytes[..5 + len];
            let mut i = 5;
            while i + 4 <= data.len() {
                let code = data[i];
                let n = ((data[i + 1] as usize) << 16) | u16be(data, i + 2).unwrap();
                if i + 4 + n > data.len() {
                    break;
                }
                d.push("tls.handshake.type", code, i, 1);
                if code == 1 || code == 2 {
                    let before = d.fields.len();
                    if hello(&mut d, &data[i + 4..i + 4 + n], code == 1, i + 4).is_none() {
                        d.fields.truncate(before)
                    }
                }
                i += n + 4
            }
        }
        out.push(d);
        bytes = &bytes[len + 5..];
        base += len + 5
    }
    out
}
