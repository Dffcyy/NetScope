use super::{Layer, u16be, u32be};
use std::net::{Ipv4Addr, Ipv6Addr};

// Walk compression pointers with a decreasing target and bounded expansion.
// The returned byte count refers to the original name, not its expansion.
fn name(b: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut stop = None;
    let mut ceiling = start;
    let mut out = String::new();
    for _ in 0..128 {
        let n = *b.get(pos)? as usize;
        if n == 0 {
            return Some((
                if out.is_empty() { ".".to_owned() } else { out },
                stop.unwrap_or(pos + 1) - start,
            ));
        }
        if n & 192 == 192 {
            let target = u16be(b, pos)? & 0x3fff;
            if target < 12 || target >= ceiling {
                return None;
            }
            stop.get_or_insert(pos + 2);
            ceiling = target;
            pos = target;
            continue;
        }
        if n > 63 || out.len() + n + 1 > 254 {
            return None;
        }
        if !out.is_empty() {
            out.push('.')
        }
        for &byte in b.get(pos + 1..pos + 1 + n)? {
            if byte.is_ascii_graphic() && !matches!(byte, b'.' | b'\\') {
                out.push(byte as char)
            } else {
                out.push_str(&format!("\\{byte:03}"))
            }
        }
        pos += n + 1
    }
    None
}
fn qtype(t: usize) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        41 => "OPT",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => return t.to_string(),
    }
    .into()
}
fn netbios(d: &mut Layer, label: &str, i: usize, len: usize) -> Option<()> {
    let codes = label.split('.').next()?.as_bytes();
    if codes.len() != 32 || !codes.iter().all(|v| (b'A'..=b'P').contains(v)) {
        return None;
    }
    let mut decoded = [0u8; 16];
    for (v, pair) in decoded.iter_mut().zip(codes.as_chunks::<2>().0) {
        *v = ((pair[0] - b'A') << 4) | (pair[1] - b'A');
    }
    let name = String::from_utf8_lossy(&decoded[..15]);
    d.push("nbns.name", name.trim_end_matches([' ', '\0']), i, len);
    d.push("nbns.suffix", decoded[15], i, len);
    Some(())
}
pub(super) fn parse(b: &[u8], base: usize, proto: &str) -> Option<Layer> {
    let id = u16be(b, 0)?;
    let flags = u16be(b, 2)?;
    let questions = u16be(b, 4)?;
    let answers = u16be(b, 6)?;
    let records = answers + u16be(b, 8)? + u16be(b, 10)?;
    if questions + records == 0 || questions + records > 512 || flags & 0x40 != 0 {
        return None;
    }
    let mut d = Layer::new(proto, base, b.len());
    d.push("dns.id", id, 0, 2);
    d.push("dns.response", flags >> 15, 2, 1);
    d.push("dns.opcode", (flags >> 11) & 15, 2, 1);
    d.push("dns.rcode", flags & 15, 3, 1);
    d.push("dns.questions", questions, 4, 2);
    d.push("dns.answers", answers, 6, 2);
    let mut i = 12;
    for _ in 0..questions {
        let (q, n) = name(b, i)?;
        if proto == "nbns" {
            netbios(&mut d, &q, i, n)?
        }
        d.push("dns.query", q, i, n);
        i += n;
        let kind = u16be(b, i)?;
        u16be(b, i + 2)?;
        d.push("dns.qtype", kind, i, 2);
        let label = match (proto, kind) {
            ("nbns", 32) => "NB".to_string(),
            ("nbns", 33) => "NBSTAT".to_string(),
            _ => qtype(kind),
        };
        d.push("dns.qtype_name", label, i, 2);
        i += 4
    }
    for _ in 0..records {
        let (host, n) = name(b, i)?;
        if proto == "nbns" {
            netbios(&mut d, &host, i, n)?
        }
        d.push("dns.name", host, i, n);
        i += n;
        let kind = u16be(b, i)?;
        let len = u16be(b, i + 8)?;
        d.push("dns.type", kind, i, 2);
        if kind != 41 {
            d.push("dns.ttl", u32be(b, i + 4)?, i + 4, 4)
        }
        i += 10;
        let data = b.get(i..i + len)?;
        match kind {
            1 if len == 4 => d.push("dns.a", Ipv4Addr::from(u32be(data, 0)?), i, len),
            28 if len == 16 => {
                let ip: [u8; 16] = data.try_into().ok()?;
                d.push("dns.aaaa", Ipv6Addr::from(ip), i, len)
            }
            2 | 5 | 12 => {
                let (v, size) = name(b, i)?;
                if size != len {
                    return None;
                }
                d.push(
                    match kind {
                        2 => "dns.ns",
                        5 => "dns.cname",
                        _ => "dns.ptr",
                    },
                    v,
                    i,
                    len,
                )
            }
            _ => {}
        }
        i += len
    }
    (i == b.len()).then_some(d)
}
