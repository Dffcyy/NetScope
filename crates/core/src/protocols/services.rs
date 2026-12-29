use super::{Layer, u16be, u32be};
use std::net::Ipv4Addr;

// Line protocols: retain commands and response codes only, never arguments or credentials.
fn control(b: &[u8], base: usize, ports: [u16; 2]) -> Option<Layer> {
    let (protocol, port, commands) = if ports.contains(&21) {
        (
            "ftp",
            21,
            "USER PASS QUIT PORT PASV EPSV TYPE RETR STOR SYST FEAT PWD LIST CWD NOOP AUTH SIZE DELE",
        )
    } else if ports.contains(&25) || ports.contains(&587) {
        (
            "smtp",
            if ports.contains(&25) { 25 } else { 587 },
            "EHLO HELO MAIL RCPT DATA RSET NOOP QUIT STARTTLS AUTH",
        )
    } else if ports.contains(&110) {
        (
            "pop3",
            110,
            "USER PASS STAT LIST RETR DELE NOOP RSET QUIT CAPA STLS APOP UIDL TOP",
        )
    } else if ports.contains(&143) {
        (
            "imap",
            143,
            "CAPABILITY NOOP LOGOUT STARTTLS AUTHENTICATE LOGIN SELECT EXAMINE LIST STATUS SEARCH FETCH STORE COPY UID IDLE OK BAD NO BYE PREAUTH",
        )
    } else {
        return None;
    };
    let end = b.iter().take(8192).position(|v| *v == 10)?;
    let line = std::str::from_utf8(&b[..end]).ok()?.strip_suffix('\r')?;
    let mut parts = line.split_ascii_whitespace();
    let first = parts.next()?;
    let token = if protocol == "imap" {
        parts.next()?
    } else {
        first
    };
    let up = token.to_ascii_uppercase();
    let response = ports[0] == port;
    let (value, key) = if response && matches!(protocol, "smtp" | "ftp") {
        let n = token.get(..3)?;
        if !n.as_bytes().iter().all(u8::is_ascii_digit)
            || !matches!(token.as_bytes().get(3), None | Some(b'-'))
        {
            return None;
        }
        (n, "reply")
    } else if response && protocol == "pop3" && matches!(token, "+OK" | "-ERR") {
        (token, "reply")
    } else if commands.split_whitespace().any(|c| c == up) {
        (token, "command")
    } else {
        return None;
    };
    let mut d = Layer::new(protocol, base, end + 1);
    d.push(
        &format!("{protocol}.{key}"),
        value.to_ascii_uppercase(),
        value.as_ptr() as usize - line.as_ptr() as usize,
        value.len(),
    );
    Some(d)
}
pub(super) fn tcp(b: &[u8], base: usize, ports: [u16; 2]) -> Option<Layer> {
    if b.starts_with(&[255; 16]) && b.len() >= 19 {
        let n = u16be(b, 16)?;
        if !(19..=4096).contains(&n) || n > b.len() || !(1..=5).contains(&b[18]) {
            return None;
        }
        let mut d = Layer::new("bgp", base, n);
        d.push("bgp.length", n, 16, 2);
        d.push("bgp.type", b[18], 18, 1);
        return Some(d);
    }
    if b.len() >= 36 && b[0] == 0 && matches!(&b[4..8], b"\xfeSMB" | b"\xffSMB") {
        let n = u32be(b, 0)? as usize;
        let v2 = b[4] == 254;
        if n > b.len() - 4 || n < if v2 { 64 } else { 32 } {
            return None;
        }
        let mut d = Layer::new("smb", base, 4 + n);
        d.push("smb.signature", if v2 { "SMB2/3" } else { "SMB1" }, 4, 4);
        if v2 {
            if u16be(b, 8)? != 0x4000 {
                return None;
            }
            d.push("smb.command", u16::from_le_bytes([b[16], b[17]]), 16, 2)
        } else {
            d.push("smb.command", b[8], 8, 1)
        }
        return Some(d);
    }
    if ports.contains(&3389) && b.starts_with(&[3, 0]) {
        let n = u16be(b, 2)?;
        if !(7..=b.len()).contains(&n)
            || !matches!(b[5], 0xe0 | 0xd0 | 0xf0)
            || 5 + b[4] as usize > n
        {
            return None;
        }
        let mut d = Layer::new("rdp", base, n);
        d.push("rdp.tpkt_length", n, 2, 2);
        d.push("rdp.x224", b[5], 5, 1);
        return Some(d);
    }
    if ports.contains(&1883) {
        let mut len = 0;
        for i in 0..4 {
            let digit = *b.get(i + 1)?;
            len += ((digit & 127) as usize) << (7 * i);
            if digit & 128 != 0 {
                continue;
            }
            let end = i + 2 + len;
            let kind = b[0] >> 4;
            if end > b.len()
                || kind == 0
                || !matches!(
                    (kind, b[0] & 15),
                    (3, _) | (6 | 8 | 10, 2) | (1 | 2 | 4 | 5 | 7 | 9 | 11..=15, 0)
                )
            {
                return None;
            }
            if (kind == 1 && !b[i + 2..end].starts_with(b"\x00\x04MQTT"))
                || (matches!(kind, 12 | 13) && len != 0)
            {
                return None;
            }
            let mut d = Layer::new("mqtt", base, end);
            d.push("mqtt.type", kind, 0, 1);
            d.push("mqtt.length", len, 1, i + 1);
            if kind == 3 {
                let s = i + 2;
                let n = u16be(b, s)?;
                let topic = std::str::from_utf8(b[..end].get(s + 2..s + 2 + n)?).ok()?;
                d.push("mqtt.topic", topic, s + 2, n)
            }
            return Some(d);
        }
    }
    control(b, base, ports)
}

fn tlv(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let len = *b.get(i + 1)?;
    let (s, n) = match len {
        0..=127 => (i + 2, len as usize),
        129 => (i + 3, *b.get(i + 2)? as usize),
        130 => (i + 4, u16be(b, i + 2)?),
        _ => return None,
    };
    (s + n <= b.len()).then_some((s, s + n))
}
pub(super) fn udp(b: &[u8], base: usize, ports: [u16; 2]) -> Option<Layer> {
    if (ports.contains(&161) || ports.contains(&162)) && b[0] == 0x30 {
        let (s, e) = tlv(b, 0)?;
        if e != b.len() || b.get(s..s + 2)? != [2, 1] || !matches!(*b.get(s + 2)?, 0 | 1 | 3) {
            return None;
        }
        let mut d = Layer::new("snmp", base, e);
        d.push("snmp.version", b[s + 2], s + 2, 1);
        if b[s + 2] != 3 {
            if *b.get(s + 3)? != 4 {
                return None;
            }
            let (_, p) = tlv(b, s + 3)?;
            if !(0xa0..=0xa8).contains(b.get(p)?) || tlv(b, p)?.1 != e {
                return None;
            }
            d.push("snmp.pdu", b[p], p, 1)
        } else if *b.get(s + 3)? != 0x30 {
            return None;
        }
        return Some(d);
    }
    if ports.contains(&520)
        && b.len() >= 24
        && (b.len() - 4).is_multiple_of(20)
        && matches!(b[0], 1 | 2)
        && matches!(b[1], 1 | 2)
        && b[2..4] == [0, 0]
    {
        let mut d = Layer::new("rip", base, b.len());
        d.push("rip.command", b[0], 0, 1);
        d.push("rip.version", b[1], 1, 1);
        for i in (4..b.len()).step_by(20).take(25) {
            if u16be(b, i)? == 2 {
                d.push("rip.network", Ipv4Addr::from(u32be(b, i + 4)?), i + 4, 4);
                d.push("rip.metric", u32be(b, i + 16)?, i + 16, 4)
            }
        }
        return Some(d);
    }
    if b.len() >= 4
        && b[1..4] == [0, 0, 0]
        && matches!((b[0], b.len()), (1, 148) | (2, 92) | (3, 64) | (4, 32..))
        && (b[0] != 4 || b.len().is_multiple_of(16))
        && ports.contains(&51820)
    {
        let mut d = Layer::new("wireguard", base, b.len());
        d.push("wireguard.type", b[0], 0, 4);
        return Some(d);
    }
    // Restrict recognition to the unwrapped v2 client hard reset with message id 0.
    if ports.contains(&1194)
        && b.len() == 14
        && b[0] == 0x38
        && b[1..9] != [0; 8]
        && b[9..] == [0; 5]
    {
        let mut d = Layer::new("openvpn", base, b.len());
        d.push("openvpn.opcode", b[0] >> 3, 0, 1);
        d.push("openvpn.key_id", b[0] & 7, 0, 1);
        return Some(d);
    }
    None
}

pub(super) fn network(b: &[u8], base: usize, proto: u8) -> Option<Layer> {
    match proto {
        47 if b.len() >= 4 && b[1] & 7 == 0 => {
            let len = 4 + 4 * (b[0] & 0xb0).count_ones() as usize;
            if len > b.len() {
                return None;
            }
            let mut d = Layer::new("gre", base, len);
            d.push("gre.flags", u16be(b, 0)?, 0, 2);
            d.push("gre.type", u16be(b, 2)?, 2, 2);
            Some(d)
        }
        50 | 51 if b.len() >= 8 => {
            let i = if proto == 50 { 0 } else { 4 };
            let len = if i == 0 { 8 } else { (b[1] as usize + 2) * 4 };
            if len > b.len() || len < i + 8 {
                return None;
            }
            let mut d = Layer::new(if i == 0 { "esp" } else { "ah" }, base, len);
            d.push("ipsec.spi", u32be(b, i)?, i, 4);
            d.push("ipsec.seq", u32be(b, i + 4)?, i + 4, 4);
            Some(d)
        }
        89 if b.len() >= 16 && matches!(b[0], 2 | 3) && (1..=5).contains(&b[1]) => {
            let n = u16be(b, 2)?;
            if n > b.len() || n < if b[0] == 2 { 24 } else { 16 } {
                return None;
            }
            let mut d = Layer::new("ospf", base, n);
            d.push("ospf.version", b[0], 0, 1);
            d.push("ospf.type", b[1], 1, 1);
            d.push("ospf.router", Ipv4Addr::from(u32be(b, 4)?), 4, 4);
            d.push("ospf.area", Ipv4Addr::from(u32be(b, 8)?), 8, 4);
            Some(d)
        }
        _ => None,
    }
}
