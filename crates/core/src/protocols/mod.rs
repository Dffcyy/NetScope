//! Passive frame-local decoders. Offsets always refer to the captured Ethernet frame.
mod dns;
mod headers;
mod services;
mod tls;
mod web;
use etherparse::{SlicedPacket, TransportSlice};
pub use headers::inspect;
use serde::Serialize;

pub const LAYERS: &str = "dns mdns llmnr nbns http http2 websocket tls dhcp ntp ssh quic smtp imap pop3 ftp smb snmp mqtt rdp bgp ospf rip esp ah ipsec gre wireguard openvpn";
pub const NUM: &str = "nbns.suffix dns.id dns.response dns.opcode dns.rcode dns.questions dns.answers dns.qtype dns.type dns.ttl http.status http.content_length tls.record.type tls.record.length tls.handshake.type dhcp.op dhcp.type dhcp.xid ntp.mode ntp.version ntp.stratum quic.version smb.command snmp.version snmp.pdu mqtt.type mqtt.length rdp.tpkt_length rdp.x224 bgp.length bgp.type ospf.version ospf.type rip.command rip.version rip.metric ipsec.spi ipsec.seq gre.flags gre.type wireguard.type openvpn.opcode openvpn.key_id";
pub const TEXT: &str = "frame.protocol nbns.name http.alt_svc dns.query dns.name dns.cname dns.qtype_name http.method http.uri http.version http.host http.user_agent http.content_type tls.record.version tls.version tls.sni tls.alpn tls.cipher dhcp.hostname ssh.banner quic.dcid quic.scid dns.ptr dns.ns http.upgrade http2.preface ftp.command ftp.reply smtp.command smtp.reply pop3.command pop3.reply imap.command smb.signature mqtt.topic";
pub const IPS: &str = "dns.a dns.aaaa dhcp.yiaddr dhcp.server rip.network ospf.router ospf.area";

#[derive(Debug, Serialize)]
pub struct Field {
    pub name: String,
    pub value: String,
    pub start: usize,
    pub end: usize,
}
#[derive(Debug, Serialize)]
pub struct Layer {
    pub name: String,
    pub note: Option<&'static str>,
    pub start: usize,
    pub end: usize,
    pub fields: Vec<Field>,
}
impl Layer {
    pub fn matches(&self, k: &str) -> bool {
        self.name == k
            || matches!(
                (k, self.name.as_str()),
                ("ipsec", "esp" | "ah")
                    | ("http", "websocket")
                    | ("dns", "mdns" | "llmnr" | "nbns")
            )
    }
    fn new(name: &str, start: usize, len: usize) -> Self {
        Self {
            name: name.to_owned(),
            note: None,
            start,
            end: start + len,
            fields: vec![],
        }
    }
    fn push(&mut self, name: &str, value: impl ToString, offset: usize, len: usize) {
        if self.fields.len() >= 256 {
            self.note = Some("Достигнут лимит в 256 полей слоя");
            return;
        }
        if len == 0 || offset + len > self.end - self.start {
            return;
        }
        self.fields.push(Field {
            name: name.into(),
            value: value.to_string(),
            start: self.start + offset,
            end: self.start + offset + len,
        })
    }
}
fn u16be(data: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes(data.get(i..i + 2)?.try_into().ok()?) as usize)
}
fn u32be(data: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(i..i + 4)?.try_into().ok()?))
}
fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for b in data {
        write!(s, "{b:02x}").unwrap()
    }
    s
}
pub fn decode(frame: &[u8]) -> Vec<Layer> {
    let Ok(s) = SlicedPacket::from_ethernet(frame) else {
        return vec![];
    };
    from_slices(frame, &s)
}

pub(crate) fn from_slices(frame: &[u8], s: &SlicedPacket<'_>) -> Vec<Layer> {
    if let Some(ip) = s.net.as_ref().and_then(|n| n.ip_payload_ref()) {
        if ip.fragmented {
            return vec![];
        }
        if let Some(etherparse::NetSlice::Ipv4(v4)) = &s.net
            && let Some(auth) = v4.extensions().auth
        {
            let b = auth.slice();
            return services::network(b, b.as_ptr() as usize - frame.as_ptr() as usize, 51)
                .into_iter()
                .collect();
        }
        if let Some(etherparse::NetSlice::Ipv6(v6)) = &s.net
            && v6.header().next_header().0 == 51
        {
            let base = v6.header().slice().as_ptr() as usize - frame.as_ptr() as usize + 40;
            return services::network(&frame[base..], base, 51)
                .into_iter()
                .collect();
        }
        if let Some(d) = services::network(
            ip.payload,
            ip.payload.as_ptr() as usize - frame.as_ptr() as usize,
            ip.ip_number.0,
        ) {
            return vec![d];
        }
    }
    let (bytes, ports, tcp) = match s.transport.as_ref() {
        Some(TransportSlice::Tcp(t)) => {
            (t.payload(), [t.source_port(), t.destination_port()], true)
        }
        Some(TransportSlice::Udp(t)) => {
            (t.payload(), [t.source_port(), t.destination_port()], false)
        }
        _ => return vec![],
    };
    if bytes.is_empty() {
        return vec![];
    }
    let base = bytes.as_ptr() as usize - frame.as_ptr() as usize;
    let service = if ports.contains(&53) {
        Some("dns")
    } else if ports.contains(&5353) {
        Some("mdns")
    } else if ports.contains(&5355) {
        Some("llmnr")
    } else if ports.contains(&137) {
        Some("nbns")
    } else {
        None
    };
    if let Some(name) = service {
        let mut result = vec![];
        let mut i = 0;
        for _ in 0..16 {
            let msg = if tcp {
                let Some(n) = u16be(bytes, i) else { break };
                i += 2;
                let Some(part) = bytes.get(i..i + n) else {
                    break;
                };
                part
            } else {
                bytes
            };
            let Some(layer) = dns::parse(msg, base + i, name) else {
                break;
            };
            result.push(layer);
            i += msg.len();
            if !tcp {
                break;
            }
        }
        if !result.is_empty() {
            return result;
        }
    }
    if tcp {
        if bytes.starts_with(b"SSH-")
            && let Some(n) = bytes.iter().take(255).position(|b| *b == 10)
            && let Ok(banner) = std::str::from_utf8(&bytes[..n])
        {
            let banner = banner.trim_end_matches('\r');
            if ["SSH-2.0-", "SSH-1.99-", "SSH-1.5-"]
                .iter()
                .any(|p| banner.starts_with(p) && banner.len() > p.len())
            {
                let mut layer = Layer::new("ssh", base, n + 1);
                layer.push("ssh.banner", banner, 0, banner.len());
                return vec![layer];
            }
        }
        if let Some(layer) = web::parse(bytes, base) {
            return vec![layer];
        }
        let tls = tls::records(bytes, base);
        if !tls.is_empty() {
            return tls;
        }
        return services::tcp(bytes, base, ports).into_iter().collect();
    }
    if (ports.contains(&67) || ports.contains(&68))
        && let Some(d) = dhcp(bytes, base)
    {
        return vec![d];
    }
    if ports.contains(&123) && bytes.len() >= 48 && bytes.len().is_multiple_of(4) {
        let mode = bytes[0] & 7;
        let version = (bytes[0] >> 3) & 7;
        if (1..=4).contains(&version) && (1..=5).contains(&mode) && bytes[1] <= 16 {
            let mut d = Layer::new("ntp", base, bytes.len());
            d.push("ntp.mode", mode, 0, 1);
            d.push("ntp.version", version, 0, 1);
            d.push("ntp.stratum", bytes[1], 1, 1);
            return vec![d];
        }
    }
    if let Some(d) = quic(bytes, base) {
        return vec![d];
    }
    services::udp(bytes, base, ports).into_iter().collect()
}

fn dhcp(b: &[u8], base: usize) -> Option<Layer> {
    if b.get(236..240)? != [99, 130, 83, 99] || !matches!(b[0], 1 | 2) || b[2] > 16 {
        return None;
    }
    let mut d = Layer::new("dhcp", base, b.len());
    d.push("dhcp.op", b[0], 0, 1);
    d.push("dhcp.xid", u32be(b, 4)?, 4, 4);
    d.push(
        "dhcp.yiaddr",
        std::net::Ipv4Addr::from(u32be(b, 16)?),
        16,
        4,
    );
    let mut i = 240;
    let mut has_type = false;
    while i < b.len() {
        let code = b[i];
        i += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            break;
        }
        let len = *b.get(i)? as usize;
        i += 1;
        let v = b.get(i..i + len)?;
        match (code, len) {
            (53, 1) => {
                d.push("dhcp.type", v[0], i, 1);
                has_type = true
            }
            (12, _) => d.push("dhcp.hostname", String::from_utf8_lossy(v), i, len),
            (54, 4) => d.push("dhcp.server", std::net::Ipv4Addr::from(u32be(v, 0)?), i, 4),
            _ => {}
        }
        i += len
    }
    has_type.then_some(d)
}
// Public invariant header only. No decryption or inference from a UDP port.
fn quic(b: &[u8], base: usize) -> Option<Layer> {
    if b[0] & 0xc0 != 0xc0 || b.len() < 7 {
        return None;
    }
    let version = u32be(b, 1)?;
    if !matches!(version, 1 | 0x6b3343cf) {
        return None;
    }
    let dl = b[5] as usize;
    let sl = *b.get(6 + dl)? as usize;
    if dl > 20 || sl > 20 || b.len() < 7 + dl + sl + 16 {
        return None;
    }
    let mut d = Layer::new("quic", base, 7 + dl + sl);
    d.push("quic.version", version, 1, 4);
    d.push("quic.dcid", hex(&b[6..6 + dl]), 6, dl);
    d.push("quic.scid", hex(&b[7 + dl..7 + dl + sl]), 7 + dl, sl);
    Some(d)
}
