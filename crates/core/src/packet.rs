use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use std::net::IpAddr;

#[derive(Debug, Default)]
pub struct Packet {
    pub protocol: &'static str,
    pub addresses: Option<(IpAddr, IpAddr)>,
    pub ports: Option<(u16, u16)>,
}

pub fn decode(frame: &[u8]) -> Packet {
    let slices = SlicedPacket::from_ethernet(frame).ok();
    from_slices(slices.as_ref())
}

pub(crate) fn from_slices(slices: Option<&SlicedPacket<'_>>) -> Packet {
    let mut packet = Packet {
        protocol: "OTHER",
        ..Packet::default()
    };
    let Some(sliced) = slices else {
        packet.protocol = "UNPARSED";
        return packet;
    };
    let (src, dst, fragmented) = match sliced.net.as_ref() {
        Some(NetSlice::Ipv4(ip)) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
            ip.is_payload_fragmented(),
        ),
        Some(NetSlice::Ipv6(ip)) => (
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
            ip.is_payload_fragmented(),
        ),
        Some(NetSlice::Arp(_)) => {
            packet.protocol = "ARP";
            return packet;
        }
        None => return packet,
    };
    packet.addresses = Some((src, dst));
    if fragmented {
        packet.protocol = "FRAGMENT";
        return packet;
    }
    packet.protocol = match sliced.transport.as_ref() {
        Some(TransportSlice::Tcp(t)) => {
            packet.ports = Some((t.source_port(), t.destination_port()));
            "TCP"
        }
        Some(TransportSlice::Udp(t)) => {
            packet.ports = Some((t.source_port(), t.destination_port()));
            "UDP"
        }
        Some(TransportSlice::Icmpv4(_)) => "ICMP",
        Some(TransportSlice::Icmpv6(_)) => "ICMPV6",
        None => "OTHER",
    };
    packet
}
