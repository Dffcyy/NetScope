//! Small, testable building blocks for offline traffic analysis.

/// Read the outer type/length field of an Ethernet header in network byte order.
pub fn ethernet_type_or_length(frame: &[u8]) -> Option<u16> {
    let high = *frame.get(12)?;
    let low = *frame.get(13)?;
    Some(u16::from_be_bytes([high, low]))
}

#[cfg(test)]
mod tests {
    use super::ethernet_type_or_length;

    #[test]
    fn reads_ipv4_ethertype() {
        let mut header = [0; 14];
        header[12] = 0x08;
        header[13] = 0x00;
        assert_eq!(ethernet_type_or_length(&header), Some(0x0800));
    }

    #[test]
    fn rejects_incomplete_headers() {
        for size in 0..14 {
            assert_eq!(ethernet_type_or_length(&[0; 14][..size]), None);
        }
    }
}

pub mod demo;
pub mod filter;
pub mod packet;
pub mod pcap;
pub mod protocols;
