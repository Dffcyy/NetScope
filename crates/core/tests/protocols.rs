use etherparse::PacketBuilder;
use netscope_core::{
    demo, pcap,
    protocols::{self, Layer, decode, inspect},
};

fn frame(tcp: bool, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut data = vec![];
    let ip = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]).ipv4(
        [192, 0, 2, 1],
        [192, 0, 2, 2],
        64,
    );
    if tcp {
        ip.tcp(50100, port, 1, 8192)
            .write(&mut data, payload)
            .unwrap()
    } else {
        ip.udp(50100, port).write(&mut data, payload).unwrap()
    }
    data
}
fn has(d: &Layer, k: &str, v: &str) -> bool {
    d.fields.iter().any(|f| f.name == k && f.value == v)
}
fn check(data: &[u8]) {
    for layer in inspect(data) {
        assert!(
            layer.start < layer.end && layer.end <= data.len(),
            "{layer:?}"
        );
        for f in &layer.fields {
            assert!(
                f.start >= layer.start && f.end <= layer.end && f.end > f.start,
                "{f:?}"
            );
        }
    }
}
#[test]
fn ethernet_ports_and_hex_offsets() {
    let bytes = frame(true, 8080, b"NetScope");
    let layers = inspect(&bytes);
    assert_eq!(layers[0].fields[2].value, "0x0800");
    assert_eq!(
        (layers[0].fields[2].start, layers[0].fields[2].end),
        (12, 14)
    );
    assert!(has(&layers[1], "ip.dst", "192.0.2.2"));
    let port = &layers[2].fields[1];
    assert_eq!(
        (port.start, port.end, port.value.as_str()),
        (36, 38, "8080")
    );
    assert_eq!(&bytes[port.start..port.end], [0x1f, 0x90]);
    assert_eq!(layers[3].start, 54)
}
#[test]
fn vlan_and_fragment() {
    let mut data = frame(false, 53, b"NetScope");
    data.splice(12..12, [129, 0, 0, 9]);
    let layers = inspect(&data);
    assert!(has(&layers[1], "vlan.id", "9"));
    assert_eq!(layers[3].fields[1].start, 40);
    data[24] = 32;
    assert!(!inspect(&data).iter().any(|l| l.name == "UDP"));
    assert!(decode(&data).is_empty())
}
#[test]
fn udp_and_ethernet_padding() {
    let mut data = frame(false, 53, &[]);
    data.extend([0; 44]);
    let layers = inspect(&data);
    assert_eq!(layers.last().unwrap().start, 42);
    assert_eq!(layers.last().unwrap().name, "Дополнение кадра");
}
#[test]
fn truncated_previews() {
    for (tcp, start) in [(true, 54), (false, 42)] {
        let mut bytes = frame(tcp, 53, b"NetScope demo");
        bytes.truncate(start + 5);
        let ls = inspect(&bytes);
        let l = ls.last().unwrap();
        assert_eq!(l.name, "Полезная нагрузка");
        assert_eq!(&bytes[l.start..l.end], b"NetSc");
    }
}
#[test]
fn demo_bytes_offsets_and_every_short_prefix() {
    let mut seen = std::collections::BTreeSet::new();
    let mut count = 0;
    pcap::read(demo::dashboard().as_slice(), |f| {
        count += 1;
        assert_eq!(f.original as usize, f.data.len());
        let p = netscope_core::packet::decode(f.data);
        let apps = decode(f.data);
        let key = apps
            .first()
            .map_or_else(|| p.protocol.to_owned(), |l| l.name.clone());
        if seen.insert(key.clone()) {
            for i in 0..=f.data.len() {
                check(&f.data[..i])
            }
            match key.as_str() {
                "dns" => assert!(has(&apps[0], "dns.query", "example.org")),
                "http" => assert!(has(&apps[0], "http.version", "HTTP/1.1")),
                "tls" => {
                    let d = &apps[0];
                    assert!(
                        has(d, "tls.sni", "example.org")
                            && has(d, "tls.alpn", "h2")
                            && has(d, "tls.version", "1.3")
                    );
                    let sni = d.fields.iter().find(|f| f.name == "tls.sni").unwrap();
                    assert_eq!(&f.data[sni.start..sni.end], b"example.org")
                }
                _ => {}
            }
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 9234);
    for key in ["TCP", "UDP", "ICMP", "ICMPV6", "ARP", "dns", "http", "tls"] {
        assert!(seen.contains(key), "{key}: {seen:?}")
    }
}
#[test]
fn ports_alone_are_not_evidence() {
    for port in [
        53, 67, 80, 123, 137, 161, 443, 25, 21, 445, 1194, 51820, 5353, 5355, 3389, 1883,
    ] {
        for tcp in [false, true] {
            assert!(
                decode(&frame(tcp, port, b"NetScope demo frame")).is_empty(),
                "{port}"
            );
            assert!(decode(&frame(tcp, port, &[])).is_empty())
        }
    }
}
#[test]
fn dns_pointer_limits_and_tcp_framing() {
    let query=b"\x12\x34\x81\x80\0\x01\0\x01\0\0\0\0\x07example\x03org\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x07";
    for (port, name) in [(53, "dns"), (5353, "mdns"), (5355, "llmnr")] {
        let data = frame(false, port, query);
        let layers = decode(&data);
        let d = &layers[0];
        assert_eq!(d.name, name);
        assert!(has(d, "dns.name", "example.org") && has(d, "dns.a", "192.0.2.7"));
        assert!(has(d, "dns.ttl", "60") && has(d, "dns.response", "1"));
    }
    let mut bytes = (query.len() as u16).to_be_bytes().to_vec();
    bytes.extend(query);
    bytes.extend(bytes.clone());
    assert_eq!(decode(&frame(true, 53, &bytes)).len(), 2);
    let mut bad = query.to_vec();
    bad[12..14].copy_from_slice(&[192, 12]);
    assert!(decode(&frame(false, 53, &bad)).is_empty())
}
#[test]
fn http_offsets_and_sensitive_headers() {
    let data=frame(true,9999,b"POST /test HTTP/1.1\r\nHost: test.invalid\r\nCookie: secret\r\nAuthorization: secret\r\nContent-Length: 3\r\n\r\nabc");
    let d = &decode(&data)[0];
    assert!(has(d, "http.method", "POST") && has(d, "http.host", "test.invalid"));
    assert_eq!(d.end, data.len() - 3);
    assert!(!d.fields.iter().any(|x| x.value.contains("secret")));
    for f in &d.fields {
        assert_eq!(f.value.as_bytes(), &data[f.start..f.end])
    }
    assert!(decode(&frame(true, 80, b"GET / HTTP/1.1\r\nHost: a")).is_empty());
}
#[test]
fn decoders_and_catalog_agree() {
    let mut dhcp = vec![0; 236];
    dhcp[0] = 1;
    dhcp[2] = 6;
    dhcp.extend([99, 130, 83, 99, 53, 1, 1, 255]);
    let mut ntp = vec![0; 48];
    ntp[0] = 35;
    let mut wg = vec![0; 148];
    wg[0] = 1;
    let mut quic = vec![192, 0, 0, 0, 1, 0, 0, 0, 17];
    quic.extend([0; 17]);
    let mut smb = vec![0, 0, 0, 64, 254, 83, 77, 66, 64, 0];
    smb.resize(68, 0);
    let mut bgp = vec![255; 16];
    bgp.extend([0, 19, 4]);
    let mut rip = vec![2, 2, 0, 0, 0, 2];
    rip.resize(24, 0);
    rip[23] = 1;
    let cases: &[(bool, u16, &[u8], &str)] = &[
        (true, 21, b"USER test\r\n", "ftp"),
        (true, 22, b"SSH-2.0-example\r\n", "ssh"),
        (true, 25, b"EHLO example.org\r\n", "smtp"),
        (true, 143, b"x1 NOOP\r\n", "imap"),
        (true, 110, b"STAT\r\n", "pop3"),
        (true, 445, &smb, "smb"),
        (true, 179, &bgp, "bgp"),
        (true, 3389, &[3, 0, 0, 7, 2, 240, 128], "rdp"),
        (true, 1883, b"\x30\x06\0\x03a/b1", "mqtt"),
        (
            true,
            80,
            b"GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n",
            "websocket",
        ),
        (true, 80, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "http2"),
        (false, 443, &quic, "quic"),
        (false, 67, &dhcp, "dhcp"),
        (false, 123, &ntp, "ntp"),
        (
            false,
            1194,
            &[56, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0],
            "openvpn",
        ),
        (false, 51820, &wg, "wireguard"),
        (false, 520, &rip, "rip"),
        (
            false,
            161,
            b"\x30\x0d\x02\x01\x01\x04\x06public\xa0\x00",
            "snmp",
        ),
    ];
    for &(tcp, port, data, name) in cases {
        for n in 0..=data.len() {
            check(&frame(tcp, port, &data[..n]))
        }
        let layers = decode(&frame(tcp, port, data));
        assert_eq!(layers.first().map(|d| d.name.as_str()), Some(name));
        for f in &layers[0].fields {
            assert!(
                [protocols::NUM, protocols::IPS, protocols::TEXT]
                    .iter()
                    .any(|l| l.split_whitespace().any(|s| s == f.name)),
                "{}",
                f.name
            )
        }
    }
}
#[test]
fn ip_payloads() {
    for (proto, payload, expected) in [
        (47, vec![0, 0, 8, 0], "gre"),
        (50, vec![0; 12], "esp"),
        (51, vec![59, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1], "ah"),
        (
            89,
            {
                let mut h = vec![2, 1, 0, 24];
                h.resize(24, 0);
                h
            },
            "ospf",
        ),
    ] {
        let mut b = frame(false, 1, &[]);
        b.truncate(34);
        b[23] = proto;
        b[17] = 20 + payload.len() as u8;
        b.extend(payload);
        check(&b);
        assert_eq!(decode(&b)[0].name, expected)
    }
}

#[test]
fn netbios_name_and_suffix() {
    let mut message = b"\x12\x34\x01\x10\0\x01\0\0\0\0\0\0\x20".to_vec();
    for byte in b"NETSCOPE       \x20" {
        message.extend([b'A' + (byte >> 4), b'A' + (byte & 15)])
    }
    message.extend([0, 0, 32, 0, 1]);
    let d = &decode(&frame(false, 137, &message))[0];
    assert!(has(d, "nbns.name", "NETSCOPE") && has(d, "nbns.suffix", "32"));
}
#[test]
fn server_hello_and_invalid_extensions() {
    let mut payload = vec![22, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3];
    payload.extend([0; 32]);
    payload.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
    let result = decode(&frame(true, 443, &payload));
    let tls = &result[0];
    assert!(has(tls, "tls.record.version", "1.2"));
    assert!(has(tls, "tls.version", "1.3") && has(tls, "tls.handshake.type", "2"));
    payload[52] = 255;
    let bad = decode(&frame(true, 443, &payload));
    assert!(!has(&bad[0], "tls.version", "1.3"));
}
#[test]
fn http3_advertisement_does_not_change_http_version() {
    let layers = decode(&frame(
        true,
        80,
        b"HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":443\"\r\nContent-Type:\r\n\r\n",
    ));
    assert_eq!(layers[0].name, "http");
    assert!(has(&layers[0], "http.alt_svc", "h3=\":443\""))
}
