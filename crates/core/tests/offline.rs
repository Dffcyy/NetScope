use netscope_core::{demo, packet::decode, pcap};
use std::process::Command;

fn check(data: &[u8]) -> std::io::Result<()> {
    pcap::read(data, |_| Ok(()))
}

#[test]
fn detects_short_headers_and_incomplete_records() {
    let file = demo::capture();
    for end in 0..140 {
        assert_eq!(check(&file[..end]).is_ok(), end == 24, "offset {end}");
    }
    let error = check(&file[..141]).unwrap_err();
    assert!(error.to_string().contains("Кадр 2, смещение 140"));
}

#[test]
fn rejects_bad_metadata_before_allocating() {
    assert!(
        check(&[10, 13, 13, 10])
            .unwrap_err()
            .to_string()
            .contains("PCAPNG")
    );
    for (offset, value) in [
        (4, 0u32),
        (16, 0),
        (20, 101),
        (28, 1_000_000),
        (32, u32::MAX),
        (36, 99),
    ] {
        let mut file = demo::capture();
        file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(check(&file).is_err());
    }
}

#[test]
fn big_endian_nanoseconds_and_truncated_frame() {
    let file = [
        0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 1,
        0, 0, 0, 1, 0, 0, 0, 42, 0, 0, 0, 2, 0, 0, 0, 100, 1, 2,
    ];
    let mut count = 0;
    pcap::read(&file[..], |frame| {
        assert_eq!(frame.time.as_nanos(), 1_000_000_042);
        assert_eq!(frame.original, 100);
        assert_eq!(decode(frame.data).protocol, "UNPARSED");
        count += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn demo_totals_and_timestamps() {
    let mut udp = (0, 0);
    let mut tcp = (0, 0);
    pcap::read(demo::capture().as_slice(), |frame| {
        assert_eq!(
            frame.time.as_millis(),
            1_700_000_000_000 + (frame.number as u128 - 1) * 100
        );
        let pkt = decode(frame.data);
        let entry = match pkt.protocol {
            "UDP" => &mut udp,
            "TCP" => &mut tcp,
            _ => panic!("unexpected protocol"),
        };
        entry.0 += 1;
        entry.1 += frame.original;
        Ok(())
    })
    .unwrap();
    assert_eq!(udp, (80, 8000));
    assert_eq!(tcp, (20, 20000));
}

#[test]
fn ipv6_udp_and_ipv4_fragment() {
    let mut data = Vec::new();
    etherparse::PacketBuilder::ethernet2([1; 6], [2; 6])
        .ipv6([1; 16], [2; 16], 64)
        .udp(1234, 53)
        .write(&mut data, &[0; 8])
        .unwrap();
    let packet = decode(&data);
    assert_eq!(packet.ports, Some((1234, 53)));
    assert!(packet.addresses.unwrap().0.is_ipv6());
    let mut file = demo::capture();
    file[60..62].copy_from_slice(&0x2000u16.to_be_bytes());
    let fragment = decode(&file[40..140]);
    assert_eq!(fragment.protocol, "FRAGMENT");
    assert_eq!(fragment.ports, None);
}

#[test]
fn filters_apply_before_statistics_and_limit_only_affects_display() {
    let result = Command::new(env!("CARGO_BIN_EXE_netscope"))
        .args([
            "--demo",
            "--protocol",
            "tcp",
            "--port",
            "8080",
            "--ip",
            "192.0.2.10",
            "--limit",
            "1",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(output.contains("20 из 100 · 20000"));
    assert_eq!(output.matches("192.0.2.10:50100 →").count(), 1);
    assert!(!output.contains("UDP"));
}

#[test]
fn cli_accepts_dashboard_queries_and_combines_filters() {
    for (expr, expected, protocol) in [
        ("dns.a in 192.0.2.0/24 && dns.response == 1", 867, "UDP"),
        (
            r#"http.method == "GET" && http.host == "example.org""#,
            897,
            "HTTP",
        ),
        (r#"tcp && tls.sni == "example.org""#, 672, "TLS"),
        ("exists tls.sni", 0, "UDP"),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_netscope"))
            .args([
                "--demo-dashboard",
                "--filter",
                expr,
                "--protocol",
                protocol,
                "--limit",
                "0",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(
            text.contains(&format!("Выбрано {expected} из 9234 ")),
            "{expr}: {text}"
        );
    }
}

#[test]
fn cli_validates_before_reading_the_file() {
    let result = Command::new(env!("CARGO_BIN_EXE_netscope"))
        .args(["not-a-real-capture.pcap", "--filter", "tls.invalid == 123"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("Неизвестное поле")
    );
    let fields = Command::new(env!("CARGO_BIN_EXE_netscope"))
        .arg("--fields")
        .output()
        .unwrap();
    assert!(fields.status.success());
    let output = String::from_utf8(fields.stdout).unwrap();
    for key in [
        "tls.sni",
        "dns.query",
        "http.method",
        "http.alt_svc",
        "nbns.name",
    ] {
        assert!(output.split_whitespace().any(|f| f == key));
    }
}
