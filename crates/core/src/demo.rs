use etherparse::PacketBuilder;

/// Reproducible, offline traffic from the first lab. No network access.
pub fn capture() -> Vec<u8> {
    let mut file = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    for i in 0u32..100 {
        let mut data = Vec::new();
        let builder = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]).ipv4(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            64,
        );
        if (40..60).contains(&i) {
            builder
                .tcp(50100, 8080, i, 4096)
                .write(&mut data, &[0; 946])
                .unwrap();
        } else {
            builder.udp(50200, 9000).write(&mut data, &[0; 58]).unwrap();
        }
        let length = data.len() as u32;
        for value in [1_700_000_000 + i / 10, i % 10 * 100_000, length, length] {
            file.extend(value.to_le_bytes());
        }
        file.extend(data);
    }
    file
}

/// A complete ClientHello with a public example host and an ALPN offer.
/// Its padding extension keeps the synthetic frame length reproducible.
fn hello(size: usize) -> Vec<u8> {
    fn vector(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend((bytes.len() as u16).to_be_bytes());
        out.extend(bytes)
    }
    let mut extensions = vec![0, 0];
    vector(&mut extensions, b"\x00\x0e\x00\x00\x0bexample.org");
    extensions.extend([0, 16]);
    vector(&mut extensions, b"\0\x03\x02h2");
    extensions.extend([0, 43]);
    vector(&mut extensions, &[4, 3, 4, 3, 3]);
    let mut payload = vec![3, 3];
    payload.extend([0; 32]);
    payload.extend([0, 0, 2, 0x13, 1, 1, 0]);
    let padding = size - (9 + payload.len() + 2 + extensions.len() + 4);
    extensions.extend([0, 21]);
    vector(&mut extensions, &vec![0; padding]);
    vector(&mut payload, &extensions);
    let mut result = vec![22, 3, 1];
    result.extend(((payload.len() + 4) as u16).to_be_bytes());
    result.extend([1, 0]);
    vector(&mut result, &payload);
    result
}

fn dns(size: usize, reply: bool) -> Vec<u8> {
    let mut message =
        b"\x12\x34\x01\x00\0\x01\0\0\0\0\0\x01\x07example\x03org\0\0\x01\0\x01".to_vec();
    if reply {
        message[2..4].copy_from_slice(&[0x81, 0x80]);
        message[7] = 1;
        message.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7])
    }
    // EDNS padding in an OPT pseudo-record.
    let n = size - message.len() - 15;
    message.extend([0, 0, 41, 4, 208, 0, 0, 0, 0]);
    message.extend(((n + 4) as u16).to_be_bytes());
    message.extend([0, 12]);
    message.extend((n as u16).to_be_bytes());
    message.resize(size, 0);
    message
}

pub fn dashboard() -> Vec<u8> {
    let mut file = vec![
        0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    let mut seed = 17u64;
    let mut random = || {
        seed = seed * 16807 % 2147483647;
        seed as f64 / 2147483647.
    };
    let mut id = 0u32;
    for second in 0..180 {
        let t = f64::from(second);
        let peak = |x: f64, w: f64| (-((t - x) / w).powi(2)).exp();
        let rate = 24.
            + 14. * (t / 6.).sin()
            + 12. * random()
            + 90. * peak(42., 5.)
            + 64. * peak(91., 9.)
            + 144. * peak(136., 6.)
            + 46. * peak(165., 3.);
        for j in 0..rate.ceil() as u32 {
            id += 1;
            let x = random();
            let k = (random().powi(2) * 24.) as u8;
            let reply = random() < 0.55;
            let length = (64.
                + random()
                    * if x < 0.59 {
                        1410.
                    } else if x < 0.86 {
                        940.
                    } else {
                        40.
                    })
            .round() as usize;
            let mut frame = Vec::new();
            let mut a = [192, 168, 1, 10 + k % 6];
            let mut b = [203, 0, 113, k + 1];
            let mut sport = 51000 + u16::from(k);
            let service = if x < 0.59 {
                [443, 80, 8080][k as usize % 3]
            } else {
                53
            };
            let mut dport = service;
            if reply {
                std::mem::swap(&mut a, &mut b);
                std::mem::swap(&mut sport, &mut dport)
            }
            let eth = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
            let payload = |n: usize| {
                format!("NetScope demo frame {id} | ")
                    .bytes()
                    .cycle()
                    .take(n)
                    .collect::<Vec<_>>()
            };
            if x < 0.59 {
                let size = length - 54;
                let body = if size >= 110 && !reply && service == 443 && !id.is_multiple_of(3) {
                    hello(size)
                } else if size >= 110 && service != 443 && !id.is_multiple_of(3) {
                    let mut text = if reply {
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec()
                    } else {
                        b"GET /demo HTTP/1.1\r\nHost: example.org\r\nUser-Agent: NetScope demo\r\nX-Pad: ".to_vec()
                    };
                    if reply {
                        text.extend(payload(size - text.len()))
                    } else {
                        text.resize(size - 4, b' ');
                        text.extend(b"\r\n\r\n")
                    }
                    text
                } else {
                    payload(size)
                };
                eth.ipv4(a, b, 64)
                    .tcp(sport, dport, id * 1000, 8192)
                    .ack(1)
                    .psh()
                    .write(&mut frame, &body)
                    .unwrap()
            } else if x < 0.86 {
                let size = length - 42;
                let body = if size >= 60 && !id.is_multiple_of(3) {
                    dns(size, reply)
                } else {
                    payload(size)
                };
                eth.ipv4(a, b, 64)
                    .udp(sport, dport)
                    .write(&mut frame, &body)
                    .unwrap()
            } else if x < 0.94 {
                eth.ipv4(a, b, 64)
                    .icmpv4_echo_request(1, id as u16)
                    .write(&mut frame, &payload(length - 42))
                    .unwrap()
            } else if x < 0.98 {
                let mut a = [0u8; 16];
                a[..4].copy_from_slice(&[32, 1, 13, 184]);
                a[15] = 1;
                let mut b = a;
                b[15] = 2;
                if reply {
                    std::mem::swap(&mut a, &mut b)
                }
                eth.ipv6(a, b, 64)
                    .icmpv6_echo_request(1, id as u16)
                    .write(&mut frame, &payload(length - 62))
                    .unwrap()
            } else {
                frame.extend([255; 6]);
                frame.extend([
                    2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 168, 1,
                    10, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1,
                ]);
                frame.resize(length, 0)
            }
            for val in [
                1_704_110_400 + second,
                (j as f64 / rate * 1e9) as u32,
                length as u32,
                length as u32,
            ] {
                file.extend(val.to_le_bytes())
            }
            file.extend(frame)
        }
    }
    file
}
