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
