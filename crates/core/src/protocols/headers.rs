//! Inspector ranges use offsets in the original frame, including VLAN headers.
// Keep partial payloads visible even when the strict packet decoder rejects a frame.
use super::{Layer, u16be, u32be};
use std::net::{Ipv4Addr, Ipv6Addr};

fn mac(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
fn raw(l: &mut Vec<Layer>, name: &str, start: usize, end: usize) {
    if end > start {
        l.push(Layer::new(name, start, end - start))
    }
}
fn incomplete(l: &mut Vec<Layer>, name: &str, start: usize, end: usize) {
    if end > start {
        let mut layer = Layer::new(name, start, end - start);
        layer.note = Some("Заголовок неполный или некорректный");
        l.push(layer)
    } else if let Some(last) = l.last_mut() {
        last.note = Some("Следующий заголовок отсутствует")
    }
}
pub fn inspect(b: &[u8]) -> Vec<Layer> {
    let mut layers = Vec::new();
    parse(b, &mut layers);
    let extra = super::decode(b);
    for d in extra.into_iter().rev() {
        let i = layers
            .iter()
            .position(|l| l.start <= d.start && l.end > d.start && l.fields.is_empty())
            .unwrap_or(layers.len());
        layers.insert(i, d);
    }
    layers
}

fn parse(b: &[u8], out: &mut Vec<Layer>) {
    let end = b.len();
    if end < 14 {
        return incomplete(out, "Ethernet II", 0, end);
    }
    let word = |i| u16be(b, i).unwrap_or_default();
    let int = |i| u32be(b, i).unwrap_or_default();
    let mut d = Layer::new("Ethernet II", 0, 14);
    d.push("eth.dst", mac(&b[..6]), 0, 6);
    d.push("eth.src", mac(&b[6..12]), 6, 6);
    d.push("eth.type", format!("0x{:04X}", word(12)), 12, 2);
    out.push(d);
    let mut i = 14;
    while matches!(word(i - 2), 0x8100 | 0x88a8 | 0x9100) {
        if i + 4 > end || i > 74 {
            return incomplete(out, "802.1Q · VLAN", i, end);
        }
        let mut vlan = Layer::new("802.1Q · VLAN", i, 4);
        vlan.push("vlan.priority", word(i) >> 13, 0, 2);
        vlan.push("vlan.id", word(i) & 4095, 0, 2);
        vlan.push("EtherType", format!("0x{:04X}", word(i + 2)), 2, 2);
        out.push(vlan);
        i += 4
    }
    let kind = word(i - 2);
    if kind == 2054 {
        if i + 8 > end {
            return incomplete(out, "ARP", i, end);
        }
        let len = 8 + 2 * (b[i + 4] as usize + b[i + 5] as usize);
        let mut a = Layer::new("ARP", i, len.min(end - i));
        a.push("Тип канала", word(i), 0, 2);
        a.push("Тип протокола", format!("0x{:04X}", word(i + 2)), 2, 2);
        a.push("Длина MAC", b[i + 4], 4, 1);
        a.push("Длина IP", b[i + 5], 5, 1);
        a.push("arp.opcode", word(i + 6), 6, 2);
        if i + len > end {
            a.note = Some("Неполные адреса ARP")
        } else if b[i + 2..i + 6] == [8, 0, 6, 4] {
            a.push("MAC отправителя", mac(&b[i + 8..i + 14]), 8, 6);
            a.push("arp.src", Ipv4Addr::from(int(i + 14)), 14, 4);
            a.push("MAC получателя", mac(&b[i + 18..i + 24]), 18, 6);
            a.push("arp.dst", Ipv4Addr::from(int(i + 24)), 24, 4)
        }
        out.push(a);
        return raw(out, "Дополнение кадра", i + len, end);
    }
    if !matches!(kind, 2048 | 0x86dd) {
        return raw(out, "Неразобранные данные", i, end);
    }
    let v4 = kind == 2048;
    let (layer, min, ver) = if v4 { ("IPv4", 20, 4) } else { ("IPv6", 40, 6) };
    if i + min > end || b[i] >> 4 != ver {
        return incomplete(out, layer, i, end);
    }
    let len = if v4 { (b[i] & 15) as usize * 4 } else { 40 };
    let ip_end = i + if v4 { word(i + 2) } else { 40 + word(i + 4) };
    let limit = end.min(ip_end);
    if len < min || i + len > limit {
        return incomplete(out, layer, i, end);
    }
    let mut ip = Layer::new(layer, i, len);
    ip.push("ip.version", ver, 0, 1);
    if ip_end > end {
        ip.note = Some("Часть IP-пакета отсутствует")
    }
    let mut proto = b[i + if v4 { 9 } else { 6 }];
    let mut fragmented = false;
    if v4 {
        ip.push("ip.hdr_len", len, 0, 1);
        ip.push("DSCP / ECN", b[i + 1], 1, 1);
        ip.push("ip.len", word(i + 2), 2, 2);
        ip.push("ip.id", word(i + 4), 4, 2);
        ip.push("ip.flags.df", (b[i + 6] >> 6) & 1, 6, 1);
        ip.push("ip.flags.mf", (b[i + 6] >> 5) & 1, 6, 1);
        ip.push("ip.frag_offset", (word(i + 6) & 8191) * 8, 6, 2);
        ip.push("ip.ttl", b[i + 8], 8, 1);
        ip.push("ip.proto", proto, 9, 1);
        ip.push(
            "Контрольная сумма",
            format!("0x{:04X}", word(i + 10)),
            10,
            2,
        );
        ip.push("ip.src", Ipv4Addr::from(int(i + 12)), 12, 4);
        ip.push("ip.dst", Ipv4Addr::from(int(i + 16)), 16, 4);
        if len > 20 {
            ip.push("Опции", format!("{} Б", len - 20), 20, len - 20)
        }
        fragmented = word(i + 6) & 0x3fff != 0;
    } else {
        let addr = |p: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&b[p..p + 16]).unwrap());
        ip.push("Класс трафика", (word(i) >> 4) & 255, 0, 2);
        ip.push("Метка потока", int(i) & 0xfffff, 0, 4);
        ip.push("ipv6.plen", word(i + 4), 4, 2);
        ip.push("ipv6.next", proto, 6, 1);
        ip.push("ipv6.hlim", b[i + 7], 7, 1);
        ip.push("ipv6.src", addr(i + 8), 8, 16);
        ip.push("ipv6.dst", addr(i + 24), 24, 16)
    }
    out.push(ip);
    i += len;
    while !v4 && matches!(proto, 0 | 43 | 44 | 60) && !fragmented {
        if out.len() > 30 || i + 2 > limit {
            return incomplete(out, "Расширение IPv6", i, limit);
        }
        let n = if proto == 44 {
            8
        } else {
            (b[i + 1] as usize + 1) * 8
        };
        if i + n > limit {
            return incomplete(out, "Расширение IPv6", i, limit);
        }
        let mut l = Layer::new(&format!("Расширение IPv6 · {proto}"), i, n);
        l.push("Следующий заголовок", b[i], 0, 1);
        if proto == 44 {
            fragmented = word(i + 2) & 0xfff9 != 0;
            l.push("Фрагментация", word(i + 2), 2, 2)
        }
        proto = b[i];
        i += n;
        out.push(l)
    }
    if fragmented {
        raw(out, "Фрагмент IP · без сборки", i, limit)
    } else if proto == 6 || proto == 17 {
        let tcp = proto == 6;
        let (name, min) = if tcp { ("TCP", 20) } else { ("UDP", 8) };
        if i + min > limit {
            return incomplete(out, name, i, limit);
        }
        let h = if tcp {
            (b[i + 12] >> 4) as usize * 4
        } else {
            8
        };
        if h < min || i + h > limit {
            return incomplete(out, name, i, limit);
        }
        let mut t = Layer::new(name, i, h);
        t.push(
            if tcp { "tcp.srcport" } else { "udp.srcport" },
            word(i),
            0,
            2,
        );
        t.push(
            if tcp { "tcp.dstport" } else { "udp.dstport" },
            word(i + 2),
            2,
            2,
        );
        let mut stop = limit;
        if tcp {
            t.push("tcp.seq", int(i + 4), 4, 4);
            t.push("tcp.ack", int(i + 8), 8, 4);
            t.push("Длина заголовка", format!("{h} Б"), 12, 1);
            let flags = b[i + 13];
            t.push("tcp.flags", flags, 13, 1);
            for (bit, flag) in ["fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"]
                .iter()
                .enumerate()
            {
                if flags & (1 << bit) != 0 {
                    t.push(&format!("tcp.flags.{flag}"), 1, 13, 1)
                }
            }
            t.push("tcp.window", word(i + 14), 14, 2);
            t.push(
                "Контрольная сумма",
                format!("0x{:04X}", word(i + 16)),
                16,
                2,
            );
            t.push("Срочный указатель", word(i + 18), 18, 2);
            if h > 20 {
                t.push("Опции", format!("{} Б", h - 20), 20, h - 20)
            }
        } else {
            let n = word(i + 4);
            t.push("udp.length", n, 4, 2);
            t.push("Контрольная сумма", format!("0x{:04X}", word(i + 6)), 6, 2);
            if n < 8 || i + n > ip_end {
                t.note = Some("Некорректная длина UDP");
                out.push(t);
                return;
            }
            stop = limit.min(i + n)
        }
        out.push(t);
        raw(out, "Полезная нагрузка", i + h, stop);
        raw(out, "Остаток IP-пакета", stop, limit)
    } else if matches!(proto, 1 | 58) {
        let name = if proto == 1 { "ICMP" } else { "ICMPv6" };
        if i + 4 > limit {
            return incomplete(out, name, i, limit);
        }
        let echo = matches!((proto, b[i]), (1, 0 | 8) | (58, 128 | 129));
        let h = if echo { 8 } else { 4 };
        let mut c = Layer::new(name, i, h.min(limit - i));
        c.push("icmp.type", b[i], 0, 1);
        c.push("icmp.code", b[i + 1], 1, 1);
        c.push("Контрольная сумма", format!("0x{:04X}", word(i + 2)), 2, 2);
        if echo && i + 8 <= limit {
            c.push("Идентификатор", word(i + 4), 4, 2);
            c.push("Номер", word(i + 6), 6, 2)
        }
        out.push(c);
        raw(out, "Данные ICMP", i + h, limit)
    } else {
        raw(out, &format!("Данные IP · протокол {proto}"), i, limit)
    }
    raw(out, "Дополнение кадра", ip_end, end)
}
