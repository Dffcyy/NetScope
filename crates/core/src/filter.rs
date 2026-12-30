//! Packet expressions shared by the dashboard and the command-line reader.
use crate::{packet, pcap, protocols};
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use std::cell::OnceCell;
use std::{net::IpAddr, sync::LazyLock};

const NUM: &str = "frame.number frame.len frame.cap_len frame.time frame.truncated eth.type vlan.id vlan.priority ip.version ip.ttl ip.proto ip.len ip.id ip.hdr_len ip.flags.df ip.flags.mf ip.frag_offset ipv6.hlim ipv6.plen ipv6.next port srcport dstport tcp.port tcp.srcport tcp.dstport tcp.seq tcp.ack tcp.window tcp.flags tcp.flags.syn tcp.flags.ack tcp.flags.psh tcp.flags.fin tcp.flags.rst tcp.flags.urg tcp.flags.ece tcp.flags.cwr udp.port udp.srcport udp.dstport udp.length icmp.type icmp.code arp.opcode payload.len";
const IPS: &str = "ip.addr ip.src ip.dst ipv6.src ipv6.dst ipv6.addr arp.src arp.dst";
const TEXT: &str = "protocol eth.src eth.dst eth.addr payload payload.hex";
const LAYERS: &str = "eth vlan ip ipv4 ipv6 tcp udp arp icmp icmpv6";
static CATALOG: LazyLock<[String; 4]> = LazyLock::new(|| {
    [
        format!("{NUM} {}", protocols::NUM),
        format!("{IPS} {}", protocols::IPS),
        format!("{TEXT} {}", protocols::TEXT),
        format!("{LAYERS} {}", protocols::LAYERS),
    ]
});
fn has(list: &str, s: &str) -> bool {
    list.split_whitespace().any(|a| a == s)
}
pub fn fields() -> &'static [String; 4] {
    &CATALOG
}

/// An expression is compiled once per query, including any regular expressions.
pub struct Filter {
    test: Test,
    tree: Value,
}
impl Filter {
    pub fn parse(query: &str) -> std::result::Result<Self, String> {
        let (test, tree) = compile(query)?;
        Ok(Self { test, tree })
    }

    pub fn matches(&self, record: &Record<'_>) -> bool {
        self.test.matches(record)
    }

    pub fn tree(&self) -> &Value {
        &self.tree
    }
}
enum Test {
    Group(bool, Vec<Test>),
    Not(Box<Test>),
    Atom(String, Predicate),
}
type Predicate = Box<dyn Fn(&str) -> bool>;
type Result<T> = std::result::Result<T, String>;
fn number(v: &str) -> Result<f64> {
    let n = if let Some(h) = v.strip_prefix("0x") {
        u32::from_str_radix(h, 16).ok().map(f64::from)
    } else {
        v.parse().ok()
    };
    n.filter(|x| x.is_finite())
        .ok_or_else(|| format!("Ожидается число вместо «{v}»"))
}
fn network(s: &str) -> Result<Predicate> {
    let (addr, bits) = s
        .split_once('/')
        .ok_or("Укажите сеть с маской /24 или список в []")?;
    let ip = addr
        .parse::<IpAddr>()
        .map_err(|_| "Некорректный адрес сети")?;
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let n = bits
        .parse::<u32>()
        .ok()
        .filter(|n| *n <= width)
        .ok_or("Некорректная маска")?;
    let prefix = move |ip: IpAddr| {
        let val = match ip {
            IpAddr::V4(a) => u128::from(u32::from(a)),
            IpAddr::V6(a) => u128::from(a),
        };
        val.checked_shr(width - n).unwrap_or(0)
    };
    Ok(Box::new(move |s| {
        s.parse::<IpAddr>()
            .is_ok_and(|a| a.is_ipv4() == ip.is_ipv4() && prefix(a) == prefix(ip))
    }))
}
fn predicate(f: &str, op: &str, values: Vec<String>) -> Result<Predicate> {
    let numeric = has(&CATALOG[0], f);
    let ip = has(&CATALOG[1], f);
    if op == "exists" {
        return Ok(Box::new(|_| true));
    }
    if has(&CATALOG[3], f) {
        return Err("Для слоя используйте exists".into());
    }
    let first = &values[0];
    match op {
        "matches" | "contains" if has(&CATALOG[2], f) => {
            if op == "matches" {
                let re = RegexBuilder::new(first)
                    .size_limit(1024 * 1024)
                    .build()
                    .map_err(|e| e.to_string())?;
                return Ok(Box::new(move |s| re.is_match(s)));
            }
            let needle = first.clone();
            return Ok(Box::new(move |s| s.contains(&needle)));
        }
        "in" if ip && first.contains('/') && values.len() == 1 => return network(first),
        "==" | "!=" | "in" => {}
        ">" | "<" | ">=" | "<=" | "between" if numeric => {}
        _ => return Err(format!("Оператор {op} не подходит для {f}")),
    }
    if numeric {
        let ns = values
            .iter()
            .map(|s| number(s))
            .collect::<Result<Vec<_>>>()?;
        if f.ends_with("port")
            && ns
                .iter()
                .any(|x| !(0.0..=65535.0).contains(x) || x.fract() != 0.)
        {
            return Err("Порт должен быть целым от 0 до 65535".into());
        }
        let a = ns[0];
        let mode = op.to_owned();
        if op == "between" && a > ns[1] {
            return Err("Начало диапазона больше конца".into());
        }
        return Ok(Box::new(move |s| {
            s.parse::<f64>().is_ok_and(|x| match mode.as_str() {
                ">" => x > a,
                "<" => x < a,
                ">=" => x >= a,
                "<=" => x <= a,
                "between" => x >= a && x <= ns[1],
                _ => ns.contains(&x),
            })
        }));
    }
    if ip {
        let ips = values
            .iter()
            .map(|s| {
                s.parse::<IpAddr>()
                    .map_err(|_| format!("Некорректный IP «{s}»"))
            })
            .collect::<Result<Vec<_>>>()?;
        return Ok(Box::new(move |s| s.parse().is_ok_and(|a| ips.contains(&a))));
    }
    let exact = f == "payload";
    Ok(Box::new(move |s| {
        values.iter().any(|v| {
            if exact {
                s == v
            } else {
                s.eq_ignore_ascii_case(v)
            }
        })
    }))
}

struct Parser<'a> {
    tokens: Vec<(&'a str, usize)>,
    i: usize,
}
type Node = (Test, Value);
impl<'a> Parser<'a> {
    fn peek(&self) -> &'a str {
        self.tokens[self.i].0
    }
    fn pop(&mut self) -> Result<&'a str> {
        let t = self.peek();
        if t.is_empty() {
            return Err("Незаконченное выражение".into());
        }
        self.i += 1;
        Ok(t)
    }
    fn eat(&mut self, t: &str) -> bool {
        if self.peek().eq_ignore_ascii_case(t) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn need(&mut self, t: &str) -> Result<()> {
        if self.eat(t) {
            Ok(())
        } else {
            Err(format!("Ожидается {t}"))
        }
    }
    fn expr(&mut self, level: u8, depth: u8) -> Result<Node> {
        if depth > 20 {
            return Err("Слишком глубокая вложенность".into());
        }
        if level < 2 {
            let and = level == 1;
            let (word, symbol) = if and { ("and", "&&") } else { ("or", "||") };
            let (t, v) = self.expr(level + 1, depth)?;
            let mut tests = vec![t];
            let mut nodes = vec![v];
            while self.eat(word) || self.eat(symbol) {
                let (t, v) = self.expr(level + 1, depth)?;
                tests.push(t);
                nodes.push(v)
            }
            if tests.len() == 1 {
                return Ok((tests.remove(0), nodes.remove(0)));
            }
            return Ok((Test::Group(and, tests), json!({"op":word,"children":nodes})));
        }
        if self.eat("!") || self.eat("not") {
            let (t, v) = self.expr(2, depth + 1)?;
            return Ok((Test::Not(Box::new(t)), json!({"op":"not","child":v})));
        }
        if self.eat("(") {
            let r = self.expr(0, depth + 1)?;
            self.need(")")?;
            return Ok(r);
        }
        let exists = self.eat("exists");
        let field_pos = self.i;
        let f = self.pop()?.to_ascii_lowercase();
        if !CATALOG.iter().any(|s| has(s, &f)) {
            self.i = field_pos;
            return Err(format!("Неизвестное поле «{f}»"));
        }
        let op = if exists || has(&CATALOG[3], &f) {
            "exists".to_string()
        } else {
            self.pop()?.to_ascii_lowercase()
        };
        let start = self.i;
        let mut vals = vec![];
        if op == "in" && self.eat("[") {
            loop {
                vals.push(self.literal()?);
                if self.eat("]") {
                    break;
                }
                self.need(",")?
            }
        } else if op != "exists" {
            vals.push(self.literal()?);
            if op == "between" {
                self.need("..")?;
                vals.push(self.literal()?)
            }
            if op == "in" && !vals[0].contains('/') {
                return Err("Ожидается список [80, 443] или подсеть".into());
            }
        }
        let raw = self.tokens[start..self.i]
            .iter()
            .map(|x| x.0)
            .collect::<String>();
        let check = predicate(&f, &op, vals).inspect_err(|_| self.i = start)?;
        let node = json!({"field":f,"op":op,"value":raw});
        // Inequality requires a present field and excludes either matching endpoint.
        let atom = if op == "!=" {
            Test::Group(
                true,
                vec![
                    Test::Atom(f.clone(), Box::new(|_| true)),
                    Test::Not(Box::new(Test::Atom(f, check))),
                ],
            )
        } else {
            Test::Atom(f, check)
        };
        Ok((atom, node))
    }
    fn literal(&mut self) -> Result<String> {
        let v = self.pop()?;
        if v.starts_with('"') {
            serde_json::from_str(v).map_err(|_| "Ошибка в строке или экранировании".into())
        } else if has(
            "( ) [ ] .. , == != > >= < <= && || ! and or not",
            &v.to_ascii_lowercase(),
        ) {
            Err("Ожидается значение".into())
        } else {
            Ok(v.to_owned())
        }
    }
}
fn compile(q: &str) -> Result<Node> {
    static LEX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"\A(?:\s+|"(?:\\.|[^"\\])*"|==|!=|>=|<=|&&|\|\||\.\.|[()\[\],!<>]|[^\s"()\[\],!<>=&|.]+(?:\.[^\s"()\[\],!<>=&|.]+)*)"#,
        )
        .unwrap()
    });
    let mut tokens: Vec<(&str, usize)> = vec![];
    let mut pos = 0;
    // Keep single dots inside addresses and decimal numbers, reserve .. for ranges.
    while pos < q.len() {
        let rest = &q[pos..];
        let s = LEX
            .find(rest)
            .ok_or_else(|| {
                format!(
                    "Проверьте символ или кавычки в позиции {}",
                    q[..pos].chars().count() + 1
                )
            })?
            .as_str();
        if !s.trim().is_empty() {
            tokens.push((s, pos))
        }
        pos += s.len();
        if tokens.len() > 256 {
            return Err("Слишком много элементов запроса".into());
        }
    }
    tokens.push(("", pos));
    let mut p = Parser { tokens, i: 0 };
    let node = p.expr(0, 0).and_then(|v| {
        if p.peek().is_empty() {
            Ok(v)
        } else {
            Err(format!("Лишний элемент «{}»", p.peek()))
        }
    });
    node.map_err(|e| format!("{e} · позиция {}", q[..p.tokens[p.i].1].chars().count() + 1))
}

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
/// Borrows the current frame and lazily decodes upper layers at most once.
pub struct Record<'a> {
    layers: OnceCell<Vec<protocols::Layer>>,
    frame: &'a pcap::Frame<'a>,
    packet: packet::Packet,
    slices: Option<SlicedPacket<'a>>,
}
fn hex(data: &[u8], sep: &str) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for (i, b) in data.iter().enumerate() {
        if i > 0 {
            s.push_str(sep)
        }
        write!(s, "{b:02x}").unwrap()
    }
    s
}
impl Test {
    fn matches(&self, r: &Record) -> bool {
        match self {
            Test::Group(and, kids) => {
                if *and {
                    kids.iter().all(|k| k.matches(r))
                } else {
                    kids.iter().any(|k| k.matches(r))
                }
            }
            Test::Not(k) => !k.matches(r),
            Test::Atom(k, p) => r.check(k, p).unwrap_or(false),
        }
    }
}
impl<'a> Record<'a> {
    pub fn new(frame: &'a pcap::Frame<'a>) -> Self {
        let slices = SlicedPacket::from_ethernet(frame.data).ok();
        let packet = packet::from_slices(slices.as_ref());
        Self {
            frame,
            packet,
            slices,
            layers: OnceCell::new(),
        }
    }

    pub fn packet(&self) -> &packet::Packet {
        &self.packet
    }

    pub fn layers(&self) -> &[protocols::Layer] {
        self.layers.get_or_init(|| {
            self.slices
                .as_ref()
                .map(|s| protocols::from_slices(self.frame.data, s))
                .unwrap_or_default()
        })
    }

    pub fn application(&self) -> Option<String> {
        self.layers()
            .first()
            .map(|layer| layer.name.to_ascii_uppercase())
    }

    pub fn label(&self) -> String {
        self.application()
            .unwrap_or_else(|| self.packet.protocol.to_owned())
    }

    fn check(&self, k: &str, p: &Predicate) -> Option<bool> {
        let f = self.frame;
        let b = f.data;
        let packet = &self.packet;
        let num = |n: u64| Some(p(&n.to_string()));
        let word = |i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as u64);
        match k {
            "frame.number" => return num(f.number),
            "frame.len" => return num(f.original.into()),
            "frame.cap_len" => return num(b.len() as u64),
            "frame.time" => return Some(p(&f.time.as_secs_f64().to_string())),
            "frame.truncated" => return num((b.len() < f.original as usize) as u64),
            "protocol" if p(packet.protocol) => return Some(true),
            "eth" if b.len() >= 14 => return Some(p("1")),
            "eth.type" => return num(word(12)?),
            "eth.src" => return Some(p(&hex(b.get(6..12)?, ":"))),
            "eth.dst" => return Some(p(&hex(b.get(..6)?, ":"))),
            "eth.addr" => return Some(p(&hex(b.get(..6)?, ":")) || p(&hex(b.get(6..12)?, ":"))),
            _ => {}
        }
        if k == "frame.protocol"
            || k == "protocol"
            || !matches!(
                k.split('.').next()?,
                "eth"
                    | "vlan"
                    | "arp"
                    | "ip"
                    | "ipv4"
                    | "ipv6"
                    | "tcp"
                    | "udp"
                    | "icmp"
                    | "icmpv6"
                    | "payload"
                    | "port"
                    | "srcport"
                    | "dstport"
            )
        {
            if k == "frame.protocol" || k == "protocol" {
                return Some(p(&self.label()));
            }
            return Some(self.layers().iter().any(|l| {
                (l.matches(k) && p("1"))
                    || l.fields
                        .iter()
                        .any(|field| field.name == k && p(&field.value))
            }));
        }
        if k.starts_with("vlan") || k.starts_with("arp") {
            let mut i = 14;
            while matches!(word(i - 2)?, 0x8100 | 0x88a8 | 0x9100) {
                let tag = word(i)?;
                if match k {
                    "vlan" => p("1"),
                    "vlan.id" => p(&(tag & 4095).to_string()),
                    "vlan.priority" => p(&(tag >> 13).to_string()),
                    _ => false,
                } {
                    return Some(true);
                }
                i += 4;
            }
            if word(i - 2)? != 2054 {
                return None;
            }
            if k == "arp" {
                return Some(p("1"));
            }
            if k == "arp.opcode" {
                return num(word(i + 6)?);
            }
            if b.get(i + 2..i + 6)? != [8, 0, 6, 4] {
                return None;
            }
            let offset = match k {
                "arp.src" => i + 14,
                "arp.dst" => i + 24,
                _ => return None,
            };
            let addr: [u8; 4] = b.get(offset..offset + 4)?.try_into().ok()?;
            return Some(p(&IpAddr::from(addr).to_string()));
        }
        if k.ends_with("port") {
            if k.starts_with("tcp.") && packet.protocol != "TCP"
                || k.starts_with("udp.") && packet.protocol != "UDP"
            {
                return None;
            }
            let (a, b) = packet.ports?;
            return Some(match k.split('.').next_back()? {
                "srcport" => p(&a.to_string()),
                "dstport" => p(&b.to_string()),
                _ => p(&a.to_string()) || p(&b.to_string()),
            });
        }
        let slices = self.slices.as_ref()?;
        if k.starts_with("ip") {
            let (a, b) = packet.addresses?;
            if k.starts_with("ipv6") && !a.is_ipv6() {
                return None;
            }
            match k {
                "ip" | "ipv6" => return Some(p("1")),
                "ipv4" => return a.is_ipv4().then(|| p("1")),
                "ip.version" => return num(if a.is_ipv4() { 4 } else { 6 }),
                "ip.src" | "ipv6.src" => return Some(p(&a.to_string())),
                "ip.dst" | "ipv6.dst" => return Some(p(&b.to_string())),
                "ip.addr" | "ipv6.addr" => return Some(p(&a.to_string()) || p(&b.to_string())),
                _ => {}
            }
            return match slices.net.as_ref()? {
                NetSlice::Ipv4(ip) => {
                    let h = ip.header();
                    num(match k {
                        "ip.ttl" => h.ttl().into(),
                        "ip.proto" => h.protocol().0.into(),
                        "ip.len" => h.total_len().into(),
                        "ip.id" => h.identification().into(),
                        "ip.hdr_len" => h.slice().len() as u64,
                        "ip.flags.df" => h.dont_fragment().into(),
                        "ip.flags.mf" => h.more_fragments().into(),
                        "ip.frag_offset" => u64::from(h.fragments_offset().value()) * 8,
                        _ => return None,
                    })
                }
                NetSlice::Ipv6(ip) => {
                    let h = ip.header();
                    num(match k {
                        "ipv6.hlim" => h.hop_limit().into(),
                        "ipv6.next" => h.next_header().0.into(),
                        "ipv6.plen" => h.payload_length().into(),
                        _ => return None,
                    })
                }
                _ => None,
            };
        }
        let data = match slices.transport.as_ref()? {
            TransportSlice::Tcp(t) => {
                match k {
                    "tcp" => return Some(p("1")),
                    "tcp.seq" => return num(t.sequence_number().into()),
                    "tcp.ack" => return num(t.acknowledgment_number().into()),
                    "tcp.window" => return num(t.window_size().into()),
                    "tcp.flags" => return num(t.slice()[13].into()),
                    _ => {
                        if let Some(flag) = k.strip_prefix("tcp.flags.") {
                            let bit = ["fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr"]
                                .iter()
                                .position(|v| *v == flag)?;
                            return num(((t.slice()[13] >> bit) & 1).into());
                        }
                    }
                }
                t.payload()
            }
            TransportSlice::Udp(t) => {
                if k == "udp" {
                    return Some(p("1"));
                }
                if k == "udp.length" {
                    return num(t.length().into());
                }
                t.payload()
            }
            TransportSlice::Icmpv4(t) => {
                if k == "icmp" {
                    return Some(p("1"));
                }
                if k == "icmp.type" {
                    return num(t.slice()[0].into());
                }
                if k == "icmp.code" {
                    return num(t.slice()[1].into());
                }
                t.payload()
            }
            TransportSlice::Icmpv6(t) => {
                if k == "icmpv6" {
                    return Some(p("1"));
                }
                if k == "icmp.type" {
                    return num(t.slice()[0].into());
                }
                if k == "icmp.code" {
                    return num(t.slice()[1].into());
                }
                t.payload()
            }
        };
        match k {
            "payload.len" => num(data.len() as u64),
            "payload" if !data.is_empty() => Some(p(&String::from_utf8_lossy(data))),
            "payload.hex" if !data.is_empty() => Some(p(&hex(data, " "))),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ids(q: &str) -> Vec<u64> {
        matching(q, &crate::demo::capture())
    }
    fn matching(q: &str, data: &[u8]) -> Vec<u64> {
        let expr = Filter::parse(q).unwrap();
        let mut ids = Vec::new();
        pcap::read(data, |frame| {
            if expr.matches(&Record::new(&frame)) {
                ids.push(frame.number)
            }
            Ok(())
        })
        .unwrap();
        ids
    }
    #[test]
    fn dashboard_filters_preserve_transport_and_match_inspector() {
        let data = crate::demo::dashboard();
        let get = |q: &str| matching(q, &data);
        for (name, expr) in [
            (
                "dns",
                r#"udp && dns.query == "example.org" && dns.rcode == 0"#,
            ),
            (
                "http",
                r#"tcp && (http.status == 200 || http.method == "GET")"#,
            ),
            (
                "tls",
                r#"tcp && tls.sni contains "example" && tls.version == "1.3""#,
            ),
        ] {
            let frames = get(name);
            assert!(!frames.is_empty(), "{name}");
            assert_eq!(frames, get(expr));
            assert_eq!(frames, get(&format!("frame.protocol == {name}")));
        }
        assert_eq!(get("protocol == TCP"), get("tcp"));
        assert!(!get("dns.a in 192.0.2.0/24").is_empty());
        assert!(get("dns && tcp").is_empty())
    }
    #[test]
    fn precedence_and_ranges() {
        assert_eq!(
            ids("frame.number==1 OR frame.number between 3..6 && ! (frame.number in [4,5])"),
            [1, 3, 6]
        );
        assert_eq!(
            ids("tcp && tcp.dstport == 8080 && frame.len >= 1000 && frame.number <= 41"),
            [41]
        );
        assert_eq!(
            ids("exists tcp AND tcp.flags.syn == 1 OR tcp.flags.syn == 0"),
            ids("tcp")
        );
        assert_eq!(
            ids("port != 8080"),
            ids("exists port && not (port == 8080)")
        );
        assert_eq!(ids("ip.src in 0.0.0.0/0"), ids("ipv4"));
        assert_eq!(ids(r#"protocol matches "^T.P$""#), ids("tcp"));
        assert!(network("2001:db8::/32").unwrap()("2001:db8::123"));
    }
    #[test]
    fn header_and_payload_fields() {
        assert_eq!(ids("tcp.dstport == 8080"), ids("tcp && dstport in [8080]"));
        assert_eq!(ids("ip.version == 4 && eth.type == 0x0800"), ids("ipv4"));
        assert_eq!(
            ids("frame.time between 0.0..9999999999.0"),
            ids("exists frame.number")
        );
        assert_eq!(ids("payload.len > 0"), ids("exists payload"));
        assert_eq!(ids("frame.number == 41 && payload.len > 0"), [41]);
        assert_eq!(ids(r#"payload matches "(?s).""#), ids("exists payload"));
        assert_eq!(ids("tcp && !(tcp || udp)"), Vec::<u64>::new());
        assert_eq!(ids("tcp || udp && !tcp"), ids("exists port"));
        assert!(compile(&"not ".repeat(100)).is_err());
    }
    #[test]
    fn invalid_queries() {
        for q in [
            "",
            "foo==0",
            "ip.src in 1.1.1.1/33",
            "tcp &&",
            "port in []",
            "port == 65536",
            "frame.len between 2..1",
            "tcp)",
            "payload matches \"[\"",
            "payload contains \"",
            "frame.len == NaN",
        ] {
            assert!(compile(q).is_err(), "{q}")
        }
    }
}
