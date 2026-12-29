mod dashboard;
use netscope_core::{demo, packet::decode, pcap, protocols};
use std::{
    collections::BTreeMap,
    env,
    fs::File,
    io::{self, BufReader, Write},
    net::{IpAddr, SocketAddr},
    process::ExitCode,
};

const HELP: &str = "NetScope · анализ Ethernet PCAP
netscope --gui
netscope <файл.pcap | --demo> [--protocol ИМЯ] [--ip IP] [--port N] [--limit N]
Базовые категории — TCP UDP ICMP ICMPV6 ARP OTHER FRAGMENT UNPARSED
--limit ограничивает число строк, статистика учитывает всю выборку.";

fn run() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let source = args.next().unwrap_or_else(|| "--help".into());
    if source == "--gui" {
        return dashboard::serve(args.next().as_deref() == Some("--no-open"));
    }
    let mut out = io::BufWriter::new(io::stdout().lock());
    if source == "--help" || source == "-h" {
        return writeln!(
            out,
            "{HELP}\nДополнительные протоколы — {}",
            protocols::LAYERS
        );
    }
    let (mut protocol, mut ip, mut port, mut limit) = (None, None, None, 12u64);
    while let Some(flag) = args.next() {
        let invalid = || io::Error::other(format!("Проверьте параметр {flag}. См. --help"));
        let value = args.next().ok_or_else(invalid)?;
        match flag.as_str() {
            "--protocol" => {
                let name = value.to_ascii_uppercase();
                if !matches!(
                    name.as_str(),
                    "TCP" | "UDP" | "ICMP" | "ICMPV6" | "ARP" | "OTHER" | "FRAGMENT" | "UNPARSED"
                ) && !protocols::LAYERS
                    .split_whitespace()
                    .any(|p| name.eq_ignore_ascii_case(p))
                {
                    return Err(invalid());
                }
                protocol = Some(name)
            }
            "--ip" => ip = Some(value.parse::<IpAddr>().map_err(|_| invalid())?),
            "--port" => port = Some(value.parse::<u16>().map_err(|_| invalid())?),
            "--limit" => limit = value.parse().map_err(|_| invalid())?,
            _ => return Err(invalid()),
        }
    }
    let input: Box<dyn io::Read> = if source == "--demo" {
        Box::new(io::Cursor::new(demo::capture()))
    } else {
        Box::new(BufReader::new(File::open(&source)?))
    };
    let mut stats = BTreeMap::new();
    let (mut total, mut count, mut bytes, mut truncated) = (0u64, 0u64, 0u64, 0u64);
    let mut timeline = BTreeMap::new();
    if limit > 0 {
        writeln!(
            out,
            "    №  Unix UTC                Протокол    Сохранено/исходно   Откуда → Куда"
        )?
    }
    pcap::read(input, |frame| {
        total += 1;
        let p = decode(frame.data);
        let apps = protocols::decode(frame.data);
        let label = apps
            .first()
            .map_or_else(|| p.protocol.to_owned(), |l| l.name.to_ascii_uppercase());
        if protocol.as_deref().is_some_and(|s| {
            s != p.protocol && !apps.iter().any(|l| l.matches(&s.to_ascii_lowercase()))
        }) || ip.is_some_and(|x| !p.addresses.is_some_and(|(a, b)| a == x || b == x))
            || port.is_some_and(|x| !p.ports.is_some_and(|(a, b)| a == x || b == x))
        {
            return Ok(());
        }
        let size = u64::from(frame.original);
        count += 1;
        bytes += size;
        let cut = frame.data.len() < frame.original as usize;
        truncated += u64::from(cut);
        let entry = stats.entry(label.clone()).or_insert((0u64, 0u64));
        entry.0 += 1;
        entry.1 += size;
        let sec = frame.time.as_secs();
        if timeline.len() < 12 || timeline.contains_key(&sec) {
            *timeline.entry(sec).or_insert(0u64) += size;
        }
        if count <= limit {
            let path = match (p.addresses, p.ports) {
                (Some((a, b)), Some((x, y))) => {
                    format!("{} → {}", SocketAddr::new(a, x), SocketAddr::new(b, y))
                }
                (Some((a, b)), None) => format!("{a} → {b}"),
                _ => String::from("—"),
            };
            writeln!(
                out,
                "{:>5}  {sec:>10}.{:09}  {:<10}  {:>7}/{:<7}    {path}{}",
                frame.number,
                frame.time.subsec_nanos(),
                label,
                frame.data.len(),
                frame.original,
                if cut { " [усечён]" } else { "" }
            )?;
        }
        Ok(())
    })?;
    writeln!(
        out,
        "\nВыбрано {count} из {total} · {bytes} байт · усечено {truncated}"
    )?;
    for (name, (n, b)) in stats {
        writeln!(out, "{name:<10} {n:>8} кадров {b:>12} байт")?
    }
    if let Some(&max) = timeline.values().max() {
        writeln!(
            out,
            "\nОбъём по секундам · первые 12 встреченных секунд с пакетами"
        )?;
        for (sec, b) in timeline {
            writeln!(
                out,
                "{sec:>10}  {:<32} {b}",
                "█".repeat((b * 32).div_ceil(max.max(1)) as usize)
            )?
        }
    }
    out.flush()
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("NetScope: {e}");
            ExitCode::FAILURE
        }
    }
}
