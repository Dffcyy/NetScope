use std::io::{self, Error, ErrorKind, Read};
use std::time::Duration;

pub struct Frame<'a> {
    pub number: u64,
    pub data_offset: u64,
    pub time: Duration,
    pub original: u32,
    pub data: &'a [u8],
}

#[derive(Clone, Copy)]
enum Order {
    Little,
    Big,
}
impl Order {
    fn word(self, bytes: &[u8]) -> u32 {
        let b = [bytes[0], bytes[1], bytes[2], bytes[3]];
        match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        }
    }
}

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

/// Stream PCAP 2.4 records. The callback borrows a reusable buffer for one frame.
pub fn read(
    mut input: impl Read,
    mut visit: impl FnMut(Frame<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut header = [0; 24];
    input.read_exact(&mut header[..4])?;
    let (order, scale) = match &header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (Order::Little, 1000),
        [0xa1, 0xb2, 0xc3, 0xd4] => (Order::Big, 1000),
        [0x4d, 0x3c, 0xb2, 0xa1] => (Order::Little, 1),
        [0xa1, 0xb2, 0x3c, 0x4d] => (Order::Big, 1),
        [0x0a, 0x0d, 0x0d, 0x0a] => {
            return Err(invalid(
                "PCAPNG пока не поддерживается. Нужен классический PCAP.",
            ));
        }
        _ => return Err(invalid("Неизвестный формат файла")),
    };
    input.read_exact(&mut header[4..])?;
    let version = match order {
        Order::Little => [2, 0, 4, 0],
        Order::Big => [0, 2, 0, 4],
    };
    if header[4..8] != version {
        return Err(invalid("Поддерживается PCAP версии 2.4"));
    }
    let snaplen = order.word(&header[16..]);
    if snaplen == 0 {
        return Err(invalid("Нулевой snaplen"));
    }
    if order.word(&header[20..]) & 0xffff != 1 {
        return Err(invalid("Поддерживается только Ethernet"));
    }
    let mut buffer = Vec::new();
    let mut offset = 24u64;
    let mut record = [0; 16];
    for number in 1u64.. {
        let context =
            |e: Error| Error::new(e.kind(), format!("Кадр {number}, смещение {offset}: {e}"));
        // EOF is valid only between complete records.
        match input.read_exact(&mut record[..1]) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(context(e)),
            Ok(()) => {}
        }
        input.read_exact(&mut record[1..]).map_err(context)?;
        let seconds = order.word(&record);
        let fraction = order.word(&record[4..]);
        let length = order.word(&record[8..]);
        let original = order.word(&record[12..]);
        if fraction >= 1_000_000_000 / scale {
            return Err(context(invalid("Некорректная метка времени")));
        }
        if length > snaplen || length > original || length > 1024 * 1024 {
            return Err(context(invalid(
                "Некорректная длина или превышен лимит кадра 1 МиБ",
            )));
        }
        buffer.resize(length as usize, 0);
        input.read_exact(&mut buffer).map_err(context)?;
        visit(Frame {
            number,
            data_offset: offset + 16,
            time: Duration::new(seconds.into(), fraction * scale),
            original,
            data: &buffer,
        })?;
        offset += 16 + u64::from(length);
    }
    Ok(())
}
