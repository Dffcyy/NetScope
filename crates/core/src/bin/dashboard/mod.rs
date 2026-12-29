mod filter;
use netscope_core::{packet::decode, pcap, protocols};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Error, Read},
    path::PathBuf,
};
use tiny_http::{Header, Method, Request, Response, Server};

const MAX_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FRAMES: usize = 200_000;
const PAGE: &str = include_str!("index.html");

fn analyze(input: impl Read) -> io::Result<String> {
    let mut output = vec![b'['];
    let mut n = 0;
    pcap::read(input, |f| {
        if n >= MAX_FRAMES {
            return Err(Error::other("Лимит просмотра — 200 000 кадров"));
        }
        if n > 0 {
            output.push(b',')
        }
        let p = decode(f.data);
        let (a, b) = p
            .addresses
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .unwrap_or_default();
        let (sp, dp) = p.ports.map(|(s, d)| (Some(s), Some(d))).unwrap_or_default();
        serde_json::to_writer(
            &mut output,
            &(
                f.time.as_secs_f64(),
                p.protocol,
                a,
                b,
                sp,
                dp,
                f.original,
                f.data.len(),
                f.data_offset,
                f.time.subsec_nanos(),
                f.time.as_secs(),
                protocols::decode(f.data)
                    .first()
                    .map(|layer| layer.name.to_ascii_uppercase()),
            ),
        )?;
        n += 1;
        Ok(())
    })?;
    output.push(b']');
    String::from_utf8(output).map_err(Error::other)
}

fn database() -> io::Result<Connection> {
    let mut folder = PathBuf::from(
        env::var_os("LOCALAPPDATA")
            .or_else(|| env::var_os("HOME"))
            .ok_or_else(|| Error::other("Не найден домашний каталог"))?,
    );
    folder.push(".netscope");
    fs::create_dir_all(&folder)?;
    let conn = Connection::open(folder.join("dashboard.sqlite")).map_err(Error::other)?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY, layout TEXT NOT NULL)",
        [],
    )
    .map_err(Error::other)?;
    Ok(conn)
}

fn api(req: &mut Request, db: &Connection) -> io::Result<String> {
    match (req.method(), req.url()) {
        (&Method::Get, "/layout") => Ok(db
            .query_row("SELECT layout FROM settings WHERE id=1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(Error::other)?
            .unwrap_or_else(|| "null".to_owned())),
        (&Method::Post, "/layout") => {
            let mut s = String::new();
            req.as_reader().take(512001).read_to_string(&mut s)?;
            if s.len() > 512000 || !serde_json::from_str::<Value>(&s)?.is_object() {
                return Err(Error::other("Ошибка формата раскладки"));
            }
            db.execute("INSERT OR REPLACE INTO settings VALUES (1,?1)", [s])
                .map_err(Error::other)?;
            Ok(json!(true).to_string())
        }
        (&Method::Get, "/fields") => Ok(filter::fields()),
        (&Method::Post, "/inspect") if req.body_length().is_some_and(|n| n <= 1024 * 1024) => {
            let mut data = Vec::new();
            req.as_reader().take(1024 * 1024).read_to_end(&mut data)?;
            Ok(serde_json::to_string(&protocols::inspect(&data))?)
        }
        (&Method::Post, "/filter")
            if req
                .body_length()
                .is_some_and(|n| n as u64 <= MAX_BYTES + 8192) =>
        {
            filter::run(req.as_reader())
        }
        (&Method::Post, "/capture") => {
            if req.body_length().is_none_or(|n| n as u64 > MAX_BYTES) {
                return Err(Error::other("Откройте PCAP до 128 МиБ"));
            }
            analyze(io::BufReader::new(req.as_reader()))
        }
        _ => Err(Error::other("Неизвестный запрос")),
    }
}

pub fn serve(no_open: bool) -> io::Result<()> {
    let db = database()?;
    let server = Server::http("127.0.0.1:0").map_err(Error::other)?;
    let host = server.server_addr().to_string();
    let url = format!("http://{host}");
    println!("NetScope   {url}   ·   Ctrl+C для остановки");
    if !no_open && open::that(&url).is_err() {
        eprintln!("Откройте адрес в браузере")
    }
    for mut req in server.incoming_requests() {
        let header = |name: &str| {
            req.headers()
                .iter()
                .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
                .map(|h| h.value.as_str())
        };
        let page = req.method() == &Method::Get && req.url() == "/";
        if header("Host") != Some(host.as_str())
            || (!page && header("X-NetScope") != Some("1"))
            || header("Origin").is_some_and(|s| s != url)
        {
            let _ = req.respond(Response::empty(403));
            continue;
        }
        if req.method() == &Method::Get && req.url() == "/demo.pcap" {
            let response = Response::from_data(netscope_core::demo::dashboard())
                .with_header(
                    Header::from_bytes("Content-Type", "application/vnd.tcpdump.pcap").unwrap(),
                )
                .with_header(Header::from_bytes("Cache-Control", "no-store").unwrap());
            let _ = req.respond(response);
            continue;
        }
        let (code, mime, body) = if page {
            (
                200,
                "text/html",
                PAGE.replace("/*INSPECTOR*/", include_str!("inspector.js"))
                    .replace("/*FILTERS*/", include_str!("filters.js"))
                    .replace("/*FILTER_STYLE*/", include_str!("filters.css"))
                    .replace("/*DETAIL_STYLE*/", include_str!("inspector.css")),
            )
        } else {
            match api(&mut req, &db) {
                Ok(s) => (200, "application/json", s),
                Err(e) => (400, "text/plain", e.to_string()),
            }
        };
        let response=Response::from_string(body).with_status_code(code)
            .with_header(Header::from_bytes("Content-Type",format!("{mime}; charset=utf-8")).unwrap())
            .with_header(Header::from_bytes("Cache-Control","no-store").unwrap())
            .with_header(Header::from_bytes("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'").unwrap());
        let _ = req.respond(response);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dashboard_rows_match_cli_capture() {
        let rows: Vec<Value> =
            serde_json::from_str(&analyze(netscope_core::demo::capture().as_slice()).unwrap())
                .unwrap();
        assert_eq!(rows.len(), 100);
        assert_eq!(rows[0][8], 40);
        assert_eq!(rows[41][8], 40 + 40 * 116 + 1016);
        assert_eq!(rows[41][9], 100_000_000);
        assert_eq!(rows[40][1], "TCP");
        assert_eq!(rows[40][5], 8080);
        assert_eq!(rows[40][6], 1000);
        assert!(analyze(&[1, 2, 3, 4][..]).is_err());
    }
}
