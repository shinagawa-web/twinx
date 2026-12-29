use std::fs::File;
use std::io::Read;

use bytes::Bytes;

const PIECE: usize = 32768;
const FROM_FILE: bool = cfg!(feature = "file");

const SERVER: &str = "nginx/1.30.6";
const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn http_date(seconds: i64) -> String {
    let (days, rest) = (seconds.div_euclid(86400), seconds.rem_euclid(86400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 2 } else { mp - 10 };
    let year = yoe + era * 400 + i64::from(month < 2);
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[month as usize],
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

struct Answer {
    head: Bytes,
    whole: Bytes,
}

const DATA: u8 = 0;
const HEADERS: u8 = 1;

fn literal(out: &mut Vec<u8>, name: u8, value: &str) {
    if name < 15 {
        out.push(0x50 | name);
    } else {
        out.extend([0x5f, name - 15]);
    }
    out.push(value.len() as u8);
    out.extend(value.as_bytes());
}

fn long_frame(out: &mut Vec<u8>, len: usize) {
    out.push(DATA);
    out.extend((0x8000_0000 | len as u32).to_be_bytes());
}

pub struct Source {
    ready: Bytes,
    file: Option<File>,
    at: usize,
    len: usize,
}

impl Source {
    pub fn next(&mut self) -> Option<Bytes> {
        if !self.ready.is_empty() {
            return Some(std::mem::take(&mut self.ready));
        }
        if self.at == self.len {
            return None;
        }
        let n = PIECE.min(self.len - self.at);
        let mut out = Vec::with_capacity(n + 5);
        long_frame(&mut out, n);
        let got = self.file.as_mut()?.take(n as u64).read_to_end(&mut out).ok()?;
        if got != n {
            return None;
        }
        self.at += n;
        Some(out.into())
    }
}

fn frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    out.push(kind);
    out.extend((0x4000 | payload.len() as u16).to_be_bytes());
    out.extend(payload);
}

impl Answer {
    fn new(date: &str, status: &str, reason: &str, size: usize) -> Self {
        let mut fields = vec![0, 0];
        let body = if status == "200" {
            fields.push(0xc0 | 25);
            String::new()
        } else {
            fields.push(0xc0 | 27);
            format!(
                "<html>\r\n<head><title>{status} {reason}</title></head>\r\n<body>\r\n<center><h1>{status} {reason}</h1></center>\r\n\
                 <hr><center>{SERVER}</center>\r\n</body>\r\n</html>\r\n"
            )
        };
        literal(&mut fields, 92, SERVER);
        literal(&mut fields, 6, date);
        if status == "200" {
            fields.push(0xc0 | 53);
        } else {
            literal(&mut fields, 44, "text/html");
        }
        literal(&mut fields, 4, &(if status == "200" { size } else { body.len() }).to_string());
        let mut whole = Vec::new();
        frame(&mut whole, HEADERS, &fields);
        let head = whole.len();
        if status != "200" {
            frame(&mut whole, DATA, body.as_bytes());
        }
        let whole = Bytes::from(whole);
        Answer { head: whole.slice(..head), whole }
    }
}

pub struct Answers {
    second: i64,
    ok: Answer,
    not_found: Answer,
    path: String,
    body: Bytes,
    size: usize,
}

impl Answers {
    pub fn new(second: i64, path: String) -> std::io::Result<Self> {
        let file = std::fs::read(&path)?;
        let mut body = Vec::with_capacity(file.len() + 5);
        long_frame(&mut body, file.len());
        body.extend_from_slice(&file);
        Ok(Self::at(second, path, body.into(), file.len()))
    }

    fn at(second: i64, path: String, body: Bytes, size: usize) -> Self {
        let date = http_date(second);
        let ok = Answer::new(&date, "200", "OK", size);
        Answers { second, ok, not_found: Answer::new(&date, "404", "Not Found", 0), path, body, size }
    }

    pub fn source(&self, found: bool, head_only: bool) -> (Bytes, Source) {
        let answer = self.get(found);
        let none = Source { ready: Bytes::new(), file: None, at: 0, len: 0 };
        if head_only || !found {
            return (if head_only { answer.head.clone() } else { answer.whole.clone() }, none);
        }
        let source = if FROM_FILE {
            Source { file: File::open(&self.path).ok(), len: self.size, ..none }
        } else {
            Source { ready: self.body.clone(), ..none }
        };
        (answer.head.clone(), source)
    }

    pub fn renew(&mut self, second: i64) {
        if second != self.second {
            *self = Self::at(second, std::mem::take(&mut self.path), self.body.clone(), self.size);
        }
    }

    fn get(&self, found: bool) -> &Answer {
        if found { &self.ok } else { &self.not_found }
    }
}
