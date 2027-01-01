use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;

use bytes::Bytes;

const PIECE: usize = 98304;
const TEXT: &[u8] = b"ok\n";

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

fn frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    out.push(kind);
    out.extend((0x4000 | payload.len() as u16).to_be_bytes());
    out.extend(payload);
}

fn head(date: &str, status: &str, reason: &str, size: usize) -> (Vec<u8>, String) {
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
    let mut out = Vec::new();
    frame(&mut out, HEADERS, &fields);
    (out, body)
}

fn with_body(mut out: Vec<u8>, body: &[u8]) -> Bytes {
    frame(&mut out, DATA, body);
    out.into()
}

#[derive(Clone, Copy, PartialEq)]
pub enum What {
    Large,
    Small,
    Text,
    Missing,
}

impl What {
    pub fn of(path: &[u8]) -> Self {
        match path {
            b"/static/1m.bin" => What::Large,
            b"/static/4k.bin" => What::Small,
            b"/return" => What::Text,
            _ => What::Missing,
        }
    }
}

pub struct Source {
    file: Option<File>,
    left: usize,
}

impl Source {
    pub fn next(&mut self) -> Option<Bytes> {
        self.piece(Vec::new())
    }

    fn piece(&mut self, mut out: Vec<u8>) -> Option<Bytes> {
        let n = PIECE.min(self.left);
        if n == 0 {
            return None;
        }
        out.reserve_exact(n);
        let got = self.file.as_mut()?.take(n as u64).read_to_end(&mut out).ok()?;
        self.left = if got == n { self.left - n } else { 0 };
        Some(out.into())
    }
}

struct Heads {
    large: Vec<u8>,
    small: Vec<u8>,
    text: Bytes,
    text_head: Bytes,
    missing: Bytes,
    missing_head: Bytes,
}

impl Heads {
    fn at(second: i64, large: usize, small: usize) -> Self {
        let date = http_date(second);
        let ok = |size| head(&date, "200", "OK", size).0;
        let (missing, page) = head(&date, "404", "Not Found", 0);
        Heads {
            large: ok(large),
            small: ok(small),
            text: with_body(ok(TEXT.len()), TEXT),
            text_head: ok(TEXT.len()).into(),
            missing: with_body(missing.clone(), page.as_bytes()),
            missing_head: missing.into(),
        }
    }
}

pub struct Answers {
    second: i64,
    heads: Heads,
    path: String,
    large: usize,
    kept: File,
    small: usize,
}

impl Answers {
    pub fn new(second: i64, root: &str) -> std::io::Result<Self> {
        let path = format!("{root}/static/1m.bin");
        let large = std::fs::metadata(&path)?.len() as usize;
        let kept = File::open(format!("{root}/static/4k.bin"))?;
        let small = kept.metadata()?.len() as usize;
        Ok(Answers { second, heads: Heads::at(second, large, small), path, large, kept, small })
    }

    pub fn source(&self, what: What, head_only: bool) -> (Bytes, Source) {
        let mut source = Source { file: None, left: 0 };
        let heads = &self.heads;
        let first = match (what, head_only) {
            (What::Large, true) => Bytes::copy_from_slice(&heads.large),
            (What::Small, true) => Bytes::copy_from_slice(&heads.small),
            (What::Text, true) => heads.text_head.clone(),
            (What::Text, false) => heads.text.clone(),
            (What::Missing, true) => heads.missing_head.clone(),
            (What::Missing, false) => heads.missing.clone(),
            (What::Small, false) => {
                let mut out = Vec::with_capacity(heads.small.len() + 5 + self.small);
                out.extend_from_slice(&heads.small);
                long_frame(&mut out, self.small);
                let from = out.len();
                out.resize(from + self.small, 0);
                let _ = self.kept.read_exact_at(&mut out[from..], 0);
                out.into()
            }
            (What::Large, false) => {
                source = Source { file: File::open(&self.path).ok(), left: self.large };
                let mut out = Vec::with_capacity(heads.large.len() + 5 + PIECE.min(self.large));
                out.extend_from_slice(&heads.large);
                long_frame(&mut out, self.large);
                source.piece(out).unwrap_or_default()
            }
        };
        (first, source)
    }

    pub fn renew(&mut self, second: i64) {
        if second != self.second {
            self.second = second;
            self.heads = Heads::at(second, self.large, self.small);
        }
    }
}
