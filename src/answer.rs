use bytes::Bytes;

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

pub struct Answer {
    pub head: Bytes,
    pub whole: Bytes,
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

fn frame(out: &mut Vec<u8>, kind: u8, payload: &[u8]) {
    out.push(kind);
    out.extend((0x4000 | payload.len() as u16).to_be_bytes());
    out.extend(payload);
}

impl Answer {
    fn new(date: &str, status: &str, reason: &str) -> Self {
        let mut fields = vec![0, 0];
        let body = if status == "200" {
            fields.push(0xc0 | 25);
            "ok\n".to_owned()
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
        literal(&mut fields, 4, &body.len().to_string());
        let mut whole = Vec::new();
        frame(&mut whole, HEADERS, &fields);
        let head = whole.len();
        frame(&mut whole, DATA, body.as_bytes());
        let whole = Bytes::from(whole);
        Answer { head: whole.slice(..head), whole }
    }
}

pub struct Answers {
    second: i64,
    ok: Answer,
    not_found: Answer,
}

impl Answers {
    pub fn new(second: i64) -> Self {
        let date = http_date(second);
        Answers { second, ok: Answer::new(&date, "200", "OK"), not_found: Answer::new(&date, "404", "Not Found") }
    }

    pub fn renew(&mut self, second: i64) {
        if second != self.second {
            *self = Self::new(second);
        }
    }

    pub fn get(&self, found: bool) -> &Answer {
        if found { &self.ok } else { &self.not_found }
    }
}
