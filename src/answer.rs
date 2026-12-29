use quiche::h3::Header;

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
    pub head: Vec<Header>,
    pub body: Vec<u8>,
}

impl Answer {
    fn new(date: &str, status: &str, reason: &str) -> Self {
        let (kind, body) = if status == "200" {
            ("text/plain", "ok\n".to_owned())
        } else {
            (
                "text/html",
                format!(
                    "<html>\r\n<head><title>{status} {reason}</title></head>\r\n<body>\r\n<center><h1>{status} {reason}</h1></center>\r\n\
                     <hr><center>{SERVER}</center>\r\n</body>\r\n</html>\r\n"
                ),
            )
        };
        let length = body.len().to_string();
        let head = [(":status", status), ("server", SERVER), ("date", date), ("content-type", kind), ("content-length", &length)]
            .map(|(name, value)| Header::new(name.as_bytes(), value.as_bytes()))
            .to_vec();
        Answer { head, body: body.into_bytes() }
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
