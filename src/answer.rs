use crate::h2::{DATA, END_HEADERS, END_STREAM, HEADERS, frame};
use crate::hpack::{write_plain, write_string};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Ok,
    NotFound,
}

const SERVER: &str = "nginx/1.30.6";
const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

pub fn http_date(seconds: i64) -> String {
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
    block: Vec<u8>,
    body: Vec<u8>,
}

impl Answer {
    fn new(date: &str, reply: Reply) -> Self {
        let (status, kind, body) = match reply {
            Reply::Ok => (0x88, "text/plain", "ok\n".to_owned()),
            Reply::NotFound => (
                0x8d,
                "text/html",
                format!(
                    "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n\
                     <hr><center>{SERVER}</center>\r\n</body>\r\n</html>\r\n"
                ),
            ),
        };
        let mut block = vec![status];
        for (index, value) in [(54, SERVER), (33, date), (31, kind)] {
            block.push(0x40 | index);
            write_string(&mut block, value.as_bytes());
        }
        block.push(0x40 | 28);
        write_plain(&mut block, body.len().to_string().as_bytes());
        Answer { block, body: body.into_bytes() }
    }
}

pub struct Answers {
    second: i64,
    all: [Answer; 2],
}

impl Answers {
    pub fn new(second: i64) -> Self {
        let date = http_date(second);
        Answers { second, all: [Reply::Ok, Reply::NotFound].map(|reply| Answer::new(&date, reply)) }
    }

    pub fn renew(&mut self, second: i64) {
        if second != self.second {
            *self = Self::new(second);
        }
    }

    pub fn head(&self, out: &mut Vec<u8>, sid: u32, reply: Reply, end: bool) {
        let end = if end { END_STREAM } else { 0 };
        frame(out, HEADERS, END_HEADERS | end, sid, &self.all[reply as usize].block);
    }

    pub fn body(&self, out: &mut Vec<u8>, sid: u32, reply: Reply) {
        frame(out, DATA, END_STREAM, sid, &self.all[reply as usize].body);
    }

    pub fn length(&self, reply: Reply) -> i64 {
        self.all[reply as usize].body.len() as i64
    }
}
