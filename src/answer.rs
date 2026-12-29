use crate::request::Reply;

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
    bytes: Vec<u8>,
    head: usize,
}

impl Answer {
    fn new(date: &str, reply: Reply, close: bool) -> Self {
        let (status, kind) = match reply {
            Reply::Ok => ("200 OK", "text/plain"),
            Reply::NotFound => ("404 Not Found", "text/html"),
            Reply::BadRequest => ("400 Bad Request", "text/html"),
        };
        let body = match reply {
            Reply::Ok => "ok\n".to_owned(),
            _ => format!(
                "<html>\r\n<head><title>{status}</title></head>\r\n<body>\r\n<center><h1>{status}</h1></center>\r\n\
                 <hr><center>{SERVER}</center>\r\n</body>\r\n</html>\r\n"
            ),
        };
        let connection = if close { "close" } else { "keep-alive" };
        let head = format!(
            "HTTP/1.1 {status}\r\nServer: {SERVER}\r\nDate: {date}\r\nContent-Type: {kind}\r\n\
             Content-Length: {}\r\nConnection: {connection}\r\n\r\n",
            body.len()
        );
        Answer { head: head.len(), bytes: (head + &body).into_bytes() }
    }
}

pub struct Answers {
    second: i64,
    all: [[Answer; 2]; 3],
}

impl Answers {
    pub fn new(second: i64) -> Self {
        let date = http_date(second);
        let both = |reply| [false, true].map(|close| Answer::new(&date, reply, close));
        Answers { second, all: [Reply::Ok, Reply::NotFound, Reply::BadRequest].map(both) }
    }

    pub fn is_of(&self, second: i64) -> bool {
        self.second == second
    }

    pub fn renew(&mut self, second: i64) {
        if second != self.second {
            *self = Self::new(second);
        }
    }

    pub fn get(&self, reply: Reply, close: bool, head_only: bool) -> &[u8] {
        let answer = &self.all[reply as usize][usize::from(close)];
        if head_only { &answer.bytes[..answer.head] } else { &answer.bytes }
    }
}
