use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub enum Format {
    #[default]
    Html,
    Xml,
    Json,
    Jsonp,
}

impl Format {
    pub fn parse(value: &str) -> Result<Format, String> {
        let found = [("html", Format::Html), ("xml", Format::Xml), ("json", Format::Json), ("jsonp", Format::Jsonp)].into_iter().find(|f| f.0 == value);
        found.map(|f| f.1).ok_or_else(|| format!("invalid value \"{value}\""))
    }
}

struct Entry {
    name: Vec<u8>,
    dir: bool,
    file: bool,
    mtime: i64,
    size: u64,
}

const NAME_LEN: usize = 50;

pub fn valid_callback(callback: &str) -> bool {
    callback.len() <= 128 && callback.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.')
}

#[derive(Debug, Clone, Copy)]
pub struct Html {
    pub utf8: bool,
    pub exact_size: bool,
    pub offset: i64,
}

pub fn list(dir: &Path, uri: &[u8], format: Format, html_as: Html, callback: &str) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let mut entries = Vec::new();
    for de in std::fs::read_dir(dir)? {
        let de = de?;
        let name = de.file_name().as_bytes().to_vec();
        if name.starts_with(b".") { continue }
        let meta = match std::fs::metadata(de.path()) { Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue, Err(_) => std::fs::symlink_metadata(de.path())?, Ok(m) => m };
        entries.push(Entry { name, dir: meta.is_dir(), file: meta.is_file(), mtime: meta.mtime(), size: meta.size() });
    }
    entries.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.cmp(&b.name)));
    Ok(match format {
        Format::Html => html(&entries, uri, html_as),
        Format::Xml => xml(&entries),
        Format::Json | Format::Jsonp => json(&entries, callback),
    })
}

fn time(t: i64, format: &str) -> String {
    chrono::DateTime::from_timestamp(t, 0).unwrap_or_default().format(format).to_string()
}

fn escape_html(s: &[u8], out: &mut Vec<u8>) {
    for &c in s {
        match c { b'<' => out.extend(b"&lt;"), b'>' => out.extend(b"&gt;"), b'&' => out.extend(b"&amp;"), b'"' => out.extend(b"&quot;"), _ => out.push(c) }
    }
}

fn escape_component(s: &[u8], out: &mut Vec<u8>) {
    let plain = |c: u8| c.is_ascii_alphanumeric() || b"-._~".contains(&c);
    for &c in s {
        if plain(c) { out.push(c) } else { out.extend(format!("%{c:02X}").bytes()) }
    }
}

fn rounded(size: u64) -> String {
    let (unit, scale) = match size {
        0x4000_0000.. => (1 << 30, 'G'),
        0x10_0000.. => (1 << 20, 'M'),
        10000.. => (1 << 10, 'K'),
        _ => return format!(" {size:>6}"),
    };
    format!("{:>6}{scale}", size / unit + u64::from(size % unit >= unit / 2))
}

fn html(entries: &[Entry], uri: &[u8], as_: Html) -> Vec<u8> {
    let utf8 = as_.utf8;
    let mut out = b"<html>\r\n<head><title>Index of ".to_vec();
    escape_html(uri, &mut out);
    out.extend(b"</title></head>\r\n<body>\r\n<h1>Index of ");
    escape_html(uri, &mut out);
    out.extend(b"</h1><hr><pre><a href=\"../\">../</a>\r\n");
    for e in entries {
        out.extend(b"<a href=\"");
        escape_component(&e.name, &mut out);
        if e.dir { out.push(b'/') }
        out.extend(b"\">");
        let text = std::str::from_utf8(&e.name).ok().filter(|_| utf8);
        let mut len = text.map_or(e.name.len(), |t| t.chars().count());
        let shown = match text {
            Some(t) => t.char_indices().nth(if len > NAME_LEN { NAME_LEN - 3 } else { NAME_LEN }).map_or(t.len(), |c| c.0),
            None => len.min(NAME_LEN - 3 * usize::from(len > NAME_LEN)),
        };
        escape_html(&e.name[..shown], &mut out);
        if len > NAME_LEN {
            out.extend(b"..&gt;</a>");
        } else {
            if e.dir && len < NAME_LEN { out.push(b'/'); len += 1; }
            out.extend(b"</a>");
            out.resize(out.len() + NAME_LEN - len, b' ');
        }
        out.extend(time(e.mtime + as_.offset, " %d-%b-%Y %H:%M ").bytes());
        match (e.dir, as_.exact_size) {
            (true, true) => out.extend(b"                  -"),
            (true, false) => out.extend(b"      -"),
            (false, true) => out.extend(format!("{:>19}", e.size).bytes()),
            (false, false) => out.extend(rounded(e.size).bytes()),
        }
        out.extend(b"\r\n");
    }
    out.extend(b"</pre><hr></body>\r\n</html>\r\n");
    out
}

fn kind(e: &Entry) -> &'static str {
    if e.dir { "directory" } else if e.file { "file" } else { "other" }
}

fn xml(entries: &[Entry]) -> Vec<u8> {
    let mut out = b"<?xml version=\"1.0\"?>\r\n<list>\r\n".to_vec();
    for e in entries {
        out.extend(format!("<{} mtime=\"{}\"", kind(e), time(e.mtime, "%Y-%m-%dT%H:%M:%SZ")).bytes());
        if e.file { out.extend(format!(" size=\"{}\"", e.size).bytes()) }
        out.push(b'>');
        escape_html(&e.name, &mut out);
        out.extend(format!("</{}>\r\n", kind(e)).bytes());
    }
    out.extend(b"</list>\r\n");
    out
}

fn json(entries: &[Entry], callback: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if !callback.is_empty() { out.extend(format!("/* callback */\r\n{callback}(").bytes()) }
    out.push(b'[');
    for (i, e) in entries.iter().enumerate() {
        out.extend(if i == 0 { &b"\r\n{ \"name\":\""[..] } else { &b",\r\n{ \"name\":\""[..] });
        e.name.iter().for_each(|&c| crate::vars::escape_json(c, &mut out));
        out.extend(format!("\", \"type\":\"{}\", \"mtime\":\"{}\"", kind(e), crate::expires::http_date(e.mtime)).bytes());
        if e.file { out.extend(format!(", \"size\":{}", e.size).bytes()) }
        out.extend(b" }");
    }
    out.extend(b"\r\n]");
    if !callback.is_empty() { out.extend(b");") }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, dir: bool, size: u64) -> Entry {
        Entry { name: name.as_bytes().to_vec(), dir, file: !dir, mtime: 86400 * 365, size }
    }

    const EXACT: Html = Html { utf8: false, exact_size: true, offset: 0 };

    #[test]
    fn rounded_sizes() {
        let sizes = [0, 9999, 10000, 50000, 10751, 10752, (1 << 20) - 1, 1 << 20, 3 << 19, (1 << 30) + (1 << 29) - 1, 5 << 30];
        let shown: Vec<_> = sizes.into_iter().map(rounded).collect();
        assert_eq!(shown, ["      0", "   9999", "    10K", "    49K", "    10K", "    11K", "  1024K", "     1M", "     2M", "     1G", "     5G"]);
    }

    #[test]
    fn html_inexact_and_shifted() {
        let body = String::from_utf8(html(&[entry("d", true, 0), entry("f", false, 50000)], b"/", Html { exact_size: false, offset: 9 * 3600, ..EXACT })).unwrap();
        assert!(body.contains(&format!("<a href=\"d/\">d/</a>{} 01-Jan-1971 09:00       -\r\n", " ".repeat(48))));
        assert!(body.contains(&format!("<a href=\"f\">f</a>{} 01-Jan-1971 09:00     49K\r\n", " ".repeat(49))));
    }

    #[test]
    fn formats() {
        assert_eq!(Format::parse("jsonp"), Ok(Format::Jsonp));
        assert_eq!(Format::parse("JSON").unwrap_err(), "invalid value \"JSON\"");
    }

    #[test]
    fn callbacks() {
        assert!(valid_callback("a.B_9"));
        assert!(!valid_callback("a(b)"));
        assert!(!valid_callback(&"a".repeat(129)));
    }

    #[test]
    fn html_lines() {
        let long = "x".repeat(51);
        let body = String::from_utf8(html(&[entry("d", true, 0), entry("a b:<", false, 42), entry(&long, false, 1)], b"/<", EXACT)).unwrap();
        assert!(body.starts_with("<html>\r\n<head><title>Index of /&lt;</title></head>\r\n<body>\r\n<h1>Index of /&lt;</h1><hr><pre><a href=\"../\">../</a>\r\n"));
        assert!(body.contains(&format!("<a href=\"d/\">d/</a>{} 01-Jan-1971 00:00                   -\r\n", " ".repeat(48))));
        assert!(body.contains(&format!("<a href=\"a%20b%3A%3C\">a b:&lt;</a>{} 01-Jan-1971 00:00                  42\r\n", " ".repeat(45))));
        assert!(body.contains(&format!(">{}..&gt;</a> 01-Jan-1971", "x".repeat(47))));
        assert!(body.ends_with("</pre><hr></body>\r\n</html>\r\n"));
    }

    #[test]
    fn html_utf8() {
        let name = "\u{444}".repeat(48);
        let body = String::from_utf8(html(&[entry(&name, false, 0)], b"/", Html { utf8: true, ..EXACT })).unwrap();
        assert!(body.contains(&format!("\">{}</a>   01-Jan", name)));
        let body = html(&[entry(&name, false, 0)], b"/", EXACT);
        let cut = [b"\">", &name.as_bytes()[..47], b"..&gt;</a> 01-Jan"].concat();
        assert!(body.windows(cut.len()).any(|w| w == cut));
    }

    #[test]
    fn xml_and_json() {
        let entries = [entry("d", true, 0), entry("f\"", false, 7)];
        let body = String::from_utf8(xml(&entries)).unwrap();
        assert_eq!(body, "<?xml version=\"1.0\"?>\r\n<list>\r\n<directory mtime=\"1971-01-01T00:00:00Z\">d</directory>\r\n<file mtime=\"1971-01-01T00:00:00Z\" size=\"7\">f&quot;</file>\r\n</list>\r\n");
        let body = String::from_utf8(json(&entries, "cb")).unwrap();
        assert_eq!(body, "/* callback */\r\ncb([\r\n{ \"name\":\"d\", \"type\":\"directory\", \"mtime\":\"Fri, 01 Jan 1971 00:00:00 GMT\" },\r\n{ \"name\":\"f\\\"\", \"type\":\"file\", \"mtime\":\"Fri, 01 Jan 1971 00:00:00 GMT\", \"size\":7 }\r\n]);");
        assert_eq!(json(&[], ""), b"[\r\n]");
    }

    #[test]
    fn lists_a_directory() {
        let dir = std::env::temp_dir().join(format!("twinx-autoindex-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a"), "xy").unwrap();
        std::fs::write(dir.join(".hidden"), "").unwrap();
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("broken")).unwrap();
        let body = String::from_utf8(list(&dir, b"/", Format::Xml, EXACT, "").unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let names: Vec<_> = body.lines().filter_map(|l| l.split('>').nth(1)?.split('<').next()).filter(|n| !n.is_empty()).collect();
        assert_eq!(names, ["sub", "a", "broken"]);
        assert!(body.contains("<other mtime"));
        assert!(list(Path::new("/nonexistent/dir"), b"/", Format::Html, EXACT, "").is_err());
    }
}
