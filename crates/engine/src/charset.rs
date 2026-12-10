use crate::config::Directive;

#[derive(Debug, Clone)]
pub struct Map {
    from: String,
    to: String,
    forward: Box<[u8; 256]>,
    back: Box<[u8; 256]>,
}

pub const TYPES: &[&str] = &["text/html", "text/xml", "text/plain", "text/vnd.wap.wml", "application/javascript", "application/rss+xml"];

fn hex(s: &str) -> Option<u8> {
    s.bytes().all(|c| c.is_ascii_hexdigit()).then(|| u8::from_str_radix(s, 16).ok()).flatten()
}

pub fn map(args: &[String], block: &[Directive], maps: &[Map]) -> Result<Map, String> {
    let (from, to) = (&args[0], &args[1]);
    if from.eq_ignore_ascii_case(to) { return Err(format!("\"charset_map\" between the same charsets \"{from}\" and \"{to}\"")) }
    if from.eq_ignore_ascii_case("utf-8") { return Err("\"charset_map\" with \"utf-8\" charset should be given in the second column".into()) }
    if to.eq_ignore_ascii_case("utf-8") { return Err("\"charset_map\" to \"utf-8\" is not implemented by twinx".into()) }
    if maps.iter().any(|m| m.between(from, to) || m.between(to, from)) { return Err(format!("duplicate \"charset_map\" between \"{from}\" and \"{to}\"")) }
    let plain: [u8; 256] = std::array::from_fn(|i| if i < 128 { i as u8 } else { b'?' });
    let mut map = Map { from: from.clone(), to: to.clone(), forward: Box::new(plain), back: Box::new(plain) };
    for d in block {
        if d.args.len() != 1 || d.block.is_some() { return Err(format!("invalid parameters number in {}", d.at)) }
        let (Some(a), Some(b)) = (hex(&d.name), hex(&d.args[0])) else { return Err(format!("invalid value \"{}\" in {}", if hex(&d.name).is_none() { &d.name } else { &d.args[0] }, d.at)) };
        (map.forward[usize::from(a)], map.back[usize::from(b)]) = (b, a);
    }
    Ok(map)
}

impl Map {
    fn between(&self, from: &str, to: &str) -> bool {
        self.from.eq_ignore_ascii_case(from) && self.to.eq_ignore_ascii_case(to)
    }
}

pub fn table<'a>(maps: &'a [Map], from: &str, to: &str) -> Option<&'a [u8; 256]> {
    maps.iter().find_map(|m| if m.between(from, to) { Some(&*m.forward) } else if m.between(to, from) { Some(&*m.back) } else { None })
}

pub fn known(maps: &[Map], name: &str) -> bool {
    maps.iter().any(|m| m.from.eq_ignore_ascii_case(name) || m.to.eq_ignore_ascii_case(name))
}

pub fn mime(ctype: &str) -> String {
    ctype.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
}

pub fn param(ctype: &str) -> Option<&str> {
    let at = ctype.to_ascii_lowercase().find("charset=")? + 8;
    let value = ctype[at..].split([';', ' ']).next().unwrap_or_default();
    Some(value.trim_matches('"')).filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoFiles;

    impl crate::config::Files for NoFiles {
        fn read(&self, path: &std::path::Path) -> Result<(Vec<u8>, impl Sized), String> {
            Err::<(Vec<u8>, ()), _>(format!("open() \"{}\" failed", path.display()))
        }

        fn bytes(&self, _: &std::path::Path, _: Option<u64>) -> Result<Vec<u8>, crate::config::Unread> {
            Err(crate::config::Unread::Open(2, "No such file or directory".into()))
        }

        fn glob(&self, _: &std::path::Path) -> Option<Vec<std::path::PathBuf>> {
            None
        }
    }

    fn block(text: &str) -> Vec<Directive> {
        crate::config::parse(&format!("m {{ {text} }}"), std::path::Path::new("t"), &NoFiles).unwrap().remove(0).block.unwrap()
    }

    fn args(a: &str, b: &str) -> Vec<String> {
        vec![a.into(), b.into()]
    }

    #[test]
    fn maps_both_ways() {
        let maps = vec![map(&args("B", "A"), &block("58 59; e0 41;"), &[]).unwrap()];
        let (forward, back) = (table(&maps, "b", "a").unwrap(), table(&maps, "A", "B").unwrap());
        assert_eq!((forward[0x58], forward[0xe0], forward[0xe1], forward[0x20]), (0x59, 0x41, b'?', 0x20));
        assert_eq!((back[0x59], back[0x41], back[0x80]), (0x58, 0xe0, b'?'));
        assert!(table(&maps, "A", "C").is_none());
        assert!(known(&maps, "a") && known(&maps, "B") && !known(&maps, "C"));
        assert_eq!(map(&args("A", "B"), &[], &maps).unwrap_err(), "duplicate \"charset_map\" between \"A\" and \"B\"");
    }

    #[test]
    fn refuses() {
        assert_eq!(map(&args("a", "A"), &[], &[]).unwrap_err(), "\"charset_map\" between the same charsets \"a\" and \"A\"");
        assert!(map(&args("utf-8", "A"), &[], &[]).unwrap_err().contains("second column"));
        assert!(map(&args("A", "UTF-8"), &[], &[]).unwrap_err().contains("not implemented"));
        assert!(map(&args("A", "B"), &block("1 2 3;"), &[]).unwrap_err().starts_with("invalid parameters number"));
        assert!(map(&args("A", "B"), &block("100 2;"), &[]).unwrap_err().starts_with("invalid value \"100\""));
        assert!(map(&args("A", "B"), &block("1 g;"), &[]).unwrap_err().starts_with("invalid value \"g\""));
    }

    #[test]
    fn content_types() {
        assert_eq!(mime("Text/HTML ; charset=x"), "text/html");
        assert_eq!(param("text/html; Charset=\"koi8-r\"; a=b"), Some("koi8-r"));
        assert_eq!(param("text/html; charset="), None);
        assert_eq!(param("text/html"), None);
    }
}
