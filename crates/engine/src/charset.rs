use crate::config::Directive;

#[derive(Debug, Clone)]
pub struct Map {
    from: String,
    to: String,
    pub utf8: bool,
    forward: Box<[u8; 256]>,
    back: Box<[u8; 256]>,
}

pub const TYPES: &[&str] = &["text/html", "text/xml", "text/plain", "text/vnd.wap.wml", "application/javascript", "application/rss+xml"];

fn hex(s: &str) -> Option<u8> {
    s.bytes().all(|c| c.is_ascii_hexdigit()).then(|| u8::from_str_radix(s, 16).ok()).flatten()
}

fn utf8(s: &str) -> bool {
    let digits = s.as_bytes();
    if !digits.len().is_multiple_of(2) || digits.len() / 2 > 3 && crate::nginx_version::since("1.27") { return false }
    let Some(bytes) = digits.chunks(2).map(|pair| std::str::from_utf8(pair).ok().and_then(hex)).collect::<Option<Vec<u8>>>() else { return false };
    let (n, least) = match bytes.first() { Some(0xc2..=0xdf) => (2, 0x80), Some(0xe0..=0xef) => (3, 0x800), _ => return false };
    let Some(rest) = bytes.get(1..n).filter(|rest| rest.iter().all(|b| *b >= 0x80)) else { return false };
    rest.iter().fold(u32::from(bytes[0]) & (0x7f >> n), |c, b| c << 6 | u32::from(b & 0x3f)) >= least
}

pub fn map(d: &Directive, maps: &[Map]) -> Result<Map, String> {
    let (from, to) = (&d.args[0], &d.args[1]);
    let at = |e: String| crate::units::at(d, e);
    if from.eq_ignore_ascii_case(to) { return Err(at(format!("\"charset_map\" between the same charsets \"{from}\" and \"{to}\""))) }
    if from.eq_ignore_ascii_case("utf-8") && crate::nginx_version::since("1.30") { return Err(at("\"charset_map\" with \"utf-8\" charset should be given in the second column".into())) }
    if table(maps, from, to).is_some() { return Err(at(format!("duplicate \"charset_map\" between \"{from}\" and \"{to}\""))) }
    let plain: [u8; 256] = std::array::from_fn(|i| if i < 128 { i as u8 } else { b'?' });
    let mut map = Map { from: from.clone(), to: to.clone(), utf8: to.eq_ignore_ascii_case("utf-8"), forward: Box::new(plain), back: Box::new(plain) };
    for d in d.block.iter().flatten() {
        if d.args.len() != 1 || d.block.is_some() { return Err(crate::units::at(d, "invalid parameters number".into())) }
        let invalid = |value: &str| crate::units::at(d, format!("invalid value \"{value}\""));
        let a = hex(&d.name).ok_or_else(|| invalid(&d.name))?;
        if map.utf8 {
            if !utf8(&d.args[0]) { return Err(invalid(&d.args[0])) }
            continue;
        }
        let b = hex(&d.args[0]).ok_or_else(|| invalid(&d.args[0]))?;
        (map.forward[usize::from(a)], map.back[usize::from(b)]) = (b, a);
    }
    Ok(map)
}

pub fn without_map(http: &[Directive], maps: &[Map]) -> Option<String> {
    fn named<'a>(block: &'a [Directive], out: &mut Vec<&'a str>) {
        for d in block {
            if ["charset", "source_charset", "charset_map"].contains(&d.name.as_str()) { out.extend(d.args.iter().map(String::as_str)) }
            else { named(d.block.as_deref().unwrap_or_default(), out) }
        }
    }
    fn missing<'a>(block: &'a [Directive], around: [Option<&'a str>; 2], inner: &[&str], maps: &[Map]) -> Option<(&'a str, &'a str)> {
        let own = |name: &str| block.iter().find(|d| d.name == name).and_then(|d| d.args.first()).map(String::as_str);
        let here = [own("source_charset").or(around[0]), own("charset").or(around[1])];
        if let ([Some(from), Some(to)], false) = (here, inner == ["server"])
            && to != "off" && !from.starts_with('$') && !to.starts_with('$') && !from.eq_ignore_ascii_case(to) && table(maps, from, to).is_none() { return Some((from, to)) }
        block.iter().filter(|d| inner.contains(&d.name.as_str())).find_map(|d| missing(d.block.as_deref().unwrap_or_default(), here, &["location", "if", "limit_except"], maps))
    }
    let (from, to) = missing(http, [None; 2], &["server"], maps)?;
    let mut names = Vec::new();
    named(http, &mut names);
    let first = |name: &'_ str| names.iter().find(|n| n.eq_ignore_ascii_case(name)).map_or_else(String::new, ToString::to_string);
    Some(format!("no \"charset_map\" between the charsets \"{}\" and \"{}\"", first(from), first(to)))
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

pub fn mime(ctype: &str) -> &str {
    ctype.split(';').next().unwrap_or_default().trim()
}

pub fn lowered_is(mime: &str, lower: &str) -> bool {
    mime.len() == lower.len() && mime.bytes().zip(lower.bytes()).all(|(m, l)| m.to_ascii_lowercase() == l)
}

pub fn param(ctype: &str) -> Option<&str> {
    let at = ctype.as_bytes().windows(8).position(|w| w.eq_ignore_ascii_case(b"charset="))? + 8;
    let value = ctype[at..].split([';', ' ']).next().unwrap_or_default();
    Some(value.trim_matches('"')).filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::Mem;

    fn block(text: &str) -> Vec<Directive> {
        crate::config::parse(&format!("m {{ {text} }}"), std::path::Path::new("t"), &Mem(Vec::new())).unwrap().remove(0).block.unwrap()
    }

    fn read(from: &str, to: &str, entries: &str, maps: &[Map]) -> Result<Map, String> {
        map(&block(&format!("charset_map {from} {to} {{\n{entries}\n}}"))[0], maps)
    }

    #[test]
    fn maps_both_ways() {
        let maps = vec![read("B", "A", "58 59; e0 41;", &[]).unwrap()];
        let (forward, back) = (table(&maps, "b", "a").unwrap(), table(&maps, "A", "B").unwrap());
        assert_eq!((forward[0x58], forward[0xe0], forward[0xe1], forward[0x20]), (0x59, 0x41, b'?', 0x20));
        assert_eq!((back[0x59], back[0x41], back[0x80]), (0x58, 0xe0, b'?'));
        assert!(table(&maps, "A", "C").is_none());
        assert!(known(&maps, "a") && known(&maps, "B") && !known(&maps, "C"));
        assert!(read("A", "B", "", &maps).unwrap_err().starts_with("duplicate \"charset_map\" between \"A\" and \"B\" in t:"));
    }

    #[test]
    fn refuses() {
        assert!(read("a", "A", "", &[]).unwrap_err().starts_with("\"charset_map\" between the same charsets \"a\" and \"A\" in t:"));
        assert!(read("utf-8", "A", "", &[]).unwrap_err().contains("second column"));
        for (entries, error) in [("1 2 3;", "invalid parameters number"), ("11;", "invalid parameters number"), ("100 2;", "invalid value \"100\""), ("zz 11;", "invalid value \"zz\""), ("1 g;", "invalid value \"g\"")] {
            assert_eq!(read("A", "B", entries, &[]).unwrap_err(), format!("{error} in t:2"), "{entries}");
        }
    }

    #[test]
    fn a_utf8_value_is_one_character_of_two_or_three_bytes() {
        let at = |minor: &str, value: &str| crate::nginx_version::with(crate::nginx_version::NginxVersion::find(minor).ok(), || read("a", "UTF-8", &format!("80 {value};"), &[]).map(|m| m.utf8));
        for minor in ["1.18", "1.31"] {
            for value in ["C3A9", "E282AC", "C3A941"] { assert_eq!(at(minor, value), Ok(true), "{minor} {value}") }
            for value in ["E28", "41", "C3", "C328", "E08080", "F8", "F09F9880", "zz"] { assert_eq!(at(minor, value), Err(format!("invalid value \"{value}\" in t:2")), "{minor} {value}") }
        }
        assert_eq!(at("1.26", "E282ACE282AC"), Ok(true));
        assert!(at("1.27", "E282ACE282AC").is_err() && at("1.31", "E282ACE282AC").is_err());
    }

    #[test]
    fn the_charsets_of_a_level_need_a_map() {
        let error = |text: &str| {
            let http = block(text);
            let maps: Vec<Map> = http.iter().filter(|d| d.name == "charset_map").map(|d| map(d, &[]).unwrap()).collect();
            without_map(&http, &maps)
        };
        let no = |from: &str, to: &str| Some(format!("no \"charset_map\" between the charsets \"{from}\" and \"{to}\""));
        assert_eq!(error("server { location / { charset a; source_charset b; } }"), no("b", "a"));
        assert_eq!(error("charset B; server { source_charset A; location / { charset q; source_charset a; } }"), no("A", "B"));
        assert_eq!(error("charset b; source_charset a; server { charset off; location /b { charset c; } location = /a { charset d; } }"), no("a", "c"));
        assert_eq!(error("charset a; source_charset off; server { }"), no("off", "a"));
        assert_eq!(error("charset a; source_charset b; server { charset off; location / { limit_except GET { charset A; } } }"), no("b", "a"));
        for fine in [
            "charset b; source_charset a;", "charset $host; source_charset a; server { }", "charset A; source_charset a; server { }",
            "charset_map a b { } server { charset A; source_charset B; }", "charset_map a utf-8 { } server { charset utf-8; source_charset a; }",
        ] { assert_eq!(error(fine), None, "{fine}") }
    }

    #[test]
    fn content_types() {
        assert_eq!(mime("Text/HTML ; charset=x"), "Text/HTML");
        assert_eq!(param("text/html; Charset=\"koi8-r\"; a=b"), Some("koi8-r"));
        assert_eq!(param("text/html; charset="), None);
        assert_eq!(param("text/html"), None);
    }

    #[test]
    fn content_types_read_as_from_a_lower_case_copy() {
        fn old_mime(ctype: &str) -> String {
            ctype.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
        }
        fn old_param(ctype: &str) -> Option<&str> {
            let at = ctype.to_ascii_lowercase().find("charset=")? + 8;
            let value = ctype[at..].split([';', ' ']).next().unwrap_or_default();
            Some(value.trim_matches('"')).filter(|v| !v.is_empty())
        }
        let mimes = ["", " ", "text/html", "Text/HTML", " text/plain\t", "\u{a0}text/xml\u{3000}", "text/htm", "text/htmlx", "text/\u{212a}", "t\u{c9}xt/\u{e9}", "charset=a", "a b"];
        let params = [
            "", ";", ";;", "; charset", "; charset=", "; charset=;", "; charset= x", "; charset=utf-8", ";CHARSET=UTF-8", "; Charset=\"koi8-r\"; a=b", "; charset=\"\"",
            "; charset=\"a b\"", "; a=b; charset=x; charset=y", "; charset=; charset=y", "; charset=charset=x", "; xcharset=z", "; charset =x", "; charsecharset=x", "; charset=\u{e9}\u{3042}; a", "; \u{3042}charset=\"\u{e9}", "; char\u{17f}et=x",
        ];
        let types = TYPES.iter().copied().chain(["Text/HTML", "*", "", "text/k", "text/\u{212a}", "t\u{c9}xt/\u{e9}", "t\u{e9}xt/\u{e9}", "charset=a"]);
        for ctype in mimes.iter().flat_map(|m| params.iter().map(move |p| format!("{m}{p}"))) {
            assert_eq!(mime(&ctype).to_ascii_lowercase(), old_mime(&ctype), "{ctype:?}");
            assert_eq!(param(&ctype), old_param(&ctype), "{ctype:?}");
            for t in types.clone() { assert_eq!(lowered_is(mime(&ctype), t), old_mime(&ctype) == t, "{ctype:?} {t:?}") }
        }
    }
}
