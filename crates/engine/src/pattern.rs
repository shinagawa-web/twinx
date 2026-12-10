pub fn pcre(p: &str) -> String {
    let (mut out, mut rest) = (String::new(), p);
    while let Some(i) = rest.find("\\Q") {
        let (quoted, next) = rest[i + 2..].split_once("\\E").unwrap_or((&rest[i + 2..], ""));
        out += &format!("{}{}", &rest[..i], regex::escape(quoted));
        rest = next;
    }
    out + rest
}

pub fn capture_names(p: &str) -> Vec<&str> {
    let starts = p.match_indices("(?<").map(|(i, _)| i + 3).chain(p.match_indices("(?P<").map(|(i, _)| i + 4));
    let name = |i: usize| p[i..].split_once('>').map(|(n, _)| n).filter(|n| n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'));
    starts.filter_map(name).collect()
}

pub fn bytes_regex(p: &str, caseless: bool) -> Result<regex::bytes::Regex, regex::Error> {
    let (p, mut out, mut class, mut escaped) = (pcre(p), String::new(), false, false);
    for c in p.chars() {
        let opened = class && (out.ends_with('[') || out.ends_with("[^"));
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => class = true,
            ']' if !opened => class = false,
            '$' if !class => { out += "(?:\\n?\\z)"; continue }
            _ => {}
        }
        out.push(c);
    }
    regex::bytes::Regex::new(&format!("(?{}-u){out}", if caseless { "i" } else { "" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_captures() {
        assert_eq!(capture_names("^/(?<a>x)(?P<b_1>y)(?<=z)(?<1c>w)(?<d"), ["a", "b_1"]);
    }

    #[test]
    fn bytes_and_the_last_newline() {
        let re = bytes_regex("^/[$]a.b$", false).unwrap();
        assert!(re.is_match(b"/$a\xffb") && !re.is_match("/$a\u{e9}b".as_bytes()));
        assert!(bytes_regex("^/[]$]$", false).unwrap().is_match(b"/$\n") && bytes_regex("^/[^]]\\$", false).unwrap().is_match(b"/a$"));
    }
}
