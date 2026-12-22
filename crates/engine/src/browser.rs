const MASKS: [(&str, usize, usize, &str); 5] = [
    ("opera", 0, "Opera ".len(), "Opera"),
    ("msie", "Mozilla/4.0 (compatible; ".len(), "MSIE ".len(), "MSIE "),
    ("gecko", "Mozilla/5.0 (".len(), "rv:".len(), "rv:"),
    ("safari", "Mozilla/5.0 (".len(), "Safari/".len(), "Safari/"),
    ("konqueror", "Mozilla/5.0 (compatible; ".len(), "Konqueror/".len(), "Konqueror/"),
];

pub const REFUSED_SILENTLY: &str = "nginx refuses \"modern_browser\" with one parameter other than \"unlisted\" and prints no message";

const UNREACHABLE_OPERA: u64 = 4_001_000_000;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Browser {
    modern: Option<Vec<(usize, u64)>>,
    unlisted: bool,
    ancient: Option<Vec<String>>,
    netscape4: bool,
    modern_value: Option<String>,
    ancient_value: Option<String>,
}

fn version(v: &[u8], mut past: impl FnMut(u64) -> bool) -> (u64, usize) {
    let (mut version, mut ver, mut scale, mut used) = (0u64, 0u64, 1_000_000u64, 0);
    for &c in v {
        match c {
            b'0'..=b'9' => ver = ver.wrapping_mul(10).wrapping_add(u64::from(c - b'0')),
            b'.' => {
                version = version.wrapping_add(ver.wrapping_mul(scale));
                if past(version) { return (version, used) }
                (ver, scale) = (0, scale / 100);
            }
            _ => break,
        }
        used += 1;
    }
    (version.wrapping_add(ver.wrapping_mul(scale)), used)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() { return Some(0) }
    hay.windows(needle.len()).position(|w| w == needle)
}

impl Browser {
    pub fn directive(&mut self, name: &str, args: &[String]) -> Result<(), String> {
        match name {
            "modern_browser" if args.len() == 1 => {
                if args[0] != "unlisted" { return Err(REFUSED_SILENTLY.into()) }
                self.unlisted = true;
            }
            "modern_browser" => {
                let slot = MASKS.iter().position(|m| m.0.eq_ignore_ascii_case(&args[0])).ok_or_else(|| format!("unknown browser name \"{}\"", args[0]))?;
                let (v, used) = version(args[1].as_bytes(), |_| false);
                if used < args[1].len() { return Err(format!("invalid browser version \"{}\"", args[1])) }
                self.modern.get_or_insert_default().push((slot, v));
            }
            "ancient_browser" => for a in args {
                if a == "netscape4" { self.netscape4 = true } else { self.ancient.get_or_insert_default().push(a.clone()) }
            },
            "modern_browser_value" => self.modern_value = Some(args[0].clone()),
            _ => self.ancient_value = Some(args[0].clone()),
        }
        Ok(())
    }

    pub fn merged(mut self, parent: Option<&Browser>) -> Browser {
        let parent = parent.cloned().unwrap_or_default();
        match &mut self.modern {
            None if !self.unlisted => (self.modern, self.unlisted) = (parent.modern, parent.unlisted),
            None => {}
            Some(modern) => {
                if !modern.iter().any(|m| m.0 == 0) { modern.push((0, UNREACHABLE_OPERA)) }
                modern.sort_by_key(|m| m.0);
            }
        }
        if self.ancient.is_none() && !self.netscape4 { (self.ancient, self.netscape4) = (parent.ancient, parent.netscape4) }
        self.modern_value = self.modern_value.or(parent.modern_value);
        self.ancient_value = self.ancient_value.or(parent.ancient_value);
        self
    }

    fn modern(&self, ua: Option<&str>) -> bool {
        let Some(ua) = ua.map(str::as_bytes) else { return self.unlisted };
        if let Some(modern) = &self.modern {
            for &(slot, wanted) in modern {
                let (_, skip, add, name) = MASKS[slot];
                if skip >= ua.len() { continue }
                let Some(at) = find(&ua[skip..], name.as_bytes()) else { continue };
                let at = skip + at + add;
                if at >= ua.len() { continue }
                let (v, _) = version(&ua[at..], |v| v > wanted);
                return v >= wanted;
            }
            if !self.unlisted { return false }
        }
        if self.netscape4 && ua.len() > "Mozilla/4.72 ".len() && ua.starts_with(b"Mozilla/") && (b'1'..b'5').contains(&ua[8]) { return false }
        if self.ancient.iter().flatten().any(|a| find(ua, a.as_bytes()).is_some()) { return false }
        self.unlisted
    }

    pub fn value(browser: Option<&Browser>, ua: Option<&str>, modern: bool) -> String {
        let default = Browser::default();
        let b = browser.unwrap_or(&default);
        let value = if modern { &b.modern_value } else { &b.ancient_value };
        if b.modern(ua) == modern { value.clone().unwrap_or_else(|| "1".into()) } else { String::new() }
    }
}

pub fn msie(ua: &str) -> bool {
    let ua = ua.as_bytes();
    find(ua, b"MSIE ").is_some_and(|i| i + 7 < ua.len()) && find(ua, b"Opera").is_none()
}

pub fn chrome(ua: &str) -> bool {
    let b = ua.as_bytes();
    let msie = find(b, b"MSIE ").is_some_and(|i| i + 7 < b.len());
    !msie && find(b, b"Opera").is_none() && find(b, b"Gecko/").is_none() && find(b, b"Chrome/").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(directives: &[&[&str]]) -> Browser {
        let mut b = Browser::default();
        for d in directives {
            let args: Vec<String> = d[1..].iter().map(|a| a.to_string()).collect();
            b.directive(d[0], &args).unwrap();
        }
        b.merged(None)
    }

    const MSIE8: &str = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1)";
    const MSIE6: &str = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)";

    #[test]
    fn versions() {
        assert_eq!(version(b"7.0", |_| false), (7_000_000, 3));
        assert_eq!(version(b"1.8.1x", |_| false), (1_080_100, 5));
        assert_eq!(version(b"8.0; W", |v| v > 7_000_000), (8_000_000, 1));
    }

    #[test]
    fn unconfigured_is_ancient() {
        assert_eq!(Browser::value(None, Some("Lynx/2.8.9"), false), "1");
        assert_eq!(Browser::value(None, Some("Lynx/2.8.9"), true), "");
        assert_eq!(Browser::value(None, None, false), "1");
    }

    #[test]
    fn listed_browsers() {
        let b = conf(&[&["modern_browser", "msie", "7.0"], &["modern_browser_value", "new"]]);
        assert_eq!(Browser::value(Some(&b), Some(MSIE8), true), "new");
        assert_eq!(Browser::value(Some(&b), Some(MSIE6), false), "1");
        assert_eq!(Browser::value(Some(&b), Some("curl/8.0"), false), "1");
        let opera = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.0; en) Opera 9.0";
        assert_eq!(Browser::value(Some(&b), Some(opera), false), "1");
        let gecko = conf(&[&["modern_browser", "Gecko", "1.8"]]);
        assert!(gecko.modern(Some("Mozilla/5.0 (X11; U; Linux; rv:1.8.0.5) Gecko/20060729")));
        assert!(!gecko.modern(Some("Mozilla/5.0 (X11; U; Linux; rv:1.7.8) Gecko/20050511")));
    }

    #[test]
    fn unlisted_and_ancient() {
        let b = conf(&[&["modern_browser", "unlisted"], &["ancient_browser", "Lynx", "netscape4"]]);
        assert!(!b.modern(Some("Lynx/2.8.9")));
        assert!(!b.modern(Some("Mozilla/4.72 [en] (X11)")));
        assert!(b.modern(Some("Mozilla/5.0 (X11)")));
        assert!(b.modern(Some("curl/8.0")));
        assert!(b.modern(None));
        let b = conf(&[&["ancient_browser", "Lynx"], &["ancient_browser_value", "old"]]);
        assert_eq!(Browser::value(Some(&b), Some("Lynx/2.8.9"), false), "old");
    }

    #[test]
    fn inherited_per_part() {
        let parent = conf(&[&["modern_browser", "msie", "7.0"], &["ancient_browser", "Lynx"], &["ancient_browser_value", "old"]]);
        let mut own = Browser::default();
        own.directive("modern_browser", &["unlisted".into()]).unwrap();
        let own = own.merged(Some(&parent));
        assert_eq!((own.modern, own.unlisted, own.ancient, own.ancient_value), (None, true, Some(vec!["Lynx".to_string()]), Some("old".into())));
    }

    #[test]
    fn refused() {
        let mut b = Browser::default();
        assert_eq!(b.directive("modern_browser", &["lynx".into(), "1".into()]).unwrap_err(), "unknown browser name \"lynx\"");
        assert_eq!(b.directive("modern_browser", &["msie".into(), "7a".into()]).unwrap_err(), "invalid browser version \"7a\"");
        assert_eq!(b.directive("modern_browser", &["msie".into()]).unwrap_err(), REFUSED_SILENTLY);
    }

    #[test]
    fn msie_variable() {
        assert!(msie(MSIE8));
        assert!(!msie("Mozilla/4.0 (compatible; MSIE 8.0; X) Opera 9.0"));
        assert!(!msie("MSIE 8."));
        assert!(chrome("Mozilla/5.0 (X11) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"));
        assert!(!chrome("Mozilla/5.0 (X11; rv:120.0) Gecko/20100101 Firefox/120.0 Chrome/1"));
        assert!(!chrome(MSIE8));
    }
}
