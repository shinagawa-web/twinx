use crate::pattern::{BytesRegex, bytes_regex};
use crate::vars::{Names, Template};

#[derive(Debug, Clone, PartialEq)]
pub struct ErrorPage {
    pub codes: Vec<u16>,
    pub status: Option<u16>,
    pub url: Template,
}

#[derive(Debug)]
pub struct TryFiles {
    pub files: Vec<(Template, bool)>,
    pub fallback: Fallback,
    pub at: String,
    pub written: String,
}

#[derive(Debug, PartialEq)]
pub enum Fallback {
    Status(u16),
    Uri(Template),
}

#[derive(Debug)]
pub enum Match {
    Exact,
    Prefix,
    NoRegex,
    Regex(BytesRegex),
    Named,
    Predicate(Template),
}

pub fn try_files(names: &Names, args: &[String]) -> Result<TryFiles, String> {
    let (last, files) = args.split_last().unwrap_or((&args[0], &[]));
    let files = files.iter().map(|f| {
        let dir = f.ends_with('/');
        Template::parse_in(names, &f[..f.len() - dir as usize]).map(|t| (t, dir))
    });
    let fallback = match last.strip_prefix('=') {
        Some(code) => Fallback::Status(crate::units::num(code).ok().and_then(|n| u16::try_from(n).ok()).filter(|c| *c <= 999).ok_or_else(|| format!("invalid code \"{last}\""))?),
        None => Fallback::Uri(Template::parse_in(names, last)?),
    };
    Ok(TryFiles { files: files.collect::<Result<_, _>>()?, fallback, at: String::new(), written: String::new() })
}

pub fn location(args: &[String]) -> Result<(Match, String), String> {
    let (modifier, path) = if args.len() == 2 { (args[0].as_str(), args[1].as_str()) } else {
        let modifier = ["=", "^~", "~*", "~"].into_iter().find(|m| args[0].starts_with(m)).unwrap_or("");
        (modifier, &args[0][modifier.len()..])
    };
    let bare = args.len() == 1 && modifier.is_empty();
    let kind = match modifier {
        "~" | "~*" => Match::Regex(bytes_regex(path, modifier == "~*")?),
        _ => {
            if bare && path.starts_with('@') { return Ok((Match::Named, path.into())); }
            if bare && path.starts_with('$') && crate::nginx_version::since("1.31") { return Ok((Match::Predicate(crate::template::Template(Vec::new())), path.into())); }
            if bare { return Ok((Match::Prefix, path.into())); }
            let plain = [("=", Match::Exact), ("^~", Match::NoRegex)].into_iter().find(|k| k.0 == modifier);
            plain.ok_or_else(|| format!("invalid location modifier \"{modifier}\""))?.1
        }
    };
    Ok((kind, path.into()))
}

pub fn error_page(names: &Names, args: &[String]) -> Result<ErrorPage, String> {
    let (url, rest) = args.split_last().unwrap();
    let (status, codes) = match rest.split_last() {
        Some((last, codes)) if last.starts_with('=') => {
            if codes.is_empty() { return Err(format!("invalid value \"{last}\"")); }
            let status = if last.len() == 1 { 0 } else { crate::units::num(&last[1..]).ok().and_then(|n| u16::try_from(n).ok()).ok_or_else(|| format!("invalid value \"{last}\""))? };
            (Some(status), codes)
        }
        _ => (None, rest),
    };
    let url = Template::parse_in(names, url);
    if let Err(e) = &url && !e.starts_with("unknown ") { return Err(e.clone()); }
    let codes = codes.iter().map(|c| match crate::units::num(c) {
        Err(()) | Ok(499) => Err(format!("invalid value \"{c}\"")),
        Ok(n) => u16::try_from(n).ok().filter(|n| (300..=599).contains(n)).ok_or_else(|| format!("value \"{c}\" must be between 300 and 599")),
    });
    let codes = codes.collect::<Result<Vec<u16>, String>>()?;
    Ok(ErrorPage { codes, status, url: url? })
}

pub const MAX_URI_CHANGES: usize = 10;

#[derive(Debug, PartialEq)]
pub enum ErrorPageTarget {
    Uri,
    Named,
    Redirect(u16),
    Failed,
}

pub fn error_page_for(pages: &[ErrorPage], status: u16, intercepted: bool) -> Option<&ErrorPage> {
    pages.iter().find(|e| e.codes.contains(&status)).filter(|_| intercepted)
}

pub fn error_page_target(page: &ErrorPage, url: &str, named: bool) -> ErrorPageTarget {
    const REDIRECTS: &[u16] = &[301, 302, 303, 307, 308];
    if named { ErrorPageTarget::Named }
    else if url.starts_with('/') { ErrorPageTarget::Uri }
    else if url.starts_with('@') { ErrorPageTarget::Failed }
    else { ErrorPageTarget::Redirect(page.status.filter(|s| REDIRECTS.contains(s)).unwrap_or(302)) }
}

pub fn error_page_status(page: &ErrorPage, status: u16) -> u16 {
    page.status.unwrap_or(if (494..=497).contains(&status) { 400 } else { status })
}

pub fn error_page_allowed(pages: usize) -> bool {
    pages <= MAX_URI_CHANGES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations() {
        assert!(matches!(location(&["=".into(), "/".into()]).unwrap().0, Match::Exact));
        assert!(matches!(location(&["^~".into(), "/i/".into()]).unwrap().0, Match::NoRegex));
        assert!(matches!(location(&["/".into()]).unwrap().0, Match::Prefix));
        let Match::Regex(re) = location(&["~*".into(), "\\.GIF$".into()]).unwrap().0 else { panic!() };
        assert!(re.is_match(b"/a.gif", &Default::default()).unwrap() && re.is_match(b"/a.gif\n", &Default::default()).unwrap() && !re.is_match(b"/a.gif\n\n", &Default::default()).unwrap());
        assert_eq!(location(&["!".into(), "/".into()]).unwrap_err(), "invalid location modifier \"!\"");
        assert!(location(&["~".into(), "(".into()]).is_err());
        assert!(matches!(location(&["@named".into()]).unwrap().0, Match::Named));
    }

    #[test]
    fn a_modifier_joined_to_the_name_is_read_apart() {
        let read = |args: &[&str]| location(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap();
        assert!(matches!(read(&["=/a"]), (Match::Exact, name) if name == "/a"));
        assert!(matches!(read(&["=@a"]), (Match::Exact, name) if name == "@a"));
        assert!(matches!(read(&["^~/a"]), (Match::NoRegex, name) if name == "/a"));
        assert!(matches!(read(&["=", "=/a"]), (Match::Exact, name) if name == "=/a"));
        assert!(matches!(read(&["^/a"]), (Match::Prefix, name) if name == "^/a"));
        for (joined, matches) in [("~\\.GIF$", false), ("~*\\.GIF$", true)] {
            let (Match::Regex(re), name) = read(&[joined]) else { panic!("{joined}") };
            assert_eq!((name.as_str(), re.is_match(b"/a.gif", &Default::default()).unwrap()), ("\\.GIF$", matches));
        }
        assert_eq!(location(&["".into(), "/".into()]).unwrap_err(), "invalid location modifier \"\"");
    }

    #[test]
    fn error_page_codes_nginx_does_not_read() {
        let error = |code: &str, url: &str| error_page(&Default::default(), &[code.into(), url.into()]).unwrap_err();
        for code in ["499", "abc", "+404", ""] { assert_eq!(error(code, "/a"), format!("invalid value \"{code}\"")); }
        for code in ["299", "600", "99999"] { assert_eq!(error(code, "/a"), format!("value \"{code}\" must be between 300 and 599")); }
        assert_eq!(error("499", "/$"), "invalid variable name");
        assert_eq!(error("499", "/$nosuch"), "invalid value \"499\"");
    }

    #[test]
    fn error_pages() {
        assert_eq!(error_page(&Default::default(), &["200".into(), "http://e/".into()]).unwrap_err(), "value \"200\" must be between 300 and 599");
        assert!(error_page(&Default::default(), &["404".into(), "@named".into()]).is_ok());
        assert_eq!(error_page(&Default::default(), &["404".into(), "/local".into()]).unwrap().status, None);
        assert_eq!(error_page(&Default::default(), &["404".into(), "=".into(), "/local".into()]).unwrap().status, Some(0));
        assert_eq!(error_page(&Default::default(), &["404".into(), "500".into(), "http://e/".into()]).unwrap().codes, vec![404, 500]);
    }

    #[test]
    fn error_page_choices() {
        let page = |args: &[&str]| error_page(&Default::default(), &args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap();
        let pages = [page(&["404", "/a"]), page(&["404", "500", "/b"]), page(&["502", "=301", "http://e/"])];
        assert_eq!(error_page_for(&pages, 404, true), Some(&pages[0]));
        assert_eq!(error_page_for(&pages, 500, true), Some(&pages[1]));
        assert_eq!(error_page_for(&pages, 404, false), None);
        assert_eq!(error_page_for(&pages, 403, true), None);
        assert_eq!(error_page_target(&pages[0], "/a", false), ErrorPageTarget::Uri);
        assert_eq!(error_page_target(&pages[0], "@n", true), ErrorPageTarget::Named);
        assert_eq!(error_page_target(&pages[0], "@n", false), ErrorPageTarget::Failed);
        assert_eq!(error_page_target(&pages[2], "http://e/", false), ErrorPageTarget::Redirect(301));
        assert_eq!(error_page_target(&page(&["502", "=200", "http://e/"]), "http://e/", false), ErrorPageTarget::Redirect(302));
        assert_eq!(error_page_target(&pages[0], "e", false), ErrorPageTarget::Redirect(302));
        assert_eq!(error_page_status(&pages[0], 404), 404);
        assert_eq!(error_page_status(&pages[0], 495), 400);
        assert_eq!(error_page_status(&page(&["404", "=", "/a"]), 404), 0);
        assert_eq!(error_page_status(&pages[2], 502), 301);
        assert!(error_page_allowed(10) && !error_page_allowed(11));
    }

    #[test]
    fn try_files_fallbacks() {
        assert!(matches!(try_files(&Default::default(), &["a".into(), "/b".into()]).unwrap().fallback, Fallback::Uri(_)));
        assert_eq!(try_files(&Default::default(), &["a".into(), "=1000".into()]).unwrap_err(), "invalid code \"=1000\"");
    }
}
