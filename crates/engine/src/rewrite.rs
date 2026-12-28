use crate::pattern::Regex;
use crate::vars::{Names, Template};
use crate::written::Written;

#[derive(Debug, Clone)]
pub struct Rewrite {
    pub regex: Regex,
    pub url: Template,
    pub status: u16,
    pub add_args: bool,
    pub redirect: bool,
    pub flag: Flag,
    pub written: Written,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Flag {
    Next,
    Last,
    Break,
}

#[derive(Debug, Clone)]
pub enum Condition {
    Var(Template),
    Equal(Template, Template, bool),
    Match(Template, Regex, bool),
    File(Template, char, bool),
}

pub fn rewrite(names: &Names, args: &[String]) -> Result<Rewrite, String> {
    if args[1].is_empty() { return Err("empty replacement".into()); }
    let regex = Regex::new(&args[0], false)?;
    let flag = args.get(2).map_or("", |f| f.as_str());
    if !["", "last", "break", "redirect", "permanent"].contains(&flag) { return Err(format!("invalid parameter \"{flag}\"")); }
    let (url, add_args) = args[1].strip_suffix('?').map_or((args[1].as_str(), true), |u| (u, false));
    let redirect = ["http://", "https://", "$scheme"].iter().any(|p| url.starts_with(p)) || ["redirect", "permanent"].contains(&flag);
    let flag = match flag { "last" => Flag::Last, "break" => Flag::Break, _ => Flag::Next };
    Ok(Rewrite { regex, url: Template::parse_in(names, url)?, status: if args.get(2).is_some_and(|f| f == "permanent") { 301 } else { 302 }, add_args, redirect, flag, written: Written::default() })
}

pub fn ret(names: &Names, args: &[String]) -> Result<(u16, Template), String> {
    let url = |p: &str| args[0].len() > p.len() && args[0].starts_with(p) || p == "$scheme" && args[0].starts_with(p);
    if args.len() == 1 && ["http://", "https://", "$scheme"].into_iter().any(url) { return Ok((302, Template::parse_in(names, &args[0])?)); }
    let code = crate::units::num(&args[0]).ok().and_then(|n| u16::try_from(n).ok()).filter(|c| *c <= 999);
    let code = code.ok_or_else(|| format!("invalid return code \"{}\"", args[0]))?;
    Ok((code, Template::parse_in(names, args.get(1).map_or("", |t| t.as_str()))?))
}

pub fn condition(names: &Names, args: &[String]) -> Result<Condition, String> {
    let invalid = |word: &str| format!("invalid condition \"{word}\"");
    let mut words: Vec<&str> = args.iter().map(String::as_str).collect();
    let last = words.len() - 1;
    let inner = words[0].strip_prefix('(').ok_or_else(|| invalid(words[0]))?;
    let first = usize::from(inner.is_empty());
    if first == 0 { words[0] = inner; }
    let inner = words[last].strip_suffix(')').ok_or_else(|| invalid(words[last]))?;
    if inner.is_empty() { words.pop(); } else { words[last] = inner; }
    match *words.get(first..).unwrap_or_default() {
        [] => Err(invalid(")")),
        [var] if var.len() > 1 && var.starts_with('$') => Ok(Condition::Var(Template::parse_in(names, var)?)),
        [var, op, value] if var.len() > 1 && var.starts_with('$') => match op {
            "=" | "!=" => Ok(Condition::Equal(Template::parse_in(names, var)?, Template::parse_in(names, value)?, op == "!=")),
            "~" | "~*" | "!~" | "!~*" => {
                let regex = Regex::new(value, op.ends_with('*'))?;
                Ok(Condition::Match(Template::parse_in(names, var)?, regex, op.starts_with('!')))
            }
            _ => Err(format!("unexpected \"{op}\" in condition")),
        },
        [op, path] if op.strip_prefix('!').unwrap_or(op).strip_prefix('-').is_some_and(|o| o.len() == 1) => {
            let path = Template::parse_in(names, path)?;
            let test = op.chars().last().filter(|c| "fdex".contains(*c)).ok_or_else(|| invalid(op))?;
            Ok(Condition::File(path, test, op.starts_with('!')))
        }
        [word, ..] => Err(invalid(word)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vars::Part;

    #[test]
    fn rewrites() {
        let r = rewrite(&Default::default(), &["^/a".into(), "http://e/?".into(), "permanent".into()]).unwrap();
        assert_eq!((r.status, r.add_args, r.regex.is_match("/ab", &Default::default()).unwrap()), (301, false, true));
        let r = rewrite(&Default::default(), &["^".into(), "/x".into(), "redirect".into()]).unwrap();
        assert_eq!((r.status, r.add_args), (302, true));
        let r = rewrite(&Default::default(), &["^".into(), "/x".into()]).unwrap();
        assert_eq!((r.redirect, r.flag), (false, Flag::Next));
        assert_eq!(rewrite(&Default::default(), &["^".into(), "/x".into(), "last".into()]).unwrap().flag, Flag::Last);
        assert_eq!(rewrite(&Default::default(), &["^".into(), "http://e/".into(), "x".into()]).unwrap_err(), "invalid parameter \"x\"");
        assert!(rewrite(&Default::default(), &["(".into(), "http://e/".into()]).is_err());
        let r = rewrite(&Default::default(), &["^".into(), "/x?".into(), "break".into()]).unwrap();
        assert_eq!((r.redirect, r.add_args, r.flag), (false, false, Flag::Break));
    }

    #[test]
    fn conditions_take_empty_strings() {
        for (args, value) in [(&["($arg_a", "=", "", ")"][..], ""), (&["(", "$arg_a", "!=", "x", ")"][..], "x"), (&["($arg_a", "=", "x)"][..], "x")] {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert!(matches!(condition(&Default::default(), &args), Ok(Condition::Equal(_, v, _)) if v.0.iter().map(|p| match p { Part::Text(t) => t.as_str(), _ => "?" }).collect::<String>() == value), "{args:?}");
        }
        assert!(condition(&Default::default(), &["($arg_a".to_string(), "=)".to_string()]).is_err());
    }

    #[test]
    fn refused_conditions_name_the_word_of_nginx() {
        for (args, message) in [
            (&["($uri", "foo", "a)"][..], "unexpected \"foo\" in condition"),
            (&["(uri)"][..], "invalid condition \"uri\""),
            (&["()"][..], "invalid condition \")\""),
            (&["(", ")"][..], "invalid condition \")\""),
            (&["("][..], "invalid condition \"(\""),
            (&["(uri"][..], "invalid condition \"uri\""),
            (&["$uri"][..], "invalid condition \"$uri\""),
            (&["$uri)"][..], "invalid condition \"$uri)\""),
            (&[""][..], "invalid condition \"\""),
            (&["($uri", "=", "a"][..], "invalid condition \"a\""),
            (&["($uri", "=", "a", "b)"][..], "invalid condition \"$uri\""),
            (&["($uri", "=)"][..], "invalid condition \"$uri\""),
            (&["(", "$uri", "=", ")"][..], "invalid condition \"$uri\""),
            (&["(-x)"][..], "invalid condition \"-x\""),
            (&["(-q", "/a)"][..], "invalid condition \"-q\""),
            (&["(!-q", "/a)"][..], "invalid condition \"!-q\""),
            (&["(-f", "/a", "/b)"][..], "invalid condition \"-f\""),
            (&["(-q", "$)"][..], "invalid variable name"),
            (&["($)"][..], "invalid condition \"$\""),
        ] {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            assert_eq!(condition(&Default::default(), &args).unwrap_err(), message, "{args:?}");
        }
    }
}
