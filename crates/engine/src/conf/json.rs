use crate::config::Directive;

pub fn json_directive(block: &[Directive], i: usize) -> Result<(), String> {
    let d = &block[i];
    if !crate::nginx_version::since("1.31") { return Ok(()) }
    match d.name.as_str() {
        "json_set" if d.args.len() == 3 => json_set(block, d).map_err(|e| format!("{e} in {}", d.at)),
        "json_max_depth" if d.args.len() == 1 => max_depth(block, i).map_err(|e| format!("{e} in {}", d.at)),
        _ => Ok(()),
    }
}

fn json_set(block: &[Directive], d: &Directive) -> Result<(), String> {
    let name = d.args[0].strip_prefix('$').ok_or_else(|| format!("invalid variable name \"{}\"", d.args[0]))?;
    if name.is_empty() { return Err("invalid variable name \"$\"".into()) }
    let lower = name.to_ascii_lowercase();
    let names = crate::vars::Names::default();
    if crate::vars::builtin_in(&names, &lower) && !crate::vars::changeable(&names, &lower) { return Err(format!("the duplicate \"{name}\" variable")) }
    let earlier = block.iter().take_while(|e| !std::ptr::eq(*e, d)).filter(|e| e.name == "json_set");
    if earlier.filter_map(|e| e.args.first()?.strip_prefix('$')).any(|n| n.eq_ignore_ascii_case(name)) {
        return Err(format!("json_set variable \"{name}\" is already defined"))
    }
    let source = d.args[1].strip_prefix('$').ok_or_else(|| format!("invalid variable name \"{}\"", d.args[1]))?;
    if source.is_empty() { return Err("invalid variable name \"$\"".into()) }
    path(&d.args[2])
}

fn path(path: &str) -> Result<(), String> {
    #[derive(PartialEq)]
    enum S { Start, Key, Dot, Bracket, Index, Quoted, Escape, QuotedClose, AfterBracket }
    if path.is_empty() { return Err("empty json_set path".into()) }
    let invalid = || Err(format!("invalid json_set path \"{path}\""));
    let b = path.as_bytes();
    let (mut s, mut start) = (S::Start, 0);
    for (i, &c) in b.iter().enumerate() {
        s = match s {
            S::Start if c == b'[' => S::Bracket,
            S::Start | S::Dot if matches!(c, b'.' | b'$') || (s == S::Dot && c == b'[') => return invalid(),
            S::Start | S::Dot => S::Key,
            S::Key if c == b'.' => S::Dot,
            S::Key if c == b'[' => S::Bracket,
            S::Key => S::Key,
            S::Bracket if c == b'"' => { start = i + 1; S::Quoted }
            S::Bracket if c.is_ascii_digit() => { start = i; S::Index }
            S::Bracket => return invalid(),
            S::Index if c.is_ascii_digit() => S::Index,
            S::Index if c == b']' && path[start..i].parse::<i64>().is_ok() => S::AfterBracket,
            S::Index => return invalid(),
            S::Quoted if c == b'\\' => S::Escape,
            S::Quoted if c == b'"' => { if !unescapes(&b[start..i]) { return invalid() } S::QuotedClose }
            S::Quoted => S::Quoted,
            S::Escape => S::Quoted,
            S::QuotedClose if c == b']' => S::AfterBracket,
            S::QuotedClose => return invalid(),
            S::AfterBracket if c == b'.' => S::Dot,
            S::AfterBracket if c == b'[' => S::Bracket,
            S::AfterBracket => return invalid(),
        };
    }
    if matches!(s, S::Key | S::AfterBracket) { Ok(()) } else { invalid() }
}

fn unescapes(key: &[u8]) -> bool {
    let hex = |i: usize| key.get(i..i + 4).filter(|h| h.iter().all(u8::is_ascii_hexdigit)).and_then(|h| u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
    let mut i = 0;
    while i < key.len() {
        match key[i] {
            b'"' => return false,
            c if c < 0x20 => return false,
            b'\\' => match key.get(i + 1) {
                Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => i += 1,
                Some(b'u') => match hex(i + 2) {
                    Some(0xD800..=0xDBFF) if key.get(i + 6..i + 8) == Some(&b"\\u"[..]) && matches!(hex(i + 8), Some(0xDC00..=0xDFFF)) => i += 11,
                    Some(0xD800..=0xDFFF) | None => return false,
                    Some(_) => i += 5,
                },
                _ => return false,
            },
            _ => {}
        }
        i += 1;
    }
    true
}

fn max_depth(block: &[Directive], i: usize) -> Result<(), String> {
    if block[..i].iter().any(|e| e.name == "json_max_depth") { return Err("\"json_max_depth\" directive is duplicate".into()) }
    let v = &block[i].args[0];
    if !crate::units::atoi(v) { return Err("\"json_max_depth\" directive invalid number".into()) }
    if !(1..=256).contains(&v.parse::<i64>().unwrap_or(0)) { return Err("value must be between 1 and 256".into()) }
    Ok(())
}

pub fn json_sources(kept: &[super::Skipped], names: &crate::vars::Names) -> Result<(), String> {
    if !crate::nginx_version::since("1.31") { return Ok(()) }
    for s in kept.iter().filter(|s| s.name == "json_set" && s.args.len() == 3) {
        let Some(source) = s.args[1].strip_prefix('$') else { continue };
        crate::vars::var_in(names, &crate::template::lowered(source)).map_err(|e| format!("{e} in {}:{}", s.file, s.line))?;
    }
    Ok(())
}
