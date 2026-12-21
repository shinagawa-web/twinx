use std::borrow::Cow;

#[derive(Debug, Clone, PartialEq)]
pub enum Part<V> {
    Text(String),
    Var(V),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Template<V>(pub Vec<Part<V>>);

pub fn lowered(name: &str) -> Cow<'_, str> {
    if name.bytes().any(|c| c.is_ascii_uppercase()) { Cow::Owned(name.to_ascii_lowercase()) } else { Cow::Borrowed(name) }
}

impl<V> Default for Template<V> {
    fn default() -> Template<V> { Template(Vec::new()) }
}

impl<V> Template<V> {
    pub fn new(parts: Vec<Part<V>>) -> Template<V> { Template(parts) }

    pub fn parse_with(s: &str, mut resolve: impl FnMut(&str) -> Result<V, String>) -> Result<Template<V>, String> {
        let (mut parts, mut text, mut rest) = (Vec::new(), String::new(), s);
        while let Some(i) = rest.find('$') {
            text.push_str(&rest[..i]);
            let after = &rest[i + 1..];
            let braced = after.starts_with('{');
            let body = if braced { &after[1..] } else { after };
            if body.is_empty() { return Err("invalid variable name".into()); }
            let len = if !braced && body.starts_with(|c: char| c.is_ascii_digit()) { 1 } else { body.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(body.len()) };
            let name = &body[..len];
            if braced && !body[len..].starts_with('}') { return Err(format!("the closing bracket in \"{name}\" variable is missing")); }
            if name.is_empty() { return Err("invalid variable name".into()); }
            let var = resolve(&lowered(name))?;
            parts.extend((!text.is_empty()).then(|| Part::Text(std::mem::take(&mut text))));
            parts.push(Part::Var(var));
            rest = &body[len + braced as usize..];
        }
        text.push_str(rest);
        parts.extend((!text.is_empty()).then_some(Part::Text(text)));
        Ok(Template(parts))
    }

    pub fn fixed(&self) -> Option<&str> {
        match &self.0[..] { [] => Some(""), [Part::Text(t)] => Some(t), _ => None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Escape {
    Default,
    Json,
    None,
}

pub fn escape_default(b: u8, out: &mut Vec<u8>) {
    let plain = (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\';
    if plain { out.push(b) } else { out.extend(format!("\\x{b:02X}").bytes()) }
}

pub fn escape_json(b: u8, out: &mut Vec<u8>) {
    const NAMED: &[(u8, u8)] = &[(b'"', b'"'), (b'\\', b'\\'), (b'\n', b'n'), (b'\r', b'r'), (b'\t', b't'), (8, b'b'), (12, b'f')];
    match NAMED.iter().find(|e| e.0 == b) {
        Some(&(_, c)) => out.extend([b'\\', c]),
        None if b < 0x20 => out.extend(format!("\\u{b:04X}").bytes()),
        None => out.push(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_text_and_variables_with_a_resolver() {
        let t = Template::parse_with("a$x-${y}z", |n| Ok(n.to_string())).unwrap();
        assert_eq!(t.0, [Part::Text("a".into()), Part::Var("x".to_string()), Part::Text("-".into()), Part::Var("y".to_string()), Part::Text("z".into())]);
        assert_eq!(Template::parse_with("$1a", |n| Ok(n.to_string())).unwrap().0, [Part::Var("1".to_string()), Part::Text("a".into())]);
        let refused = |s: &str| Template::<String>::parse_with(s, |n| Ok(n.to_string())).unwrap_err();
        assert_eq!(refused("${x"), "the closing bracket in \"x\" variable is missing");
        assert_eq!(refused("${uRi-x}"), "the closing bracket in \"uRi\" variable is missing");
        assert_eq!(refused("${-}"), "the closing bracket in \"\" variable is missing");
        assert_eq!(refused("${12"), "the closing bracket in \"12\" variable is missing");
        assert_eq!(refused("a${}"), "invalid variable name");
        assert_eq!(refused("a${"), "invalid variable name");
        assert_eq!(refused("a$"), "invalid variable name");
        assert_eq!(refused("$-a"), "invalid variable name");
        assert_eq!(Template::parse_with("${1a}", |n| Ok(n.to_string())).unwrap().0, [Part::Var("1a".to_string())]);
        assert_eq!(Template::<String>::parse_with("$x", |n| Err(format!("unknown \"{n}\" variable"))), Err("unknown \"x\" variable".to_string()));
        assert_eq!(Template::parse_with("$Ab${X_Y}", |n| Ok(n.to_string())).unwrap().0, [Part::Var("ab".to_string()), Part::Var("x_y".to_string())]);
        assert_eq!(Template::<String>::default().fixed(), Some(""));
        assert_eq!(Template::<String>::parse_with("plain", |n| Ok(n.to_string())).unwrap().fixed(), Some("plain"));
    }
}
