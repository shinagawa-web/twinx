const XSLT: &str = "http://www.w3.org/1999/XSL/Transform";
const TOP: [&str; 12] = ["import", "include", "strip-space", "preserve-space", "output", "key", "decimal-format", "attribute-set", "variable", "param", "template", "namespace-alias"];

enum Stop {
    Broken,
    Unsure,
}

type Attrs<'a> = Vec<(&'a str, &'a str)>;

struct Tag<'a> {
    name: &'a str,
    attrs: Attrs<'a>,
    closed: bool,
}

fn blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn text(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.contains('\0') { return None }
    let declared = text.strip_prefix("<?xml").filter(|t| t.starts_with(blank)).and_then(|t| t.split_once("?>"));
    let Some((_, encoding)) = declared.and_then(|(d, _)| d.split_once("encoding")) else { return Some(text) };
    let encoding = encoding.trim_matches(|c| blank(c) || matches!(c, '=' | '"' | '\''));
    ["utf-8", "us-ascii"].iter().any(|e| encoding.eq_ignore_ascii_case(e)).then_some(text)
}

fn past<'a>(rest: &'a str, end: &str) -> Result<&'a str, Stop> {
    rest.split_once(end).map(|(_, rest)| rest).ok_or(Stop::Broken)
}

fn references(text: &str) -> Result<(), Stop> {
    for after in text.split('&').skip(1) {
        let (name, _) = after.split_once(';').ok_or(Stop::Broken)?;
        if !name.starts_with('#') && !["amp", "lt", "gt", "quot", "apos"].contains(&name) { return Err(Stop::Broken) }
    }
    Ok(())
}

fn name(rest: &str) -> Result<(&str, &str), Stop> {
    let (name, rest) = rest.split_at(rest.find(|c| blank(c) || matches!(c, '=' | '/' | '>' | '<' | '"' | '\'')).unwrap_or(rest.len()));
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '_' | ':') || !c.is_ascii()) { return Err(Stop::Broken) }
    Ok((name, rest))
}

fn tag(rest: &str) -> Result<(Tag<'_>, &str), Stop> {
    let (tag, mut rest) = name(rest)?;
    let mut attrs = Attrs::new();
    loop {
        let next = rest.trim_start_matches(blank);
        for (end, closed) in [(">", false), ("/>", true)] {
            if let Some(rest) = next.strip_prefix(end) { return Ok((Tag { name: tag, attrs, closed }, rest)) }
        }
        if next.len() == rest.len() { return Err(Stop::Broken) }
        let (key, after) = name(next)?;
        let after = after.trim_start_matches(blank).strip_prefix('=').ok_or(Stop::Broken)?.trim_start_matches(blank);
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\'')).ok_or(Stop::Broken)?;
        let (value, after) = after[1..].split_once(quote).ok_or(Stop::Broken)?;
        references(value)?;
        if value.contains('<') || attrs.iter().any(|(k, _)| *k == key) { return Err(Stop::Broken) }
        attrs.push((key, value));
        rest = after;
    }
}

fn split(name: &str) -> (&str, &str) {
    name.split_once(':').unwrap_or(("", name))
}

fn namespace<'a>(prefix: &str, scopes: &[&Attrs<'a>]) -> Result<Option<&'a str>, Stop> {
    if prefix == "xml" { return Ok(Some("xml")) }
    let key = if prefix.is_empty() { "xmlns".to_string() } else { format!("xmlns:{prefix}") };
    let found = scopes.iter().find_map(|s| s.iter().find(|(k, _)| *k == key)).map(|(_, v)| *v).filter(|v| !v.is_empty());
    if found.is_some_and(|v| v.contains('&')) { Err(Stop::Unsure) } else { Ok(found) }
}

struct Sheet<'a> {
    root: Option<Attrs<'a>>,
    simplified: bool,
    first: bool,
    files: Vec<&'a str>,
}

impl<'a> Sheet<'a> {
    fn root(&mut self, tag: &Tag<'a>) -> Result<(), Stop> {
        let (prefix, local) = split(tag.name);
        let scope = [&tag.attrs];
        if namespace(prefix, &scope)? != Some(XSLT) || !["stylesheet", "transform"].contains(&local) {
            let mut version = false;
            for (key, _) in &tag.attrs {
                let (prefix, local) = split(key);
                version |= local == "version" && !prefix.is_empty() && namespace(prefix, &scope)? == Some(XSLT);
            }
            if !version { return Err(Stop::Broken) }
            self.simplified = true;
        }
        self.first = tag.attrs.iter().find(|(k, _)| *k == "version").is_none_or(|(_, v)| *v == "1.0");
        self.root = Some(tag.attrs.clone());
        Ok(())
    }

    fn top(&mut self, tag: &Tag<'a>) -> Result<(), Stop> {
        let Some(root) = self.root.as_ref().filter(|_| !self.simplified) else { return Ok(()) };
        let (prefix, local) = split(tag.name);
        match namespace(prefix, &[&tag.attrs, root])? {
            None => return Err(Stop::Broken),
            Some(XSLT) => {}
            Some(_) => return Ok(()),
        }
        if self.first && !TOP.contains(&local) { return Err(Stop::Broken) }
        let based = tag.attrs.iter().chain(root).any(|(k, _)| *k == "xml:base");
        if matches!(local, "import" | "include") && !based && let Some((_, href)) = tag.attrs.iter().find(|(k, _)| *k == "href") && plain(href) {
            self.files.push(href);
        }
        Ok(())
    }
}

pub fn plain(path: &str) -> bool {
    !path.is_empty() && !path.contains("..") && !path.contains("//") && path.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
}

fn sheet(mut rest: &str) -> Result<Vec<&str>, Stop> {
    let mut sheet = Sheet { root: None, simplified: false, first: false, files: Vec::new() };
    let mut open: Vec<&str> = Vec::new();
    if rest.starts_with("<?xml") { rest = past(rest, "?>")? }
    while !rest.is_empty() {
        let (chars, markup) = rest.split_at(rest.find('<').unwrap_or(rest.len()));
        references(chars)?;
        let outside = open.is_empty() || (open.len() == 1 && !sheet.simplified && sheet.first && !chars.contains('&'));
        if outside && !chars.chars().all(blank) { return Err(Stop::Broken) }
        rest = markup;
        if let Some(comment) = rest.strip_prefix("<!--") {
            rest = past(comment, "--")?.strip_prefix('>').ok_or(Stop::Broken)?;
        } else if let Some(instruction) = rest.strip_prefix("<?") {
            if instruction.starts_with("xml") && instruction[3..].starts_with(blank) { return Err(Stop::Broken) }
            rest = past(instruction, "?>")?;
        } else if rest.starts_with("<!DOCTYPE") {
            return Err(Stop::Unsure);
        } else if let Some(data) = rest.strip_prefix("<![CDATA[").filter(|_| !open.is_empty()) {
            rest = past(data, "]]>")?;
        } else if let Some(close) = rest.strip_prefix("</") {
            let (closed, after) = name(close)?;
            if open.pop() != Some(closed) { return Err(Stop::Broken) }
            rest = after.trim_start_matches(blank).strip_prefix('>').ok_or(Stop::Broken)?;
        } else if let Some(start) = rest.strip_prefix('<') {
            let (tag, after) = tag(start)?;
            match open.len() {
                0 if sheet.root.is_some() => return Err(Stop::Broken),
                0 => sheet.root(&tag)?,
                1 => sheet.top(&tag)?,
                _ => {}
            }
            if !tag.closed { open.push(tag.name) }
            rest = after;
        }
    }
    if sheet.root.is_none() || !open.is_empty() { return Err(Stop::Broken) }
    Ok(sheet.files)
}

pub fn stylesheet(bytes: &[u8]) -> Option<Vec<&str>> {
    match text(bytes).map(sheet) {
        Some(Ok(files)) => Some(files),
        Some(Err(Stop::Broken)) => None,
        Some(Err(Stop::Unsure)) | None => Some(Vec::new()),
    }
}

fn declaration<'a>(kind: &str, rest: &'a str) -> Result<&'a str, Stop> {
    if rest.starts_with('%') { return Err(Stop::Unsure) }
    if !rest.starts_with(blank) { return Err(Stop::Broken) }
    let mut body = rest.trim_start_matches(blank);
    if kind == "<!ENTITY" {
        body = body.strip_prefix('%').filter(|b| b.starts_with(blank)).map_or(body, |b| b.trim_start_matches(blank));
        if body.starts_with('%') { return Err(Stop::Unsure) }
        let (_, value) = name(body)?;
        body = value.trim_start_matches(blank);
        if !["\"", "'", "%", "SYSTEM", "PUBLIC"].iter().any(|s| body.starts_with(s)) { return Err(Stop::Broken) }
    }
    let mut quote = None;
    for (i, c) in body.char_indices() {
        match (quote, c) {
            (Some(q), _) => if c == q { quote = None },
            (None, '"' | '\'') => quote = Some(c),
            (None, '%') => return Err(Stop::Unsure),
            (None, '<') => return Err(Stop::Broken),
            (None, '>') => return Ok(&body[i + 1..]),
            _ => {}
        }
    }
    Err(Stop::Broken)
}

fn subset(mut rest: &str) -> Result<(), Stop> {
    if rest.strip_prefix("<?xml").is_some_and(|t| t.starts_with(blank)) {
        let after = past(rest, "?>")?;
        if !rest[..rest.len() - after.len()].contains("encoding") { return Err(Stop::Broken) }
        rest = after;
    }
    loop {
        rest = rest.trim_start_matches(blank);
        if rest.is_empty() { return Ok(()) }
        if rest.starts_with('%') || rest.starts_with("<![") { return Err(Stop::Unsure) }
        let kind = ["<!--", "<?", "<!ENTITY", "<!ELEMENT", "<!ATTLIST", "<!NOTATION"].into_iter().find(|k| rest.starts_with(k)).ok_or(Stop::Broken)?;
        let after = &rest[kind.len()..];
        rest = match kind {
            "<!--" => past(after, "-->")?,
            "<?" => past(after, "?>")?,
            _ => declaration(kind, after)?,
        };
    }
}

pub fn is_no_dtd(bytes: &[u8]) -> bool {
    matches!(text(bytes).map(subset), Some(Err(Stop::Broken)))
}

#[cfg(test)]
mod tests {
    use super::{is_no_dtd, stylesheet};

    fn sheet(attrs: &str, body: &str) -> String {
        format!("<xsl:stylesheet {attrs} xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">{body}</xsl:stylesheet>")
    }

    #[test]
    fn a_file_that_is_no_stylesheet_is_told() {
        let good = sheet("version=\"1.0\"", "");
        for text in [
            "", " \n", "hello world\n", "<a><b/></a>", "<!-- c -->", "<?xml version=\"1.0\"?>", "<xsl:stylesheet version=\"1.0\"/>", "<stylesheet version=\"1.0\"/>",
            "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"urn:x\"/>", good.trim_end_matches("</xsl:stylesheet>"), &format!("{good}junk"), &format!("{good}<a/>"), &format!("\n<?xml version=\"1.0\"?>{good}"),
            "<html xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"/>",
        ] {
            assert_eq!(stylesheet(text.as_bytes()), None, "{text}");
        }
        for body in ["<xsl:nosuch/>", "<a/>", "<q:a/>", "hello", "<xsl:template match=\"/\"><a></b></xsl:template>", "&nosuch;", "a & b", "<!-- a -- b -->", "<xsl:output a=\"1\"b=\"2\"/>", "<xsl:output a=\"1\" a=\"2\"/>", "<xsl:output a=1/>", "<xsl:output a=\"<\"/>"] {
            assert_eq!(stylesheet(sheet("version=\"1.0\"", body).as_bytes()), None, "{body}");
        }
    }

    #[test]
    fn a_file_that_may_be_a_stylesheet_is_kept() {
        let good = sheet("version=\"1.0\"", "");
        for text in [
            good.clone(), format!("\u{feff}{good}"), format!("\n{good}"), format!("<!-- c --><?p x?>{good}<!-- d -->"), format!("{good}\0"), sheet("", ""), sheet("version=\"2.0\"", "<xsl:nosuch/>"),
            sheet("version=\"1.0\"", "<a xmlns=\"urn:x\"/><xsl:template match='/'><xsl:nosuch/><q:a/>&amp;&#65;<![CDATA[<]]></xsl:template>"),
            "<stylesheet version=\"1.0\" xmlns=\"http://www.w3.org/1999/XSL/Transform\"/>".into(),
            "<html xsl:version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><b/>x</html>".into(),
            "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/&#84;ransform\"/>".into(),
            "<!DOCTYPE a [<!ATTLIST xsl:stylesheet xmlns:xsl CDATA \"http://www.w3.org/1999/XSL/Transform\">]><xsl:stylesheet version=\"1.0\"/>".into(),
            "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>".into(),
        ] {
            assert_eq!(stylesheet(text.as_bytes()), Some(Vec::new()), "{text}");
        }
        assert_eq!(stylesheet(b"\x1f\x8b\x08"), Some(Vec::new()));
    }

    #[test]
    fn the_files_a_stylesheet_imports_are_listed() {
        let body = "<xsl:import href=\"a.xsl\"/><xsl:include href=\"/x/b.xsl\"/><xsl:import href=\"http://a/b\"/><xsl:import href=\"../c.xsl\"/><xsl:import href=\"d%20.xsl\"/>";
        assert_eq!(stylesheet(sheet("version=\"1.0\"", body).as_bytes()), Some(vec!["a.xsl", "/x/b.xsl"]));
        assert_eq!(stylesheet(sheet("version=\"1.0\" xml:base=\"/y/\"", body).as_bytes()), Some(Vec::new()));
    }

    #[test]
    fn a_file_that_is_no_dtd_is_told() {
        for text in ["hello world\n", "a", "<", "<a/>", "<?xml version=\"1.0\"?>", "<!ENTITY a \"b\"", "<!ENTITY a>", "<!ELEMENT a", "<!ENTITY a \"b\"> hello", "<!NOSUCH a>", "<!-- c", "<!DOCTYPE a>", "< !ENTITY a \"b\">"] {
            assert!(is_no_dtd(text.as_bytes()), "{text}");
        }
        for text in [
            "", " \n", "<!ENTITY a \"b>\">", "\u{feff}<!ENTITY a \"b\">", "<!-- c --><?p x?>", "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!ENTITY a 'b'>", "<!ENTITY % p \"<!ENTITY a 'b'>\">%p;",
            "<![INCLUDE[<!ENTITY a \"b\">]]>", "<!ENTITY a \"b\">\0", "<!ELEMENT a (#PCDATA)>\n<!ATTLIST a b CDATA \">\">", "<!ENTITY a SYSTEM \"x\">",
        ] {
            assert!(!is_no_dtd(text.as_bytes()), "{text}");
        }
    }
}
