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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(Format::parse("jsonp"), Ok(Format::Jsonp));
        assert_eq!(Format::parse("JSON").unwrap_err(), "invalid value \"JSON\"");
    }
}
