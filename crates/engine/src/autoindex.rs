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
        crate::units::word(value, &[("html", Format::Html), ("xml", Format::Xml), ("json", Format::Json), ("jsonp", Format::Jsonp)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(Format::parse("jsonp"), Ok(Format::Jsonp));
        assert_eq!(Format::parse("JSON"), Ok(Format::Json));
        assert_eq!(Format::parse("Jsonx").unwrap_err(), "invalid value \"Jsonx\"");
    }
}
