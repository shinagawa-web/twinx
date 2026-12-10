#[derive(Debug, PartialEq)]
pub struct Refused {
    pub error: String,
    pub warnings: Vec<String>,
}

impl From<String> for Refused {
    fn from(error: String) -> Self {
        Refused { error, warnings: Vec::new() }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.error)
    }
}
