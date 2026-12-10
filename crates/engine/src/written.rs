#[derive(Debug, Clone, Default)]
pub struct Written {
    pub value: String,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Skipped {
    pub name: String,
    pub args: Vec<String>,
    pub file: String,
    pub line: usize,
    pub level: &'static str,
}
