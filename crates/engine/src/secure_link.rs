use crate::template::Template;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SecureLink {
    pub variable: Option<Template>,
    pub md5: Option<Template>,
    pub secret: Option<Vec<u8>>,
}
