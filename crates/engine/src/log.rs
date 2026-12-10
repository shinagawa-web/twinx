use std::time::Duration;

use crate::template::Escape;
use crate::vars::Template;

#[derive(Debug)]
pub struct Format {
    pub line: Template,
    pub escape: Escape,
}

#[derive(Debug, PartialEq)]
pub struct Syslog {
    pub facility: usize,
    pub severity: Option<usize>,
    pub tag: String,
    pub hostname: Option<String>,
}

pub type LogCachePlain = (usize, Duration, u32, Duration);
