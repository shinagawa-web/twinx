macro_rules! ssi_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub ssi: bool,
    pub ssi_types: Vec<String>,
    pub ssi_last_modified: bool,
    pub ssi_silent_errors: bool,
    pub ssi_value_length: usize = 256,
    pub ssi_ignore_recycled_buffers: bool,
} } }
