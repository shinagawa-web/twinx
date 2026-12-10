macro_rules! log_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub access_log: K::AccessLog,
    pub access_log_id: Option<usize>,
    pub error_log: K::ErrorLog,
    pub error_log_id: Option<usize>,
    pub log_not_found: bool = true,
    pub log_subrequest: bool,
} } }
