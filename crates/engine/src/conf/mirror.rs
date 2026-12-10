macro_rules! mirror_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub mirror: Vec<String>,
    pub mirror_request_body: bool = true,
} } }
