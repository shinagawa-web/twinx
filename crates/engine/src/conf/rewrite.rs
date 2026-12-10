macro_rules! rewrite_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub rewrite_log: bool,
    pub uninitialized_variable_warn: bool = true,
} } }
