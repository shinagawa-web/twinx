macro_rules! dav_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub dav_methods: u8,
    pub dav_access: u32 = 0o600,
    pub create_full_put_path: bool,
    pub min_delete_depth: usize,
} } }
