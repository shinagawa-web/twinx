macro_rules! http2_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub http2_chunk_size: usize = 8 << 10,
    pub http2_body_preread_size: i64 = 1 << 16,
    pub http2_max_concurrent_streams: usize = 128,
    pub http2: bool,
} } }
