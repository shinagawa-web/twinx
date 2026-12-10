macro_rules! quic_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub http3_stream_buffer_size: u64 = 64 << 10,
    pub quic_retry: bool,
    pub quic_gso: bool,
    pub quic_host_key: K::QuicHostKey,
    pub quic_host_key_id: Option<usize>,
    pub http3: bool = true,
    pub http3_hq: bool,
    pub http3_max_concurrent_streams: u64 = 128,
    pub quic_active_connection_id_limit: u64 = 2,
} } }
