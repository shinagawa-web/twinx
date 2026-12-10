macro_rules! media_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub mp4: bool,
    pub flv: bool,
    pub mp4_buffer_size: u64 = 512 << 10,
    pub mp4_max_buffer_size: u64 = 10 << 20,
    pub mp4_start_key_frame: bool,
} } }
