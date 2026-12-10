macro_rules! charset_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub charset: Option<Template>,
    pub source_charset: Option<Template>,
    pub override_charset: bool,
    pub charset_types: Option<Vec<String>>,
    pub charset_maps: Arc<Vec<crate::charset::Map>>,
} } }
