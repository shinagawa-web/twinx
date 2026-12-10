macro_rules! filter_level { ([$($rest:ident)*] $($fields:tt)*) => { level! { [$($rest)*] $($fields)*
    pub addition: [String; 2],
    pub addition_types: Vec<String>,
    pub sub_filter: Vec<(Template, Template)>,
    pub sub_filter_once: bool = true,
    pub sub_filter_last_modified: bool,
    pub sub_filter_types: Vec<String>,
} } }
