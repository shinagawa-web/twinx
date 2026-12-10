use super::*;

pub type AccessLogs = HashMap<usize, Vec<usize>>;

pub type ErrorLogs = HashMap<usize, Vec<log::ErrorPlain>>;

pub type CertCaches = HashMap<usize, Option<[u64; 3]>>;

pub type Limits = (HashMap<usize, Vec<crate::limit::ReqPlain>>, HashMap<usize, Vec<crate::limit::ConnPlain>>);

pub type LimitZones = (Vec<crate::limit::ReqZonePlain>, Vec<crate::limit::ConnZonePlain>);

pub type Resolvers = HashMap<usize, crate::resolver::Params>;
