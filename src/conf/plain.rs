use super::*;
pub(super) use super::plain_build::{BuiltCertCaches, BuiltResolvers, BuiltSessionZones};

pub(super) type AccessLogs = HashMap<usize, Vec<usize>>;

pub(super) type ErrorLogs = HashMap<usize, Vec<log::ErrorPlain>>;

pub(super) type CertCaches = HashMap<usize, Option<[u64; 3]>>;

pub(super) type Limits = (HashMap<usize, Vec<crate::limit::ReqPlain>>, HashMap<usize, Vec<crate::limit::ConnPlain>>);

pub(super) type LimitZones = (Vec<crate::limit::ReqZonePlain>, Vec<crate::limit::ConnZonePlain>);

pub(super) type Resolvers = HashMap<usize, crate::resolver::Params>;
