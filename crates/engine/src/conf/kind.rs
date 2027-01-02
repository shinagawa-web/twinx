use std::fmt::Debug;

pub trait Kind {
    type Size: Debug + Clone + Copy + Default + PartialEq;
    type Addr: Debug + Clone + Eq + std::hash::Hash;
    type LimitReq: Debug + Clone + Default;
    type LimitConn: Debug + Clone + Default;
    type AccessLog: Debug + Clone + Default;
    type ErrorLog: Debug + Clone + Default;
    type QuicHostKey: Debug + Clone + Default;
    type Resolver: Debug + Clone + Default;
    type LogCache: Debug + Clone + Default;
    type FileCache: Debug + Clone + Default;
    type CacheZone: Debug + Clone + Default;
    type Proxy: Debug + Clone + Default;
    type Passed: Debug + Clone + Default;
    type Short: Debug + Clone + Default;
    type Check: Debug + Clone + Default;
    type CertCache: Debug + Clone + Default;
    type ClientTls: Debug + Clone + Default;
    type ServerTls: Debug + Default;
    type Tables: Debug + Default;
    type MainLogs: Debug + Default;
    type LogPaths: Debug + Default;
    type Mail: Debug + Default;
    type Stream: Debug + Default;
    type Upstreams: Debug + Default;
    type Caches: Debug + Default;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Plain;

impl Kind for Plain {
    type Size = u64;
    type Addr = crate::addr::Socket;
    type LimitReq = ();
    type LimitConn = ();
    type AccessLog = ();
    type ErrorLog = ();
    type QuicHostKey = ();
    type Resolver = ();
    type LogCache = ();
    type FileCache = ();
    type CacheZone = ();
    type Proxy = ();
    type Passed = ();
    type Short = ();
    type Check = ();
    type CertCache = ();
    type ClientTls = ();
    type ServerTls = ();
    type Tables = ();
    type MainLogs = ();
    type LogPaths = ();
    type Mail = ();
    type Stream = ();
    type Upstreams = ();
    type Caches = ();
}
