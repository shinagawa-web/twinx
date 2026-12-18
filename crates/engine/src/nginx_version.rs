use std::cell::Cell;

use crate::nginx_directives::{Args, Context, Directive, NGINX_DIRECTIVES};
use crate::nginx_variables::{NGINX_VARIABLES, NginxVariable};

pub struct NginxVersion {
    pub minor: &'static str,
    pub tag: &'static str,
    pub directives: &'static [Directive],
    pub variables: &'static [NginxVariable],
}

pub const DEFAULT: NginxVersion = NginxVersion { minor: "1.30", tag: "release-1.30.6", directives: NGINX_DIRECTIVES, variables: NGINX_VARIABLES };

pub const VERSIONS: &[NginxVersion] = &[
    NginxVersion { minor: "1.18", tag: include_str!("nginx_versions/1.18/tag").trim_ascii_end(), directives: include!("nginx_versions/1.18/directives.rs"), variables: include!("nginx_versions/1.18/variables.rs") },
    NginxVersion { minor: "1.19", tag: include_str!("nginx_versions/1.19/tag").trim_ascii_end(), directives: include!("nginx_versions/1.19/directives.rs"), variables: include!("nginx_versions/1.19/variables.rs") },
    NginxVersion { minor: "1.20", tag: include_str!("nginx_versions/1.20/tag").trim_ascii_end(), directives: include!("nginx_versions/1.20/directives.rs"), variables: include!("nginx_versions/1.20/variables.rs") },
    NginxVersion { minor: "1.21", tag: include_str!("nginx_versions/1.21/tag").trim_ascii_end(), directives: include!("nginx_versions/1.21/directives.rs"), variables: include!("nginx_versions/1.21/variables.rs") },
    NginxVersion { minor: "1.22", tag: include_str!("nginx_versions/1.22/tag").trim_ascii_end(), directives: include!("nginx_versions/1.22/directives.rs"), variables: include!("nginx_versions/1.22/variables.rs") },
    NginxVersion { minor: "1.23", tag: include_str!("nginx_versions/1.23/tag").trim_ascii_end(), directives: include!("nginx_versions/1.23/directives.rs"), variables: include!("nginx_versions/1.23/variables.rs") },
    NginxVersion { minor: "1.24", tag: include_str!("nginx_versions/1.24/tag").trim_ascii_end(), directives: include!("nginx_versions/1.24/directives.rs"), variables: include!("nginx_versions/1.24/variables.rs") },
    NginxVersion { minor: "1.25", tag: include_str!("nginx_versions/1.25/tag").trim_ascii_end(), directives: include!("nginx_versions/1.25/directives.rs"), variables: include!("nginx_versions/1.25/variables.rs") },
    NginxVersion { minor: "1.26", tag: include_str!("nginx_versions/1.26/tag").trim_ascii_end(), directives: include!("nginx_versions/1.26/directives.rs"), variables: include!("nginx_versions/1.26/variables.rs") },
    NginxVersion { minor: "1.27", tag: include_str!("nginx_versions/1.27/tag").trim_ascii_end(), directives: include!("nginx_versions/1.27/directives.rs"), variables: include!("nginx_versions/1.27/variables.rs") },
    NginxVersion { minor: "1.28", tag: include_str!("nginx_versions/1.28/tag").trim_ascii_end(), directives: include!("nginx_versions/1.28/directives.rs"), variables: include!("nginx_versions/1.28/variables.rs") },
    NginxVersion { minor: "1.29", tag: include_str!("nginx_versions/1.29/tag").trim_ascii_end(), directives: include!("nginx_versions/1.29/directives.rs"), variables: include!("nginx_versions/1.29/variables.rs") },
    DEFAULT,
    NginxVersion { minor: "1.31", tag: include_str!("nginx_versions/1.31/tag").trim_ascii_end(), directives: include!("nginx_versions/1.31/directives.rs"), variables: include!("nginx_versions/1.31/variables.rs") },
];

impl NginxVersion {
    pub fn find(version: &str) -> Result<&'static NginxVersion, String> {
        let mut parts = version.trim().splitn(3, '.');
        let minor = match (parts.next(), parts.next(), parts.next()) {
            (Some(a), Some(b), rest) if rest.is_none_or(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit())) => format!("{a}.{b}"),
            _ => String::new(),
        };
        VERSIONS.iter().find(|v| v.minor == minor).ok_or_else(|| format!("unknown nginx version \"{version}\""))
    }

    pub fn number(&self) -> (u32, u32) {
        let (major, minor) = self.minor.split_once('.').unwrap();
        (major.parse().unwrap(), minor.parse().unwrap())
    }
}

#[track_caller]
fn known(minor: &str) -> (u32, u32) {
    match VERSIONS.iter().find(|v| v.minor == minor) {
        Some(v) => v.number(),
        None => panic!("unknown nginx minor \"{minor}\""),
    }
}

#[track_caller]
pub fn since(minor: &str) -> bool {
    chosen().number() >= known(minor)
}

#[track_caller]
pub fn before(minor: &str) -> bool {
    !since(minor)
}

thread_local! {
    static CHOSEN: Cell<&'static NginxVersion> = const { Cell::new(&DEFAULT) };
}

pub fn chosen() -> &'static NginxVersion {
    CHOSEN.with(Cell::get)
}

pub fn directives() -> &'static [Directive] {
    chosen().directives
}

pub fn variables() -> &'static [NginxVariable] {
    chosen().variables
}

pub fn with<R>(version: Option<&'static NginxVersion>, f: impl FnOnce() -> R) -> R {
    struct Restore(&'static NginxVersion);
    impl Drop for Restore {
        fn drop(&mut self) {
            CHOSEN.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(CHOSEN.with(|c| c.replace(version.unwrap_or(&DEFAULT))));
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directive_checks::{Refusal, nginx_refusal};
    use crate::vars;

    fn at(version: &str) -> Option<&'static NginxVersion> {
        Some(NginxVersion::find(version).unwrap())
    }

    #[test]
    fn versions_are_found_by_minor() {
        assert_eq!(NginxVersion::find("1.22").unwrap().tag, "release-1.22.1");
        assert_eq!(NginxVersion::find("1.22.0").unwrap().minor, "1.22");
        assert_eq!(NginxVersion::find("1.30").unwrap().tag, "release-1.30.6");
        assert_eq!(NginxVersion::find("1.18").unwrap().tag, "release-1.18.0");
        assert!(NginxVersion::find("1.17").is_err() && NginxVersion::find("1").is_err() && NginxVersion::find("1.22.").is_err());
        assert_eq!(VERSIONS.len(), 14);
    }

    #[test]
    fn tables_are_sorted_by_name() {
        for v in VERSIONS {
            assert!(v.directives.windows(2).all(|w| w[0].name <= w[1].name), "{}", v.minor);
        }
    }

    #[test]
    fn directives_follow_the_chosen_version() {
        let srv = Some(Context::HttpServer);
        assert_eq!(nginx_refusal("ssl", srv, 1, Some(false)), Some(Refusal::Unknown));
        assert_eq!(with(at("1.18"), || nginx_refusal("ssl", srv, 1, Some(false))), None);
        assert_eq!(with(at("1.18"), || nginx_refusal("spdy_chunk_size", srv, 1, Some(false))), None);
        assert_eq!(nginx_refusal("spdy_chunk_size", srv, 1, Some(false)), Some(Refusal::Unknown));
        assert_eq!(nginx_refusal("early_hints", srv, 1, Some(false)), None);
        assert_eq!(with(at("1.18"), || nginx_refusal("early_hints", srv, 1, Some(false))), Some(Refusal::Unknown));
        assert_eq!(with(at("1.18"), || nginx_refusal("proxy_pass", Some(Context::HttpLocation), 1, Some(false))), None);
        assert_eq!(nginx_refusal("ssl", srv, 1, Some(false)), Some(Refusal::Unknown));
        assert!(with(None, || chosen().minor) == "1.30");
    }

    #[test]
    fn variables_follow_the_chosen_version() {
        let added = VERSIONS.last().unwrap().variables.iter().find(|v| !v.prefix && !VERSIONS[0].variables.iter().any(|o| o.name == v.name)).unwrap();
        assert!(!with(at("1.18"), || vars::nginx_has(added.name, added.protocol)));
        assert!(with(at("1.31"), || vars::nginx_has(added.name, added.protocol)));
    }

    #[test]
    fn versions_are_in_order() {
        assert!(VERSIONS.windows(2).all(|w| w[0].number() < w[1].number()));
        assert_eq!(VERSIONS[0].number(), (1, 18));
        assert_eq!(VERSIONS[13].number(), (1, 31));
        assert!(NginxVersion::find("1.9").is_err());
    }

    #[test]
    fn since_and_before_follow_the_chosen_version() {
        assert_eq!(chosen().minor, "1.30");
        assert!(since("1.30") && !before("1.30") && before("1.31") && !since("1.31") && since("1.18"));
        assert!(with(at("1.24"), || before("1.25") && !since("1.25") && since("1.24") && !before("1.24")));
        assert!(with(at("1.25"), || since("1.25") && !before("1.25") && before("1.26")));
        assert!(with(at("1.18"), || since("1.18") && !before("1.18") && before("1.19")));
        assert!(with(at("1.31"), || since("1.31") && !before("1.31")));
        for v in VERSIONS {
            for w in VERSIONS {
                assert_eq!(with(Some(v), || since(w.minor)), v.number() >= w.number(), "{} {}", v.minor, w.minor);
                assert_eq!(with(Some(v), || before(w.minor)), v.number() < w.number(), "{} {}", v.minor, w.minor);
            }
        }
    }

    #[test]
    #[should_panic(expected = "unknown nginx minor \"1.250\"")]
    fn unknown_minor_panics() {
        since("1.250");
    }

    #[test]
    fn keepalive_requests_default_is_1000_from_1_19() {
        use crate::conf::LevelOf;
        assert_eq!(with(at("1.18"), || LevelOf::nginx().keepalive_requests), 100);
        assert_eq!(with(at("1.19"), || LevelOf::nginx().keepalive_requests), 1000);
        assert_eq!(LevelOf::nginx().keepalive_requests, 1000);
    }

    #[test]
    fn upstream_keepalive_requests_default_is_1000_from_1_19() {
        let block = [crate::config::Directive { name: "keepalive".into(), args: vec!["8".into()], block: None, at: String::new(), end: String::new() }];
        let requests = || crate::conf::upstream::upstream_keepalive(&block).unwrap().unwrap().requests;
        assert_eq!(with(at("1.18"), requests), 100);
        assert_eq!(with(at("1.19"), requests), 1000);
    }

    #[test]
    fn sendfile_max_chunk_default_is_2m_from_1_21() {
        use crate::conf::LevelOf;
        assert_eq!(with(at("1.20"), || LevelOf::nginx().sendfile_max_chunk), 0);
        assert_eq!(with(at("1.21"), || LevelOf::nginx().sendfile_max_chunk), 2 << 20);
        assert_eq!(LevelOf::nginx().sendfile_max_chunk, 2 << 20);
    }

    #[test]
    fn proxy_http_version_default_is_1_1_from_1_29() {
        use crate::conf::LevelOf;
        assert!(!with(at("1.28"), || LevelOf::nginx().proxy_http_11));
        assert!(with(at("1.29"), || LevelOf::nginx().proxy_http_11));
        assert!(LevelOf::nginx().proxy_http_11);
    }

    #[test]
    fn upstreams_keep_32_connections_by_default_from_1_29() {
        let keepalive = || crate::conf::upstream::upstream_keepalive(&[]).unwrap().map(|k| (k.max, k.local));
        assert_eq!(with(at("1.28"), keepalive), None);
        assert_eq!(with(at("1.29"), keepalive), Some((32, true)));
        assert_eq!(keepalive(), Some((32, true)));
    }

    #[test]
    fn chosen_version_is_restored() {
        with(at("1.18"), || assert_eq!(chosen().minor, "1.18"));
        assert_eq!(chosen().minor, "1.30");
    }
}
