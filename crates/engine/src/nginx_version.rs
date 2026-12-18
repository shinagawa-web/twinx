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
    fn chosen_version_is_restored() {
        with(at("1.18"), || assert_eq!(chosen().minor, "1.18"));
        assert_eq!(chosen().minor, "1.30");
    }
}
