use crate::nginx_directives::{Args, Context, Directive, NGINX_DIRECTIVES};

pub const NOT_BUILT: &[&str] = &[
    "acceptex_read", "degradation", "degrade", "devpoll_changes", "devpoll_events", "eventport_events", "iocp_threads",
    "kqueue_changes", "kqueue_events", "perl", "perl_modules", "perl_require", "perl_set", "post_acceptex",
];

pub fn nginx_has(name: &str) -> bool {
    !NOT_BUILT.contains(&name) && NGINX_DIRECTIVES.binary_search_by(|d| d.name.cmp(name)).is_ok()
}

pub fn nginx_named(name: &str) -> impl Iterator<Item = &'static Directive> + '_ {
    NGINX_DIRECTIVES.iter().filter(move |d| d.name == name && !NOT_BUILT.contains(&name))
}

pub fn nginx_allows(name: &str, ctx: Context) -> bool {
    let mut named = nginx_named(name).peekable();
    named.peek().is_none() || named.any(|d| d.contexts.iter().any(|&c| c == ctx || c == Context::Any))
}

pub fn takes(args: Args, n: usize) -> bool {
    match args {
        Args::Counts(counts) => counts.iter().any(|&c| usize::from(c) == n),
        Args::Flag => n == 1,
        Args::OneOrMore => n >= 1,
        Args::TwoOrMore => n >= 2,
        Args::Any => true,
    }
}

pub fn nginx_takes(name: &str, n: usize) -> bool {
    let mut named = nginx_named(name).peekable();
    named.peek().is_none() || named.any(|d| takes(d.args, n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_follows_nginx_argument_types() {
        assert!(takes(Args::Flag, 1));
        assert!(!takes(Args::Flag, 0) && !takes(Args::Flag, 2));
        assert!(!takes(Args::OneOrMore, 0) && takes(Args::OneOrMore, 1) && takes(Args::OneOrMore, 9));
        assert!(!takes(Args::TwoOrMore, 1) && takes(Args::TwoOrMore, 2));
        assert!(takes(Args::Any, 0) && takes(Args::Any, 9));
        assert!(takes(Args::Counts(&[2, 3]), 2) && takes(Args::Counts(&[2, 3]), 3));
        assert!(!takes(Args::Counts(&[2, 3]), 1) && !takes(Args::Counts(&[2, 3]), 4));
        assert!(takes(Args::Counts(&[0]), 0) && !takes(Args::Counts(&[0]), 1));
    }

    #[test]
    fn argument_counts_of_known_directives() {
        assert!(nginx_takes("proxy_pass", 1));
        assert!(!nginx_takes("proxy_pass", 0) && !nginx_takes("proxy_pass", 2));
        assert!(nginx_takes("absolute_redirect", 1) && !nginx_takes("absolute_redirect", 2));
        assert!(nginx_takes("access_log", 3) && !nginx_takes("access_log", 0));
        assert!(!nginx_takes("ip_hash", 1) && nginx_takes("ip_hash", 0));
    }

    #[test]
    fn unknown_and_not_built_directives_pass_the_count() {
        assert!(nginx_takes("more_set_headers", 0) && nginx_takes("more_set_headers", 7));
        assert!(nginx_takes("perl_set", 0) && nginx_takes("perl_set", 5));
    }

    #[test]
    fn contexts_of_known_directives() {
        assert!(nginx_allows("proxy_pass", Context::HttpLocation));
        assert!(nginx_allows("proxy_pass", Context::StreamServer));
        assert!(!nginx_allows("proxy_pass", Context::HttpServer));
        assert!(nginx_allows("include", Context::Events));
        assert!(!nginx_allows("listen", Context::HttpLocationIf));
        assert!(nginx_allows("more_set_headers", Context::Main));
    }

    #[test]
    fn has_knows_built_directives_only() {
        assert!(nginx_has("proxy_pass") && nginx_has("worker_processes"));
        assert!(!nginx_has("perl_set") && !nginx_has("more_set_headers"));
    }
}
