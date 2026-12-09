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

pub fn nginx_command(name: &str, ctx: Context) -> Option<&'static Directive> {
    nginx_named(name).find(|d| d.contexts.iter().any(|&c| c == ctx || c == Context::Any))
}

pub fn nginx_takes(name: &str, ctx: Option<Context>, n: usize) -> bool {
    match ctx {
        Some(ctx) => nginx_command(name, ctx).is_none_or(|d| takes(d.args, n)),
        None => {
            let mut named = nginx_named(name).peekable();
            named.peek().is_none() || named.any(|d| takes(d.args, n))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unknown,
    NotAllowed,
    NotTerminated,
    NoOpening,
    Arguments,
}

impl Refusal {
    pub fn text(self, name: &str) -> String {
        match self {
            Refusal::Unknown => format!("unknown directive \"{name}\""),
            Refusal::NotAllowed => format!("\"{name}\" directive is not allowed here"),
            Refusal::NotTerminated => format!("directive \"{name}\" is not terminated by \";\""),
            Refusal::NoOpening => format!("directive \"{name}\" has no opening \"{{\""),
            Refusal::Arguments => format!("invalid number of arguments in \"{name}\" directive"),
        }
    }
}

pub fn nginx_refusal(name: &str, ctx: Option<Context>, n: usize, block: Option<bool>) -> Option<Refusal> {
    if nginx_named(name).next().is_none() {
        return Some(Refusal::Unknown);
    }
    let Some(ctx) = ctx else {
        return (!nginx_takes(name, None, n)).then_some(Refusal::Arguments);
    };
    let Some(cmd) = nginx_command(name, ctx) else {
        return Some(Refusal::NotAllowed);
    };
    match block {
        Some(true) if !cmd.block => return Some(Refusal::NotTerminated),
        Some(false) if cmd.block => return Some(Refusal::NoOpening),
        _ => {}
    }
    (!takes(cmd.args, n)).then_some(Refusal::Arguments)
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
        let loc = Some(Context::HttpLocation);
        assert!(nginx_takes("proxy_pass", loc, 1));
        assert!(!nginx_takes("proxy_pass", loc, 0) && !nginx_takes("proxy_pass", loc, 2));
        assert!(nginx_takes("absolute_redirect", loc, 1) && !nginx_takes("absolute_redirect", loc, 2));
        assert!(nginx_takes("access_log", loc, 3) && !nginx_takes("access_log", loc, 0));
        let ups = Some(Context::HttpUpstream);
        assert!(!nginx_takes("ip_hash", ups, 1) && nginx_takes("ip_hash", ups, 0));
    }

    #[test]
    fn count_follows_the_first_command_of_the_context() {
        assert!(nginx_takes("keepalive_timeout", Some(Context::Http), 2));
        assert!(!nginx_takes("keepalive_timeout", Some(Context::HttpUpstream), 2));
        assert!(nginx_takes("keepalive_timeout", None, 2));
        assert!(nginx_takes("return", Some(Context::HttpServer), 2));
        assert!(!nginx_takes("return", Some(Context::StreamServer), 2));
        assert!(nginx_takes("proxy_next_upstream", Some(Context::Http), 2));
        assert!(!nginx_takes("proxy_next_upstream", Some(Context::Stream), 2));
        assert!(nginx_takes("server", Some(Context::Http), 0) && !nginx_takes("server", Some(Context::HttpUpstream), 0));
        assert!(nginx_takes("server_name", Some(Context::HttpServer), 2));
        assert!(!nginx_takes("server_name", Some(Context::MailServer), 2));
    }

    #[test]
    fn same_named_commands_never_share_a_context() {
        for (i, a) in NGINX_DIRECTIVES.iter().enumerate() {
            for b in NGINX_DIRECTIVES[i + 1..].iter().take_while(|b| b.name == a.name) {
                assert!(!a.contexts.iter().any(|c| *c == Context::Any || b.contexts.contains(c)), "{}", a.name);
                assert!(!b.contexts.contains(&Context::Any), "{}", a.name);
            }
        }
    }

    #[test]
    fn refusals_come_in_nginx_order() {
        let loc = Some(Context::HttpLocation);
        assert_eq!(nginx_refusal("more_set_headers", loc, 1, Some(false)), Some(Refusal::Unknown));
        assert_eq!(nginx_refusal("perl_set", loc, 1, Some(false)), Some(Refusal::Unknown));
        assert_eq!(nginx_refusal("listen", loc, 0, Some(true)), Some(Refusal::NotAllowed));
        assert_eq!(nginx_refusal("proxy_pass", loc, 0, Some(true)), Some(Refusal::NotTerminated));
        assert_eq!(nginx_refusal("location", loc, 0, Some(false)), Some(Refusal::NoOpening));
        assert_eq!(nginx_refusal("proxy_pass", loc, 0, Some(false)), Some(Refusal::Arguments));
        assert_eq!(nginx_refusal("proxy_pass", loc, 0, None), Some(Refusal::Arguments));
        assert_eq!(nginx_refusal("proxy_pass", loc, 1, Some(false)), None);
        assert_eq!(nginx_refusal("keepalive_timeout", Some(Context::HttpUpstream), 2, Some(false)), Some(Refusal::Arguments));
        assert_eq!(nginx_refusal("keepalive_timeout", None, 2, None), None);
        assert_eq!(nginx_refusal("keepalive_timeout", None, 3, None), Some(Refusal::Arguments));
    }

    #[test]
    fn refusal_texts_match_nginx() {
        assert_eq!(Refusal::Unknown.text("x"), "unknown directive \"x\"");
        assert_eq!(Refusal::NotAllowed.text("x"), "\"x\" directive is not allowed here");
        assert_eq!(Refusal::NotTerminated.text("x"), "directive \"x\" is not terminated by \";\"");
        assert_eq!(Refusal::NoOpening.text("x"), "directive \"x\" has no opening \"{\"");
        assert_eq!(Refusal::Arguments.text("x"), "invalid number of arguments in \"x\" directive");
    }

    #[test]
    fn unknown_and_not_built_directives_pass_the_count() {
        for ctx in [None, Some(Context::Main)] {
            assert!(nginx_takes("more_set_headers", ctx, 0) && nginx_takes("more_set_headers", ctx, 7));
            assert!(nginx_takes("perl_set", ctx, 0) && nginx_takes("perl_set", ctx, 5));
        }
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
