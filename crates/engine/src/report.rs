use std::path::Path;

use crate::conf;
use crate::config::{Directive, Files, Note, Notes, read_noting};
use crate::host::Host;
use crate::refused::Refused;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub message: String,
    pub at: Option<(String, u64)>,
}

impl From<String> for Said {
    fn from(text: String) -> Said {
        let placed = text.rsplit_once(" in ").and_then(|(message, at)| {
            let (file, digits) = at.rsplit_once(':')?;
            let line = digits.parse::<u64>().ok().filter(|n| n.to_string() == digits)?;
            Some(Said { message: message.to_string(), at: Some((file.to_string(), line)) })
        });
        placed.unwrap_or(Said { message: text, at: None })
    }
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.at {
            Some((file, line)) => write!(f, "{} in {file}:{line}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub included: usize,
    pub wrapped: bool,
    pub error: Option<Said>,
    pub notes: Vec<Note>,
    pub ignored: Vec<Said>,
    pub warnings: Vec<Said>,
    pub conflicts: Vec<Said>,
    pub refused: bool,
}

pub struct Analysis<T> {
    pub included: usize,
    pub wrapped: bool,
    pub answer: Result<T, Refused>,
    pub notes: Vec<Note>,
}

pub fn check(text: &[u8], file: &Path, files: &impl Files, host: &dyn Host) -> Report {
    let Analysis { included, wrapped, answer, notes } = analyze(text, file, files, host, conf::check);
    let said = |list: Vec<String>| list.into_iter().map(Said::from).collect::<Vec<_>>();
    let (error, ignored, warnings, conflicts) = match answer {
        Ok(c) => (None, said(c.ignored), said(c.warnings), c.conflicts.into_iter().map(|(at, what)| Said::from(format!("{what} in {at}"))).collect()),
        Err(r) => (Some(Said::from(r.error)), Vec::new(), said(r.warnings), Vec::new()),
    };
    let refused = error.is_some() || notes.iter().any(refuses);
    Report { included, wrapped, error, notes, ignored, warnings, conflicts, refused }
}

fn refuses(note: &Note) -> bool {
    note.what.starts_with("unknown directive \"") || note.what.ends_with("\" is Lua (lua-nginx-module), which twinx does not run")
}

pub fn analyze<T>(text: &[u8], file: &Path, files: &impl Files, host: &dyn Host, read: impl FnOnce(&[Directive], &Path, &dyn Host, Vec<Note>) -> (Result<T, Refused>, Vec<Note>)) -> Analysis<T> {
    let dir = file.parent().unwrap_or(Path::new(""));
    let mut notes = Notes::taking();
    let parsed = match read_noting(text, file, dir, files, &mut notes) {
        Ok(p) => p,
        Err(e) => return Analysis { included: 0, wrapped: false, answer: Err(e.into()), notes: notes.into_vec() },
    };
    let included = parsed.read.len();
    let mut main = parsed.directives;
    let wrapped = !main.iter().any(|d| d.name == "http" || d.name == "events");
    if wrapped {
        let at = format!("{}:1", file.display());
        let block = |name: &str, inner| Directive { name: name.into(), args: Vec::new(), block: Some(inner), at: at.clone(), end: at.clone() };
        main = vec![block("events", Vec::new()), block("http", main)];
    }
    let (answer, notes) = read(&main, dir, host, notes.into_vec());
    Analysis { included, wrapped, answer, notes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::tests::Literals;
    use crate::config::tests::Mem;

    fn checked(text: &str, files: Vec<(&'static str, &'static str)>) -> Report {
        check(text.as_bytes(), Path::new("/c/t.conf"), &Mem(files), &Literals)
    }

    fn said(message: &str, file: &str, line: u64) -> Said {
        Said { message: message.into(), at: Some((file.into(), line)) }
    }

    #[test]
    fn a_file_without_http_or_events_is_read_as_an_http_block() {
        let site = "server {\nlisten 127.0.0.1:8080;\n}\n";
        let clean = Report { included: 0, wrapped: true, error: None, notes: Vec::new(), ignored: Vec::new(), warnings: Vec::new(), conflicts: Vec::new(), refused: false };
        assert_eq!(checked(site, Vec::new()), clean);
        assert_eq!(checked("events { }\nhttp {\ninclude a.conf;\n}\n", vec![("/c/a.conf", site)]), Report { included: 1, wrapped: false, ..clean });
        let refused = checked("server {\nlisten 127.0.0.1:8080;\n}\nproxy_timeout 1s;\n", Vec::new());
        assert_eq!((refused.wrapped, refused.refused, refused.error), (true, true, Some(said("\"proxy_timeout\" directive is not allowed here", "/c/t.conf", 4))));
    }

    #[test]
    fn a_syntax_error_is_given_with_its_file_and_line() {
        let report = checked("server {\ninclude a.conf;\n}\n", vec![("/c/a.conf", "\n;\n")]);
        assert_eq!((report.refused, report.error), (true, Some(said("unexpected \";\"", "/c/a.conf", 2))));
    }

    #[test]
    fn notes_of_unknown_and_lua_directives_refuse() {
        for (line, what, refused) in [
            ("more_set_headers \"X: y\";", "unknown directive \"more_set_headers\", perhaps from a third-party module", true),
            ("access_by_lua_file x.lua;", "\"access_by_lua_file\" is Lua (lua-nginx-module), which twinx does not run", true),
            ("include missing.conf;", "include \"/c/missing.conf\" not read: open() \"/c/missing.conf\" failed (2: No such file or directory)", false),
        ] {
            let report = checked(&format!("server {{\nlisten 127.0.0.1:8080;\n{line}\n}}\n"), Vec::new());
            assert_eq!(report.notes, [Note { at: "/c/t.conf:3".into(), what: what.into() }]);
            assert_eq!((report.error, report.refused), (None, refused), "{line}");
        }
    }

    #[test]
    fn warnings_ignored_parameters_and_conflicts_do_not_refuse() {
        let report = checked("server {\nlisten 127.0.0.1:8080 http2 accept_filter=x;\nserver_name a;\n}\nserver {\nlisten 127.0.0.1:8080;\nserver_name a;\n}\n", Vec::new());
        assert_eq!(report.error, None);
        assert_eq!(report.warnings, [said("the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead", "/c/t.conf", 2)]);
        assert_eq!(report.ignored, [said("accept filters \"accept_filter=x\" are not supported on this platform, ignored", "/c/t.conf", 2)]);
        assert_eq!(report.conflicts, [said("conflicting server name \"a\" on 127.0.0.1:8080, ignored", "/c/t.conf", 5)]);
        assert!(!report.refused);
    }

    #[test]
    fn warnings_before_an_error_are_kept() {
        let report = checked("server {\nlisten 127.0.0.1:8080 http2;\n}\nserver {\nlisten 127.0.0.1:8081 quic ssl;\n}\n", Vec::new());
        assert_eq!(report.warnings, [said("the \"listen ... http2\" directive is deprecated, use the \"http2\" directive instead", "/c/t.conf", 2)]);
        assert_eq!(report.error, Some(said("\"listen\" directive \"ssl\" parameter is incompatible with \"quic\"", "/c/t.conf", 5)));
        assert!(report.refused);
    }

    #[test]
    fn a_place_is_split_off_without_changing_the_text() {
        for (text, at) in [
            ("a in t.conf:3", Some(("t.conf".to_string(), 3))),
            ("a in b in /x:y.conf:12", Some(("/x:y.conf".to_string(), 12))),
            ("a in t.conf:03", None),
            ("a in t.conf:+3", None),
            ("a in t.conf", None),
            ("no \"events\" section in configuration", None),
        ] {
            let said = Said::from(text.to_string());
            assert_eq!((said.to_string(), said.at), (text.to_string(), at));
        }
    }
}
