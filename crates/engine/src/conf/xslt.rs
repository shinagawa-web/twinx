use super::*;
use super::xslt_file;
use crate::config::{Notes, Unread, not_given};

const AT_HTTP_END: [&str; 4] = ["unknown \"", "no servers in upstream", "resolving names at run time requires upstream", "no resolver defined to resolve names at run time"];

pub struct Missing {
    http: usize,
    index: usize,
    pub error: String,
}

struct Search<'a> {
    prefix: &'a Path,
    host: &'a dyn Host,
    notes: &'a mut Notes,
    http: usize,
    index: usize,
}

impl Search<'_> {
    fn refusal(&mut self, block: &[Directive], i: usize) -> Option<String> {
        let d = &block[i];
        let files = self.host.files();
        let (path, message) = match (d.name.as_str(), &d.args[..]) {
            ("xslt_stylesheet", [file, ..]) => {
                let path = files.nginx_prefix().unwrap_or(self.prefix).join(crate::try_files::os_path(file));
                let message = format!("xsltParseStylesheetFile(\"{}\") failed", path.display());
                (path, message)
            }
            ("xml_entities", [_]) if block[..i].iter().any(|b| b.name == d.name) => return Some(format!("\"xml_entities\" directive is duplicate in {}", d.at)),
            ("xml_entities", [file]) if !file.contains("://") => (crate::try_files::os_path(file), "xmlParseDTD() failed".to_string()),
            _ => return None,
        };
        match files.bytes(&path, None) {
            Ok(bytes) if d.name == "xml_entities" => xslt_file::is_no_dtd(&bytes).then(|| format!("{message} in {}", d.at)),
            Ok(bytes) => {
                let Some(imports) = xslt_file::stylesheet(&bytes) else { return Some(format!("{message} in {}", d.at)) };
                if !path.to_str().is_some_and(xslt_file::plain) { return None }
                for import in imports {
                    let import = path.with_file_name("").join(import);
                    match files.bytes(&import, Some(1)) {
                        Err(Unread::NotGiven) if !files.whole() => self.notes.note(&d.at, not_given(&d.name, &import)),
                        Err(_) => return Some(format!("{message} in {}", d.at)),
                        Ok(_) => {}
                    }
                }
                None
            }
            Err(Unread::Read(..)) if d.name == "xml_entities" => None,
            Err(Unread::NotGiven) if !files.whole() => { self.notes.note(&d.at, not_given(&d.name, &path)); None }
            Err(_) => Some(format!("{message} in {}", d.at)),
        }
    }

    fn first(&mut self, block: &[Directive], ctx: Context) -> Option<Missing> {
        for (i, d) in block.iter().enumerate() {
            let index = self.index;
            self.index += 1;
            let read = match d.name.as_str() {
                "xslt_stylesheet" => ctx == Context::HttpLocation,
                "xml_entities" => matches!(ctx, Context::Http | Context::HttpServer | Context::HttpLocation),
                _ => false,
            };
            if read && let Some(error) = self.refusal(block, i) { return Some(Missing { http: self.http, index, error }) }
            let Some(inner) = d.block.as_deref() else { continue };
            match inner_context(ctx, &d.name) {
                Some(ctx) => if let Some(found) = self.first(inner, ctx) { return Some(found) },
                None => self.index += count(inner),
            }
        }
        None
    }
}

fn count(block: &[Directive]) -> usize {
    block.iter().map(|d| 1 + d.block.as_deref().map_or(0, count)).sum()
}

pub fn missing(main: &[Directive], prefix: &Path, host: &dyn Host, notes: &mut Notes) -> Option<Missing> {
    let http = main.iter().position(|d| d.name == "http")?;
    if !crate::unknown_variable::loaded(&main[..http], "http_xslt_filter") { return None }
    let start = count(&main[..http]);
    Search { prefix, host, notes, http: start, index: start + 1 }.first(main[http].block.as_deref()?, Context::Http)
}

fn places<'a>(block: &'a [Directive], out: &mut Vec<(&'a str, &'a str)>) {
    for d in block { out.push((&d.name, &d.at)); places(d.block.as_deref().unwrap_or_default(), out) }
}

pub fn host_key(main: &[Directive], error: &str) -> Option<Missing> {
    if !error.starts_with("open() \"") && !error.starts_with("pread() \"") && !error.contains("\" zero key size in ") { return None }
    let http = main.iter().position(|d| d.name == "http")?;
    let mut all = Vec::new();
    places(main, &mut all);
    let index = all.iter().position(|(name, at)| *name == "quic_host_key" && error.strip_suffix(at).is_some_and(|e| e.ends_with(" in ")))?;
    Some(Missing { http: count(&main[..http]), index, error: error.to_string() })
}

impl Missing {
    fn after(&self, main: &[Directive], error: &str) -> bool {
        let Some((message, at)) = error.rsplit_once(" in ") else { return false };
        let mut all = Vec::new();
        places(main, &mut all);
        let named: Vec<usize> = (0..all.len()).filter(|&i| all[i].1 == at && message.contains(&format!("\"{}\"", all[i].0))).collect();
        let again = named.get(1).filter(|_| message.contains("\" directive is duplicate")).or(named.first()).copied();
        let Some(place) = again.or_else(|| all.iter().position(|(_, a)| *a == at)) else { return false };
        if place >= self.http && AT_HTTP_END.iter().any(|m| message.starts_with(m)) { return false }
        place < self.index && (again.is_some() || all[self.index].1 != at)
    }

    pub fn refused_before(&self, main: &[Directive], notes: Notes) -> (Option<String>, Vec<Note>) {
        let mut notes = notes.into_vec();
        let refusal = |n: &Note| match &n.kind {
            NoteKind::Refused { error } => Some(format!("{error} in {}", n.at)),
            _ => None,
        };
        let found = notes.iter().position(|n| refusal(n).is_some_and(|e| self.after(main, &e)));
        (found.and_then(|i| refusal(&notes.remove(i))), notes)
    }

    pub fn or_earlier(&self, main: &[Directive], error: String) -> String {
        if self.after(main, &error) { error } else { self.error.clone() }
    }

    pub fn reached(&self, main: &[Directive], journal: &mut Vec<journal::Event>, before_http: usize) {
        let inside = journal.split_off(before_http.min(journal.len()));
        journal.extend(inside.into_iter().filter(|e| match e {
            journal::Event::Load(_, journal::Load::File(load)) => self.after(main, &format!("\"quic_host_key\" in {}", load.at)),
            _ => false,
        }));
    }
}

#[cfg(test)]
mod tests {
    use crate::nginx_version::VERSIONS;
    use crate::report::tests::{checked_at, checked_uploaded};

    const SHEET: &str = "xsltParseStylesheetFile(\"/m.xsl\") failed";

    fn wrapped(http: &str, location: &str) -> String {
        format!("load_module modules/ngx_http_xslt_filter_module.so; events {{ }}\nhttp {{ {http}\nserver {{\nlisten 8080;\nlocation / {{\n{location}\n}}\n}}\n}}\n")
    }

    fn at_every_minor(text: &str, want: Option<&str>) {
        for v in VERSIONS {
            let error = checked_at(v.minor, text).error.map(|e| e.to_string().replace("/c/t.conf:", "t:"));
            assert_eq!(error.as_deref(), want, "{} {text}", v.minor);
        }
    }

    #[test]
    fn a_missing_file_is_refused_with_its_line() {
        for (location, want) in [
            ("xslt_stylesheet /m.xsl;", format!("{SHEET} in t:6")),
            ("xslt_stylesheet m.xsl a=1;", "xsltParseStylesheetFile(\"/c/m.xsl\") failed in t:6".into()),
            ("location /a {\nxslt_stylesheet /m.xsl;\n}", format!("{SHEET} in t:7")),
            ("xml_entities /m.dtd;", "xmlParseDTD() failed in t:6".into()),
            ("xml_entities a.crt;", "xmlParseDTD() failed in t:6".into()),
            ("if ($uri) {\nxslt_stylesheet /m.xsl;\n}", "\"xslt_stylesheet\" directive is not allowed here in t:7".into()),
        ] {
            at_every_minor(&wrapped("", location), Some(&want));
        }
        at_every_minor(&wrapped("xml_entities /m.dtd;", ""), Some("xmlParseDTD() failed in t:2"));
        at_every_minor(&wrapped("xslt_stylesheet /m.xsl;", ""), Some("\"xslt_stylesheet\" directive is not allowed here in t:2"));
    }

    #[test]
    fn a_file_with_other_content_is_refused_with_its_line() {
        const GOOD: &str = "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"/>";
        const IMPORTS: &str = "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:import href=\"good.xsl\"/><xsl:include href=\"gone.xsl\"/></xsl:stylesheet>";
        let files = || vec![("/c/good.xsl", GOOD), ("/c/imports.xsl", IMPORTS), ("/c/bad.xsl", "<a/>"), ("/c/good.dtd", "<!ENTITY a \"b\">"), ("/c/bad.dtd", "text")];
        for (http, location, want) in [
            ("", "xslt_stylesheet good.xsl;\nxslt_stylesheet bad.xsl;", Some("xsltParseStylesheetFile(\"/c/bad.xsl\") failed in t:7")),
            ("", "xml_entities /c/good.dtd;\nxml_entities /c/bad.dtd;", Some("\"xml_entities\" directive is duplicate in t:7")),
            ("", "xml_entities /c/bad.dtd;", Some("xmlParseDTD() failed in t:6")),
            ("xml_entities /c/bad.dtd;", "xslt_stylesheet bad.xsl;", Some("xmlParseDTD() failed in t:2")),
            ("xml_entities /c/good.dtd;", "xml_entities /c/good.dtd;\nxslt_stylesheet good.xsl a=1;", None),
            ("", "xslt_stylesheet imports.xsl;", None),
        ] {
            for v in VERSIONS {
                let report = crate::nginx_version::with(crate::nginx_version::NginxVersion::find(v.minor).ok(), || checked_uploaded(&wrapped(http, location), files()));
                assert_eq!(report.error.map(|e| e.to_string().replace("/c/t.conf:", "t:")).as_deref(), want, "{} {http} {location}", v.minor);
                let note = report.notes.iter().any(|n| n.what == "not checked: file \"/c/gone.xsl\" in \"xslt_stylesheet\" was not given");
                assert_eq!(note, location.contains("imports"), "{:?}", report.notes);
            }
        }
    }

    #[test]
    fn the_first_of_two_errors_is_reported() {
        let sheet = |line: usize| format!("{SHEET} in t:{line}");
        for (http, location, want) in [
            ("", "xslt_stylesheet /m.xsl;\nroot /a;\nroot /b;", sheet(6)),
            ("", "root /a;\nroot /b;\nxslt_stylesheet /m.xsl;", "\"root\" directive is duplicate in t:7".into()),
            ("", "root /a; xslt_stylesheet /m.xsl; root /b;", sheet(6)),
            ("", "root /a; root /b; xslt_stylesheet /m.xsl;", "\"root\" directive is duplicate in t:6".into()),
            ("", "xslt_stylesheet /m.xsl;\nnosuch;", sheet(6)),
            ("", "nosuch;\nxslt_stylesheet /m.xsl;", "unknown directive \"nosuch\" in t:6".into()),
            ("", "xslt_last_modified maybe;\nxslt_stylesheet /m.xsl;", "invalid value \"maybe\" in \"xslt_last_modified\" directive, it must be \"on\" or \"off\" in t:6".into()),
            ("", "access_log a nosuch;\nxslt_stylesheet /m.xsl;", "unknown log format \"nosuch\" in t:6".into()),
            ("", "xslt_stylesheet /m.xsl;\naccess_log a nosuch;", sheet(6)),
            ("", "set $a $nosuch;\nxslt_stylesheet /m.xsl;", sheet(7)),
            ("", "proxy_cache nosuch;\nxslt_stylesheet /m.xsl;", sheet(7)),
            ("upstream u { }", "xslt_stylesheet /m.xsl;", "no servers are inside upstream in t:2".into()),
            ("upstream u { server 127.0.0.1:1 backup; }", "xslt_stylesheet /m.xsl;", sheet(6)),
            ("server { listen 8443 ssl; }", "xslt_stylesheet /m.xsl;", sheet(6)),
            ("server { listen 8443 ssl; ssl_certificate /m.pem; ssl_certificate_key /m.key; }", "xslt_stylesheet /m.xsl;", sheet(6)),
        ] {
            at_every_minor(&wrapped(http, location), Some(&want));
        }
        at_every_minor(&format!("{}worker_processes abc;\n", wrapped("", "xslt_stylesheet /m.xsl;")), Some(&sheet(6)));
        at_every_minor(&format!("worker_processes abc; {}", wrapped("", "xslt_stylesheet /m.xsl;")), Some("\"worker_processes\" directive invalid value in t:1"));
    }

    #[test]
    fn a_file_that_was_not_given_is_a_note() {
        let report = checked_uploaded(&wrapped("", "xslt_stylesheet /m.xsl;\nxml_entities /m.dtd;"), Vec::new());
        assert_eq!(report.error, None);
        for (name, file) in [("xslt_stylesheet", "/m.xsl"), ("xml_entities", "/m.dtd")] {
            let what = format!("not checked: file \"{file}\" in \"{name}\" was not given");
            assert!(report.notes.iter().any(|n| n.what == what), "{:?}", report.notes);
        }
    }
}
