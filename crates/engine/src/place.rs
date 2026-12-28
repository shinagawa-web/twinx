use std::cell::RefCell;
use std::collections::BTreeSet;

thread_local! {
    static READ: RefCell<Option<BTreeSet<String>>> = const { RefCell::new(None) };
}

pub struct Among(Option<BTreeSet<String>>);

impl Drop for Among {
    fn drop(&mut self) {
        READ.with(|r| r.replace(self.0.take()));
    }
}

#[must_use]
pub fn among(files: BTreeSet<String>) -> Among {
    Among(READ.with(|r| r.replace(Some(files))))
}

fn numbered(text: &str) -> Option<(&str, u64)> {
    let (before, digits) = text.rsplit_once(':')?;
    Some((before, digits.parse::<u64>().ok().filter(|n| n.to_string() == digits)?))
}

fn known<'a>(text: &'a str, files: &BTreeSet<String>) -> Option<(&'a str, &'a str)> {
    let (before, _) = numbered(text)?;
    before.match_indices(" in ").map(|(i, sep)| (i, i + sep.len())).find(|&(_, at)| files.contains(&before[at..])).map(|(end, at)| (&text[..end], &text[at..]))
}

pub fn cut(text: &str) -> Option<(&str, &str)> {
    READ.with_borrow(|r| r.as_ref().and_then(|files| known(text, files))).or_else(|| text.rsplit_once(" in "))
}

pub fn line(text: &str) -> Option<(&str, &str, u64)> {
    let (message, at) = READ.with_borrow(|r| match r {
        Some(files) => known(text, files),
        None => text.rsplit_once(" in "),
    })?;
    numbered(at).map(|(file, line)| (message, file, line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_a_file_that_was_read_and_its_line() {
        let files = ["/a in b/t.conf", "b/t.conf", "/x:1 in y:2", "t.conf"];
        let _among = among(files.map(String::from).into());
        for (text, placed) in [
            ("m in /a in b/t.conf:3", Some(("m", "/a in b/t.conf", 3))),
            ("m in b/t.conf:3", Some(("m", "b/t.conf", 3))),
            ("\"p in q:4\" in t.conf:5", Some(("\"p in q:4\"", "t.conf", 5))),
            ("\"p in t.conf:4\" in /a in b/t.conf:5", Some(("\"p in t.conf:4\"", "/a in b/t.conf", 5))),
            ("m in /x:1 in y:2:6", Some(("m", "/x:1 in y:2", 6))),
            ("host not found in upstream:80", None),
            ("m in t.conf:03", None),
            ("m in t.conf", None),
        ] {
            assert_eq!(line(text), placed, "{text}");
        }
        assert_eq!(cut("m in command line"), Some(("m", "command line")));
    }

    #[test]
    fn the_files_of_one_reading_are_forgotten_after_it() {
        let text = "m in /a in b:1";
        let outer = among(["/a in b".to_string()].into());
        {
            let _inner = among(BTreeSet::new());
            assert_eq!(line(text), None);
        }
        assert_eq!(line(text), Some(("m", "/a in b", 1)));
        drop(outer);
        assert_eq!(line(text), Some(("m in /a", "b", 1)));
    }
}
