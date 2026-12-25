use x509_parser::asn1_rs::{Any, FromDer};
use x509_parser::certificate::X509Certificate;

const PERMITTED: &str = "permitted subtree violation";
const EXCLUDED: &str = "excluded subtree violation";
const MINMAX: &str = "name constraints minimum and maximum not supported";
const TYPE: &str = "unsupported name constraint type";
const SYNTAX: &str = "unsupported or invalid name syntax";
const UNSPECIFIED: &str = "unspecified certificate verification error";

const OTHER: u32 = 0;
const EMAIL: u32 = 1;
const DNS: u32 = 2;
const DIRECTORY: u32 = 4;
const URI: u32 = 6;
const IP: u32 = 7;

const SMTP_UTF8_MAILBOX: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 8, 9];
const EMAIL_ADDRESS: &str = "1.2.840.113549.1.9.1";
const COMMON_NAME: &str = "2.5.4.3";
const IA5_STRING: u32 = 22;
const MOST_COMPARISONS: usize = 1 << 20;

type Name<'a> = (u32, &'a [u8]);

struct Subtree<'a> {
    base: Name<'a>,
    bounded: bool,
}

#[derive(Default)]
struct Constraints<'a> {
    permitted: Vec<Subtree<'a>>,
    excluded: Vec<Subtree<'a>>,
}

fn items(mut der: &[u8]) -> Option<Vec<Name<'_>>> {
    let mut found = Vec::new();
    while !der.is_empty() {
        let (rest, any) = Any::from_der(der).ok()?;
        found.push((any.tag().0, any.data));
        der = rest;
    }
    Some(found)
}

fn inside(der: &[u8]) -> Option<Vec<Name<'_>>> {
    let [(_, data)] = items(der)?[..] else { return None };
    items(data)
}

fn extension<'a>(cert: &X509Certificate<'a>, oid: &str) -> Option<Option<Vec<Name<'a>>>> {
    let mut found = cert.extensions().iter().filter(|e| e.oid.to_id_string() == oid);
    let Some(e) = found.next() else { return Some(None) };
    if found.next().is_some() { return None }
    inside(e.value).map(Some)
}

fn constraints<'a>(cert: &X509Certificate<'a>) -> Option<Option<Constraints<'a>>> {
    let Some(lists) = extension(cert, "2.5.29.30")? else { return Some(None) };
    let mut constraints = Constraints::default();
    for (tag, list) in lists {
        let subtrees = items(list)?.into_iter().map(|(_, subtree)| {
            let parts = items(subtree)?;
            let (base, bounds) = parts.split_first()?;
            Some(Subtree { base: *base, bounded: bounds.iter().any(|(tag, n)| *tag != 0 || n.iter().any(|b| *b != 0)) })
        });
        let subtrees = subtrees.collect::<Option<Vec<_>>>()?;
        match tag {
            0 => constraints.permitted = subtrees,
            1 => constraints.excluded = subtrees,
            _ => return None,
        }
    }
    Some(Some(constraints))
}

pub fn check(chain: &[X509Certificate]) -> Vec<&'static str> {
    let Some(all) = chain.iter().map(constraints).collect::<Option<Vec<_>>>() else { return vec![UNSPECIFIED] };
    let mut errors = Vec::new();
    for (i, cert) in chain.iter().enumerate().rev() {
        if i != 0 && cert.subject().as_raw() == cert.issuer().as_raw() { continue }
        errors.extend(all[i + 1..].iter().rev().flatten().filter_map(|c| obeys(cert, c, i == 0).err()));
    }
    errors
}

fn obeys(cert: &X509Certificate, constraints: &Constraints, end: bool) -> Result<(), &'static str> {
    let alt = extension(cert, "2.5.29.17").ok_or(UNSPECIFIED)?.unwrap_or_default();
    let attributes = cert.subject().iter_attributes().count();
    if (attributes + alt.len()) * (constraints.permitted.len() + constraints.excluded.len()) > MOST_COMPARISONS { return Err(UNSPECIFIED) }
    if attributes > 0 { allowed((DIRECTORY, cert.subject().as_raw()), constraints)? }
    for a in cert.subject().iter_attributes().filter(|a| a.attr_type().to_id_string() == EMAIL_ADDRESS) {
        if a.attr_value().tag().0 != IA5_STRING { return Err(SYNTAX) }
        allowed((EMAIL, a.attr_value().data), constraints)?;
    }
    for name in &alt { allowed(*name, constraints)? }
    if !end || alt.iter().any(|(tag, _)| *tag == DNS) { return Ok(()) }
    for a in cert.subject().iter_attributes().filter(|a| a.attr_type().to_id_string() == COMMON_NAME) {
        let cn = utf8(a.attr_value().tag().0, a.attr_value().data).ok_or(UNSPECIFIED)?;
        if let Some(host) = host_of(&cn)? { allowed((DNS, host), constraints)? }
    }
    Ok(())
}

fn host_of(cn: &[u8]) -> Result<Option<&[u8]>, &'static str> {
    let cn = &cn[..cn.iter().rposition(|b| *b != 0).map_or(0, |n| n + 1)];
    if cn.contains(&0) { return Err(SYNTAX) }
    let mut dotted = false;
    for (i, c) in cn.iter().enumerate() {
        let within = i > 0 && i + 1 < cn.len();
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' => {}
            b'-' if within => {}
            b'.' if within && !b".-".contains(&cn[i + 1]) && cn[i - 1] != b'-' => dotted = true,
            _ => return Ok(None),
        }
    }
    Ok(dotted.then_some(cn))
}

fn kind((tag, data): Name) -> (u32, Vec<u8>) {
    if tag != OTHER { return (tag, Vec::new()) }
    (tag, items(data).and_then(|v| v.first().map(|(_, oid)| oid.to_vec())).unwrap_or_default())
}

fn allowed(name: Name, constraints: &Constraints) -> Result<(), &'static str> {
    let mut of = kind(name);
    if of.1 == SMTP_UTF8_MAILBOX { of = (EMAIL, Vec::new()) }
    let (mut seen, mut matched) = (false, false);
    for s in constraints.permitted.iter().filter(|s| kind(s.base) == of) {
        if s.bounded { return Err(MINMAX) }
        seen = true;
        matched = matched || matches(name, s.base)?;
    }
    if seen && !matched { return Err(PERMITTED) }
    for s in constraints.excluded.iter().filter(|s| kind(s.base) == of) {
        if s.bounded { return Err(MINMAX) }
        if matches(name, s.base)? { return Err(EXCLUDED) }
    }
    Ok(())
}

fn matches((tag, name): Name, (base_tag, base): Name) -> Result<bool, &'static str> {
    match (tag, base_tag) {
        (OTHER, EMAIL) => mailbox(name, base),
        (DIRECTORY, _) => Ok(canonical(name).ok_or(SYNTAX)?.starts_with(&canonical(base).ok_or(SYNTAX)?)),
        (DNS, _) => Ok(base.is_empty() || ends_with(name, base) && (name.len() == base.len() || base[0] == b'.' || name[name.len() - base.len() - 1] == b'.')),
        (EMAIL, _) => email(name, base),
        (URI, _) => {
            let host = uri_host(name).ok_or(SYNTAX)?;
            Ok(if base.first() == Some(&b'.') { host.len() > base.len() && ends_with(host, base) } else { host.eq_ignore_ascii_case(base) })
        }
        (IP, _) => {
            if !matches!(name.len(), 4 | 16) || !matches!(base.len(), 8 | 32) { return Err(SYNTAX) }
            let (net, mask) = base.split_at(base.len() / 2);
            Ok(name.len() == net.len() && name.iter().zip(net).zip(mask).all(|((a, n), m)| a & m == n & m))
        }
        _ => Err(TYPE),
    }
}

fn ends_with(name: &[u8], end: &[u8]) -> bool {
    name.len() >= end.len() && name[name.len() - end.len()..].eq_ignore_ascii_case(end)
}

fn email(name: &[u8], base: &[u8]) -> Result<bool, &'static str> {
    let at = |s: &[u8]| s.iter().rposition(|b| *b == b'@');
    let name_at = at(name).ok_or(SYNTAX)?;
    let base_at = at(base);
    if base_at.is_none() && base.first() == Some(&b'.') { return Ok(name.len() > base.len() && ends_with(name, base)) }
    if let Some(n) = base_at.filter(|n| *n > 0) {
        if n != name_at { return Ok(false) }
        if base[..n].contains(&0) || name[..n].contains(&0) { return Err(SYNTAX) }
        if base[..n] != name[..n] { return Ok(false) }
    }
    Ok(name[name_at + 1..].eq_ignore_ascii_case(&base[base_at.map_or(0, |n| n + 1)..]))
}

fn mailbox(name: &[u8], base: &[u8]) -> Result<bool, &'static str> {
    if base.contains(&0) { return Err(SYNTAX) }
    let value = items(name).and_then(|v| items(v.get(1)?.1)?.first().copied());
    let Some((12, name)) = value else { return Err(SYNTAX) };
    let at = name.iter().rposition(|b| *b == b'@').ok_or(SYNTAX)?;
    let base = unicode(base).ok_or(UNSPECIFIED)?;
    if base.first() == Some(&b'.') {
        let base = [b".", &base[..]].concat();
        if base.len() > 255 { return Err(UNSPECIFIED) }
        return Ok(name.len() > base.len() && ends_with(name, &base));
    }
    if base.len() > 255 { return Err(UNSPECIFIED) }
    Ok(name[at + 1..].eq_ignore_ascii_case(&base))
}

fn unicode(host: &[u8]) -> Option<Vec<u8>> {
    let labels = host.split(|b| *b == b'.').map(|label| match label.strip_prefix(b"xn--") {
        Some(code) => punycode(code).map(String::into_bytes),
        None => Some(label.to_vec()),
    });
    Some(labels.collect::<Option<Vec<_>>>()?.join(&b'.'))
}

fn punycode(code: &[u8]) -> Option<String> {
    let basic = code.iter().rposition(|b| *b == b'-').unwrap_or(0);
    let mut out: Vec<u32> = code[..basic].iter().map(|b| b.is_ascii().then_some(u32::from(*b))).collect::<Option<_>>()?;
    let mut rest = code[if basic > 0 { basic + 1 } else { 0 }..].iter();
    let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
    while !rest.as_slice().is_empty() {
        let (before, mut weight, mut k) = (i, 1u32, 36u32);
        loop {
            let digit = match rest.next()? {
                c @ (b'a'..=b'z' | b'A'..=b'Z') => u32::from(c.to_ascii_lowercase() - b'a'),
                c @ b'0'..=b'9' => u32::from(c - b'0') + 26,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(weight)?)?;
            let t = k.saturating_sub(bias).clamp(1, 26);
            if digit < t { break }
            weight = weight.checked_mul(36 - t)?;
            k += 36;
        }
        let len = u32::try_from(out.len()).ok()? + 1;
        let mut delta = (i - before) / if before == 0 { 700 } else { 2 };
        delta += delta / len;
        let mut steps = 0;
        while delta > 455 {
            delta /= 35;
            steps += 36;
        }
        bias = steps + 36 * delta / (delta + 38);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, n);
        i += 1;
    }
    out.into_iter().map(char::from_u32).collect()
}

fn uri_host(uri: &[u8]) -> Option<&[u8]> {
    let uri = uri.split(|b| *b == 0).next()?;
    let scheme = uri.iter().position(|b| !(b.is_ascii_alphanumeric() || b"+-.".contains(b))).filter(|_| uri[0].is_ascii_alphabetic())?;
    let rest = uri[scheme..].strip_prefix(b"://")?;
    let find = |s: &[u8], any: &[u8]| s.iter().position(|b| any.contains(b));
    let authority = find(rest, b"/?#").unwrap_or(rest.len());
    let user = find(&rest[..authority], b"@").map_or(0, |n| n + 1);
    let (rest, authority) = (&rest[user..], authority - user);
    let end = if rest.first() == Some(&b'[') { find(&rest[..authority], b"]")? + 1 } else { find(rest, b":/?#").unwrap_or(rest.len()) };
    let (host, mut path) = rest.split_at(end);
    if let Some(port) = path.strip_prefix(b":") {
        let digits = port.iter().take_while(|b| b.is_ascii_digit()).count();
        std::str::from_utf8(&port[..digits]).ok()?.parse::<u64>().ok().filter(|n| *n <= 65535)?;
        path = &port[digits..];
    }
    path.first().is_none_or(|c| b"/?#".contains(c)).then_some(host)
}

fn utf8(tag: u32, data: &[u8]) -> Option<Vec<u8>> {
    let text: String = match tag {
        12 => return Some(data.to_vec()),
        18 | 19 | 20 | 22 | 26 => data.iter().map(|b| char::from(*b)).collect(),
        30 if data.len().is_multiple_of(2) => data.chunks_exact(2).map(|c| char::from_u32(u32::from_be_bytes([0, 0, c[0], c[1]]))).collect::<Option<_>>()?,
        28 if data.len().is_multiple_of(4) => data.chunks_exact(4).map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))).collect::<Option<_>>()?,
        _ => return None,
    };
    Some(text.into_bytes())
}

type Attribute = (Vec<u8>, u32, Vec<u8>);

fn canonical(name: &[u8]) -> Option<Vec<Vec<Attribute>>> {
    let attribute = |(_, data)| {
        let [(_, oid), (tag, value)] = items(data)?[..] else { return None };
        if !matches!(tag, 12 | 19 | 20 | 22 | 26 | 28 | 30) { return Some((oid.to_vec(), tag, value.to_vec())) }
        let text = utf8(tag, value)?.to_ascii_lowercase();
        let words: Vec<&[u8]> = text.split(|b| matches!(b, b' ' | 9..=13)).filter(|w| !w.is_empty()).collect();
        Some((oid.to_vec(), 12, words.join(&b' ')))
    };
    let set = |(_, data)| {
        let mut set = items(data)?.into_iter().map(attribute).collect::<Option<Vec<_>>>()?;
        set.sort();
        Some(set)
    };
    inside(name)?.into_iter().map(set).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, data: &[u8]) -> Vec<u8> {
        [&[tag, u8::try_from(data.len()).unwrap()], data].concat()
    }

    fn directory(attributes: &[(u8, u8, &str)]) -> Vec<u8> {
        let sets = attributes.iter().map(|(oid, tag, value)| tlv(0x31, &tlv(0x30, &[tlv(6, &[0x55, 4, *oid]), tlv(*tag, value.as_bytes())].concat())));
        tlv(0x30, &sets.collect::<Vec<_>>().concat())
    }

    #[test]
    fn compares_names_with_constraints_as_openssl() {
        let cases: &[(u32, &str, &str, Result<bool, &str>)] = &[
            (DNS, "example.com", "example.com", Ok(true)),
            (DNS, "WWW.Example.com", "example.COM", Ok(true)),
            (DNS, "badexample.com", "example.com", Ok(false)),
            (DNS, "example.com", ".example.com", Ok(false)),
            (DNS, "a.example.com", ".example.com", Ok(true)),
            (DNS, "com", "example.com", Ok(false)),
            (DNS, "example.com", "", Ok(true)),
            (DNS, "*.example.com", "example.com", Ok(true)),
            (EMAIL, "a@example.com", "example.com", Ok(true)),
            (EMAIL, "a@EXAMPLE.com", "a@example.com", Ok(true)),
            (EMAIL, "A@example.com", "a@example.com", Ok(false)),
            (EMAIL, "b@example.com", "@example.com", Ok(true)),
            (EMAIL, "a@mail.example.com", "example.com", Ok(false)),
            (EMAIL, "a@mail.example.com", ".example.com", Ok(true)),
            (EMAIL, "a@example.com", "", Ok(false)),
            (EMAIL, "example.com", "example.com", Err(SYNTAX)),
            (EMAIL, "\0@example.com", "a@example.com", Err(SYNTAX)),
            (URI, "http://example.com/a", "example.com", Ok(true)),
            (URI, "http://u@Example.com:80?a", "example.com", Ok(true)),
            (URI, "http://www.example.com", "example.com", Ok(false)),
            (URI, "http://www.example.com#a", ".example.com", Ok(true)),
            (URI, "http://[::1]:80/", "[::1]", Ok(true)),
            (URI, "http://example.com/a:b@example.org", "example.com", Ok(true)),
            (URI, "1a://example.com", "example.com", Err(SYNTAX)),
            (URI, "example.com", "example.com", Err(SYNTAX)),
            (URI, "://example.com", "example.com", Err(SYNTAX)),
            (URI, "http://example.com:/", "example.com", Err(SYNTAX)),
            (URI, "http://example.com:65536/", "example.com", Err(SYNTAX)),
            (URI, "http://example.com:80a", "example.com", Err(SYNTAX)),
            (IP, "\x0a\x01\x02\x03", "\x0a\x01\0\0\x7f\x7f\0\0", Ok(true)),
            (IP, "\x0a\x02\x02\x03", "\x0a\x01\0\0\x7f\x7f\0\0", Ok(false)),
            (IP, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01", "\0\0\0\0\0\0\0\0", Ok(false)),
            (IP, "\x0a\x01\x02", "\0\0\0\0\0\0\0\0", Err(SYNTAX)),
            (IP, "\x0a\x01\x02\x03", "\0\0\0\0", Err(SYNTAX)),
            (8, "\x2a", "\x2a", Err(TYPE)),
        ];
        for (tag, name, base, expected) in cases {
            assert_eq!(matches((*tag, name.as_bytes()), (*tag, base.as_bytes())), *expected, "{name:?} {base:?}");
        }
    }

    #[test]
    fn compares_directory_names_as_openssl() {
        let name = directory(&[(10, 12, "Example  Org "), (3, 19, "End")]);
        let within = |base: &[(u8, u8, &str)]| matches((DIRECTORY, &name), (DIRECTORY, &directory(base)));
        assert_eq!(within(&[(10, 19, "example org")]), Ok(true));
        assert_eq!(within(&[(10, 19, "example org"), (3, 12, "end")]), Ok(true));
        assert_eq!(within(&[]), Ok(true));
        assert_eq!(within(&[(3, 19, "End")]), Ok(false));
        assert_eq!(within(&[(10, 19, "exampleorg")]), Ok(false));
        assert_eq!(within(&[(10, 19, "example org"), (3, 12, "end"), (3, 12, "end")]), Ok(false));
    }

    #[test]
    fn compares_utf8_mailboxes_as_openssl() {
        let mailbox = |s: &str| [tlv(6, SMTP_UTF8_MAILBOX), tlv(0xa0, &tlv(12, s.as_bytes()))].concat();
        let within = |name: &str, base: &str| matches((OTHER, &mailbox(name)), (EMAIL, base.as_bytes()));
        assert_eq!(within("\u{fc}@b\u{fc}cher.example", "xn--bcher-kva.example"), Ok(true));
        assert_eq!(within("\u{fc}@example.com", "EXAMPLE.com"), Ok(true));
        assert_eq!(within("\u{fc}@a.example.com", "example.com"), Ok(false));
        assert_eq!(within("\u{fc}", "example.com"), Err(SYNTAX));
        assert_eq!(within("\u{fc}@example.com", "xn--\u{fc}.com"), Err(UNSPECIFIED));
        assert_eq!(punycode(b"ihqwcrb4cv8a8dqg056pqjye").as_deref(), Some("\u{4ed6}\u{4eec}\u{4e3a}\u{4ec0}\u{4e48}\u{4e0d}\u{8bf4}\u{4e2d}\u{6587}"));
    }

    #[test]
    fn applies_the_subtrees_of_the_type_of_a_name() {
        let subtree = |tag, base: &'static str, bounded| Subtree { base: (tag, base.as_bytes()), bounded };
        let constraints = Constraints {
            permitted: vec![subtree(DNS, "example.com", false), subtree(DNS, "example.net", false), subtree(URI, "example.com", true)],
            excluded: vec![subtree(DNS, "no.example.com", false), subtree(8, "a", false)],
        };
        let of = |tag, name: &str| allowed((tag, name.as_bytes()), &constraints);
        assert_eq!(of(DNS, "www.example.net"), Ok(()));
        assert_eq!(of(DNS, "example.org"), Err(PERMITTED));
        assert_eq!(of(DNS, "a.no.example.com"), Err(EXCLUDED));
        assert_eq!(of(EMAIL, "a@example.org"), Ok(()));
        assert_eq!(of(URI, "http://example.com/"), Err(MINMAX));
        assert_eq!(of(8, "b"), Err(TYPE));
    }

    #[test]
    fn takes_common_names_that_look_like_hosts() {
        for name in ["www.example.com", "a_b.c-d.e"] { assert_eq!(host_of(name.as_bytes()), Ok(Some(name.as_bytes()))); }
        assert_eq!(host_of(b"example.com\0\0"), Ok(Some(&b"example.com"[..])));
        assert_eq!(host_of(b"exam\0ple.com"), Err(SYNTAX));
        for name in ["", "localhost", "example.com.", ".example.com", "a..b", "a.-b", "a-.b", "Some One.com", "*.example.com"] {
            assert_eq!(host_of(name.as_bytes()), Ok(None), "{name}");
        }
    }
}
