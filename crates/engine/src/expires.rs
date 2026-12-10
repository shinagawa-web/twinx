#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Expires {
    Off,
    Fixed(i64, &'static str),
    Access(i64),
    Modified(i64),
    Daily(i64),
}

pub fn parse_time(s: &str) -> Option<i64> {
    const UNITS: &[(char, i64)] = &[('y', 31_536_000), ('M', 2_592_000), ('w', 604_800), ('d', 86_400), ('h', 3600), ('m', 60), ('s', 1)];
    let (mut total, mut number, mut next, mut unit) = (0i64, String::new(), 0, false);
    for c in s.chars() {
        if c.is_ascii_digit() { (number, unit) = (number + &c.to_string(), false); continue; }
        if c == ' ' && unit { continue; }
        let i = UNITS.iter().position(|u| u.0 == c).filter(|i| *i >= next)?;
        (next, unit) = (i + 1, true);
        total = std::mem::take(&mut number).parse::<i64>().ok()?.checked_mul(UNITS[i].1)?.checked_add(total)?;
    }
    let rest = if number.is_empty() { 0 } else { number.parse::<i64>().ok()? };
    total.checked_add(rest).filter(|_| !s.is_empty())
}

pub fn parse(v: &str) -> Option<Expires> {
    let (modified, v) = v.strip_prefix("modified ").map_or((false, v), |rest| (true, rest.trim()));
    let fixed = [("epoch", Expires::Fixed(1, "no-cache")), ("max", Expires::Fixed(2_145_916_555, "max-age=315360000")), ("off", Expires::Off)];
    if let Some((_, e)) = fixed.into_iter().find(|f| f.0 == v) { return (!modified).then_some(e); }
    if let Some(daily) = v.strip_prefix('@') { return parse_time(daily).filter(|t| !modified && *t < 86_400).map(Expires::Daily); }
    let (sign, v) = v.strip_prefix('-').map_or((1, v.strip_prefix('+').unwrap_or(v)), |rest| (-1, rest));
    let t = parse_time(v)? * sign;
    Some(if modified { Expires::Modified(t) } else { Expires::Access(t) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_that_do_not_fit_are_refused() {
        for s in ["213503982334602d", "9223372036854775807s1", "9223372036854775807y", "1m 9223372036854775807"] { assert_eq!(parse_time(s), None, "{s}") }
        assert_eq!((parse_time("9223372036854775807"), parse_time("1d 1h")), (Some(i64::MAX), Some(90_000)));
    }

    #[test]
    fn times_go_from_the_largest_unit() {
        assert_eq!(parse_time("1h30m"), Some(5400));
        assert_eq!(parse_time("1m30"), Some(90));
        for s in ["1m1m30", "1y1y", "1h1h", "5ss", "1s1s"] { assert_eq!(parse_time(s), None, "{s}") }
        assert_eq!(parse_time("30s1m"), None);
        assert_eq!(parse_time("1d1y"), None);
        assert_eq!(parse_time("1m 30s"), Some(90));
        assert_eq!(parse_time("1m  30"), Some(90));
        assert_eq!(parse_time("1 m"), None);
        assert_eq!(parse_time(" 1m"), None);
    }

    #[test]
    fn parses_values() {
        assert_eq!(parse("epoch"), Some(Expires::Fixed(1, "no-cache")));
        assert_eq!(parse("off"), Some(Expires::Off));
        assert_eq!(parse("2048"), Some(Expires::Access(2048)));
        assert_eq!(parse("-1h"), Some(Expires::Access(-3600)));
        assert_eq!(parse("+1d"), Some(Expires::Access(86_400)));
        assert_eq!(parse("modified 1m30s"), Some(Expires::Modified(90)));
        assert_eq!(parse("@15h30m33s"), Some(Expires::Daily(55_833)));
        for bad in ["", "bad", "modified epoch", "@25h", "1x"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
