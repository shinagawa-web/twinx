use std::time::Duration;

use crate::config::Directive;

pub fn size(s: &str) -> Result<u64, String> {
    scaled(s, &[("", 1), ("k", 1 << 10), ("K", 1 << 10), ("m", 1 << 20), ("M", 1 << 20)])
}

pub fn offset(s: &str) -> Result<u64, String> {
    scaled(s, &[("", 1), ("k", 1 << 10), ("K", 1 << 10), ("m", 1 << 20), ("M", 1 << 20), ("g", 1 << 30), ("G", 1 << 30)])
}

pub fn scaled(s: &str, units: &[(&str, u64)]) -> Result<u64, String> {
    let (digits, unit) = s.find(|c: char| !c.is_ascii_digit()).map_or((s, ""), |i| s.split_at(i));
    let scale = units.iter().find(|u| u.0 == unit);
    digits.parse::<u64>().ok().zip(scale).and_then(|(n, (_, scale))| n.checked_mul(*scale)).filter(|&n| n <= i64::MAX as u64).ok_or_else(|| format!("\"{s}\" is invalid"))
}

pub fn flag(d: &Directive) -> Result<bool, String> {
    let (value, name) = (&d.args[0], &d.name);
    let found = [("on", true), ("off", false)].into_iter().find(|f| f.0 == value.to_ascii_lowercase()).map(|f| f.1);
    found.ok_or_else(|| format!("invalid value \"{value}\" in \"{name}\" directive, it must be \"on\" or \"off\""))
}

pub fn seconds(s: &str) -> Result<Duration, String> {
    crate::expires::parse_time(s).filter(|t| *t >= 0).map(|t| Duration::from_secs(t as u64)).ok_or_else(|| "invalid value".to_string())
}

pub fn atoi(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<i64>().is_ok()
}

pub fn millis(s: &str) -> Result<Duration, String> {
    let (b, mut i, mut total, mut value, mut valid, mut step, mut unit) = (s.as_bytes(), 0, 0i64, 0i64, false, 0, false);
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() {
            value = value.checked_mul(10).and_then(|v| v.checked_add(i64::from(c - b'0'))).ok_or("invalid value")?;
            (valid, unit, i) = (true, false, i + 1);
            continue;
        }
        if c == b' ' && unit { i += 1; continue; }
        let (len, order, scale) = match c {
            b'w' => (1, 1, 604_800_000), b'd' => (1, 2, 86_400_000), b'h' => (1, 3, 3_600_000),
            b'm' if b.get(i + 1) == Some(&b's') => (2, 6, 1), b'm' => (1, 4, 60_000), b's' => (1, 5, 1000),
            _ => return Err("invalid value".into()),
        };
        if order <= step { return Err("invalid value".into()) }
        total = value.checked_mul(scale).and_then(|v| total.checked_add(v)).ok_or("invalid value")?;
        (step, value, unit, i) = (order, 0, true, i + len);
    }
    let total = value.checked_mul(1000).and_then(|v| total.checked_add(v)).filter(|_| valid).ok_or("invalid value")?;
    Ok(Duration::from_millis(total as u64))
}
