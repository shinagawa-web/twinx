use std::time::Duration;

use crate::config::Directive;
use crate::template::Part;
use crate::vars::{Names, Template};

pub fn size(s: &str) -> Result<u64, String> {
    scaled(s, &[("", 1), ("k", 1 << 10), ("K", 1 << 10), ("m", 1 << 20), ("M", 1 << 20)])
}

pub fn offset(s: &str) -> Result<u64, String> {
    scaled(s, &[("", 1), ("k", 1 << 10), ("K", 1 << 10), ("m", 1 << 20), ("M", 1 << 20), ("g", 1 << 30), ("G", 1 << 30)])
}

pub fn scaled(s: &str, units: &[(&str, u64)]) -> Result<u64, String> {
    let (digits, unit) = s.find(|c: char| !c.is_ascii_digit()).map_or((s, ""), |i| s.split_at(i));
    let scale = units.iter().find(|u| u.0 == unit);
    digits.parse::<u64>().ok().zip(scale).and_then(|(n, (_, scale))| n.checked_mul(*scale)).filter(|&n| n <= i64::MAX as u64).ok_or_else(|| "invalid value".to_string())
}

pub fn at(d: &Directive, e: String) -> String {
    if e == "invalid value" { format!("\"{}\" directive invalid value in {}", d.name, d.at) } else { format!("{e} in {}", d.at) }
}

pub fn flag(d: &Directive) -> Result<bool, String> {
    let (value, name) = (&d.args[0], &d.name);
    let found = [("on", true), ("off", false)].into_iter().find(|f| f.0 == value.to_ascii_lowercase()).map(|f| f.1);
    found.ok_or_else(|| format!("invalid value \"{value}\" in \"{name}\" directive, it must be \"on\" or \"off\""))
}

pub fn proxy_protocol(d: &Directive) -> Result<bool, String> {
    if crate::nginx_version::before("1.31") { return flag(d) }
    word(&d.args[0], &[("off", false), ("on", true), ("v2", true)])
}

pub fn word<T: Copy>(value: &str, words: &[(&str, T)]) -> Result<T, String> {
    words.iter().find(|w| w.0.eq_ignore_ascii_case(value)).map(|w| w.1).ok_or_else(|| format!("invalid value \"{value}\""))
}

pub fn seconds(s: &str) -> Result<Duration, String> {
    crate::expires::parse_time(s).filter(|t| *t >= 0).map(|t| Duration::from_secs(t as u64)).ok_or_else(|| "invalid value".to_string())
}

pub fn atoi(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<i64>().is_ok()
}

pub fn num(s: &str) -> Result<u64, ()> {
    s.parse().ok().filter(|_| atoi(s)).ok_or(())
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

pub fn size_value(names: &Names, s: &str) -> Result<Template, String> {
    size_template(s, Template::parse_in(names, s)?)
}

pub fn upstream_rate(names: &Names, s: &str) -> Result<Template, String> {
    if crate::nginx_version::before("1.27") { size(s)?; }
    size_value(names, s)
}

pub fn size_template<V>(s: &str, t: crate::template::Template<V>) -> Result<crate::template::Template<V>, String> {
    if t.0.iter().all(|p| matches!(p, Part::Text(_))) { size(s)?; }
    Ok(t)
}

pub fn header_buffers(d: &Directive) -> Result<u64, String> {
    let number = d.args.len() == 1 || atoi(&d.args[0]) && d.args[0].parse::<u64>().is_ok_and(|n| n > 0);
    let bytes = d.args.last().and_then(|a| size(a).ok()).filter(|&n| number && (d.args.len() == 1 || n > 0)).ok_or("invalid value")?;
    pool_size(&d.name, bytes)
}

pub fn check_buffers(m: &str, (first, (count, size)): (u64, (u64, u64)), (busy, write, max): (Option<u64>, Option<u64>, u64)) -> Result<(), String> {
    let largest = first.max(size);
    let busy = busy.unwrap_or(2 * largest);
    let least = |name| format!("\"{m}_{name}\" must be equal to or greater than the maximum of the value of \"{m}_buffer_size\" and one of the \"{m}_buffers\"");
    if count < 2 { return Err(format!("there must be at least 2 \"{m}_buffers\"")); }
    if busy < largest { return Err(least("busy_buffers_size")); }
    if busy > (count - 1).wrapping_mul(size) { return Err(format!("\"{m}_busy_buffers_size\" must be less than the size of all \"{m}_buffers\" minus one buffer")); }
    if write.is_some_and(|n| n < largest) { return Err(least("temp_file_write_size")); }
    if max != 0 && max < largest { return Err(format!("\"{m}_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"{m}_buffer_size\" and one of the \"{m}_buffers\"")); }
    Ok(())
}

pub fn pool_size(name: &str, n: u64) -> Result<u64, String> {
    match name {
        "request_pool_size" | "connection_pool_size" | "http2_pool_size" if n < 112 => Err("the pool size must be no less than 112".into()),
        "request_pool_size" | "connection_pool_size" | "http2_pool_size" if n % 16 != 0 => Err("the pool size must be a multiple of 16".into()),
        _ => Ok(n),
    }
}
