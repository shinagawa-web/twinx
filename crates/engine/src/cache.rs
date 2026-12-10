use std::time::Duration;

pub const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

pub const HEAD: usize = 56;
pub const SLOT: usize = 72;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Manager {
    pub files: u64,
    pub sleep: Duration,
    pub threshold: Duration,
}

impl Default for Manager {
    fn default() -> Manager {
        Manager { files: 100, sleep: Duration::from_millis(50), threshold: Duration::from_millis(200) }
    }
}

pub fn capacity(size: u64, page: u64) -> usize {
    let pool = 200 + u64::from(page.trailing_zeros()).saturating_sub(3) * (24 + 32);
    let pages = size.saturating_sub(pool) / (page + 24);
    let start = (pool + pages * 24).next_multiple_of(page);
    let pages = pages.min(size.saturating_sub(start) / page);
    usize::try_from((pages.saturating_sub(1) * (page / 128)).saturating_sub(1)).unwrap_or(usize::MAX).max(1)
}

pub fn slots(size: u64, page: u64) -> usize {
    capacity(size, page).saturating_mul(2)
}

pub fn memory(size: u64, page: u64) -> u64 {
    (HEAD as u64).saturating_add((slots(size, page) as u64).saturating_mul(SLOT as u64))
}

pub fn valid(args: &[String], time: Duration) -> Result<Vec<(Option<u16>, Duration)>, String> {
    if args.is_empty() { return Ok([200, 301, 302].map(|s| (Some(s), time)).to_vec()); }
    args.iter().map(|a| match a.as_str() {
        "any" => Ok((None, time)),
        code => code.parse().ok().filter(|c| (100..=599).contains(c)).map(|c| (Some(c), time)).ok_or_else(|| format!("invalid status \"{code}\"")),
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_as_nginx_slabs() {
        assert_eq!(capacity(16 << 10, 4096), 63);
        assert_eq!(capacity(1 << 20, 4096), 8095);
        assert_eq!(capacity(8 << 10, 4096), 1);
    }
}
