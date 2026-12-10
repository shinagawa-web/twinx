pub const ENTRY: usize = 160;

pub fn memory(size: u64) -> u64 {
    size - size % ENTRY as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_entries_fit() {
        assert_eq!((memory(159), memory(160), memory(1 << 20)), (0, 160, 1_048_480));
    }
}
