pub const METHODS: &[(&str, u8)] = &[("PUT", 1), ("DELETE", 2), ("MKCOL", 4), ("COPY", 8), ("MOVE", 16)];

pub fn dir_access(access: u32) -> u32 {
    access | (access & 0o444) >> 2
}

pub fn access(args: &[String]) -> Result<u32, String> {
    let (mut access, mut user) = (0, 0o600);
    for a in args {
        let (shift, right) = if let Some(r) = a.strip_prefix("user:") { user = 0; (6, r) }
            else if let Some(r) = a.strip_prefix("group:") { (3, r) }
            else if let Some(r) = a.strip_prefix("all:") { (0, r) }
            else { return Err(format!("invalid value \"{a}\"")) };
        access |= match right { "rw" => 6, "r" => 4, _ => return Err(format!("invalid value \"{a}\"")) } << shift;
    }
    Ok(access | user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_access() {
        let a = |s: &[&str]| access(&s.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&["user:rw", "group:r", "all:r"]), Ok(0o644));
        assert_eq!(a(&["group:rw"]), Ok(0o660));
        assert_eq!(a(&["user:r"]), Ok(0o400));
        assert!(a(&["user:x"]).is_err() && a(&["other:r"]).is_err());
        assert_eq!((dir_access(0o600), dir_access(0o644)), (0o700, 0o755));
    }
}
