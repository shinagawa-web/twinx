pub fn netstring(length: u64, params: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut headers = format!("CONTENT_LENGTH\0{length}\0").into_bytes();
    for (n, v) in params {
        headers.extend_from_slice(n.as_bytes());
        headers.push(0);
        headers.extend_from_slice(v);
        headers.push(0);
    }
    let mut out = format!("{}:", headers.len()).into_bytes();
    out.extend(headers);
    out.push(b',');
    out
}

#[cfg(test)]
mod tests {
    use super::netstring;

    #[test]
    fn netstrings_start_with_the_content_length() {
        assert_eq!(netstring(0, &[]), b"17:CONTENT_LENGTH\x000\x00,");
        assert_eq!(netstring(12, &[("SCGI".into(), b"1".to_vec()), ("HTTP_X".into(), Vec::new())]), b"33:CONTENT_LENGTH\x0012\x00SCGI\x001\x00HTTP_X\x00\x00,");
    }
}
