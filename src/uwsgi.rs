pub fn packet(params: &[(String, Vec<u8>)], [modifier1, modifier2]: [u8; 2]) -> Result<Vec<u8>, usize> {
    let size: usize = params.iter().map(|(n, v)| 4 + n.len() + v.len()).sum();
    let len = u16::try_from(size).map_err(|_| size)?;
    let mut out = Vec::with_capacity(4 + size);
    out.push(modifier1);
    out.extend_from_slice(&len.to_le_bytes());
    out.push(modifier2);
    for (n, v) in params {
        let (Ok(nl), Ok(vl)) = (u16::try_from(n.len()), u16::try_from(v.len())) else { return Err(size) };
        out.extend_from_slice(&nl.to_le_bytes());
        out.extend_from_slice(n.as_bytes());
        out.extend_from_slice(&vl.to_le_bytes());
        out.extend_from_slice(v);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::packet;

    #[test]
    fn packets_hold_their_variables_after_the_header() {
        let p = packet(&[("A".into(), b"bc".to_vec()), ("QUERY_STRING".into(), Vec::new())], [5, 1]).unwrap();
        assert_eq!(&p[..4], &[5, 23, 0, 1]);
        assert_eq!(&p[4..11], b"\x01\x00A\x02\x00bc");
        assert_eq!(&p[11..], b"\x0c\x00QUERY_STRING\x00\x00");
        assert_eq!(packet(&[], [0, 0]).unwrap(), [0, 0, 0, 0]);
    }

    #[test]
    fn packets_over_64k_are_refused() {
        assert_eq!(packet(&[("A".into(), vec![b'x'; 70000])], [0, 0]), Err(70005));
    }
}
