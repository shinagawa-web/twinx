use super::*;

#[test]
fn notes_name_a_directive_of_their_area() {
    let areas: &[(&[Spec], &[(&str, &str, &str)])] = &[
        (MOD_DIRECTIVES, MOD_NOTES),
        (crate::conf::http::HTTP_DIRECTIVES, crate::conf::http::HTTP_NOTES),
        (crate::conf::http2::HTTP2_DIRECTIVES, crate::conf::http2::HTTP2_NOTES),
        (crate::conf::gzip::GZIP_DIRECTIVES, crate::conf::gzip::GZIP_NOTES),
        (crate::conf::ssl::SSL_DIRECTIVES, crate::conf::ssl::SSL_NOTES),
        (crate::conf::ssi::SSI_DIRECTIVES, crate::conf::ssi::SSI_NOTES),
    ];
    for &(table, notes) in areas {
        for &(kind, option, reason) in notes {
            assert!(kind == "no-op" || kind == "validated" || kind == "differs", "{kind}");
            let name = option.split('`').next().unwrap().split(' ').next().unwrap();
            assert!(table.iter().any(|d| d.0 == name), "{option}");
            assert!(!reason.is_empty(), "{option}");
        }
    }
}
