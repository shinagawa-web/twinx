use super::*;

#[test]
fn directives_read_ahead_are_refused_in_order() {
    let refused = |text: &str| build_text(text).err().unwrap_or_default();
    let count = "invalid number of arguments in \"ssl_object_cache_inheritable\" directive in t.conf:1";
    assert_eq!(refused("ssl_object_cache_inheritable;"), count);
    assert_eq!(refused("unknown;\nssl_object_cache_inheritable;"), "unknown directive \"unknown\" in t.conf:1");
}

#[test]
fn proxy_pass_takes_a_name_that_is_not_ascii() {
    assert!(build_text("http { upstream あああ { server 127.0.0.1:1; } server { location /a/ { proxy_pass http://あああ; } } }").is_ok());
}
