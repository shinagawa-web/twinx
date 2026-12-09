use super::*;
use super::super::journal::{replay, Block, Event, Load, Phase};
use super::super::{log, main, quic, shm, ssl, zone};

#[test]
fn replay_stops_at_the_first_failing_load() {
    let file = |name: &str, at: &str| Load::File(quic::Load { path: PathBuf::from(format!("/nonexistent/twinx-journal/{name}")), at: at.to_string() });
    let journal = vec![
        Event::Load(Phase::Directive, Load::Log(log::Load)),
        Event::Load(Phase::BlockEnd(Block::Http), Load::Tls(ssl::Load::Ciphers { list: "HIGH:!aNULL:!MD5".to_string(), protocols: [true, true], at: "a.conf:2".to_string() })),
        Event::Load(Phase::Directive, file("first", "a.conf:3")),
        Event::Load(Phase::CycleEnd, file("second", "a.conf:4")),
        Event::Refused { at: "a.conf:5".to_string(), message: "refused".to_string() },
    ];
    let e = replay(journal).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/first") && e.ends_with(" in a.conf:3"), "{e}");
}

#[test]
fn replay_runs_every_load_and_returns_a_refusal_at_its_place() {
    let journal = vec![
        Event::Load(Phase::Directive, Load::Shm(shm::Load)),
        Event::Load(Phase::BlockEnd(Block::Stream), Load::Zone(zone::Load)),
        Event::Load(Phase::BlockEnd(Block::Mail), Load::Module(main::Load)),
        Event::Refused { at: "a.conf:5".to_string(), message: "refused".to_string() },
        Event::Load(Phase::Directive, Load::File(quic::Load { path: PathBuf::from("/nonexistent/twinx-journal/x"), at: "a.conf:6".to_string() })),
    ];
    assert_eq!(replay(journal).unwrap_err(), "refused in a.conf:5");
    assert_eq!(replay(Vec::new()), Ok(()));
}

#[test]
fn a_failing_certificate_wins_over_a_later_reading_error() {
    let e = build_text("http { server { listen 127.0.0.1:8443 ssl; ssl_certificate /nonexistent/twinx-journal/a.crt; ssl_certificate_key /nonexistent/twinx-journal/a.key; } server { listen 127.0.0.1:8080 ipv6only=bad; } }").unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/a.crt"), "{e}");
}

#[test]
fn a_failing_proxy_trusted_certificate_wins_over_a_later_reading_error() {
    let e = build_text("http { server { listen 127.0.0.1:8080; location / { proxy_pass https://127.0.0.1:8081; proxy_ssl_verify on; proxy_ssl_trusted_certificate /nonexistent/twinx-journal/ca.crt; } } server { listen 127.0.0.1:8082 ipv6only=bad; } }").unwrap_err();
    assert_eq!(e, "cannot load certificate \"/nonexistent/twinx-journal/ca.crt\": BIO_new_file() failed");
}
