use super::*;
use super::super::journal::{replay, Block, Event, Load, Phase};
use super::super::{log, main, quic, shm, ssl, zone};

#[test]
fn replay_stops_at_the_first_failing_load() {
    let file = |name: &str, at: &str| Load::File(quic::Load { path: PathBuf::from(format!("/nonexistent/twinx-journal/{name}")), at: at.to_string(), key: Default::default() });
    let journal = vec![
        Event::Load(Phase::Directive, Load::Log(log::Load)),
        Event::Load(Phase::BlockEnd(Block::Http), Load::Tls(ssl::Load)),
        Event::Load(Phase::Directive, file("first", "a.conf:3")),
        Event::Load(Phase::CycleEnd, file("second", "a.conf:4")),
        Event::Refused { at: "a.conf:5".to_string(), message: "refused".to_string() },
    ];
    let e = replay(journal).unwrap_err();
    assert!(e.contains("/nonexistent/twinx-journal/first") && e.ends_with(" in a.conf:3"), "{e}");
}

#[test]
fn replay_runs_every_load_and_returns_a_refusal_at_its_place() {
    let module = std::env::temp_dir().join(format!("twinx-journal-{}.so", std::process::id()));
    std::fs::write(&module, [b"\x7fELF".as_slice(), &[0; 60]].concat()).unwrap();
    let journal = vec![
        Event::Load(Phase::Directive, Load::Shm(shm::Load)),
        Event::Load(Phase::BlockEnd(Block::Stream), Load::Zone(zone::Load)),
        Event::Load(Phase::BlockEnd(Block::Mail), Load::Module(main::Load { path: module.clone(), at: "a.conf:4".to_string() })),
        Event::Refused { at: "a.conf:5".to_string(), message: "refused".to_string() },
        Event::Load(Phase::Directive, Load::File(quic::Load { path: PathBuf::from("/nonexistent/twinx-journal/x"), at: "a.conf:6".to_string(), key: Default::default() })),
    ];
    assert_eq!(replay(journal).unwrap_err(), "refused in a.conf:5");
    assert_eq!(replay(Vec::new()), Ok(()));
    let _ = std::fs::remove_file(&module);
}
