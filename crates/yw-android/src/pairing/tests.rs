use yw_core::secret::Zeroizing;
use yw_engine::cmd::WcNote;
use yw_engine::walletconnect::pairing::{PairFail, PairFrom};

use super::{ANSWER_MAX, INPUT_MAX, PairInput, PairingHost, WAIT_MS, decode, links_frame, note_of};
use crate::io_request::{IoBroker, IoError, status};

const LINK: &str = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303";

fn utf16le(text: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(text.encode_utf16().flat_map(u16::to_le_bytes).collect())
}

fn id_in(frame: &[u8]) -> u64 {
    let value = yw_json::parse(frame, &yw_json::Limits::REQUEST).unwrap();
    value
        .as_object()
        .unwrap()
        .get("id")
        .unwrap()
        .as_number()
        .unwrap()
        .as_u64()
        .unwrap()
}

fn link_of(note: &WcNote) -> Option<(PairFrom, &str)> {
    match note {
        WcNote::Prefill { from, link } => Some((*from, link.as_str())),
        _ => None,
    }
}

fn failed(note: &WcNote) -> Option<(PairFrom, PairFail)> {
    match note {
        WcNote::Failed { from, why } => Some((*from, *why)),
        _ => None,
    }
}

#[test]
fn the_inputs_are_strict() {
    assert_eq!(
        decode(br#"{"t":"wc_offer","from":"app"}"#),
        Some(PairInput::Offer(PairFrom::OtherApp))
    );
    assert_eq!(
        decode(br#"{"t":"wc_offer","from":"browser"}"#),
        Some(PairInput::Offer(PairFrom::Browser))
    );
    assert_eq!(decode(br#"{"t":"wc_got","id":7}"#), Some(PairInput::Got(7)));
    assert_eq!(
        decode(br#"{"t":"wc_links","on":true}"#),
        Some(PairInput::Links(true))
    );
    for bad in [
        &br#"{"t":"wc_offer","from":"paste"}"#[..],
        br#"{"t":"wc_offer","from":"camera"}"#,
        br#"{"t":"wc_offer"}"#,
        br#"{"t":"wc_got","id":-1}"#,
        br#"{"t":"wc_got","id":1,"text":"wc:a@2"}"#,
        br#"{"t":"wc_got","id":"1"}"#,
        br#"{"t":"wc_links","on":1}"#,
        br#"{"t":"wc_link","url":"wc:a@2"}"#,
        br#"{"t":"wc_offer","from":"app","link":"wc:a@2"}"#,
        br#"{"t":"wc_got","id":1,"id":2}"#,
        b"{\"t\":\"wc_got\",\"id\":1",
    ] {
        assert_eq!(decode(bad), None, "{}", String::from_utf8_lossy(bad));
    }
    let mut long = br#"{"t":"wc_got","id":1}"#.to_vec();
    long.splice(1..1, b" ".repeat(INPUT_MAX).iter().copied());
    assert_eq!(decode(&long), None, "past the bound");
}

#[test]
fn an_answer_becomes_a_link_or_a_reason() {
    let note = note_of(PairFrom::Paste, Ok(utf16le(&format!("  {LINK}\n"))));
    assert_eq!(link_of(&note), Some((PairFrom::Paste, LINK)));
    for (answer, why) in [
        (Ok(Zeroizing::new(Vec::new())), PairFail::Empty),
        (Ok(utf16le("hello")), PairFail::NotLink),
        (Ok(utf16le("https://example.org/wc:")), PairFail::NotLink),
        (Ok(Zeroizing::new(vec![0x77, 0, 0x63])), PairFail::Refused),
        (Err(IoError::Status(status::CLIP_EMPTY)), PairFail::Empty),
        (
            Err(IoError::Status(status::CLIP_TOO_LONG)),
            PairFail::TooLong,
        ),
        (
            Err(IoError::Status(status::CLIP_REFUSED)),
            PairFail::Refused,
        ),
        (Err(IoError::Timeout), PairFail::Refused),
    ] {
        assert_eq!(
            failed(&note_of(PairFrom::OtherApp, answer)),
            Some((PairFrom::OtherApp, why))
        );
    }
    let long = format!("wc:{}", "a".repeat(2_046));
    assert_eq!(
        failed(&note_of(PairFrom::Browser, Ok(utf16le(&long)))),
        Some((PairFrom::Browser, PairFail::TooLong))
    );
    // No Debug of a note shows the link.
    assert!(!format!("{note:?}").contains("symKey"));
}

#[test]
fn a_hand_over_is_taken_once_for_its_own_id() {
    let broker = IoBroker::new();
    let mut host = PairingHost::new();
    let mut frames = Vec::new();
    assert!(
        host.ask(Some(&broker), PairFrom::Paste, 1_000, &mut frames)
            .is_none()
    );
    let id = id_in(&frames[0]);
    assert_eq!(
        frames,
        [format!(r#"{{"t":"wc_paste","id":{id}}}"#).into_bytes()]
    );
    assert_eq!(broker.answer_limit(id), ANSWER_MAX);
    // A foreign id is no answer; the right one is taken once.
    assert!(host.got(Some(&broker), id + 1).is_none());
    assert!(broker.complete(id, status::OK, utf16le(LINK)));
    let note = host.got(Some(&broker), id).unwrap();
    assert_eq!(link_of(&note), Some((PairFrom::Paste, LINK)));
    assert!(host.got(Some(&broker), id).is_none(), "taken once");
    assert_eq!(broker.waiting(), 0);
    // An offer asks with `wc_read`; a newer ask forgets the older one, whose answer is dropped.
    frames.clear();
    host.ask(Some(&broker), PairFrom::OtherApp, 2_000, &mut frames);
    let first = id_in(&frames[0]);
    host.ask(Some(&broker), PairFrom::Browser, 2_100, &mut frames);
    let second = id_in(&frames[1]);
    assert_ne!(first, second);
    assert!(
        frames[0].starts_with(br#"{"t":"wc_read","#)
            && frames[1].starts_with(br#"{"t":"wc_read","#)
    );
    assert!(
        !broker.complete(first, status::OK, utf16le(LINK)),
        "forgotten"
    );
    assert!(host.got(Some(&broker), first).is_none());
    // The wait runs out: nothing came, and the late answer is dropped.
    assert!(host.tick(Some(&broker), 2_100 + WAIT_MS - 1).is_none());
    let note = host.tick(Some(&broker), 2_100 + WAIT_MS).unwrap();
    assert_eq!(failed(&note), Some((PairFrom::Browser, PairFail::Refused)));
    assert!(!broker.complete(second, status::OK, utf16le(LINK)));
    // The lock forgets a waiting one.
    host.ask(Some(&broker), PairFrom::Paste, 3_000, &mut frames);
    host.clear(Some(&broker));
    assert!(!host.waiting());
    assert_eq!(broker.waiting(), 0);
    // Without a broker nothing is asked and the wallet hears why.
    let mut unasked = Vec::new();
    let note = host
        .ask(None, PairFrom::Paste, 4_000, &mut unasked)
        .unwrap();
    assert!(unasked.is_empty());
    assert_eq!(failed(&note), Some((PairFrom::Paste, PairFail::Refused)));
}

#[test]
fn the_switch_frame_names_only_its_state() {
    assert_eq!(links_frame(true), br#"{"t":"wc_links","on":true}"#);
    assert_eq!(links_frame(false), br#"{"t":"wc_links","on":false}"#);
}
