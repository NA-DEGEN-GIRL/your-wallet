use yw_core::lang::Lang;
use yw_core::secret::Zeroizing;
use yw_engine::cmd::WcNote;
use yw_engine::walletconnect::pairing::{PairFail, PairFrom};

use super::{
    End, FRAME_ANSWER_MAX, FRAME_WAIT_MS, INPUT_MAX, OPEN_WAIT_MS, SCAN_MS, SERIAL_BASE, ScanHost,
    ScanInput, decode, frame_of, link_in_frame,
};
use crate::io_request::{IoBroker, status};

const LINK: &str = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303";

/// A `width × height` frame (Java's answer layout) with `text`'s QR code drawn upright in the
/// middle at `module` pixels a module (a quiet zone of 4), dark 30 on light 220.
pub(crate) fn frame(text: &str, width: u16, height: u16, module: usize) -> Zeroizing<Vec<u8>> {
    let qr = yw_engine::screen::qr::encode(text).unwrap();
    let size = usize::try_from(qr.size()).unwrap();
    let (w, h) = (usize::from(width), usize::from(height));
    let span = (size + 8) * module;
    let (left, top) = ((w - span) / 2, (h - span) / 2);
    let mut body = Zeroizing::new(Vec::with_capacity(4 + w * h));
    body.extend_from_slice(&width.to_le_bytes());
    body.extend_from_slice(&height.to_le_bytes());
    for y in 0..h {
        for x in 0..w {
            let inside = x >= left && y >= top && x < left + span && y < top + span;
            let dark = inside && {
                let (mx, my) = ((x - left) / module, (y - top) / module);
                (4..size + 4).contains(&mx)
                    && (4..size + 4).contains(&my)
                    && qr.module(
                        i32::try_from(mx - 4).unwrap(),
                        i32::try_from(my - 4).unwrap(),
                    )
            };
            body.push(if dark { 30 } else { 220 });
        }
    }
    body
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

#[test]
fn the_inputs_are_strict() {
    assert_eq!(
        decode(br#"{"t":"q_ready","serial":5,"win":1,"secure":true}"#),
        Some(ScanInput::Ready {
            serial: 5,
            win: 1,
            secure: true
        })
    );
    assert_eq!(
        decode(br#"{"t":"q_got","win":1,"id":9}"#),
        Some(ScanInput::Got { win: 1, id: 9 })
    );
    for (word, why) in [
        ("cancel", End::Cancel),
        ("denied", End::Denied),
        ("no_camera", End::NoCamera),
        ("failed", End::Failed),
        ("gone", End::Gone),
    ] {
        let input = format!(r#"{{"t":"q_end","serial":5,"win":0,"why":"{word}"}}"#);
        assert_eq!(
            decode(input.as_bytes()),
            Some(ScanInput::End {
                serial: 5,
                win: 0,
                why
            })
        );
    }
    for bad in [
        &br#"{"t":"q_ready","serial":5,"win":0,"secure":true}"#[..],
        br#"{"t":"q_ready","serial":5,"win":1}"#,
        br#"{"t":"q_got","win":1,"id":9,"text":"wc:a"}"#,
        br#"{"t":"q_got","win":1,"id":-9}"#,
        br#"{"t":"q_end","serial":5,"win":0,"why":"other"}"#,
        br#"{"t":"q_frame","win":1,"w":640}"#,
        br#"{"t":"q_got","win":1,"id":9"#,
    ] {
        assert_eq!(decode(bad), None, "{}", String::from_utf8_lossy(bad));
    }
    let mut long = br#"{"t":"q_got","win":1,"id":9}"#.to_vec();
    long.splice(1..1, b" ".repeat(INPUT_MAX).iter().copied());
    assert_eq!(decode(&long), None);
}

#[test]
fn a_frame_is_exactly_its_stated_size() {
    let body = frame(LINK, 640, 480, 4);
    let (w, h, luma) = frame_of(&body).unwrap();
    assert_eq!((w, h, luma.len()), (640, 480, 640 * 480));
    assert_eq!(
        link_in_frame(&body).as_deref().map(String::as_str),
        Some(LINK)
    );
    let mut short = body.to_vec();
    short.pop();
    assert!(frame_of(&short).is_none());
    let mut long = body.to_vec();
    long.push(0);
    assert!(frame_of(&long).is_none());
    for (w, h) in [(63_u16, 480_u16), (640, 63), (1921, 480), (1920, 1081)] {
        let mut head = w.to_le_bytes().to_vec();
        head.extend_from_slice(&h.to_le_bytes());
        head.resize(4 + usize::from(w) * usize::from(h), 0);
        assert!(frame_of(&head).is_none(), "{w}x{h}");
    }
    assert!(frame_of(&[1, 2, 3]).is_none());
    assert_eq!(FRAME_ANSWER_MAX, 4 + 1920 * 1080);
    // A QR code that is not a pairing link prefills nothing; a frame with no code neither.
    assert!(link_in_frame(&frame("https://example.com/", 640, 480, 4)).is_none());
    let mut blank = 640_u16.to_le_bytes().to_vec();
    blank.extend_from_slice(&480_u16.to_le_bytes());
    blank.resize(4 + 640 * 480, 128);
    assert!(link_in_frame(&blank).is_none());
}

fn note_link(note: &WcNote) -> Option<(PairFrom, &str)> {
    match note {
        WcNote::Prefill { from, link } => Some((*from, link.as_str())),
        _ => None,
    }
}

fn note_fail(note: &WcNote) -> Option<PairFail> {
    match note {
        WcNote::Failed { why, .. } => Some(*why),
        _ => None,
    }
}

#[test]
fn a_scan_opens_secure_reads_frames_and_ends_on_a_link() {
    let broker = IoBroker::new();
    let mut host = ScanHost::new();
    let mut frames = Vec::new();
    host.ask(Some(&broker), Lang::Ko, 1_000, &mut frames);
    let serial = SERIAL_BASE + 1;
    let open = String::from_utf8(frames.remove(0)).unwrap();
    assert!(
        open.starts_with(&format!(r#"{{"t":"q_open","serial":{serial},"#)),
        "{open}"
    );
    assert!(open.contains("WalletConnect QR"));
    // A ready of another serial, or not secure, opens nothing.
    assert!(
        host.input(
            ScanInput::Ready {
                serial: serial + 1,
                win: 1,
                secure: true
            },
            Some(&broker),
            1_100,
            &mut frames
        )
        .is_none()
    );
    assert_eq!(host.open_win(), None);
    assert_eq!(
        frames.remove(0),
        format!(r#"{{"t":"q_close","serial":{}}}"#, serial + 1).into_bytes()
    );
    let note = host.input(
        ScanInput::Ready {
            serial,
            win: 2,
            secure: true,
        },
        Some(&broker),
        1_200,
        &mut frames,
    );
    assert!(note.is_none());
    assert_eq!(host.open_win(), Some(2));
    let first = id_in(&frames.remove(0));
    // An empty frame: the next one is asked.
    let mut blank = 640_u16.to_le_bytes().to_vec();
    blank.extend_from_slice(&480_u16.to_le_bytes());
    blank.resize(4 + 640 * 480, 128);
    assert!(broker.complete(first, status::OK, Zeroizing::new(blank)));
    assert!(
        host.input(
            ScanInput::Got { win: 2, id: first },
            Some(&broker),
            1_300,
            &mut frames
        )
        .is_none()
    );
    let second = id_in(&frames.remove(0));
    assert_ne!(first, second);
    // A late or foreign answer is nothing.
    assert!(
        host.input(
            ScanInput::Got { win: 2, id: first },
            Some(&broker),
            1_400,
            &mut frames
        )
        .is_none()
    );
    assert!(
        host.input(
            ScanInput::Got { win: 3, id: second },
            Some(&broker),
            1_400,
            &mut frames
        )
        .is_none()
    );
    assert!(frames.is_empty());
    // The frame with the code: the link, and the window closes.
    assert!(broker.complete(second, status::OK, frame(LINK, 640, 480, 4)));
    let note = host
        .input(
            ScanInput::Got { win: 2, id: second },
            Some(&broker),
            1_500,
            &mut frames,
        )
        .unwrap();
    assert_eq!(note_link(&note), Some((PairFrom::Camera, LINK)));
    assert_eq!(
        frames,
        [format!(r#"{{"t":"q_close","serial":{serial}}}"#).into_bytes()]
    );
    assert!(!host.busy());
    assert_eq!(broker.waiting(), 0);
    assert!(!format!("{note:?}").contains("symKey"));
}

#[test]
fn a_scan_ends_by_its_window_its_time_and_a_lock() {
    let broker = IoBroker::new();
    let mut host = ScanHost::new();
    let mut frames = Vec::new();
    // No ready in time.
    host.ask(Some(&broker), Lang::En, 0, &mut frames);
    assert!(
        host.tick(Some(&broker), OPEN_WAIT_MS - 1, &mut frames)
            .is_none()
    );
    let note = host.tick(Some(&broker), OPEN_WAIT_MS, &mut frames).unwrap();
    assert_eq!(note_fail(&note), Some(PairFail::Refused));
    assert!(!host.busy());
    // Not secure: closed, refused.
    host.ask(Some(&broker), Lang::En, 0, &mut frames);
    let serial = SERIAL_BASE + 2;
    let note = host
        .input(
            ScanInput::Ready {
                serial,
                win: 1,
                secure: false,
            },
            Some(&broker),
            10,
            &mut frames,
        )
        .unwrap();
    assert_eq!(note_fail(&note), Some(PairFail::Refused));
    assert!(!host.busy());
    // Ends from Java: a refused permission, no camera, a cancel (nothing said).
    for (why, said) in [
        (End::Denied, Some(PairFail::CameraDenied)),
        (End::NoCamera, Some(PairFail::NoCamera)),
        (End::Failed, Some(PairFail::Refused)),
        (End::Cancel, None),
        (End::Gone, None),
    ] {
        host.ask(Some(&broker), Lang::En, 0, &mut frames);
        let serial = host.asked.unwrap().serial;
        let note = host.input(
            ScanInput::End {
                serial,
                win: 0,
                why,
            },
            Some(&broker),
            5,
            &mut frames,
        );
        assert_eq!(note.as_ref().and_then(note_fail), said, "{why:?}");
        assert!(!host.busy());
    }
    // The time runs out; a frame Java never answered is asked again first.
    host.ask(Some(&broker), Lang::En, 0, &mut frames);
    let serial = host.asked.unwrap().serial;
    frames.clear();
    let _ = host.input(
        ScanInput::Ready {
            serial,
            win: 9,
            secure: true,
        },
        Some(&broker),
        100,
        &mut frames,
    );
    let first = id_in(&frames.remove(0));
    assert!(
        host.tick(Some(&broker), 100 + FRAME_WAIT_MS, &mut frames)
            .is_none()
    );
    let again = id_in(&frames.remove(0));
    assert_ne!(first, again);
    assert!(
        !broker.complete(first, status::OK, frame(LINK, 640, 480, 4)),
        "forgotten"
    );
    let note = host
        .tick(Some(&broker), 100 + SCAN_MS, &mut frames)
        .unwrap();
    assert_eq!(note_fail(&note), Some(PairFail::NotFound));
    assert!(!host.busy());
    assert_eq!(broker.waiting(), 0);
    // A lock (or the background) closes it with nothing said.
    host.ask(Some(&broker), Lang::En, 0, &mut frames);
    frames.clear();
    host.close(Some(&broker), &mut frames);
    assert_eq!(frames.len(), 1);
    assert!(!host.busy());
}
