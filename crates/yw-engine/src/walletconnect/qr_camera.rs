//! P0-16 (spec/15 §16, §12.2 ④; 2026-12-11 A7-3): the `WalletConnect` QR reader
//! ([`super::qr_decode`]) on camera frames — the Y plane of a phone camera pointed at a pairing QR
//! on another screen or on paper, made here: a perspective view of the code (a homography, not
//! only rotation), defocus blur, low contrast, sensor noise, uneven light and a reflection (a
//! bright spot over part of the code). Each frame is `decode_luma_text`'s input as the Android
//! scanner hands it over (`width × height` luma, top row first). The emulator half (the virtual
//! scene's poster) and the real camera (the owner's AND-Q1) are recorded in spec/09 §2.6.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    clippy::many_single_char_names,
    clippy::suboptimal_flops,
    clippy::too_many_lines
)]

use qrcodegen::{QrCode, QrCodeEcc};
use yw_core::secret::Zeroizing;

use super::qr_decode::{Gray, decode, decode_luma_text, first_pass_only, second_pass_only};

/// A pairing link of the usual length (the Reown documentation's example with an expiry and the
/// methods a dApp adds; public, its key opens nothing).
const LINK: &str = "wc:7f6e504bfad60b485450578e05678ed3e8e8c4751d3c6160be17160d63ec90f9@2?expiryTimestamp=1762430000&relay-protocol=irn&symKey=587d5484ce2a2a6ee3ba1962fdd7e8588e06200c46823bd18fbd67def96ad303&methods=wc_sessionPropose,wc_sessionAuthenticate";

/// How a frame is made.
#[derive(Clone, Copy)]
struct Shot {
    width: usize,
    height: usize,
    /// The code's corners (with its 4-module quiet zone) in the frame: top-left, top-right,
    /// bottom-right, bottom-left (a perspective view when it is no parallelogram).
    quad: [(f64, f64); 4],
    dark: f64,
    light: f64,
    background: f64,
    /// Box-blur radius, applied twice (about a Gaussian; 0: none).
    blur: usize,
    /// Peak of the sensor noise (± this, uniform).
    noise: f64,
    /// Light falling off from left to right (0: even; 0.4: the right edge at 60 %).
    falloff: f64,
    /// A reflection: centre, radius (pixels) and strength (added light at its centre).
    glare: Option<((f64, f64), f64, f64)>,
}

impl Shot {
    /// A square code of `side` pixels centred in a `width × height` frame.
    fn square(width: usize, height: usize, side: f64) -> Self {
        let (cx, cy) = (width as f64 / 2.0, height as f64 / 2.0);
        let half = side / 2.0;
        Self {
            width,
            height,
            quad: [
                (cx - half, cy - half),
                (cx + half, cy - half),
                (cx + half, cy + half),
                (cx - half, cy + half),
            ],
            dark: 25.0,
            light: 225.0,
            background: 120.0,
            blur: 0,
            noise: 0.0,
            falloff: 0.0,
            glare: None,
        }
    }
}

/// The square-to-quad homography (Heckbert): `(u, v)` in the unit square to the frame.
fn homography(quad: [(f64, f64); 4]) -> [f64; 8] {
    let [(x0, y0), (x1, y1), (x2, y2), (x3, y3)] = quad;
    let (dx1, dx2, dx3) = (x1 - x2, x3 - x2, x0 - x1 + x2 - x3);
    let (dy1, dy2, dy3) = (y1 - y2, y3 - y2, y0 - y1 + y2 - y3);
    let (g, h) = if dx3.abs() < 1e-12 && dy3.abs() < 1e-12 {
        (0.0, 0.0)
    } else {
        let det = dx1 * dy2 - dx2 * dy1;
        ((dx3 * dy2 - dx2 * dy3) / det, (dx1 * dy3 - dx3 * dy1) / det)
    };
    [
        x1 - x0 + g * x1,
        x3 - x0 + h * x3,
        x0,
        y1 - y0 + g * y1,
        y3 - y0 + h * y3,
        y0,
        g,
        h,
    ]
}

/// The frame point `(x, y)` back in the unit square (the inverse of [`homography`]).
fn to_square(m: &[f64; 8], x: f64, y: f64) -> (f64, f64) {
    let [a, b, c, d, e, f, g, h] = *m;
    // The adjugate of [[a b c] [d e f] [g h 1]].
    let (ia, ib, ic) = (e - f * h, c * h - b, b * f - c * e);
    let (id, ie, if_) = (f * g - d, a - c * g, c * d - a * f);
    let (ig, ih, ii) = (d * h - e * g, b * g - a * h, a * e - b * d);
    let w = ig * x + ih * y + ii;
    ((ia * x + ib * y + ic) / w, (id * x + ie * y + if_) / w)
}

/// The Y plane of `shot` of `qr` (2 × 2 supersampled, then blur, light, glare and noise).
fn frame(qr: &QrCode, shot: &Shot) -> Vec<u8> {
    let size = qr.size() as usize;
    let total = size as f64 + 8.0;
    let m = homography(shot.quad);
    let mut plane = vec![0.0_f64; shot.width * shot.height];
    for py in 0..shot.height {
        for px in 0..shot.width {
            let mut sum = 0.0;
            for (sx, sy) in [(0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75)] {
                let (u, v) = to_square(&m, px as f64 + sx, py as f64 + sy);
                sum += if (0.0..1.0).contains(&u) && (0.0..1.0).contains(&v) {
                    let (mx, my) = (u * total - 4.0, v * total - 4.0);
                    let dark = mx >= 0.0
                        && my >= 0.0
                        && (mx as usize) < size
                        && (my as usize) < size
                        && qr.get_module(mx as i32, my as i32);
                    if dark { shot.dark } else { shot.light }
                } else {
                    shot.background
                };
            }
            plane[py * shot.width + px] = sum / 4.0;
        }
    }
    for _ in 0..2 {
        if shot.blur > 0 {
            plane = box_blur(&plane, shot.width, shot.height, shot.blur);
        }
    }
    let mut seed = 0x9E37_79B9_u32;
    let mut out = Vec::with_capacity(plane.len());
    for (index, value) in plane.iter().enumerate() {
        let (x, y) = ((index % shot.width) as f64, (index / shot.width) as f64);
        let mut value = value * (1.0 - shot.falloff * x / shot.width as f64);
        if let Some(((gx, gy), radius, strength)) = shot.glare {
            let distance = ((x - gx).powi(2) + (y - gy).powi(2)).sqrt();
            if distance < radius {
                value += strength * (1.0 - distance / radius);
            }
        }
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let unit = f64::from(seed >> 8) / f64::from(1_u32 << 24);
        value += (unit * 2.0 - 1.0) * shot.noise;
        out.push(value.round().clamp(0.0, 255.0) as u8);
    }
    out
}

/// A separable box blur of radius `r` (edges clamped).
fn box_blur(plane: &[f64], width: usize, height: usize, r: usize) -> Vec<f64> {
    let pass = |source: &[f64], horizontal: bool| -> Vec<f64> {
        let mut out = vec![0.0; source.len()];
        for y in 0..height {
            for x in 0..width {
                let mut sum = 0.0;
                for k in -(r as i64)..=(r as i64) {
                    let (sx, sy) = if horizontal {
                        ((x as i64 + k).clamp(0, width as i64 - 1) as usize, y)
                    } else {
                        (x, (y as i64 + k).clamp(0, height as i64 - 1) as usize)
                    };
                    sum += source[sy * width + sx];
                }
                out[y * width + x] = sum / (2 * r + 1) as f64;
            }
        }
        out
    };
    pass(&pass(plane, true), false)
}

fn read(qr: &QrCode, shot: &Shot) -> Option<String> {
    let luma = Zeroizing::new(frame(qr, shot));
    decode_luma_text(shot.width, shot.height, luma).map(|text| text.as_str().to_owned())
}

fn code(ecc: QrCodeEcc) -> QrCode {
    QrCode::encode_text(LINK, ecc).unwrap()
}

/// The cases P0-16 names (spec/15 §16: 흐림·원근·반사·저대비), each alone and together, on
/// 640 × 480 frames with the code about 280 pixels wide (a phone held 20–30 cm from a laptop screen;
/// about 4 pixels a module) and on the scanner's preferred 1280 × 720 frames (the code about 500
/// pixels wide, about 7 a module), at the two error-correction levels dApps' modals use (the Reown
/// modal draws level M; L is the least a code may have).
///
/// Measured limits (2026-12-11, spec/15 §16 P0-16, recorded, not pinned so that a better reader
/// is no failure): at about 4 pixels a module, a keystone of more than about 7 % of the side
/// (20 of 280 pixels, both near sides) or a top edge narrowed by 14 % is not read, nor a box blur
/// of radius 2 applied twice (a defocus of about half a module); at about 5.5 pixels a module and
/// more that blur is read. The reader is the screenshot reader of spec/13 §6, unchanged (Windows
/// reads with it too): the scanner keeps reading frames until one is read, and its help asks for
/// the phone held square to the code and close enough that the code fills the frame.
/// 2026-12-14 (A7-15, spec/15 §18 134 (가)): those were the first pass's limits; the second pass
/// ([`p0_16_the_second_pass_reads_what_the_first_does_not`]) reads a keystone of up to about 20 %
/// at about 4.5 pixels a module and 30 % at 6–8, and the emulator's poster
/// (spec/15 §16 P0-16); the blur limit stays.
#[test]
fn p0_16_camera_frames_are_read() {
    let keystone = [
        (180.0, 100.0),
        (460.0, 115.0),
        (460.0, 365.0),
        (180.0, 380.0),
    ];
    let turned = [
        (200.0, 105.0),
        (465.0, 118.0),
        (455.0, 378.0),
        (190.0, 372.0),
    ];
    let base = Shot::square(640, 480, 280.0);
    let wide = Shot::square(1280, 720, 500.0);
    let cases: Vec<(&str, Shot)> = vec![
        ("frontal", base),
        (
            "keystone",
            Shot {
                quad: keystone,
                ..base
            },
        ),
        (
            "turned and tilted",
            Shot {
                quad: turned,
                ..base
            },
        ),
        ("blur 1", Shot { blur: 1, ..base }),
        (
            "low contrast",
            Shot {
                dark: 95.0,
                light: 150.0,
                background: 120.0,
                ..base
            },
        ),
        (
            "noise",
            Shot {
                noise: 25.0,
                ..base
            },
        ),
        (
            "uneven light",
            Shot {
                falloff: 0.45,
                ..base
            },
        ),
        (
            "reflection",
            Shot {
                glare: Some(((380.0, 170.0), 70.0, 160.0)),
                ..base
            },
        ),
        (
            "all together",
            Shot {
                quad: keystone,
                blur: 1,
                dark: 70.0,
                light: 170.0,
                noise: 15.0,
                falloff: 0.3,
                glare: Some(((400.0, 190.0), 45.0, 90.0)),
                ..base
            },
        ),
        ("1280 × 720 frontal", wide),
        ("1280 × 720 blur 2", Shot { blur: 2, ..wide }),
        (
            "1280 × 720 all together",
            Shot {
                quad: [
                    (390.0, 110.0),
                    (890.0, 130.0),
                    (890.0, 590.0),
                    (390.0, 610.0),
                ],
                blur: 2,
                dark: 70.0,
                light: 170.0,
                noise: 15.0,
                falloff: 0.3,
                glare: Some(((780.0, 250.0), 80.0, 90.0)),
                ..wide
            },
        ),
    ];
    let mut failed = Vec::new();
    for ecc in [QrCodeEcc::Low, QrCodeEcc::Medium] {
        let qr = code(ecc);
        for (name, shot) in &cases {
            if read(&qr, shot).as_deref() != Some(LINK) {
                failed.push(format!(
                    "{name} ({ecc:?}, version {})",
                    qr.version().value()
                ));
            }
        }
    }
    assert!(failed.is_empty(), "not read: {failed:?}");
}

/// What the reader does not read and must not misread: a code too blurred to resolve its
/// modules, and a frame with no code; neither gives any text.
#[test]
fn p0_16_unreadable_frames_give_nothing() {
    let qr = code(QrCodeEcc::Medium);
    let base = Shot::square(640, 480, 280.0);
    assert_eq!(read(&qr, &Shot { blur: 6, ..base }), None, "too blurred");
    let empty = Shot {
        quad: [(0.0, 0.0), (0.1, 0.0), (0.1, 0.1), (0.0, 0.1)],
        noise: 30.0,
        ..base
    };
    assert_eq!(read(&qr, &empty), None, "no code");
    // A luma plane of the wrong size is refused (and wiped).
    assert!(decode_luma_text(640, 480, Zeroizing::new(vec![0; 640 * 480 - 1])).is_none());
    assert!(decode_luma_text(0, 0, Zeroizing::new(Vec::new())).is_none());
}

// ----- the second pass (2026-12-14 A7-15, spec/15 §16 P0-16, §18 134 (가)) ---------------------

/// A code of `side` pixels centred in a `width × height` frame, seen from the side: its right edge
/// `keystone` times the side shorter (both ends), `stretch` times as wide as tall, turned by `turn`
/// degrees about its centre (the emulator's poster is seen so: the scene camera stands to one side
/// of the wall, and the sensor frame is turned against the screen).
fn seen(width: usize, height: usize, side: f64, keystone: f64, stretch: f64, turn: f64) -> Shot {
    let (cx, cy) = (width as f64 / 2.0, height as f64 / 2.0);
    let (half_x, half_y) = (side * stretch / 2.0, side / 2.0);
    let near = side * keystone / 2.0;
    let corners = [
        (-half_x, -half_y),
        (half_x, -half_y + near),
        (half_x, half_y - near),
        (-half_x, half_y),
    ];
    let (sin, cos) = turn.to_radians().sin_cos();
    Shot {
        quad: corners.map(|(x, y)| (cx + x * cos - y * sin, cy + x * sin + y * cos)),
        ..Shot::square(width, height, side)
    }
}

fn gray(qr: &QrCode, shot: &Shot) -> Gray {
    Gray::new(shot.width, shot.height, frame(qr, shot)).unwrap()
}

/// Frames like the emulator's (spec/15 §16 P0-16: the virtual scene's poster, version 10 at level L
/// and 11 at M, seen from the side, stretched, turned, blurred, with noise and uneven light), each
/// one the first pass does not read — so each case pins the second pass — and the reader reads.
/// The measured limits (2026-12-14, recorded, not pinned): a right edge up to about 20 % shorter at
/// about 4.5 pixels a module and 30 % at 6–8 (the first pass: about 12 %); a frame stretched 1.6 : 1
/// along one axis is read upright and, turned, about half the time (the first pass: never); the blur
/// limit of [`p0_16_camera_frames_are_read`] stays.
#[test]
fn p0_16_the_second_pass_reads_what_the_first_does_not() {
    let wide = |keystone, stretch, turn| seen(1280, 720, 500.0, keystone, stretch, turn);
    let cases: Vec<(&str, Shot)> = vec![
        ("1280 × 720 keystone 16 %", wide(0.16, 1.0, 0.0)),
        ("1280 × 720 keystone 30 %", wide(0.3, 1.0, 0.0)),
        (
            "1280 × 720 keystone 25 %, blur 2",
            Shot {
                blur: 2,
                ..wide(0.25, 1.0, 0.0)
            },
        ),
        ("1280 × 720 keystone 20 %, turned 90°", wide(0.2, 1.0, 90.0)),
        (
            "1280 × 720 keystone 20 %, turned 200°",
            wide(0.2, 1.0, 200.0),
        ),
        (
            "1280 × 720 keystone 18 %, stretched 0.8, turned 12°",
            wide(0.18, 0.8, 12.0),
        ),
        (
            "1280 × 720 keystone 20 %, all together",
            Shot {
                blur: 1,
                dark: 60.0,
                light: 190.0,
                noise: 12.0,
                falloff: 0.3,
                ..wide(0.2, 0.9, -8.0)
            },
        ),
        (
            "1280 × 720 small, keystone 25 %",
            seen(1280, 720, 380.0, 0.25, 1.0, 30.0),
        ),
        // As the emulator's preview draws the poster (spec/15 §16 P0-16, 2026-12-14): about 1.75
        // times as tall as wide, its finders foreshortened, its sides of different pixel lengths.
        (
            "1280 × 720 tall 1.75 : 1, keystone 8 %",
            seen(1280, 720, 640.0, 0.08, 0.57, 0.0),
        ),
        (
            "1280 × 720 tall 1.75 : 1, keystone 8 %, turned 20°",
            seen(1280, 720, 560.0, 0.08, 0.57, 20.0),
        ),
        (
            "1280 × 720 tall 1.67 : 1, keystone 12 %, blur 1",
            Shot {
                blur: 1,
                ..seen(1280, 720, 620.0, 0.12, 0.6, 0.0)
            },
        ),
        (
            "1280 × 720 wide 1.6 : 1, keystone 10 %",
            seen(1280, 720, 420.0, 0.1, 1.6, 0.0),
        ),
        (
            "640 × 480 keystone 16 %",
            seen(640, 480, 300.0, 0.16, 1.0, 0.0),
        ),
        (
            "640 × 480 keystone 20 %, blur 1",
            Shot {
                blur: 1,
                ..seen(640, 480, 300.0, 0.2, 1.0, 0.0)
            },
        ),
    ];
    let mut failed = Vec::new();
    for ecc in [QrCodeEcc::Low, QrCodeEcc::Medium] {
        let qr = code(ecc);
        assert!((10..=11).contains(&qr.version().value()));
        for (name, shot) in &cases {
            let gray = gray(&qr, shot);
            let first = first_pass_only(&gray);
            let read = decode(&gray);
            if first.is_some() || read.as_deref().map(Vec::as_slice) != Some(LINK.as_bytes()) {
                failed.push(format!(
                    "{name} ({ecc:?}): first pass {}, read {}",
                    first.is_some(),
                    read.is_some()
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Draws a finder pattern (7 × 7 modules of `module` pixels, top-left corner at `(x, y)`) into a
/// luma plane of `width` pixels a row.
fn finder(plane: &mut [u8], width: usize, (x, y): (usize, usize), module: usize) {
    for my in 0..7 {
        for mx in 0..7 {
            let ring = mx.min(my).min(6 - mx).min(6 - my);
            let value = if ring == 1 { 230 } else { 20 };
            for py in 0..module {
                for px in 0..module {
                    plane[(y + my * module + py) * width + x + mx * module + px] = value;
                }
            }
        }
    }
}

/// The second pass gives nothing where there is no code: a blank or noisy frame, three finder
/// patterns in a right angle with nothing between them (a triple whose format never reads) and
/// the same with data-like noise between them, and a code too blurred.
#[test]
fn p0_16_the_second_pass_gives_nothing_without_a_code() {
    let (width, height) = (640, 480);
    let blank = Gray::new(width, height, vec![200; width * height]).unwrap();
    assert!(second_pass_only(&blank).is_none());
    let mut seed = 0x2545_f491_u32;
    let mut noisy = vec![0_u8; width * height];
    for value in &mut noisy {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *value = (seed >> 24) as u8;
    }
    assert!(second_pass_only(&Gray::new(width, height, noisy.clone()).unwrap()).is_none());
    for between in [false, true] {
        let mut plane = if between {
            noisy.clone()
        } else {
            vec![230; width * height]
        };
        for corner in [(100, 60), (100 + 50 * 6, 60), (100, 60 + 50 * 6)] {
            finder(&mut plane, width, corner, 6);
        }
        let decoys = Gray::new(width, height, plane).unwrap();
        assert!(
            second_pass_only(&decoys).is_none(),
            "decoys, data between: {between}"
        );
        assert!(decode(&decoys).is_none());
    }
    let qr = code(QrCodeEcc::Medium);
    let blurred = gray(
        &qr,
        &Shot {
            blur: 6,
            ..seen(640, 480, 280.0, 0.2, 1.0, 0.0)
        },
    );
    assert!(second_pass_only(&blurred).is_none(), "too blurred");
}

/// Iterations: `YW_FUZZ_RUNS` when set to a positive number (the short smoke run of
/// `scripts/check.ps1`), otherwise 1,000,000 (spec/09 §2.4).
#[expect(
    clippy::disallowed_methods,
    reason = "the iteration count of a test tool; yw-engine itself never reads the environment"
)]
fn fuzz_runs() -> u32 {
    std::env::var("YW_FUZZ_RUNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&runs| runs > 0)
        .unwrap_or(1_000_000)
}

/// spec/09 §2.4 target `qr_second_pass` (2026-12-14 A7-15): the second pass on untrusted frames —
/// codes of versions 1–11 stretched 0.5–1.7 : 1 and seen through random quadrilaterals (also folded
/// and out of the frame),
/// blurred, noisy, with random rectangles painted over them and finder patterns scattered on them,
/// on frames of random size. Invariants: no panic; a read is exactly the code's text (never other
/// bytes); the whole reader reads at least what the second pass reads; some frames are read.
/// One frame for every 500 runs (each is a whole image): 41 in the gate's smoke run.
#[test]
#[ignore = "fuzz-lite (spec/09 §2.4): run with --ignored"]
fn fuzz_lite_qr_second_pass() {
    let texts = [
        "wc:fuzz@2?relay-protocol=irn",
        "HELLO 123",
        &LINK[..120],
        LINK,
    ];
    let codes: Vec<(QrCode, &str)> = texts
        .iter()
        .map(|text| (QrCode::encode_text(text, QrCodeEcc::Medium).unwrap(), *text))
        .collect();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    let mut unit = move || (next() >> 11) as f64 / (1_u64 << 53) as f64;
    let (mut frames, mut read) = (0_u32, 0_u32);
    for _ in 0..=fuzz_runs() / 500 {
        let (qr, text) = &codes[(unit() * codes.len() as f64) as usize % codes.len()];
        let width = 160 + (unit() * 360.0) as usize;
        let height = 120 + (unit() * 280.0) as usize;
        let side = width.min(height) as f64 * (0.4 + unit() * 0.7);
        let jitter = unit() * 0.4;
        let stretch = 0.5 + unit() * 1.2;
        let mut shot = seen(width, height, side, 0.0, stretch, unit() * 360.0);
        for corner in &mut shot.quad {
            corner.0 += (unit() - 0.5) * 2.0 * jitter * side;
            corner.1 += (unit() - 0.5) * 2.0 * jitter * side;
        }
        shot.blur = (unit() * 3.0) as usize;
        shot.noise = unit() * 40.0;
        let mut plane = frame(qr, &shot);
        for _ in 0..(unit() * 4.0) as usize {
            let (x, y) = (
                (unit() * width as f64) as usize,
                (unit() * height as f64) as usize,
            );
            let (w, h) = ((unit() * 60.0) as usize, (unit() * 60.0) as usize);
            let value = (unit() * 255.0) as u8;
            for py in y..(y + h).min(height) {
                for px in x..(x + w).min(width) {
                    plane[py * width + px] = value;
                }
            }
        }
        for _ in 0..(unit() * 3.0) as usize {
            let module = 1 + (unit() * 6.0) as usize;
            if width > module * 7 && height > module * 7 {
                let x = (unit() * (width - module * 7) as f64) as usize;
                let y = (unit() * (height - module * 7) as f64) as usize;
                finder(&mut plane, width, (x, y), module);
            }
        }
        let gray = Gray::new(width, height, plane).unwrap();
        frames += 1;
        let second = second_pass_only(&gray);
        if let Some(bytes) = &second {
            assert_eq!(
                bytes.as_slice(),
                text.as_bytes(),
                "the second pass read other bytes"
            );
            read += 1;
        }
        let whole = decode(&gray);
        if let Some(bytes) = &whole {
            assert_eq!(
                bytes.as_slice(),
                text.as_bytes(),
                "the reader read other bytes"
            );
        }
        assert!(
            second.is_none() || whole.is_some(),
            "the reader lost a second-pass read"
        );
    }
    assert!(frames > 0);
    // A long run must read some frames through the second pass (the smoke run is too short to ask).
    assert!(fuzz_runs() < 100_000 || read > 0, "no frame was read");
}
