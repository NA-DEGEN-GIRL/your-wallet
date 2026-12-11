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

use super::qr_decode::decode_luma_text;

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
