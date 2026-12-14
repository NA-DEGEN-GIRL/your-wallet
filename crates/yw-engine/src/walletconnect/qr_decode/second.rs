//! The QR reader's second pass (2026-12-14 A7-15, spec/15 §16 P0-16, §18 134 (가); spec/13 §6):
//! for camera frames, which the screenshot pass ([`super::decode`]'s first four tries) does not
//! read. It runs only when the first pass found nothing, so every image the first pass reads (a
//! Windows screenshot or clipboard picture included) gives the same result after the same work.
//!
//! What it does differently, each bounded by a fixed cap:
//! - more finder candidates ([`SCAN`]): the 24 most often seen finder patterns at least 14 pixels
//!   wide, foreshortened up to 2 : 1 (the first pass: 12 of any width, which a noisy background fills,
//!   foreshortened up to 1.5 : 1);
//! - more finder triples: every triple of them whose module sizes
//!   differ by up to [`MODULE_RATIO_MAX`] (the first pass: 1.5) and whose right angle is within
//!   [`RIGHT_MAX`] and sides within [`SIDES_MAX`] in pixels (the first pass: 0.25 each), each checked by
//!   a 1:1:3:1:1 cross-check of all three finders along the code's own two axes (a run of data
//!   modules seldom passes it) and kept only when its two sides counted in modules agree within
//!   [`MODULE_SIDES_MAX`] (so a code seen at an angle or a stretched frame is not refused for sides of
//!   different pixel lengths), at most [`TRIPLES_MAX`] of them tried, the best shaped first;
//! - a perspective-aware estimate of the bottom-right corner: a finder's width along an edge of the
//!   code is its module size there, and under perspective that size changes along the edge, so the
//!   ratio of the two finders' widths on each edge gives that edge's vanishing point; the corner is
//!   `(r_u·TR + r_v·BL − TL) / (r_u + r_v − 1)` with `r = √(m_near / m_far)` per edge (a
//!   parallelogram when both are 1) and the size is the edge length over `√(m_near·m_far)`;
//! - the bottom-right alignment pattern searched around its place under that perspective and kept
//!   only when a cross-check along both axes finds its 1:1:1:1:1 rings;
//! - sizes kept only when the format information (BCH, ≤ 3 bit errors, as [`super::Grid::format`])
//!   and, from version 7, the version information (BCH, ≤ 3) read there agree; a version read at
//!   another size adds that size, at most [`SIZES_MAX`] sizes a triple.
//!
//! The input is untrusted (a camera frame, a screenshot): no panic, no indexing, checked integer
//! arithmetic, and no allocation that grows with anything but the bounded image. The work on one
//! thresholded image is at most: one candidate scan (as one try of the first pass); the
//! 2 024 triples of 24 candidates checked for shape, each passing one with four run walks of at
//! most 2 × [`WALK_MAX`] samples; then at most [`TRIPLES_MAX`] triples × [`SIZES_MAX`] sizes, each
//! with two sparse grids of at most 177 × 177 cells (at most 70 cells sampled), an alignment search of at
//! most 25 × 25 positions × 25 samples and two run walks, and at most two sampled grids of at most
//! 177 × 177 modules with their Reed–Solomon correction. The second pass looks at two images.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use yw_core::secret::Zeroizing;

use super::{
    Bits, Candidate, Grid, Point, Scan, Transform, decode_grid, find_candidates_with, fl, ratio_ok,
    round_small, sample, version_code,
};

/// The second pass's finder-candidate scan: the 24 most often seen (the first pass: 12), at least 14
/// pixels across (2 a module; the first pass: any — a camera frame's noise makes patterns of
/// one-pixel modules), the column's run total within the row's total of it either way (a finder
/// foreshortened up to 2 : 1, a code seen at about 60° off square; the first pass: within half).
pub(super) const SCAN: Scan = Scan {
    keep: 24,
    min_total: 14,
    skew: 1.0,
};
/// Finder triples tried per image, at most (of the 2 024 triples of the 24 candidates of [`SCAN`]).
pub(super) const TRIPLES_MAX: usize = 12;
/// Code sizes tried per triple, at most.
pub(super) const SIZES_MAX: usize = 6;
/// Largest ratio of a triple's finder module sizes (the first pass: 1.5).
const MODULE_RATIO_MAX: f64 = 2.0;
/// Largest right-angle error of a triple (the first pass: 0.25).
const RIGHT_MAX: f64 = 0.4;
/// Largest difference of a triple's two sides in pixels (the first pass: 0.25), a coarse first
/// filter: a code seen at an angle, or a frame stretched along one axis, has sides of different
/// lengths in pixels but the same number of modules.
const SIDES_MAX: f64 = 0.6;
/// Largest difference of a triple's two sides counted in modules (each side over its own module
/// size, measured at its two finders along it), the shape that ranks the triples.
const MODULE_SIDES_MAX: f64 = 0.2;
/// Most one-pixel steps a run walk takes on each side of a pattern's centre.
const WALK_MAX: usize = 1_024;
/// The alignment search's radius around its predicted centre (modules) and the least of its 25
/// samples that must match.
const ALIGN_RADIUS: f64 = 4.0;
const ALIGN_SCORE_MIN: u32 = 22;
/// The alignment search's last position index on each axis: positions `−radius + n·step` for
/// `n` in `0..=ALIGN_STEPS` up to `radius`, so at most 25 × 25 by construction (2026-12-14 A7-15
/// review: before, a float loop `while offset <= radius`, which a non-finite radius never ended).
const ALIGN_STEPS: u32 = 24;
/// The smallest and largest code size (versions 1 and 40).
const SIZE_MIN: usize = 21;
const SIZE_MAX: usize = 177;

/// The second pass over `images` (the local, then the global threshold); the payload of the first
/// code read.
pub(super) fn decode(images: &[&Bits]) -> Option<Zeroizing<Vec<u8>>> {
    images.iter().find_map(|bits| try_bits(bits))
}

fn try_bits(bits: &Bits) -> Option<Zeroizing<Vec<u8>>> {
    let candidates = find_candidates_with(bits, SCAN);
    if candidates.len() < 3 {
        return None;
    }
    triples(bits, &candidates)
        .iter()
        .find_map(|triple| try_triple(bits, triple))
}

/// A unit vector from `from` to `to`.
fn unit(from: Point, to: Point) -> Option<(f64, f64)> {
    let length = from.distance(to);
    (length > 1.0).then(|| ((to.x - from.x) / length, (to.y - from.y) / length))
}

/// The lengths (one-pixel steps) of the runs through `center` along the unit vector `(dx, dy)`:
/// the centre run and the next two runs on each side, outermost first, as the first pass's
/// `cross_runs`. `None` when the centre is light or a run is longer than `max_run`.
fn runs_along(
    bits: &Bits,
    center: Point,
    (dx, dy): (f64, f64),
    max_run: usize,
) -> Option<[usize; 5]> {
    let at = |k: f64| bits.at(center.x + k * dx, center.y + k * dy);
    if at(0.0) != Some(true) {
        return None;
    }
    let walk = |sign: f64| -> Option<[usize; 3]> {
        let mut counts = [0_usize; 3];
        let mut state = 0_usize;
        let mut expected_dark = true;
        for step in 1..=WALK_MAX.min(max_run.saturating_mul(3)) {
            let Some(dark) = at(sign * fl(step)) else {
                // The outer run may end at the image border.
                return (state == 2 && counts.get(2).is_some_and(|count| *count > 0))
                    .then_some(counts);
            };
            if dark != expected_dark {
                state = state.checked_add(1)?;
                if state == 3 {
                    return Some(counts);
                }
                expected_dark = !expected_dark;
            }
            let slot = counts.get_mut(state)?;
            *slot = slot.checked_add(1)?;
            if *slot > max_run {
                return None;
            }
        }
        None
    };
    let [back_center, back_light, back_dark] = walk(-1.0)?;
    let [forward_center, forward_light, forward_dark] = walk(1.0)?;
    Some([
        back_dark,
        back_light,
        back_center.checked_add(forward_center)?.checked_add(1)?,
        forward_light,
        forward_dark,
    ])
}

/// A finder's width (pixels, its 7 modules) along the unit vector `along`, when its runs there
/// are 1:1:3:1:1.
fn finder_width(bits: &Bits, candidate: &Candidate, along: (f64, f64)) -> Option<f64> {
    let max_run = round_small(candidate.module * 6.0)?.max(4);
    let runs = runs_along(bits, candidate.center, along, max_run)?;
    ratio_ok(&runs)?;
    Some(runs.iter().copied().map(fl).sum())
}

/// A triple whose finders passed the cross-check along the code's axes.
struct Triple {
    /// Top-left, top-right, bottom-left finder centres.
    corners: [Point; 3],
    /// Module sizes (pixels): top-left and top-right along the top edge, top-left and
    /// bottom-left along the left edge.
    modules: [f64; 4],
    score: f64,
}

/// Every right-angle triple of `candidates` within the relaxed limits whose finders pass the
/// cross-check along both axes, best shaped first, at most [`TRIPLES_MAX`].
fn triples(bits: &Bits, candidates: &[Candidate]) -> Vec<Triple> {
    let mut out: Vec<Triple> = Vec::new();
    for (i, first) in candidates.iter().enumerate() {
        for (j, second) in candidates.iter().enumerate().skip(i.saturating_add(1)) {
            for third in candidates.iter().skip(j.saturating_add(1)) {
                if let Some(triple) = triple_of(bits, [first, second, third]) {
                    out.push(triple);
                }
            }
        }
    }
    out.sort_by(|a, b| a.score.total_cmp(&b.score));
    out.truncate(TRIPLES_MAX);
    out
}

fn triple_of(bits: &Bits, three: [&Candidate; 3]) -> Option<Triple> {
    let [first, second, third] = three;
    let modules = [first.module, second.module, third.module];
    let low = modules.iter().copied().fold(f64::MAX, f64::min);
    let high = modules.iter().copied().fold(0.0, f64::max);
    if low <= 0.0 || high / low > MODULE_RATIO_MAX {
        return None;
    }
    let module = (first.module + second.module + third.module) / 3.0;
    // The corner opposite the longest side is the top-left finder.
    let d12 = first.center.distance(second.center);
    let d13 = first.center.distance(third.center);
    let d23 = second.center.distance(third.center);
    let (top_left, p, q, long, s1, s2) = if d23 >= d12 && d23 >= d13 {
        (first, second, third, d23, d12, d13)
    } else if d13 >= d12 {
        (second, first, third, d13, d12, d23)
    } else {
        (third, first, second, d12, d13, d23)
    };
    if s1 < 10.0 * module || s2 < 10.0 * module {
        return None;
    }
    let squareness = (s1 - s2).abs() / s1.max(s2);
    let right = (long * long - s1 * s1 - s2 * s2).abs() / (long * long);
    if squareness > SIDES_MAX || right > RIGHT_MAX {
        return None;
    }
    // y grows downwards: (TR − TL) × (BL − TL) > 0 for the reading orientation.
    let cross = (p.center.x - top_left.center.x) * (q.center.y - top_left.center.y)
        - (p.center.y - top_left.center.y) * (q.center.x - top_left.center.x);
    let (top_right, bottom_left) = if cross > 0.0 { (p, q) } else { (q, p) };
    let along_top = unit(top_left.center, top_right.center)?;
    let along_left = unit(top_left.center, bottom_left.center)?;
    let widths = [
        finder_width(bits, top_left, along_top)?,
        finder_width(bits, top_right, along_top)?,
        finder_width(bits, top_left, along_left)?,
        finder_width(bits, bottom_left, along_left)?,
    ];
    let [top_left_u, top_right_u, top_left_v, bottom_left_v] = widths.map(|width| width / 7.0);
    // The sides in modules: each over the geometric mean of its two finders' module sizes along it
    // (under perspective the module size changes along the side; see [`try_triple`]).
    let span_u = top_left.center.distance(top_right.center) / (top_left_u * top_right_u).sqrt();
    let span_v = top_left.center.distance(bottom_left.center) / (top_left_v * bottom_left_v).sqrt();
    let module_sides = (span_u - span_v).abs() / span_u.max(span_v);
    if !module_sides.is_finite() || module_sides > MODULE_SIDES_MAX {
        return None;
    }
    Some(Triple {
        corners: [top_left.center, top_right.center, bottom_left.center],
        modules: [top_left_u, top_right_u, top_left_v, bottom_left_v],
        score: module_sides + right,
    })
}

/// `size` snapped to the nearest valid code size (`17 + 4·version`), as the first pass does.
fn snapped(estimate: usize) -> usize {
    match estimate.checked_rem(4) {
        Some(0) => estimate.saturating_add(1),
        Some(2) => estimate.saturating_sub(1),
        Some(3) => estimate.saturating_sub(2),
        _ => estimate,
    }
}

fn valid_size(size: usize) -> bool {
    (SIZE_MIN..=SIZE_MAX).contains(&size)
        && size
            .checked_sub(SIZE_MIN)
            .and_then(|rest| rest.checked_rem(4))
            == Some(0)
}

/// Module coordinates of the three finder centres and the bottom-right corner centre.
fn module_corners(size: usize) -> [Point; 4] {
    let far = fl(size) - 3.5;
    [
        Point { x: 3.5, y: 3.5 },
        Point { x: far, y: 3.5 },
        Point { x: far, y: far },
        Point { x: 3.5, y: far },
    ]
}

fn try_triple(bits: &Bits, triple: &Triple) -> Option<Zeroizing<Vec<u8>>> {
    let [top_left, top_right, bottom_left] = triple.corners;
    let [top_left_u, top_right_u, top_left_v, bottom_left_v] = triple.modules;
    // Each edge's perspective: the near/far module ratio's square root (1 when the edge is seen
    // square on).
    let ratio_u = (top_left_u / top_right_u).sqrt();
    let ratio_v = (top_left_v / bottom_left_v).sqrt();
    if !(0.5..=2.0).contains(&ratio_u) || !(0.5..=2.0).contains(&ratio_v) {
        return None;
    }
    let denominator = ratio_u + ratio_v - 1.0;
    if denominator < 0.25 {
        return None;
    }
    let bottom_right = Point {
        x: (ratio_u * top_right.x + ratio_v * bottom_left.x - top_left.x) / denominator,
        y: (ratio_u * top_right.y + ratio_v * bottom_left.y - top_left.y) / denominator,
    };
    let span_u = top_left.distance(top_right) / (top_left_u * top_right_u).sqrt();
    let span_v = top_left.distance(bottom_left) / (top_left_v * bottom_left_v).sqrt();
    let base = snapped(round_small(f64::midpoint(span_u, span_v) + 7.0)?);
    let mut sizes: Vec<usize> = Vec::with_capacity(SIZES_MAX);
    for size in [
        Some(base),
        base.checked_add(4),
        base.checked_sub(4),
        base.checked_add(8),
        base.checked_sub(8),
    ]
    .into_iter()
    .flatten()
    {
        if valid_size(size) && sizes.len() < SIZES_MAX {
            sizes.push(size);
        }
    }
    let mut index = 0_usize;
    while let Some(&size) = sizes.get(index) {
        index = index.saturating_add(1);
        let corners = [top_left, top_right, bottom_right, bottom_left];
        let transform = Transform::quad_to_quad(module_corners(size), corners);
        if size >= 45 {
            // Version 7 and up: the version blocks (next to the top-right and bottom-left finders)
            // must read as this size's version; one read as another version adds that size.
            match version_near(bits, &transform, size) {
                Some(read) if read == size => {}
                Some(read) => {
                    if !sizes.contains(&read) && sizes.len() < SIZES_MAX {
                        sizes.push(read);
                    }
                    continue;
                }
                None => continue,
            }
        }
        if !format_near(bits, &transform, size) {
            continue;
        }
        let mut transforms = Vec::with_capacity(2);
        if size >= 25
            && let Some(alignment) = find_alignment(bits, &transform, size)
        {
            let near = fl(size) - 6.5;
            let [first, second, _, fourth] = module_corners(size);
            transforms.push(Transform::quad_to_quad(
                [first, second, Point { x: near, y: near }, fourth],
                [top_left, top_right, alignment, bottom_left],
            ));
        }
        transforms.push(transform);
        for transform in transforms {
            let Some(dark) = sample(bits, &transform, size) else {
                continue;
            };
            if let Some(bytes) = decode_grid(&Grid { size, dark }) {
                return Some(bytes);
            }
        }
    }
    None
}

/// A `size × size` grid with only `cells` sampled through `transform` (the rest light).
fn sparse(
    bits: &Bits,
    transform: &Transform,
    size: usize,
    cells: impl Iterator<Item = (usize, usize)>,
) -> Option<Grid> {
    let mut dark = Zeroizing::new(vec![false; size.checked_mul(size)?]);
    for (x, y) in cells {
        let point = transform.apply(fl(x) + 0.5, fl(y) + 0.5);
        let index = y.checked_mul(size)?.checked_add(x)?;
        *dark.get_mut(index)? = bits.at(point.x, point.y)?;
    }
    Some(Grid { size, dark })
}

/// The format cells of both copies (the layout of [`super::Grid::format`]).
fn format_cells(size: usize) -> impl Iterator<Item = (usize, usize)> {
    let near = (0..9_usize).flat_map(|i| [(8, i), (i, 8)]);
    let far = (0..8_usize).flat_map(move |i| {
        let edge = size.saturating_sub(1).saturating_sub(i);
        [(edge, 8), (8, edge)]
    });
    near.chain(far).filter(move |&(x, y)| x < size && y < size)
}

/// Whether the format information read at `size` is within 3 bit errors of a valid code.
fn format_near(bits: &Bits, transform: &Transform, size: usize) -> bool {
    sparse(bits, transform, size, format_cells(size)).is_some_and(|grid| grid.format().is_some())
}

/// The code size whose version (7–40) is within 3 bit errors of either version block read at
/// `size`, nearest first.
fn version_near(bits: &Bits, transform: &Transform, size: usize) -> Option<usize> {
    let corner = size.checked_sub(11)?;
    let cells = (0..18_usize).flat_map(move |i| {
        let a = corner.saturating_add(i.checked_rem(3).unwrap_or(0));
        let b = i.checked_div(3).unwrap_or(0);
        [(a, b), (b, a)]
    });
    let grid = sparse(bits, transform, size, cells)?;
    let (mut first, mut second) = (0_u32, 0_u32);
    for i in 0..18_u32 {
        let offset = usize::try_from(i).ok()?;
        let a = corner.checked_add(offset.checked_rem(3)?)?;
        let b = offset.checked_div(3)?;
        first |= u32::from(grid.get(a, b)) << i;
        second |= u32::from(grid.get(b, a)) << i;
    }
    let mut best: Option<(u32, u32)> = None;
    for version in 7..=40_u32 {
        let code = version_code(version);
        let distance = (code ^ first)
            .count_ones()
            .min((code ^ second).count_ones());
        if best.is_none_or(|(_, known)| distance < known) {
            best = Some((version, distance));
        }
    }
    let (version, distance) = best?;
    if distance > 3 {
        return None;
    }
    usize::try_from(version)
        .ok()?
        .checked_mul(4)?
        .checked_add(17)
}

/// The bottom-right alignment pattern (centre module `(size − 6.5, size − 6.5)`) searched within
/// [`ALIGN_RADIUS`] modules of its place under `transform`, with the module vectors of that place
/// (perspective-correct), and kept only when its rings cross-check along both of them.
fn find_alignment(bits: &Bits, transform: &Transform, size: usize) -> Option<Point> {
    let center = fl(size) - 6.5;
    let expected = transform.apply(center, center);
    let unit_x = transform.apply(center + 1.0, center);
    let unit_y = transform.apply(center, center + 1.0);
    let (ux, uy) = (unit_x.x - expected.x, unit_x.y - expected.y);
    let (vx, vy) = (unit_y.x - expected.x, unit_y.y - expected.y);
    let module = f64::midpoint(ux.hypot(uy), vx.hypot(vy));
    if !module.is_finite() || module < 1.0 {
        return None;
    }
    let radius = module * ALIGN_RADIUS;
    let step = (module / 3.0).max(0.5);
    if !radius.is_finite() || !step.is_finite() {
        return None;
    }
    let offsets = (0..=ALIGN_STEPS)
        .map(|n| f64::from(n).mul_add(step, -radius))
        .take_while(|&offset| offset <= radius);
    let mut best: Option<(u32, f64, Point)> = None;
    for oy in offsets.clone() {
        for ox in offsets.clone() {
            let p = Point {
                x: expected.x + ox,
                y: expected.y + oy,
            };
            let mut score = 0_u32;
            for j in -2_i32..=2 {
                for i in -2_i32..=2 {
                    let (fi, fj) = (f64::from(i), f64::from(j));
                    let want_dark = i.abs().max(j.abs()) != 1;
                    if bits.at(p.x + fi * ux + fj * vx, p.y + fi * uy + fj * vy) == Some(want_dark)
                    {
                        score = score.saturating_add(1);
                    }
                }
            }
            let distance = ox.hypot(oy);
            let better = match best {
                None => true,
                Some((known, known_distance, _)) => {
                    score > known || (score == known && distance < known_distance)
                }
            };
            if better {
                best = Some((score, distance, p));
            }
        }
    }
    let (score, _, found) = best?;
    (score >= ALIGN_SCORE_MIN
        && rings_cross_check(bits, found, (ux, uy), module)
        && rings_cross_check(bits, found, (vx, vy), module))
    .then_some(found)
}

/// Whether the runs through an alignment pattern's centre along `vector` (one module long) are
/// its dark centre, light ring and dark ring, each about one module.
fn rings_cross_check(bits: &Bits, center: Point, (x, y): (f64, f64), module: f64) -> bool {
    let length = x.hypot(y);
    if !length.is_finite() || length <= 0.0 {
        return false;
    }
    let Some(max_run) = round_small(module * 3.0) else {
        return false;
    };
    let Some(runs) = runs_along(bits, center, (x / length, y / length), max_run.max(3)) else {
        return false;
    };
    let tolerance = (module * 0.75).max(1.5);
    let [outer_left, inner_left, middle, inner_right, outer_right] = runs.map(fl);
    // The outer runs are the dark ring: at least about a module (a dark data module may join it).
    (inner_left - module).abs() < tolerance
        && (middle - module).abs() < tolerance
        && (inner_right - module).abs() < tolerance
        && outer_left > module - tolerance
        && outer_right > module - tolerance
}

#[cfg(test)]
mod tests {
    use super::{Bits, Transform, Zeroizing, find_alignment};

    /// 2026-12-14 A7-15 review: the alignment search ends for any module size its transform gives,
    /// an infinite radius included (before, a float loop that `−∞ + step` never left).
    #[test]
    fn the_alignment_search_ends_for_any_module_size() {
        let bits = Bits {
            width: 8,
            height: 8,
            dark: Zeroizing::new(vec![false; 64]),
        };
        // size 7: the alignment centre is module 0.5, so the scale stays finite there while
        // four modules of it (the radius) overflow to +∞.
        for scale in [5e307, 1e300, 1e9] {
            let transform = Transform([scale, 0.0, 0.0, 0.0, scale, 0.0, 0.0, 0.0, 1.0]);
            assert!(find_alignment(&bits, &transform, 7).is_none());
        }
    }
}
