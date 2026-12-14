//! Randomness (spec/02 §1). The only OS call in yw-core is `getrandom::fill` here.
//!
//! Fail-closed: a failed or stuck draw aborts the whole operation with
//! [`KeyError::RandomnessUnavailable`]; there is no retry inside the operation and no fallback
//! source. Injection of a [`RandomSource`] is `pub(crate)` only (`*_with` functions); public
//! functions always use [`OsRandom`].
//!
//! 2026-12-13 (A7-13, spec/02 §1.1, RNG review F-01/F-02): every key, nonce, IV, salt, challenge
//! and identifier of every crate is drawn through the checked helpers here ([`fill_checked`],
//! [`random_secret`], [`random_bytes`], and the crate-private `*_with` ones): a draw whose bytes
//! are all equal or that repeats an 8-byte block is refused ([`looks_stuck`]), and every OS draw
//! of at least [`REPEAT_MIN_LEN`] bytes is refused when it starts like the OS draw before it
//! ([`RepeatGuard`]). Before, the public `fill_random` handed out raw OS bytes and only the vault's
//! secrets, salts and nonces had the all-equal check, so a source stuck while it reported success
//! could make a `YWK2` file key and nonce, a `WalletConnect` key or IV or a `YubiKey` management
//! key. Source check (yw-app `card_pcsc`): `every_random_draw_is_checked`.

use core::sync::atomic::{AtomicU64, Ordering};

use secp256k1::{All, Secp256k1};
use zeroize::{Zeroize, Zeroizing};

use crate::error::KeyError;

/// Attempts for a non-zero 16-byte identifier before giving up (archive `fill_random_nonzero`).
const NONZERO_ID_ATTEMPTS: usize = 4;
/// Bound on rejection-sampling rounds; each round is accepted with probability above 1/2.
const BELOW_ATTEMPTS: usize = 128;
/// The shortest draw [`RepeatGuard`] compares (a 12-byte IV; shorter draws — a 4-byte
/// `WebSocket` mask, a 4-byte sample of [`random_below`] — repeat by chance too often).
pub const REPEAT_MIN_LEN: usize = 12;
/// The block [`looks_stuck`] compares within one draw.
const BLOCK: usize = 8;

/// A source of random bytes.
pub(crate) trait RandomSource {
    /// Fills `out` completely or fails.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), KeyError>;
}

/// The OS CSPRNG (`getrandom`, Windows `ProcessPrng`), behind the process-wide [`RepeatGuard`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct OsRandom;

/// The repeat check of every OS draw of the process (2026-12-13 A7-13).
static OS_GUARD: RepeatGuard = RepeatGuard::new();

impl RandomSource for OsRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), KeyError> {
        let filled = getrandom::fill(out)
            .map_err(|_| KeyError::RandomnessUnavailable)
            .and_then(|()| OS_GUARD.admit(out));
        if filled.is_err() {
            out.zeroize();
        }
        filled
    }
}

/// Refuses a draw that starts like the draw before it (2026-12-13 A7-13, spec/02 §1.1): a source
/// that reports success but hands out the same stream again on two consecutive draws in a live
/// process (a state that does not move between them) would otherwise repeat a key or nonce in two
/// places. It cannot see a restored VM or process snapshot, which restores the guard with it
/// (2026-12-14 A7-13 review: before, this said it caught one). It keeps one 64-bit
/// fingerprint, `SHA-256("yw.rng.repeat.v1" ‖ first 12 bytes)`, never the bytes themselves, and
/// compares only draws of at least [`REPEAT_MIN_LEN`] bytes, so an honest source trips it with
/// probability 2^-64 at most per draw.
#[derive(Debug)]
pub(crate) struct RepeatGuard {
    last: AtomicU64,
}

impl RepeatGuard {
    /// A guard that has seen nothing.
    pub(crate) const fn new() -> Self {
        Self {
            last: AtomicU64::new(0),
        }
    }

    /// Records `draw` and refuses it when it starts like the one recorded before.
    pub(crate) fn admit(&self, draw: &[u8]) -> Result<(), KeyError> {
        let Some(head) = draw.get(..REPEAT_MIN_LEN) else {
            return Ok(());
        };
        let mut tagged = Zeroizing::new([0_u8; 17 + REPEAT_MIN_LEN]);
        for (slot, byte) in tagged
            .iter_mut()
            .zip(b"yw.rng.repeat.v1\0".iter().chain(head))
        {
            *slot = *byte;
        }
        let digest = crate::codec::sha256(tagged.as_ref());
        let mut first = [0_u8; 8];
        for (slot, byte) in first.iter_mut().zip(digest.iter()) {
            *slot = *byte;
        }
        // Never 0, the value of a guard that has seen nothing.
        let fingerprint = u64::from_le_bytes(first) | 1;
        if self.last.swap(fingerprint, Ordering::SeqCst) == fingerprint {
            return Err(KeyError::RandomnessUnavailable);
        }
        Ok(())
    }
}

/// Whether one draw looks like a stuck source (2026-12-13 A7-13, spec/02 §1.1): from 8 bytes on,
/// all bytes equal (all zero included); from 16 bytes on, also two equal 8-byte blocks. An honest
/// source does that with probability below 2^-56 (2^-58 for 32 bytes); shorter draws are not
/// judged. Before 2026-12-13 only the all-equal check, and only for the vault's 32-byte secrets
/// and its 16/24-byte salts and nonces.
#[must_use]
pub fn looks_stuck(draw: &[u8]) -> bool {
    if draw.len() < BLOCK {
        return false;
    }
    let first = draw.first().copied().unwrap_or(0);
    if draw.iter().all(|byte| *byte == first) {
        return true;
    }
    let blocks: Vec<&[u8]> = draw.chunks_exact(BLOCK).collect();
    blocks.len() >= 2
        && blocks
            .iter()
            .enumerate()
            .any(|(at, block)| blocks.iter().skip(at + 1).any(|other| other == block))
}

/// Fills `out` from `rng` and refuses (and wipes) a draw that [`looks_stuck`].
pub(crate) fn fill_checked_with(
    rng: &mut impl RandomSource,
    out: &mut [u8],
) -> Result<(), KeyError> {
    let filled = rng.fill(out).and_then(|()| {
        if looks_stuck(out) {
            Err(KeyError::RandomnessUnavailable)
        } else {
            Ok(())
        }
    });
    if filled.is_err() {
        out.zeroize();
    }
    filled
}

/// A fresh secp256k1 context randomized with 32 bytes from `rng` (spec/02 §1.3).
/// This is the only way yw-core creates a context; callers drop it after the operation.
pub(crate) fn secp_context(rng: &mut impl RandomSource) -> Result<Secp256k1<All>, KeyError> {
    let mut ctx = Secp256k1::new();
    let mut seed = Zeroizing::new([0_u8; 32]);
    fill_checked_with(rng, seed.as_mut())?;
    ctx.seeded_randomize(&seed);
    Ok(ctx)
}

/// Fills `out` from the OS CSPRNG, checked (2026-12-13 A7-13: replaces the raw `fill_random`):
/// the draw is refused when it [`looks_stuck`] or starts like the OS draw before it, and `out` is
/// then wiped. For a key, seed, nonce, IV, salt, challenge or identifier whose length is known
/// only at run time; [`random_secret`] and [`random_bytes`] for fixed lengths.
///
/// # Errors
///
/// [`KeyError::RandomnessUnavailable`] if the OS source fails or looks stuck.
pub fn fill_checked(out: &mut [u8]) -> Result<(), KeyError> {
    fill_checked_with(&mut OsRandom, out)
}

/// `N` secret random bytes (a key or seed) from the OS CSPRNG, checked like [`fill_checked`] and
/// wiped when dropped.
///
/// # Errors
///
/// [`KeyError::RandomnessUnavailable`] if the OS source fails or looks stuck.
pub fn random_secret<const N: usize>() -> Result<Zeroizing<[u8; N]>, KeyError> {
    let mut out = Zeroizing::new([0_u8; N]);
    fill_checked(out.as_mut())?;
    Ok(out)
}

/// `N` random bytes that are not secret (a nonce, IV, salt, challenge or identifier) from the OS
/// CSPRNG, checked like [`fill_checked`].
///
/// # Errors
///
/// [`KeyError::RandomnessUnavailable`] if the OS source fails or looks stuck.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], KeyError> {
    let mut out = [0_u8; N];
    fill_checked(&mut out)?;
    Ok(out)
}

/// A random non-zero 16-byte identifier from the OS CSPRNG.
///
/// # Errors
///
/// [`KeyError::RandomnessUnavailable`] if the OS source fails or returns zero four times.
pub fn random_nonzero_id() -> Result<[u8; 16], KeyError> {
    random_nonzero_id_with(&mut OsRandom)
}

/// A uniform value in `0..upper` from the OS CSPRNG (rejection sampling over `u32`).
///
/// # Errors
///
/// [`KeyError::Internal`] if `upper` is 0; [`KeyError::RandomnessUnavailable`] if the source fails.
pub fn random_below(upper: u32) -> Result<u32, KeyError> {
    random_below_with(&mut OsRandom, upper)
}

/// A non-zero 16-byte identifier: a zero draw is drawn again (at most four times); since
/// 2026-12-13 (A7-13) any other draw that [`looks_stuck`] fails at once.
pub(crate) fn random_nonzero_id_with(rng: &mut impl RandomSource) -> Result<[u8; 16], KeyError> {
    for _ in 0..NONZERO_ID_ATTEMPTS {
        let mut id = [0_u8; 16];
        rng.fill(&mut id)?;
        if id == [0_u8; 16] {
            continue;
        }
        if looks_stuck(&id) {
            return Err(KeyError::RandomnessUnavailable);
        }
        return Ok(id);
    }
    Err(KeyError::RandomnessUnavailable)
}

pub(crate) fn random_below_with(rng: &mut impl RandomSource, upper: u32) -> Result<u32, KeyError> {
    if upper == 0 {
        return Err(KeyError::Internal);
    }
    let acceptance = u32::MAX - (u32::MAX % upper);
    for _ in 0..BELOW_ATTEMPTS {
        let mut bytes = [0_u8; 4];
        rng.fill(&mut bytes)?;
        let candidate = u32::from_le_bytes(bytes);
        if candidate < acceptance {
            return Ok(candidate % upper);
        }
    }
    Err(KeyError::RandomnessUnavailable)
}

/// 32 secret random bytes (mnemonic entropy, DEK, a file key). A draw that [`looks_stuck`] is
/// treated as a stuck source (before 2026-12-13: all-equal bytes only).
pub(crate) fn random_secret32_with(
    rng: &mut impl RandomSource,
) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let mut out = Zeroizing::new([0_u8; 32]);
    fill_checked_with(rng, out.as_mut())?;
    Ok(out)
}

/// `N` random bytes for salts and nonces (`N` is 16 or 24 at every call site).
///
/// A draw that [`looks_stuck`] is treated as a stuck source, exactly like
/// [`random_secret32_with`]: a nonce source that is stuck mid-session would otherwise reuse an
/// `XChaCha20` nonce under the same DEK (review L16; before 2026-12-13 all-equal bytes only).
pub(crate) fn random_array_with<const N: usize>(
    rng: &mut impl RandomSource,
) -> Result<[u8; N], KeyError> {
    let mut out = [0_u8; N];
    fill_checked_with(rng, &mut out)?;
    Ok(out)
}

/// Test source: returns `script` first, then a deterministic counter sequence; counts bytes.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct ScriptedRandom {
    script: Vec<u8>,
    position: usize,
    counter: u8,
    pub(crate) consumed: usize,
}

#[cfg(test)]
impl ScriptedRandom {
    pub(crate) fn new(script: &[u8]) -> Self {
        Self {
            script: script.to_vec(),
            position: 0,
            counter: 0x80,
            consumed: 0,
        }
    }
}

#[cfg(test)]
impl RandomSource for ScriptedRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), KeyError> {
        for byte in out.iter_mut() {
            if let Some(next) = self.script.get(self.position) {
                *byte = *next;
                self.position += 1;
            } else {
                *byte = self.counter;
                self.counter = self.counter.wrapping_add(0x3b);
            }
        }
        self.consumed += out.len();
        Ok(())
    }
}

/// Test source that always fails.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct FailingRandom;

#[cfg(test)]
impl RandomSource for FailingRandom {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), KeyError> {
        Err(KeyError::RandomnessUnavailable)
    }
}

#[cfg(test)]
mod tests;
