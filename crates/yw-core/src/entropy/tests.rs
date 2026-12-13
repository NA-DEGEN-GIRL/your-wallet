//! spec/02 §11.1 (the vault-level cases `create_draws_entropy_first` and
//! `rng_failure_aborts_without_commit` live in `vault/tests.rs`).

use super::{
    FailingRandom, RandomSource, RepeatGuard, ScriptedRandom, looks_stuck, random_array_with,
    random_below_with, random_nonzero_id_with, random_secret32_with, secp_context,
};
use crate::bip39::Mnemonic;
use crate::error::KeyError;

#[test]
fn stuck_rng_rejected() {
    for stuck in [0x00_u8, 0x5a] {
        let mut rng = ScriptedRandom::new(&[stuck; 32]);
        assert_eq!(
            random_secret32_with(&mut rng).err(),
            Some(KeyError::RandomnessUnavailable)
        );
        let mut rng = ScriptedRandom::new(&[stuck; 32]);
        assert_eq!(
            Mnemonic::generate_with_rng(&mut rng).err(),
            Some(KeyError::RandomnessUnavailable)
        );
    }
    // 2026-12-13 (A7-13): a draw with one byte off is still stuck (its first three 8-byte blocks
    // are equal); before, only all-equal bytes were refused and this one was accepted.
    let mut almost = [0x5a_u8; 32];
    almost[31] = 0x5b;
    let mut rng = ScriptedRandom::new(&almost);
    assert_eq!(
        random_secret32_with(&mut rng).err(),
        Some(KeyError::RandomnessUnavailable)
    );
    let fine: [u8; 32] = core::array::from_fn(|at| u8::try_from(at).unwrap());
    let mut rng = ScriptedRandom::new(&fine);
    assert_eq!(
        random_secret32_with(&mut rng).unwrap().as_slice(),
        fine.as_slice()
    );
}

/// 2026-12-13 (A7-13, spec/02 §1.1): one draw is stuck when all its bytes are equal (from 8
/// bytes) or two of its 8-byte blocks are (from 16 bytes); shorter draws are not judged.
#[test]
fn stuck_draws_are_all_equal_or_repeated_blocks() {
    assert!(looks_stuck(&[0; 8]));
    assert!(looks_stuck(&[0xa5; 12]));
    assert!(!looks_stuck(&[0; 7]), "too short to judge");
    assert!(!looks_stuck(&[1, 2, 3, 4]));
    let fine: [u8; 32] = core::array::from_fn(|at| u8::try_from(at * 7 + 1).unwrap());
    assert!(!looks_stuck(&fine));
    assert!(!looks_stuck(&fine[..12]));
    for (a, b) in [(0, 1), (0, 3), (1, 2), (2, 3)] {
        let mut repeated = fine;
        repeated.copy_within(a * 8..a * 8 + 8, b * 8);
        assert!(looks_stuck(&repeated), "blocks {a} and {b}");
    }
    let mut period_16 = [0_u8; 32];
    period_16[..16].copy_from_slice(&fine[..16]);
    period_16[16..].copy_from_slice(&fine[..16]);
    assert!(looks_stuck(&period_16));
    // A 4-byte pattern repeats as 8-byte blocks.
    let period_4: [u8; 24] = core::array::from_fn(|at| [1, 2, 3, 4][at % 4]);
    assert!(looks_stuck(&period_4));
}

/// 2026-12-13 (A7-13, spec/02 §1.1): a source that hands out the same stream again is refused by
/// the repeat guard at the second draw (and the third), whatever the length from 12 bytes on; a
/// fresh stream passes.
#[test]
fn a_repeated_stream_is_refused_across_draws() {
    let guard = RepeatGuard::new();
    let first: [u8; 32] = core::array::from_fn(|at| u8::try_from(at * 3 + 9).unwrap());
    assert_eq!(guard.admit(&first), Ok(()));
    assert_eq!(guard.admit(&first), Err(KeyError::RandomnessUnavailable));
    assert_eq!(guard.admit(&first), Err(KeyError::RandomnessUnavailable));
    // The same stream drawn shorter (a 24-byte nonce after a 32-byte key) is the same start.
    assert_eq!(
        guard.admit(&first[..24]),
        Err(KeyError::RandomnessUnavailable)
    );
    let mut other = first;
    other[11] ^= 1;
    assert_eq!(guard.admit(&other), Ok(()));
    assert_eq!(guard.admit(&first), Ok(()), "not the draw just before");
    // Short draws are not compared.
    assert_eq!(guard.admit(&[1, 2, 3, 4]), Ok(()));
    assert_eq!(guard.admit(&[1, 2, 3, 4]), Ok(()));
    assert_eq!(guard.admit(&first[..11]), Ok(()));
}

/// A stuck draw is wiped before the error (2026-12-13 A7-13).
#[test]
fn a_refused_draw_is_wiped() {
    let mut out = [0_u8; 16];
    let mut rng = ScriptedRandom::new(&[0x77; 16]);
    assert_eq!(
        super::fill_checked_with(&mut rng, &mut out),
        Err(KeyError::RandomnessUnavailable)
    );
    assert_eq!(out, [0; 16]);
}

#[test]
fn stuck_rng_rejected_for_salts_and_nonces() {
    // Review L16: the salt/nonce helper applies the same all-equal check as the DEK.
    for stuck in [0x00_u8, 0x5a, 0xff] {
        let mut rng = ScriptedRandom::new(&[stuck; 24]);
        assert_eq!(
            random_array_with::<24>(&mut rng),
            Err(KeyError::RandomnessUnavailable)
        );
        let mut rng = ScriptedRandom::new(&[stuck; 16]);
        assert_eq!(
            random_array_with::<16>(&mut rng),
            Err(KeyError::RandomnessUnavailable)
        );
    }
    // 2026-12-13 (A7-13): one byte off is still stuck (equal 8-byte blocks); before, accepted.
    let mut almost = [0x5a_u8; 24];
    almost[0] = 0x00;
    let mut rng = ScriptedRandom::new(&almost);
    assert_eq!(
        random_array_with::<24>(&mut rng),
        Err(KeyError::RandomnessUnavailable)
    );
    let fine: [u8; 24] = core::array::from_fn(|at| u8::try_from(at + 100).unwrap());
    let mut rng = ScriptedRandom::new(&fine);
    assert_eq!(random_array_with::<24>(&mut rng), Ok(fine));
}

#[test]
fn zero_id_redrawn_then_fails() {
    let mut rng = ScriptedRandom::new(&[0_u8; 64]);
    assert_eq!(
        random_nonzero_id_with(&mut rng),
        Err(KeyError::RandomnessUnavailable)
    );
    assert_eq!(rng.consumed, 64);

    let id: [u8; 16] = core::array::from_fn(|at| u8::try_from(at + 1).unwrap());
    let mut script = vec![0_u8; 48];
    script.extend_from_slice(&id);
    let mut rng = ScriptedRandom::new(&script);
    assert_eq!(random_nonzero_id_with(&mut rng), Ok(id));
    assert_eq!(rng.consumed, 64);
    // 2026-12-13 (A7-13): a non-zero draw that looks stuck fails at once (before, `[7; 16]` was an
    // identifier).
    let mut rng = ScriptedRandom::new(&[7_u8; 16]);
    assert_eq!(
        random_nonzero_id_with(&mut rng),
        Err(KeyError::RandomnessUnavailable)
    );
    assert_eq!(rng.consumed, 16);
}

#[test]
fn secp_context_consumes_32_bytes() {
    let mut rng = ScriptedRandom::new(&[]);
    let _ctx = secp_context(&mut rng).unwrap();
    assert_eq!(rng.consumed, 32);
}

#[test]
fn failing_source_propagates_without_fallback() {
    assert_eq!(
        secp_context(&mut FailingRandom).err(),
        Some(KeyError::RandomnessUnavailable)
    );
    assert_eq!(
        random_nonzero_id_with(&mut FailingRandom),
        Err(KeyError::RandomnessUnavailable)
    );
    assert_eq!(
        random_below_with(&mut FailingRandom, 24),
        Err(KeyError::RandomnessUnavailable)
    );
    assert_eq!(
        random_array_with::<24>(&mut FailingRandom),
        Err(KeyError::RandomnessUnavailable)
    );
    assert_eq!(
        Mnemonic::generate_with_rng(&mut FailingRandom).err(),
        Some(KeyError::RandomnessUnavailable)
    );
}

#[test]
fn random_below_rejects_the_biased_tail() {
    // upper = 24: acceptance = u32::MAX - (u32::MAX % 24) = 0xFFFF_FFF0. 0xFFFF_FFFF is redrawn.
    let mut script = 0xffff_ffff_u32.to_le_bytes().to_vec();
    script.extend_from_slice(&50_u32.to_le_bytes());
    let mut rng = ScriptedRandom::new(&script);
    assert_eq!(random_below_with(&mut rng, 24), Ok(2));
    assert_eq!(rng.consumed, 8);
    assert_eq!(
        random_below_with(&mut ScriptedRandom::new(&[]), 0),
        Err(KeyError::Internal)
    );
    assert_eq!(
        random_below_with(&mut ScriptedRandom::new(&5_u32.to_le_bytes()), 1),
        Ok(0)
    );
}

#[test]
fn os_random_fills() {
    let mut a = [0_u8; 32];
    let mut b = [0_u8; 32];
    super::OsRandom.fill(&mut a).unwrap();
    super::fill_checked(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(*super::random_secret::<32>().unwrap(), a);
    assert_ne!(super::random_bytes::<24>().unwrap(), [0; 24]);
    let mut odd = vec![0_u8; 24];
    super::fill_checked(&mut odd).unwrap();
    assert_ne!(super::random_nonzero_id().unwrap(), [0; 16]);
    assert!(super::random_below(24).unwrap() < 24);
}
